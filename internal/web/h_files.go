package web

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pkg/sftp"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/spool"
)

// fileEntry is one row of a directory listing.
type fileEntry struct {
	Name    string
	Path    string
	Dir     bool
	Link    string // symlink target
	Size    int64
	Mode    string
	ModTime time.Time
	Owner   string
}

type crumb struct{ Name, Path string }

func crumbs(p string) []crumb {
	out := []crumb{{"/", "/"}}
	acc := ""
	for _, part := range strings.Split(strings.Trim(p, "/"), "/") {
		if part == "" {
			continue
		}
		acc += "/" + part
		out = append(out, crumb{part, acc})
	}
	return out
}

// cleanPath accepts absolute paths only and normalises them.
func cleanPath(p string) (string, error) {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) || len(p) > 4096 || !utf8.ValidString(p) {
		return "", errors.New("invalid path")
	}
	return path.Clean(p), nil
}

// validName accepts a single file name.
func validName(n string) error {
	if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\x00") || len(n) > 255 || !utf8.ValidString(n) {
		return fmt.Errorf("invalid file name %q", n)
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid file name %q", n)
		}
	}
	return nil
}

func (s *Server) filesSystem(w http.ResponseWriter, r *http.Request) (core.System, *sftp.Client, bool) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return sys, nil, false
	}
	if !sys.Enabled || !sys.SSHReady() {
		s.fail(w, r, http.StatusConflict, "The file browser needs an enabled system with SSH and a confirmed host key.")
		return sys, nil, false
	}
	c, err := s.Pool.SFTP(r.Context(), sys)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, err.Error())
		return sys, nil, false
	}
	return sys, c, true
}

func filesURL(id, p string) string {
	return "/systems/" + id + "/files?path=" + url.QueryEscape(p)
}

func (s *Server) filesPage(w http.ResponseWriter, r *http.Request) {
	sys, c, ok := s.filesSystem(w, r)
	if !ok {
		return
	}
	defer c.Close()
	p := r.URL.Query().Get("path")
	if p == "" {
		if wd, err := c.Getwd(); err == nil {
			p = wd
		} else {
			p = "/"
		}
	}
	p, err := cleanPath(p)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if st, err := c.Stat(p); err == nil && !st.IsDir() {
		http.Redirect(w, r, "/systems/"+sys.ID+"/files/view?path="+url.QueryEscape(p), http.StatusSeeOther)
		return
	}
	infos, err := c.ReadDir(p)
	var listErr string
	if err != nil {
		listErr = explainFS(err)
	}
	var entries []fileEntry
	for _, fi := range infos {
		e := fileEntry{Name: fi.Name(), Path: path.Join(p, fi.Name()), Dir: fi.IsDir(), Size: fi.Size(), Mode: fi.Mode().String(), ModTime: fi.ModTime()}
		if st, ok := fi.Sys().(*sftp.FileStat); ok {
			e.Owner = fmt.Sprintf("%d:%d", st.UID, st.GID)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if t, err := c.ReadLink(e.Path); err == nil {
				e.Link = t
			}
			if st, err := c.Stat(e.Path); err == nil && st.IsDir() {
				e.Dir = true
			}
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Dir != entries[j].Dir {
			return entries[i].Dir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	home, _ := c.Getwd()
	sess := sessionFrom(r)
	csrf := ""
	if sess != nil {
		csrf = sess.CSRF
	}
	s.render(w, r, "files", "Files: "+sys.Name, "systems", map[string]any{
		"Sys": sys, "Path": p, "Parent": path.Dir(p), "Crumbs": crumbs(p), "Entries": entries, "Error": listErr, "Home": home,
		"UploadURL": "/systems/" + sys.ID + "/files/upload?csrf=" + url.QueryEscape(csrf) + "&dir=" + url.QueryEscape(p),
		"MaxUpload": int64(s.Cfg.Files.MaxUploadMB) << 20, "Fresh": freshAuth(r),
	})
}

// explainFS turns SFTP status errors into short messages.
func explainFS(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "Permission denied: Catherium's user may not access this path."
	case errors.Is(err, fs.ErrNotExist):
		return "The path does not exist."
	}
	return err.Error()
}

func (s *Server) filesDownload(w http.ResponseWriter, r *http.Request) {
	sys, c, ok := s.filesSystem(w, r)
	if !ok {
		return
	}
	defer c.Close()
	p, err := cleanPath(r.URL.Query().Get("path"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	st, err := c.Stat(p)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, explainFS(err))
		return
	}
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(12 * time.Hour))
	name := path.Base(p)
	if st.IsDir() {
		// A directory is streamed as a gzip-compressed tar archive.
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + ".tar.gz"}))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		cmd := fmt.Sprintf("tar -C %s -czf - %s", shellQuote(path.Dir(p)), shellQuote("./"+name))
		var stderr bytes.Buffer
		err := s.Pool.RunTo(r.Context(), sys, cmd, nil, w, &limitWriter{w: &stderr, n: 8 << 10}, 12*time.Hour)
		s.Core.Audit(s.actor(r), "file.download", sys.Name, p+" (directory as tar.gz) "+strings.TrimSpace(stderr.String()), err)
		return
	}
	f, err := c.Open(p)
	if err != nil {
		s.fail(w, r, http.StatusForbidden, explainFS(err))
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Content-Length", fmt.Sprint(st.Size()))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, err = io.Copy(w, f)
	s.Core.Audit(s.actor(r), "file.download", sys.Name, fmt.Sprintf("%s (%d bytes)", p, st.Size()), err)
}

type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(b []byte) (int, error) {
	if l.n > 0 {
		k := min(len(b), l.n)
		l.w.Write(b[:k])
		l.n -= k
	}
	return len(b), nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func (s *Server) filesView(w http.ResponseWriter, r *http.Request) {
	sys, c, ok := s.filesSystem(w, r)
	if !ok {
		return
	}
	defer c.Close()
	p, err := cleanPath(r.URL.Query().Get("path"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	s.renderFileView(w, r, sys, c, p, nil)
}

func (s *Server) renderFileView(w http.ResponseWriter, r *http.Request, sys core.System, c *sftp.Client, p string, content *string) {
	data := map[string]any{"Sys": sys, "Path": p, "Dir": path.Dir(p), "Crumbs": crumbs(p), "Fresh": freshAuth(r),
		"ReauthURL": "/reauth?next=" + url.QueryEscape(r.URL.RequestURI())}
	st, err := c.Stat(p)
	if err != nil {
		data["Error"] = explainFS(err)
	} else {
		data["Size"], data["Mode"], data["ModTime"] = st.Size(), st.Mode().String(), st.ModTime()
		limit := int64(s.Cfg.Files.MaxEditKB) << 10
		switch {
		case content != nil:
			data["Text"], data["Editable"] = *content, true
		case st.Size() > limit:
			data["Note"] = fmt.Sprintf("The file is larger than %s; download it instead.", humanBytes(limit))
		default:
			f, err := c.Open(p)
			if err != nil {
				data["Error"] = explainFS(err)
				break
			}
			b, err := io.ReadAll(io.LimitReader(f, limit+1))
			f.Close()
			switch {
			case err != nil:
				data["Error"] = err.Error()
			case !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0:
				data["Note"] = "This is not a text file; download it instead."
			default:
				data["Text"], data["Editable"] = string(b), true
			}
		}
	}
	s.render(w, r, "file_view", path.Base(p)+" · "+sys.Name, "systems", data)
}

// filesSave writes an edited text file: into a temporary file next to it,
// with the original mode, then renamed over the original.
func (s *Server) filesSave(w http.ResponseWriter, r *http.Request) {
	sys, c, ok := s.filesSystem(w, r)
	if !ok {
		return
	}
	defer c.Close()
	p, err := cleanPath(r.PostFormValue("path"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	content := strings.ReplaceAll(r.PostFormValue("content"), "\r\n", "\n")
	if !freshAuth(r) {
		w.WriteHeader(http.StatusForbidden)
		s.flash(r, "Saving files needs a recent confirmation of your password and code: use \"Confirm identity\" below, then save again. Your changes are kept.", true)
		s.renderFileView(w, r, sys, c, p, &content)
		return
	}
	if len(content) > s.Cfg.Files.MaxEditKB<<10 {
		s.fail(w, r, http.StatusRequestEntityTooLarge, "The text is too long.")
		return
	}
	err = writeAtomic(c, p, strings.NewReader(content), true)
	s.Core.Audit(s.actor(r), "file.edit", sys.Name, fmt.Sprintf("%s (%d bytes)", p, len(content)), err)
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.flash(r, "Not saved: "+explainFS(err), true)
		s.renderFileView(w, r, sys, c, p, &content)
		return
	}
	s.flash(r, "Saved.", false)
	http.Redirect(w, r, "/systems/"+sys.ID+"/files/view?path="+url.QueryEscape(p), http.StatusSeeOther)
}

// writeAtomic writes src to p through a temporary file in the same
// directory. With keepMode, an existing file's permissions are kept.
func writeAtomic(c *sftp.Client, p string, src io.Reader, keepMode bool) error {
	mode := os.FileMode(0o644)
	if keepMode {
		if st, err := c.Stat(p); err == nil {
			if st.IsDir() {
				return errors.New("a directory with this name exists")
			}
			mode = st.Mode().Perm()
		}
	}
	tmp := path.Join(path.Dir(p), "."+path.Base(p)+".catherium-part")
	f, err := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, src); err != nil {
		f.Close()
		c.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		c.Remove(tmp)
		return err
	}
	c.Chmod(tmp, mode)
	if err := c.PosixRename(tmp, p); err != nil {
		if err2 := c.Rename(tmp, p); err2 != nil {
			c.Remove(tmp)
			return err
		}
	}
	return nil
}

// filesUpload stores uploaded files in the temporary directory first (so
// a slow SSH connection does not hold the browser upload), then copies
// them to the system. The CSRF token comes in the URL because the body is
// streamed and not parsed by the generic form handling.
func (s *Server) filesUpload(w http.ResponseWriter, r *http.Request) {
	sys, c, ok := s.filesSystem(w, r)
	if !ok {
		return
	}
	defer c.Close()
	dir, err := cleanPath(r.URL.Query().Get("dir"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(12 * time.Hour))
	rc.SetWriteDeadline(time.Now().Add(12 * time.Hour))
	limit := int64(s.Cfg.Files.MaxUploadMB) << 20
	mr, err := r.MultipartReader()
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "expected a file upload")
		return
	}
	tmpDir := spool.Dir(s.Core.Settings().TempDir)
	overwrite := false
	var done, failed []string
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			failed = append(failed, "upload interrupted: "+err.Error())
			break
		}
		if part.FormName() == "overwrite" {
			b, _ := io.ReadAll(io.LimitReader(part, 8))
			overwrite = string(b) == "on"
			continue
		}
		if part.FormName() != "files" || part.FileName() == "" {
			io.Copy(io.Discard, io.LimitReader(part, 1<<20))
			continue
		}
		name := path.Base(strings.ReplaceAll(part.FileName(), `\`, "/"))
		if err := validName(name); err != nil {
			failed = append(failed, err.Error())
			io.Copy(io.Discard, part)
			continue
		}
		target := path.Join(dir, name)
		n, err := s.uploadOne(c, part, tmpDir, target, limit, overwrite)
		s.Core.Audit(s.actor(r), "file.upload", sys.Name, fmt.Sprintf("%s (%d bytes)", target, n), err)
		if err != nil {
			failed = append(failed, name+": "+explainFS(err))
			continue
		}
		done = append(done, name)
	}
	if len(done) > 0 {
		s.flash(r, fmt.Sprintf("Uploaded: %s.", strings.Join(done, ", ")), false)
	}
	if len(failed) > 0 {
		s.flash(r, "Not uploaded: "+strings.Join(failed, "; "), true)
	}
	http.Redirect(w, r, filesURL(sys.ID, dir), http.StatusSeeOther)
}

func (s *Server) uploadOne(c *sftp.Client, part io.Reader, tmpDir, target string, limit int64, overwrite bool) (int64, error) {
	if _, err := c.Lstat(target); err == nil && !overwrite {
		io.Copy(io.Discard, part)
		return 0, errors.New("exists already (tick \"Replace existing files\")")
	}
	f, err := spool.Create(tmpDir, "upload")
	if err != nil {
		return 0, err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	g := &spool.GuardedWriter{W: f, Dir: tmpDir, Limit: limit}
	if _, err := io.Copy(g, part); err != nil {
		io.Copy(io.Discard, part)
		return g.Written(), err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	return g.Written(), writeAtomic(c, target, f, true)
}

func (s *Server) filesAction(w http.ResponseWriter, r *http.Request) {
	sys, c, ok := s.filesSystem(w, r)
	if !ok {
		return
	}
	defer c.Close()
	p, err := cleanPath(r.PostFormValue("path"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	back := path.Dir(p)
	actor := s.actor(r)
	switch r.PathValue("action") {
	case "mkdir":
		back = p
		name := r.PostFormValue("name")
		if err = validName(name); err == nil {
			target := path.Join(p, name)
			err = c.Mkdir(target)
			s.Core.Audit(actor, "file.mkdir", sys.Name, target, err)
			if err == nil {
				back = target
			}
		}
	case "rename":
		name := r.PostFormValue("name")
		if err = validName(name); err == nil {
			target := path.Join(path.Dir(p), name)
			if _, serr := c.Lstat(target); serr == nil {
				err = fmt.Errorf("%s exists already", name)
			} else {
				err = c.Rename(p, target)
			}
			s.Core.Audit(actor, "file.rename", sys.Name, p+" -> "+target, err)
		}
	case "delete":
		if !s.recentAuth(w, r) {
			return
		}
		if p == "/" {
			err = errors.New("refusing to delete /")
			break
		}
		st, serr := c.Lstat(p)
		switch {
		case serr != nil:
			err = serr
		case st.IsDir():
			err = c.RemoveAll(p)
		default:
			err = c.Remove(p)
		}
		s.Core.Audit(actor, "file.delete", sys.Name, p, err)
	default:
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.flash(r, explainFS(err), true)
	} else {
		s.flash(r, "Done.", false)
	}
	http.Redirect(w, r, filesURL(sys.ID, back), http.StatusSeeOther)
}
