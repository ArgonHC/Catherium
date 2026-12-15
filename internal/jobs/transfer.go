package jobs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/spool"
)

func (r *Runner) transfer(ctx context.Context, runID int64, src, dst core.System, j core.Job, out io.Writer) error {
	sp := j.Spec
	fmt.Fprintf(out, "Copying %s:%s into %s:%s (%s)\n", src.Name, sp.SourcePath, dst.Name, sp.DestPath, sp.Mode)
	if sp.Mode == core.TransferDirect {
		return r.transferDirect(ctx, runID, src, dst, j, out)
	}
	return r.transferRelay(ctx, src, dst, j, out)
}

// RelayCommands returns the commands of a relay transfer: tar on the
// source writes the archive to stdout, tar on the destination unpacks it.
func RelayCommands(sp core.JobSpec) (srcCmd, dstCmd string) {
	dir, base := path.Split(sp.SourcePath)
	srcCmd = fmt.Sprintf("tar -C %s -cf - %s", shq(path.Clean(dir)), shq("./"+base))
	dstCmd = fmt.Sprintf("mkdir -p -- %[1]s && tar -C %[1]s -xf -", shq(sp.DestPath))
	return
}

func (r *Runner) transferRelay(ctx context.Context, src, dst core.System, j core.Job, out io.Writer) error {
	srcCmd, dstCmd := RelayCommands(j.Spec)
	if j.Spec.Buffer {
		return r.transferBuffered(ctx, src, dst, srcCmd, dstCmd, j, out)
	}
	res, err := r.Pool.Pipe(ctx, src, srcCmd, dst, dstCmd, out, j.Timeout, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s relayed in %s (%s/s)\n", human(res.Bytes), res.Duration.Round(time.Second), human(int64(float64(res.Bytes)/max(res.Duration.Seconds(), 0.001))))
	switch {
	case res.SrcErr != nil && res.DstErr != nil:
		return fmt.Errorf("source: %v; destination: %v", res.SrcErr, res.DstErr)
	case res.SrcErr != nil:
		return fmt.Errorf("tar on the source failed: %w", res.SrcErr)
	case res.DstErr != nil:
		return fmt.Errorf("tar on the destination failed: %w", res.DstErr)
	}
	return nil
}

// transferBuffered copies the archive into Catherium's temporary directory
// first and sends it to the destination afterwards. The source is free
// again as soon as the archive is complete.
func (r *Runner) transferBuffered(ctx context.Context, src, dst core.System, srcCmd, dstCmd string, j core.Job, out io.Writer) error {
	dir := ""
	if r.TempDir != nil {
		dir = r.TempDir()
	}
	dir = spool.Dir(dir)
	f, err := spool.Create(dir, "relay")
	if err != nil {
		return err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	if free, _, err := spool.Space(dir); err == nil {
		fmt.Fprintf(out, "Buffering in %s (%s free)\n", dir, human(free))
	}
	start := r.Now()
	deadline := start.Add(j.Timeout)
	g := &spool.GuardedWriter{W: f, Dir: dir}
	lw := &lockedWriter{w: out}
	err = r.Pool.RunTo(ctx, src, srcCmd, nil, g, &prefixWriter{w: lw, prefix: "[" + src.Name + "] "}, j.Timeout)
	if err != nil {
		return fmt.Errorf("reading from the source failed after %s: %w", human(g.Written()), err)
	}
	fmt.Fprintf(out, "%s read from %s in %s\n", human(g.Written()), src.Name, r.Now().Sub(start).Round(time.Second))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	left := time.Until(deadline)
	if left < time.Second {
		return fmt.Errorf("time limit of %s exceeded", j.Timeout)
	}
	sent := r.Now()
	pw := &prefixWriter{w: lw, prefix: "[" + dst.Name + "] "}
	if err := r.Pool.RunTo(ctx, dst, dstCmd, f, pw, pw, left); err != nil {
		return fmt.Errorf("tar on the destination failed: %w", err)
	}
	fmt.Fprintf(out, "%s written to %s in %s\n", human(g.Written()), dst.Name, r.Now().Sub(sent).Round(time.Second))
	return nil
}

// DirectParams describes a direct (rsync) transfer.
type DirectParams struct {
	Tag        string    // marks the temporary key line
	PublicKey  string    // authorized_keys format, one line
	Sources    []string  // from= addresses of the source (may be empty)
	Expires    time.Time // expiry-time of the key
	DestUser   string
	DestHost   string
	DestPort   int
	DestKey    string // trusted host key of the destination (authorized_keys format)
	SourcePath string
	DestPath   string
	Delete     bool
}

// AuthorizeScript appends the temporary key on the destination and creates
// the destination directory.
func AuthorizeScript(p DirectParams) string {
	opts := []string{"restrict"}
	if len(p.Sources) > 0 {
		opts = append([]string{`from="` + strings.Join(p.Sources, ",") + `"`}, opts...)
	}
	opts = append(opts, `expiry-time="`+p.Expires.UTC().Format("200601021504")+`Z"`)
	line := strings.Join(opts, ",") + " " + p.PublicKey + " " + p.Tag
	return fmt.Sprintf(`set -eu
mkdir -p -- %s
umask 077
mkdir -p "$HOME/.ssh"
printf '%%s\n' %s >> "$HOME/.ssh/authorized_keys"
`, shq(p.DestPath), shq(line))
}

// RevokeScript removes the temporary key again. It rewrites the file in
// place (keeping owner, mode and SELinux label) and only if grep worked.
func RevokeScript(tag string) string {
	return fmt.Sprintf(`f="$HOME/.ssh/authorized_keys"
[ -f "$f" ] || exit 0
t="$f.catherium-$$"
grep -v -F -e %[1]s "$f" > "$t"; rc=$?
if [ "$rc" -le 1 ]; then cat "$t" > "$f"; fi
rm -f "$t"
grep -q -F -e %[1]s "$f" && exit 1
exit 0
`, shq(" "+tag))
}

// RsyncScript runs on the source: it reads the private key from stdin into
// a private temporary directory, pins the destination's host key and runs
// rsync over SSH.
func RsyncScript(p DirectParams) string {
	host := p.DestHost
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	known := "catherium-dest " + strings.Join(strings.Fields(p.DestKey)[:2], " ")
	flags := "-a -s --stats"
	if p.Delete {
		flags += " --delete"
	}
	dest := strings.TrimSuffix(p.DestPath, "/") + "/"
	return fmt.Sprintf(`set -eu
command -v rsync >/dev/null 2>&1 || { echo "rsync is not installed on the source system" >&2; exit 127; }
command -v ssh >/dev/null 2>&1 || { echo "the ssh client is not installed on the source system" >&2; exit 127; }
umask 077
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT INT TERM HUP
cat > "$d/key"
printf '%%s\n' %s > "$d/known_hosts"
rsync %s -e "ssh -i $d/key -p %d -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile=$d/known_hosts -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o HostKeyAlias=catherium-dest -o ConnectTimeout=20 -o ServerAliveInterval=30" -- %s %s
`, shq(known), flags, p.DestPort, shq(p.SourcePath), shq(p.DestUser+"@"+host+":"+dest))
}

func sourceAddresses(s core.System) []string {
	var out []string
	seen := map[string]bool{}
	add := func(ip string) {
		if !seen[ip] && len(out) < 32 {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	if ip := net.ParseIP(s.Address); ip != nil {
		add(ip.String())
	}
	for _, ip := range s.Facts.PrimaryIPs() {
		add(ip)
	}
	return out
}

func (r *Runner) transferDirect(ctx context.Context, runID int64, src, dst core.System, j core.Job, out io.Writer) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(block)
	nonce := make([]byte, 6)
	rand.Read(nonce)
	p := DirectParams{
		Tag:        "catherium-transfer-" + strconv.FormatInt(runID, 10) + "-" + hex.EncodeToString(nonce),
		PublicKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		Sources:    sourceAddresses(src),
		Expires:    r.Now().Add(j.Timeout + 10*time.Minute),
		DestUser:   dst.Username,
		DestHost:   dst.Address,
		DestPort:   dst.Port,
		DestKey:    dst.HostKey,
		SourcePath: j.Spec.SourcePath,
		DestPath:   j.Spec.DestPath,
		Delete:     j.Spec.Delete,
	}
	if len(strings.Fields(p.DestKey)) < 2 {
		return fmt.Errorf("the host key of %s is not confirmed", dst.Name)
	}
	if len(p.Sources) == 0 {
		fmt.Fprintf(out, "Note: no address of %s is known, so the temporary key is not limited to it.\n", src.Name)
	}
	res, err := r.Pool.RunTimeout(ctx, dst, "sh -c "+shq(AuthorizeScript(p)), nil, 64<<10, time.Minute)
	if err != nil {
		return fmt.Errorf("adding the temporary key on %s: %v %s", dst.Name, err, strings.TrimSpace(string(res.Stderr)))
	}
	fmt.Fprintf(out, "Temporary key added on %s (expires %s at the latest).\n", dst.Name, p.Expires.Local().Format("2006-01-02 15:04"))
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if res, err := r.Pool.RunTimeout(cctx, dst, "sh -c "+shq(RevokeScript(p.Tag)), nil, 64<<10, time.Minute); err != nil {
			fmt.Fprintf(out, "WARNING: removing the temporary key from %s failed: %v %s (it expires on its own at %s)\n",
				dst.Name, err, strings.TrimSpace(string(res.Stderr)), p.Expires.Local().Format("2006-01-02 15:04"))
			r.Log.Error("transfer: removing temporary key", "system", dst.Name, "err", err)
		} else {
			fmt.Fprintf(out, "Temporary key removed from %s.\n", dst.Name)
		}
	}()
	start := r.Now()
	err = r.Pool.RunStream(ctx, src, "sh -c "+shq(RsyncScript(p)), bytes.NewReader(keyPEM), out, j.Timeout)
	fmt.Fprintf(out, "rsync finished after %s.\n", r.Now().Sub(start).Round(time.Second))
	return err
}

func human(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// prefixWriter prefixes each line with the system name.
type prefixWriter struct {
	w      io.Writer
	prefix string
	mid    bool
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	var out []byte
	for _, c := range b {
		if !p.mid {
			out = append(out, p.prefix...)
			p.mid = true
		}
		out = append(out, c)
		if c == '\n' {
			p.mid = false
		}
	}
	if _, err := p.w.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}
