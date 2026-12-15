// Package spool manages Catherium's temporary directory: files that are
// buffered on Catherium's disk, such as uploads in the file browser and
// relay transfers with buffering. Files are private (0600), named
// "catherium-*" and removed after use; leftovers from a crash are removed
// after a day.
package spool

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Prefix of all spool files.
const Prefix = "catherium-"

// Dir returns dir, or the system's temporary directory when dir is empty
// (with systemd's PrivateTmp a private /tmp of the service).
func Dir(dir string) string {
	if dir == "" {
		return os.TempDir()
	}
	return dir
}

// Info describes the temporary directory.
type Info struct {
	Path  string
	Free  int64
	Total int64
}

// Space returns free and total bytes of the file system holding dir.
func Space(dir string) (free, total int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), int64(st.Blocks) * int64(st.Bsize), nil
}

// ValidPath checks the form of a configured directory ("" = default).
func ValidPath(dir string) error {
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("the temporary directory must be an absolute path such as /mnt/tmp")
	}
	if dir == "/" {
		return errors.New("the temporary directory must not be /")
	}
	return nil
}

// Check verifies that Catherium can create files in dir and returns its
// free space. The error explains the systemd sandbox when the directory
// is not writable for the service.
func Check(dir string) (Info, error) {
	d := Dir(dir)
	info := Info{Path: d}
	st, err := os.Stat(d)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return info, fmt.Errorf("%s does not exist: create it with: sudo install -d -o catherium -g catherium -m 0700 %s", d, d)
		}
		return info, err
	}
	if !st.IsDir() {
		return info, fmt.Errorf("%s is not a directory", d)
	}
	f, err := os.CreateTemp(d, Prefix+"check-*")
	if err != nil {
		return info, fmt.Errorf("Catherium cannot write to %s (%v): check the owner and permissions, and allow the path in the service's sandbox (ReadWritePaths, see Settings)", d, err)
	}
	f.Close()
	os.Remove(f.Name())
	info.Free, info.Total, _ = Space(d)
	return info, nil
}

// Create creates a new private spool file in dir.
func Create(dir, purpose string) (*os.File, error) {
	f, err := os.CreateTemp(Dir(dir), Prefix+purpose+"-*")
	if err != nil {
		return nil, fmt.Errorf("creating a file in the temporary directory: %w", err)
	}
	return f, nil
}

// ErrFull is returned when the temporary directory runs out of space.
var ErrFull = errors.New("the temporary directory is almost full")

// Reserve is the space that a GuardedWriter leaves free: 1 GiB or 5 % of
// the file system, whichever is smaller.
func Reserve(total int64) int64 { return min(1<<30, total/20) }

// GuardedWriter writes to W and stops with ErrFull before the file system
// of Dir runs full. It checks the free space every 64 MiB.
type GuardedWriter struct {
	W         io.Writer
	Dir       string
	Limit     int64 // optional maximum size (0 = none)
	n, nextCk int64
}

// Written returns the number of bytes written.
func (g *GuardedWriter) Written() int64 { return g.n }

func (g *GuardedWriter) Write(b []byte) (int, error) {
	if g.Limit > 0 && g.n+int64(len(b)) > g.Limit {
		return 0, fmt.Errorf("larger than the limit of %d bytes", g.Limit)
	}
	if g.n >= g.nextCk {
		free, total, err := Space(g.Dir)
		if err == nil && free-int64(len(b)) < Reserve(total) {
			return 0, ErrFull
		}
		g.nextCk = g.n + 64<<20
	}
	n, err := g.W.Write(b)
	g.n += int64(n)
	return n, err
}

// Cleanup removes spool files older than maxAge (left over after a crash).
func Cleanup(dir string, maxAge time.Duration) {
	d := Dir(dir)
	entries, err := os.ReadDir(d)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), Prefix) || e.IsDir() {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > maxAge {
			os.Remove(filepath.Join(d, e.Name()))
		}
	}
}
