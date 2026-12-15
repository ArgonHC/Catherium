// Package backup writes scheduled database backups (SQLite VACUUM INTO)
// to a local directory and keeps the newest N of them.
package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultDir is created by install.sh and writable in the systemd unit.
const DefaultDir = "/var/backups/catherium"

const autoPrefix = "catherium-auto-"

var (
	autoRe = regexp.MustCompile(`^catherium-auto-\d{8}-\d{6}\.db$`)
	nameRe = regexp.MustCompile(`^catherium-[A-Za-z0-9.+_-]{1,100}\.db$`)
)

// ValidName reports whether name looks like a Catherium backup file.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// File is a backup in the directory.
type File struct {
	Name     string
	Size     int64
	Time     time.Time
	Auto     bool // written by the schedule (pruned automatically)
	Update   bool // written by catherium-update before an update
	FullPath string
}

// List returns the backups in dir, newest first.
func List(dir string) ([]File, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []File
	for _, e := range ents {
		if !e.Type().IsRegular() || !ValidName(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, File{Name: e.Name(), Size: fi.Size(), Time: fi.ModTime(), Auto: autoRe.MatchString(e.Name()),
			Update: strings.HasSuffix(e.Name(), "-pre-update.db"), FullPath: filepath.Join(dir, e.Name())})
	}
	slices.SortFunc(out, func(a, b File) int { return b.Time.Compare(a.Time) })
	return out, nil
}

// Write copies the database into dir and returns the new file. The file is
// created with mode 0600 before SQLite fills it, so it is never readable
// by others.
func Write(db *sql.DB, dir string, now time.Time) (File, error) {
	if !filepath.IsAbs(dir) {
		return File{}, errors.New("the backup directory must be an absolute path")
	}
	name := autoPrefix + now.Format("20060102-150405") + ".db"
	p := filepath.Join(dir, name)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return File{}, hint(dir, err)
	}
	f.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, p); err != nil {
		os.Remove(p)
		return File{}, fmt.Errorf("backup: %w", err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		return File{}, err
	}
	return File{Name: name, Size: fi.Size(), Time: fi.ModTime(), Auto: true, FullPath: p}, nil
}

func hint(dir string, err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%s does not exist: create it with 'sudo install -d -o catherium -g catherium -m 0700 %s'", dir, dir)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%s is not writable for Catherium: check the owner and, outside /var/backups/catherium, add it to ReadWritePaths in a systemd drop-in (see docs/INSTALL.md)", dir)
	}
	return err
}

// Prune deletes the oldest scheduled backups so that keep remain. Other
// files (pre-update backups, manual copies) are never touched.
func Prune(dir string, keep int) (int, error) {
	list, err := List(dir)
	if err != nil {
		return 0, err
	}
	n, seen := 0, 0
	for _, f := range list {
		if !f.Auto {
			continue
		}
		seen++
		if seen > keep {
			if err := os.Remove(f.FullPath); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// Settings controls the schedule.
type Settings struct {
	Enabled bool
	Hour    int // local hour of the daily backup
	Keep    int
	Dir     string
}

// Scheduler runs the daily backup.
type Scheduler struct {
	DB       *sql.DB
	Log      *slog.Logger
	Settings func() Settings
	// OnResult is called after every backup (scheduled or manual).
	OnResult func(f File, err error, manual bool)

	mu          sync.Mutex
	lastAttempt time.Time
	lastErr     error
	lastOK      time.Time
}

// Status returns the time of the last successful backup and the last error
// (nil after a success).
func (s *Scheduler) Status() (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastOK, s.lastErr
}

// Due reports whether the scheduled backup should run now.
func Due(set Settings, now time.Time, latest time.Time) bool {
	if !set.Enabled || now.Hour() < set.Hour {
		return false
	}
	slot := time.Date(now.Year(), now.Month(), now.Day(), set.Hour, 0, 0, 0, now.Location())
	return latest.Before(slot)
}

func latestAuto(dir string) time.Time {
	list, _ := List(dir)
	for _, f := range list {
		if f.Auto {
			return f.Time
		}
	}
	return time.Time{}
}

// RunNow writes a backup immediately and prunes.
func (s *Scheduler) RunNow(manual bool) (File, error) {
	set := s.Settings()
	f, err := Write(s.DB, set.Dir, time.Now())
	if err == nil && set.Keep > 0 {
		if n, perr := Prune(set.Dir, set.Keep); perr != nil {
			s.Log.Warn("backup: pruning old backups", "err", perr)
		} else if n > 0 {
			s.Log.Info("backup: removed old backups", "count", n)
		}
	}
	s.mu.Lock()
	s.lastAttempt, s.lastErr = time.Now(), err
	if err == nil {
		s.lastOK = f.Time
	}
	s.mu.Unlock()
	if err != nil {
		s.Log.Error("backup failed", "dir", set.Dir, "err", err)
	} else {
		s.Log.Info("backup written", "file", f.FullPath, "size", f.Size)
	}
	if s.OnResult != nil {
		s.OnResult(f, err, manual)
	}
	return f, err
}

// Run checks every minute whether the daily backup is due. After a
// failure it waits an hour before trying again.
func (s *Scheduler) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		set := s.Settings()
		s.mu.Lock()
		retryOK := time.Since(s.lastAttempt) > time.Hour
		s.mu.Unlock()
		if retryOK && Due(set, time.Now(), latestAuto(set.Dir)) {
			s.RunNow(false)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
