package backup

import (
	"database/sql"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestWriteListPrune(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec(`CREATE TABLE t(x INTEGER)`)
	db.Exec(`INSERT INTO t VALUES(42)`)
	os.WriteFile(filepath.Join(dir, "catherium-v0.4.0-20261201-010101-pre-update.db"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "other.txt"), []byte("x"), 0o600)
	base := time.Date(2026, 12, 1, 3, 0, 0, 0, time.Local)
	os.Chtimes(filepath.Join(dir, "catherium-v0.4.0-20261201-010101-pre-update.db"), base, base.Add(-time.Hour))
	for i := range 4 {
		f, err := Write(db, dir, base.Add(time.Duration(i)*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(f.FullPath)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode())
		}
		os.Chtimes(f.FullPath, f.Time, base.Add(time.Duration(i)*24*time.Hour))
	}
	// the copy is a working database
	c, _ := sql.Open("sqlite", filepath.Join(dir, "catherium-auto-20261204-030000.db"))
	var x int
	if err := c.QueryRow(`SELECT x FROM t`).Scan(&x); err != nil || x != 42 {
		t.Fatalf("copy: %v %d", err, x)
	}
	c.Close()
	if n, err := Prune(dir, 2); err != nil || n != 2 {
		t.Fatalf("prune: %d %v", n, err)
	}
	list, _ := List(dir)
	if len(list) != 3 || list[0].Name != "catherium-auto-20261204-030000.db" || !list[2].Update {
		t.Fatalf("list: %+v", list)
	}
	if _, err := Write(db, filepath.Join(dir, "missing"), base); err == nil {
		t.Fatal("missing dir accepted")
	}
}

func TestDue(t *testing.T) {
	set := Settings{Enabled: true, Hour: 3}
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.Local)
	cases := []struct {
		now, latest time.Time
		want        bool
	}{
		{day.Add(2 * time.Hour), time.Time{}, false},
		{day.Add(3 * time.Hour), time.Time{}, true},
		{day.Add(5 * time.Hour), day.Add(3*time.Hour + time.Minute), false},
		{day.Add(5 * time.Hour), day.Add(-20 * time.Hour), true},
	}
	for i, c := range cases {
		if got := Due(set, c.now, c.latest); got != c.want {
			t.Errorf("%d: got %v", i, got)
		}
	}
	if Due(Settings{Hour: 3}, day.Add(4*time.Hour), time.Time{}) {
		t.Error("disabled but due")
	}
}

func TestScheduler(t *testing.T) {
	db, _ := sql.Open("sqlite", filepath.Join(t.TempDir(), "x.db"))
	defer db.Close()
	dir := t.TempDir()
	var got error = io.EOF
	s := &Scheduler{DB: db, Log: slog.New(slog.DiscardHandler), Settings: func() Settings { return Settings{Enabled: true, Keep: 1, Dir: dir} },
		OnResult: func(f File, err error, manual bool) { got = err }}
	if _, err := s.RunNow(true); err != nil || got != nil {
		t.Fatal(err, got)
	}
	if ok, err := s.Status(); ok.IsZero() || err != nil {
		t.Fatal("status")
	}
}
