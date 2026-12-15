package spool

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckAndCleanup(t *testing.T) {
	d := t.TempDir()
	info, err := Check(d)
	if err != nil || info.Free <= 0 || info.Path != d {
		t.Fatalf("%+v %v", info, err)
	}
	if _, err := Check(filepath.Join(d, "missing")); err == nil {
		t.Error("missing dir accepted")
	}
	for _, p := range []string{"relative", "/"} {
		if ValidPath(p) == nil {
			t.Errorf("%q accepted", p)
		}
	}
	if ValidPath("/mnt/tmp") != nil || ValidPath("") != nil {
		t.Error("valid paths refused")
	}
	f, err := Create(d, "upload")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st, _ := os.Stat(f.Name()); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	old := time.Now().Add(-48 * time.Hour)
	os.Chtimes(f.Name(), old, old)
	keep := filepath.Join(d, "other")
	os.WriteFile(keep, nil, 0o600)
	os.Chtimes(keep, old, old)
	Cleanup(d, 24*time.Hour)
	if _, err := os.Stat(f.Name()); err == nil {
		t.Error("stale spool file kept")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Error("foreign file removed")
	}
	g := &GuardedWriter{W: f, Dir: d, Limit: 4}
	if _, err := g.Write([]byte("12345")); err == nil {
		t.Error("limit not enforced")
	}
}
