package jobs

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"os/exec"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/sshx"
	"github.com/ArgonHC/Catherium/internal/testutil"
)

func setup(t *testing.T, names ...string) (*core.Core, *Runner, []core.System) {
	t.Helper()
	c, _ := testutil.NewCore(t)
	srv := testutil.NewSSHServer(t)
	srv.Authorize(c.SSHPublicKey())
	host, portS, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(portS)
	a := core.SystemActor
	var out []core.System
	for _, n := range names {
		s, err := c.CreateSystem(a, core.SystemInput{Name: n, Address: host, Port: port, Username: "catherium", AuthMethod: core.AuthCatheriumKey,
			Enabled: true, SSHEnabled: true, Tags: "lab"})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.SetPendingHostKey(a, s.ID, srv.HostKey.PublicKey()); err != nil {
			t.Fatal(err)
		}
		s, _ = c.System(s.ID)
		if err := c.TrustHostKey(a, s.ID, s.PendingKeyFingerprint()); err != nil {
			t.Fatal(err)
		}
		s, _ = c.System(s.ID)
		out = append(out, s)
	}
	pool := sshx.New(c, 5*time.Second, 20*time.Second)
	t.Cleanup(pool.CloseAll)
	r := New(c, pool, c.Log)
	return c, r, out
}

func wait(t *testing.T, c *core.Core, r *Runner, id int64) core.JobRun {
	t.Helper()
	r.Wait()
	run, err := c.Run(id)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func TestCommandJob(t *testing.T) {
	c, r, sys := setup(t, "a", "b")
	off := sys[1]
	if err := c.UpdateSystem(core.SystemActor, off.ID, core.SystemInput{Name: "b", Address: off.Address, Port: off.Port, Username: off.Username,
		AuthMethod: core.AuthCatheriumKey, Enabled: false, SSHEnabled: true, Tags: "lab"}); err != nil {
		t.Fatal(err)
	}
	id, err := c.SaveJob(core.SystemActor, core.Job{Name: "hello", Kind: core.JobCommand, Spec: core.JobSpec{Command: "echo \"it's $((40+2))\"\necho err >&2"},
		Targets: core.JobTargets{Tags: []string{"lab"}}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := c.Job(id)
	runID, err := r.Start(j, TriggerManual, core.SystemActor)
	if err != nil {
		t.Fatal(err)
	}
	run := wait(t, c, r, runID)
	if run.Status != core.RunOK || len(run.Results) != 2 {
		t.Fatalf("run: %+v", run)
	}
	for _, res := range run.Results {
		switch res.Name {
		case "a":
			if res.Status != core.RunOK || !strings.Contains(res.Output, "it's 42") || !strings.Contains(res.Output, "err") {
				t.Errorf("a: %+v", res)
			}
		case "b":
			if res.Status != core.RunSkipped {
				t.Errorf("disabled system not skipped: %+v", res)
			}
		}
	}

	// A failing command.
	j.Spec.Command = "echo bad; exit 3"
	j.Targets = core.JobTargets{Systems: []string{sys[0].ID}}
	if _, err := c.SaveJob(core.SystemActor, j); err != nil {
		t.Fatal(err)
	}
	j, _ = c.Job(id)
	runID, _ = r.Start(j, TriggerManual, core.SystemActor)
	run = wait(t, c, r, runID)
	if run.Status != core.RunFailed || run.Results[0].ExitCode != 3 || run.Results[0].Error != "exit code 3" {
		t.Fatalf("failing run: %+v", run)
	}
	j, _ = c.Job(id)
	if j.LastStatus != core.RunFailed {
		t.Errorf("last status %q", j.LastStatus)
	}
}

func TestCancelAndTimeout(t *testing.T) {
	c, r, _ := setup(t, "a")
	j := core.Job{Name: "sleep", Kind: core.JobCommand, Spec: core.JobSpec{Command: "sleep 30"}, Targets: core.JobTargets{All: true}, Timeout: time.Minute}
	if err := c.ValidateJob(&j); err != nil {
		t.Fatal(err)
	}
	id, err := r.Start(j, TriggerManual, core.SystemActor)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if !r.Cancel(id) {
		t.Fatal("not running")
	}
	run := wait(t, c, r, id)
	if run.Status != core.RunCanceled {
		t.Fatalf("status %q", run.Status)
	}
}

func TestRelayTransfer(t *testing.T) {
	c, r, sys := setup(t, "src", "dst")
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "data", "my files")
	os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755)
	os.WriteFile(filepath.Join(srcDir, "sub", "it's.txt"), []byte("hello"), 0o644)
	dest := filepath.Join(dir, "backup", "new dir")
	j := core.Job{Name: "copy", Kind: core.JobTransfer, Spec: core.JobSpec{Source: sys[0].ID, SourcePath: srcDir + "/", Dest: sys[1].ID, DestPath: dest, Mode: core.TransferRelay}}
	if err := c.ValidateJob(&j); err != nil {
		t.Fatal(err)
	}
	id, err := r.Start(j, TriggerManual, core.SystemActor)
	if err != nil {
		t.Fatal(err)
	}
	run := wait(t, c, r, id)
	if run.Status != core.RunOK {
		t.Fatalf("run: %+v", run.Results)
	}
	b, err := os.ReadFile(filepath.Join(dest, "my files", "sub", "it's.txt"))
	if err != nil || string(b) != "hello" {
		t.Fatalf("copied file: %q %v\n%s", b, err, run.Results[0].Output)
	}
	if !strings.Contains(run.Results[0].Output, "relayed") || run.Results[0].Name != "src → dst" {
		t.Errorf("output: %+v", run.Results[0])
	}

	// Buffered in the temporary directory, which is empty afterwards.
	tmp := t.TempDir()
	r.TempDir = func() string { return tmp }
	j.Spec.Buffer = true
	j.Spec.DestPath = filepath.Join(dir, "buffered")
	id, _ = r.Start(j, TriggerManual, core.SystemActor)
	run = wait(t, c, r, id)
	if b, err := os.ReadFile(filepath.Join(dir, "buffered", "my files", "sub", "it's.txt")); run.Status != core.RunOK || err != nil || string(b) != "hello" {
		t.Fatalf("buffered: %v %q\n%s", err, b, run.Results[0].Output)
	}
	if !strings.Contains(run.Results[0].Output, "Buffering in "+tmp) {
		t.Errorf("output: %s", run.Results[0].Output)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("spool file left: %v", left)
	}
	j.Spec.Buffer = false

	// A missing source fails.
	j.Spec.SourcePath = filepath.Join(dir, "missing")
	id, _ = r.Start(j, TriggerManual, core.SystemActor)
	if run := wait(t, c, r, id); run.Status != core.RunFailed {
		t.Fatalf("missing source: %+v", run.Results)
	}
}

func TestDirectScripts(t *testing.T) {
	p := DirectParams{Tag: "catherium-transfer-1-abc", PublicKey: "ssh-ed25519 AAAAC3Nz", Sources: []string{"192.0.2.1", "2001:db8::1"},
		Expires: time.Date(2026, 12, 14, 20, 5, 0, 0, time.UTC), DestUser: "catherium", DestHost: "2001:db8::2", DestPort: 22,
		DestKey: "ssh-ed25519 AAAAhost", SourcePath: "/srv/it's", DestPath: "/backup", Delete: true}
	a := AuthorizeScript(p)
	if !strings.Contains(a, `'from="192.0.2.1,2001:db8::1",restrict,expiry-time="202612142005Z" ssh-ed25519 AAAAC3Nz catherium-transfer-1-abc'`) {
		t.Errorf("authorize:\n%s", a)
	}
	s := RsyncScript(p)
	for _, want := range []string{`'catherium-dest ssh-ed25519 AAAAhost'`, "--delete", `-- '/srv/it'\''s' 'catherium@[2001:db8::2]:/backup/'`, "StrictHostKeyChecking=yes"} {
		if !strings.Contains(s, want) {
			t.Errorf("rsync script lacks %q:\n%s", want, s)
		}
	}

	// The revoke script removes exactly the tagged line.
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	f := filepath.Join(home, ".ssh", "authorized_keys")
	os.WriteFile(f, []byte("restrict,pty ssh-ed25519 KEEP catherium\nrestrict ssh-ed25519 X catherium-transfer-1-abc\n"), 0o600)
	if out, err := runSh(home, RevokeScript(p.Tag)); err != nil {
		t.Fatal(err, out)
	}
	b, _ := os.ReadFile(f)
	if string(b) != "restrict,pty ssh-ed25519 KEEP catherium\n" {
		t.Errorf("after revoke: %q", b)
	}
	p.DestPath = filepath.Join(home, "backup")
	if out, err := runSh(home, AuthorizeScript(p)); err != nil {
		t.Fatal(err, out)
	}
	if b, _ := os.ReadFile(f); !strings.Contains(string(b), p.Tag) || !strings.Contains(string(b), "KEEP") {
		t.Errorf("after authorize: %q", b)
	}
	if st, err := os.Stat(p.DestPath); err != nil || !st.IsDir() {
		t.Errorf("destination directory not created: %v", err)
	}
}

func TestSchedule(t *testing.T) {
	c, r, _ := setup(t, "a")
	id, err := c.SaveJob(core.SystemActor, core.Job{Name: "every minute", Kind: core.JobCommand, Spec: core.JobSpec{Command: "true"},
		Targets: core.JobTargets{All: true}, Schedule: "* * * * *", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := c.Job(id)
	if j.NextRun.IsZero() {
		t.Fatal("no next run")
	}
	r.CheckEvery = 0
	r.Now = func() time.Time { return j.NextRun.Add(time.Second) }
	r.Tick()
	r.Wait()
	runs, _ := c.Runs(id, 10)
	if len(runs) != 1 || runs[0].Trigger != TriggerSchedule || runs[0].Status != core.RunOK {
		t.Fatalf("runs: %+v", runs)
	}
	j2, _ := c.Job(id)
	if !j2.NextRun.After(j.NextRun) {
		t.Errorf("next run not advanced: %v -> %v", j.NextRun, j2.NextRun)
	}
	r.Tick() // not due again
	r.Wait()
	if runs, _ := c.Runs(id, 10); len(runs) != 1 {
		t.Errorf("ran twice: %d", len(runs))
	}
}

func runSh(home, script string) (string, error) {
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
