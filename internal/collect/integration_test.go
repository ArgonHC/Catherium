package collect

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/sshx"
	"github.com/ArgonHC/Catherium/internal/testutil"
)

// TestEndToEnd adds a system, pins its host key and collects facts and
// metrics from this machine through a real SSH connection.
func TestEndToEnd(t *testing.T) {
	c, _ := testutil.NewCore(t)
	srv := testutil.NewSSHServer(t)
	srv.Authorize(c.SSHPublicKey())
	host, portS, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(portS)
	a := core.SystemActor
	sys, err := c.CreateSystem(a, core.SystemInput{Name: "local", Address: host, Port: port, Username: "catherium", AuthMethod: core.AuthCatheriumKey, Enabled: true, SSHEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	pool := sshx.New(c, 5*time.Second, 20*time.Second)
	defer pool.CloseAll()
	ctx := context.Background()

	if _, err := pool.Run(ctx, sys, "true", nil, 1024); !errors.Is(err, sshx.ErrHostKeyNotTrusted) {
		t.Fatalf("untrusted host must be refused, got %v", err)
	}
	key, err := pool.FetchHostKey(ctx, sys)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetPendingHostKey(a, sys.ID, key); err != nil {
		t.Fatal(err)
	}
	sys, _ = c.System(sys.ID)
	if err := c.TrustHostKey(a, sys.ID, "ssh-ed25519 SHA256:wrong"); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	if err := c.TrustHostKey(a, sys.ID, sys.PendingKeyFingerprint()); err != nil {
		t.Fatal(err)
	}
	sys, _ = c.System(sys.ID)

	col := New(c, pool, c.Log, 30*time.Second, time.Hour, 2, time.Hour)
	f, err := col.PollFacts(ctx, sys)
	if err != nil {
		t.Fatal(err)
	}
	if f.Hostname == "" || f.Kernel == "" || f.MemTotal == 0 {
		t.Fatalf("facts incomplete: %+v", f)
	}
	for range 2 {
		if _, err := col.PollMetrics(ctx, sys); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond)
	}
	latest, _ := c.LatestSamples()
	sm := latest[sys.ID]
	if sm.MemTotal == 0 || sm.TimeOff == nil || sm.CPU == nil || sm.Uptime == 0 {
		t.Fatalf("sample incomplete: %+v", sm)
	}

	res, err := pool.Run(ctx, sys, "exit 3", nil, 1024)
	if err == nil || res.ExitCode != 3 {
		t.Fatalf("exit code: %v %v", res.ExitCode, err)
	}
	if _, err := pool.Run(ctx, sys, "head -c 5000 /dev/zero", nil, 1000); !errors.Is(err, sshx.ErrOutputTooLarge) {
		t.Fatalf("output limit: %v", err)
	}

	// A different host key blocks the system.
	pool.CloseAll()
	srv.RotateHostKey()
	if _, err := pool.Run(ctx, sys, "true", nil, 1024); !errors.Is(err, sshx.ErrHostKeyChanged) {
		t.Fatalf("changed host key must be refused, got %v", err)
	}
	sys, _ = c.System(sys.ID)
	if sys.HostKeyStatus != core.HostKeyChanged || sys.PendingKey == "" {
		t.Fatalf("status %q", sys.HostKeyStatus)
	}
	if _, err := pool.Run(ctx, sys, "true", nil, 1024); !errors.Is(err, sshx.ErrHostKeyChanged) {
		t.Fatal("blocked system must stay blocked")
	}
}

func TestPasswordAuthAndSealed(t *testing.T) {
	c, _ := testutil.NewCore(t)
	srv := testutil.NewSSHServer(t)
	srv.SetPassword("s3cret-pass")
	host, portS, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(portS)
	a := core.SystemActor
	sys, err := c.CreateSystem(a, core.SystemInput{Name: "pw", Address: host, Port: port, Username: "root", AuthMethod: core.AuthPassword, Secret: "s3cret-pass", Enabled: true, SSHEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	pool := sshx.New(c, 5*time.Second, 10*time.Second)
	defer pool.CloseAll()
	key, _ := pool.FetchHostKey(context.Background(), sys)
	c.SetPendingHostKey(a, sys.ID, key)
	sys, _ = c.System(sys.ID)
	c.TrustHostKey(a, sys.ID, sys.PendingKeyFingerprint())
	sys, _ = c.System(sys.ID)
	res, err := pool.Run(context.Background(), sys, "echo hello", nil, 100)
	if err != nil || string(res.Stdout) != "hello\n" {
		t.Fatalf("%q %v", res.Stdout, err)
	}
	pool.CloseAll()
	c.Seal(a)
	if _, err := pool.Run(context.Background(), sys, "echo hello", nil, 100); err == nil {
		t.Fatal("sealed core must not connect")
	}
}
