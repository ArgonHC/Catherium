// Package testutil provides a set-up Core and an in-process SSH server for tests.
package testutil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"sync"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/keystore"
	"github.com/ArgonHC/Catherium/internal/store"
)

// Passphrase and Password used by NewCore.
const (
	Passphrase = "test unseal passphrase"
	Password   = "test owner password"
)

// NewCore returns an initialised, unsealed Core in a temporary directory and
// the recovery key.
func NewCore(t testing.TB) (*core.Core, string) {
	t.Helper()
	db, err := store.Open(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	c, err := core.New(db, keystore.RandomKey(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	rk, err := c.Setup(core.SetupParams{AdminUsername: "admin", AdminPassword: Password, Passphrase: Passphrase})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Unseal(core.SystemActor, Passphrase); err != nil {
		t.Fatal(err)
	}
	return c, rk
}

// SSHServer runs commands with /bin/sh for clients that present an
// authorized key or password.
type SSHServer struct {
	Addr     string
	HostKey  ssh.Signer
	mu       sync.Mutex
	keys     [][]byte
	password string
	ln       net.Listener
}

// NewSSHServer starts a server on 127.0.0.1.
func NewSSHServer(t testing.TB) *SSHServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(priv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &SSHServer{Addr: ln.Addr().String(), HostKey: hk, ln: ln}
	t.Cleanup(func() { ln.Close() })
	go s.serve()
	return s
}

// Authorize accepts a public key (authorized_keys format).
func (s *SSHServer) Authorize(authorized string) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized))
	if err != nil {
		panic(err)
	}
	s.mu.Lock()
	s.keys = append(s.keys, k.Marshal())
	s.mu.Unlock()
}

// SetPassword accepts a password.
func (s *SSHServer) SetPassword(pw string) { s.mu.Lock(); s.password = pw; s.mu.Unlock() }

// RotateHostKey replaces the host key (simulates a reinstall or MITM).
func (s *SSHServer) RotateHostKey() {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(priv)
	s.mu.Lock()
	s.HostKey = hk
	s.mu.Unlock()
}

func (s *SSHServer) config() *ssh.ServerConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, k := range s.keys {
				if bytes.Equal(k, key.Marshal()) {
					return nil, nil
				}
			}
			return nil, io.EOF
		},
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.password != "" && string(pw) == s.password {
				return nil, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(s.HostKey)
	return cfg
}

func (s *SSHServer) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			conn, chans, reqs, err := ssh.NewServerConn(c, s.config())
			if err != nil {
				c.Close()
				return
			}
			defer conn.Close()
			go ssh.DiscardRequests(reqs)
			for nc := range chans {
				if nc.ChannelType() != "session" {
					nc.Reject(ssh.UnknownChannelType, "no")
					continue
				}
				ch, creqs, err := nc.Accept()
				if err != nil {
					continue
				}
				go handleSession(ch, creqs)
			}
		}()
	}
}

func handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range reqs {
		switch {
		case r.Type == "pty-req" || r.Type == "window-change" || r.Type == "env":
			r.Reply(true, nil)
			continue
		case r.Type == "shell":
			r.Reply(true, nil)
			go func() {
				for r := range reqs {
					r.Reply(r.Type == "window-change", nil)
				}
			}()
			run(ch, exec.Command("/bin/sh"))
			return
		case r.Type == "subsystem" && len(r.Payload) > 4 && string(r.Payload[4:]) == "sftp":
			r.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			if srv, err := sftp.NewServer(ch); err == nil {
				srv.Serve()
				srv.Close()
			}
			ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, 0))
			return
		case r.Type != "exec" || len(r.Payload) < 4:
			r.Reply(false, nil)
			continue
		}
		n := binary.BigEndian.Uint32(r.Payload)
		cmdline := string(r.Payload[4 : 4+n])
		r.Reply(true, nil)
		run(ch, exec.Command("/bin/sh", "-c", cmdline))
		return
	}
}

func run(ch ssh.Channel, cmd *exec.Cmd) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
	code := 0
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = 127
		}
	}
	ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(code)))
}
