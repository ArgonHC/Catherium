// Package sshx runs commands on managed systems over SSH. Connections are
// pooled per system and only made to hosts whose key an admin has trusted.
package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ArgonHC/Catherium/internal/buildinfo"
	"github.com/ArgonHC/Catherium/internal/core"
)

// Errors that the UI explains to the user.
var (
	ErrHostKeyNotTrusted = errors.New("the host key has not been confirmed yet: open the system and confirm its fingerprint")
	ErrHostKeyChanged    = errors.New("the system presented a DIFFERENT host key than the trusted one: connections are blocked until an admin checks it")
	ErrOutputTooLarge    = errors.New("command output exceeded the size limit")
)

// Pool keeps one SSH client per system.
type Pool struct {
	Core           *core.Core
	ConnectTimeout time.Duration
	CommandTimeout time.Duration
	IdleTimeout    time.Duration

	mu      sync.Mutex
	clients map[string]*entry
}

type entry struct {
	client   *ssh.Client
	sig      string
	lastUsed time.Time
	done     chan struct{}
}

// New creates a pool.
func New(c *core.Core, connectTimeout, commandTimeout time.Duration) *Pool {
	return &Pool{Core: c, ConnectTimeout: connectTimeout, CommandTimeout: commandTimeout, IdleTimeout: 5 * time.Minute, clients: map[string]*entry{}}
}

// signature changes when anything that affects the connection changes.
func signature(s core.System) string {
	return strings.Join([]string{s.Address, strconv.Itoa(s.Port), s.Username, s.AuthMethod, s.HostKey, s.Updated.String()}, "|")
}

// Result of a command.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
}

// Run executes cmd (a fixed command or script, never built from user input
// without quoting) and returns its output. maxOut limits stdout and stderr.
func (p *Pool) Run(ctx context.Context, s core.System, cmd string, stdin []byte, maxOut int) (Result, error) {
	return p.RunTimeout(ctx, s, cmd, stdin, maxOut, p.CommandTimeout)
}

// RunTimeout is Run with its own time limit.
func (p *Pool) RunTimeout(ctx context.Context, s core.System, cmd string, stdin []byte, maxOut int, timeout time.Duration) (Result, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var res Result
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		var cl *ssh.Client
		cl, err = p.client(ctx, s)
		if err != nil {
			return res, err
		}
		res, err = runSession(ctx, cl, cmd, stdin, maxOut)
		if err == nil || !isConnError(err) {
			break
		}
		p.Drop(s.ID) // stale connection: reconnect once
	}
	res.Duration = time.Since(start)
	return res, err
}

func isConnError(err error) bool {
	var exit *ssh.ExitError
	if errors.As(err, &exit) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrOutputTooLarge) {
		return false
	}
	return true
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (l *limitedBuffer) Write(b []byte) (int, error) {
	if l.buf.Len()+len(b) > l.limit {
		l.over = true
		b = b[:max(0, l.limit-l.buf.Len())]
		l.buf.Write(b)
		return 0, ErrOutputTooLarge
	}
	return l.buf.Write(b)
}

func runSession(ctx context.Context, cl *ssh.Client, cmd string, stdin []byte, maxOut int) (Result, error) {
	var res Result
	sess, err := cl.NewSession()
	if err != nil {
		return res, err
	}
	defer sess.Close()
	out, errb := &limitedBuffer{limit: maxOut}, &limitedBuffer{limit: 64 << 10}
	sess.Stdout, sess.Stderr = out, errb
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		sess.Signal(ssh.SIGKILL)
		sess.Close()
		return res, fmt.Errorf("command timed out: %w", ctx.Err())
	case err = <-done:
	}
	res.Stdout, res.Stderr = out.buf.Bytes(), errb.buf.Bytes()
	if out.over {
		return res, ErrOutputTooLarge
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		res.ExitCode = exit.ExitStatus()
		return res, err
	}
	return res, err
}

func (p *Pool) client(ctx context.Context, s core.System) (*ssh.Client, error) {
	switch s.HostKeyStatus {
	case core.HostKeyTrusted:
	case core.HostKeyChanged:
		return nil, ErrHostKeyChanged
	default:
		return nil, ErrHostKeyNotTrusted
	}
	sig := signature(s)
	p.mu.Lock()
	if e := p.clients[s.ID]; e != nil {
		if e.sig == sig {
			e.lastUsed = time.Now()
			p.mu.Unlock()
			return e.client, nil
		}
		p.closeLocked(s.ID)
	}
	p.mu.Unlock()

	cl, err := p.dial(ctx, s)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.clients[s.ID]; e != nil { // another goroutine won the race
		cl.Close()
		e.lastUsed = time.Now()
		return e.client, nil
	}
	e := &entry{client: cl, sig: sig, lastUsed: time.Now(), done: make(chan struct{})}
	p.clients[s.ID] = e
	go p.keepalive(s.ID, e)
	return cl, nil
}

func (p *Pool) dial(ctx context.Context, s core.System) (*ssh.Client, error) {
	creds, err := p.Core.SystemCredentials(s)
	if err != nil {
		return nil, err
	}
	return p.dialAs(ctx, s, s.Username, authMethods(creds))
}

func authMethods(creds core.Credentials) []ssh.AuthMethod {
	if creds.Signer != nil {
		return []ssh.AuthMethod{ssh.PublicKeys(creds.Signer)}
	}
	pw := creds.Password
	return []ssh.AuthMethod{ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
		ans := make([]string, len(qs))
		for i := range qs {
			ans[i] = pw
		}
		return ans, nil
	})}
}

// Dial opens a separate connection (not pooled), for interactive sessions.
// With an empty password it logs in with the system's stored credentials
// (user may then only be the system's user); otherwise as user with the
// password, which is not stored. The host key must be trusted either way.
func (p *Pool) Dial(ctx context.Context, s core.System, user, password string) (*ssh.Client, error) {
	switch s.HostKeyStatus {
	case core.HostKeyTrusted:
	case core.HostKeyChanged:
		return nil, ErrHostKeyChanged
	default:
		return nil, ErrHostKeyNotTrusted
	}
	if password == "" {
		if user != s.Username {
			return nil, errors.New("only the system's own user can log in with the stored credentials; enter a password for another user")
		}
		return p.dial(ctx, s)
	}
	return p.dialAs(ctx, s, user, authMethods(core.Credentials{Password: password}))
}

func (p *Pool) dialAs(ctx context.Context, s core.System, user string, auth []ssh.AuthMethod) (*ssh.Client, error) {
	trusted, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.HostKey))
	if err != nil {
		return nil, fmt.Errorf("stored host key is invalid: %w", err)
	}
	cfg := &ssh.ClientConfig{
		User:              user,
		Auth:              auth,
		Timeout:           p.ConnectTimeout,
		ClientVersion:     "SSH-2.0-Catherium_" + strings.TrimPrefix(buildinfo.Version, "v"),
		HostKeyAlgorithms: algorithmsFor(trusted.Type()),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if bytes.Equal(key.Marshal(), trusted.Marshal()) {
				return nil
			}
			if err := p.Core.SetPendingHostKey(core.SystemActor, s.ID, key); err != nil {
				p.Core.Log.Error("recording changed host key", "system", s.Name, "err", err)
			}
			return ErrHostKeyChanged
		},
	}
	return dialContext(ctx, s, cfg)
}

func dialContext(ctx context.Context, s core.System, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	addr := net.JoinHostPort(s.Address, strconv.Itoa(s.Port))
	d := net.Dialer{Timeout: cfg.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	} else {
		conn.SetDeadline(time.Now().Add(cfg.Timeout))
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, explain(err)
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

func explain(err error) error {
	msg := err.Error()
	switch {
	case errors.Is(err, ErrHostKeyChanged):
		return ErrHostKeyChanged
	case strings.Contains(msg, "unable to authenticate"):
		return fmt.Errorf("authentication failed: check the user name and that Catherium's key or the password is accepted (%w)", err)
	}
	return err
}

// algorithmsFor pins the negotiation to the trusted key's algorithm, so a
// server with several host keys always presents the one we trust.
func algorithmsFor(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{keyType}
}

var errGotKey = errors.New("host key received")

// FetchHostKey connects without authenticating and returns the host key the
// server presents (Ed25519 preferred).
func (p *Pool) FetchHostKey(ctx context.Context, s core.System) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:          s.Username,
		Timeout:       p.ConnectTimeout,
		ClientVersion: "SSH-2.0-Catherium_" + strings.TrimPrefix(buildinfo.Version, "v"),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return errGotKey
		},
	}
	ctx, cancel := context.WithTimeout(ctx, p.ConnectTimeout+5*time.Second)
	defer cancel()
	_, err := dialContext(ctx, s, cfg)
	if got != nil {
		return got, nil
	}
	if err == nil {
		err = errors.New("the server did not present a host key")
	}
	return nil, err
}

func (p *Pool) keepalive(id string, e *entry) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-e.done:
			return
		case <-t.C:
		}
		p.mu.Lock()
		idle := time.Since(e.lastUsed) > p.IdleTimeout
		p.mu.Unlock()
		if idle {
			p.dropEntry(id, e)
			return
		}
		res := make(chan error, 1)
		go func() {
			_, _, err := e.client.SendRequest("keepalive@openssh.com", true, nil)
			res <- err
		}()
		select {
		case err := <-res:
			if err != nil {
				p.dropEntry(id, e)
				return
			}
		case <-time.After(15 * time.Second):
			p.dropEntry(id, e)
			return
		case <-e.done:
			return
		}
	}
}

func (p *Pool) dropEntry(id string, e *entry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.clients[id] == e {
		p.closeLocked(id)
	}
}

func (p *Pool) closeLocked(id string) {
	if e := p.clients[id]; e != nil {
		close(e.done)
		e.client.Close()
		delete(p.clients, id)
	}
}

// Drop closes the connection to one system.
func (p *Pool) Drop(id string) {
	p.mu.Lock()
	p.closeLocked(id)
	p.mu.Unlock()
}

// CloseAll closes every connection (e.g. when Catherium is sealed).
func (p *Pool) CloseAll() {
	p.mu.Lock()
	for id := range p.clients {
		p.closeLocked(id)
	}
	p.mu.Unlock()
}

// Connected returns the number of open connections.
func (p *Pool) Connected() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.clients)
}

var _ io.Writer = (*limitedBuffer)(nil)
