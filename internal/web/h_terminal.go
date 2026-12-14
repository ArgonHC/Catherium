package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/ArgonHC/Catherium/internal/auth"
)

// Terminal limits.
const (
	terminalTicketTTL = time.Minute
	terminalIdle      = 15 * time.Minute
	terminalMax       = 8 * time.Hour
	terminalPerUser   = 4
	terminalTotal     = 16
)

// terminalTicket authorises exactly one WebSocket connection.
type terminalTicket struct {
	sess     *session
	systemID string
	user     string
	password string
	expires  time.Time
}

type terminals struct {
	mu      sync.Mutex
	tickets map[string]*terminalTicket // key: token hash
	open    map[string]int             // user ID → open terminals
	total   int
}

func (t *terminals) issue(tk *terminalTicket) string {
	tok := auth.RandomToken(32)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tickets == nil {
		t.tickets, t.open = map[string]*terminalTicket{}, map[string]int{}
	}
	for k, v := range t.tickets {
		if time.Now().After(v.expires) {
			delete(t.tickets, k)
		}
	}
	t.tickets[auth.TokenHash(tok)] = tk
	return tok
}

// redeem returns and removes the ticket (single use).
func (t *terminals) redeem(tok string, sess *session, systemID string) (*terminalTicket, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := auth.TokenHash(tok)
	tk := t.tickets[k]
	delete(t.tickets, k)
	if tk == nil || tk.sess != sess || tk.systemID != systemID || time.Now().After(tk.expires) {
		return nil, false
	}
	return tk, true
}

func (t *terminals) acquire(userID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open == nil {
		t.tickets, t.open = map[string]*terminalTicket{}, map[string]int{}
	}
	if t.open[userID] >= terminalPerUser || t.total >= terminalTotal {
		return false
	}
	t.open[userID]++
	t.total++
	return true
}

func (t *terminals) release(userID string) {
	t.mu.Lock()
	t.open[userID]--
	t.total--
	t.mu.Unlock()
}

func (s *Server) terminalPage(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	if !sys.SSHEnabled {
		s.fail(w, r, http.StatusBadRequest, sys.Name+" is not managed over SSH.")
		return
	}
	s.render(w, r, "terminal", "Terminal: "+sys.Name, "systems", map[string]any{"Sys": sys, "User": sys.Username})
}

// terminalStart checks step-up authentication and issues a ticket.
func (s *Server) terminalStart(w http.ResponseWriter, r *http.Request) {
	sys, ok := s.loadSystem(w, r)
	if !ok {
		return
	}
	if !s.recentAuth(w, r) {
		return
	}
	user := strings.TrimSpace(r.PostFormValue("user"))
	password := r.PostFormValue("password")
	if r.PostFormValue("mode") == "stored" || user == "" {
		user, password = sys.Username, ""
	}
	if !unixUserRe.MatchString(user) || len(password) > 1024 {
		s.flash(r, "Enter a valid user name.", true)
		http.Redirect(w, r, "/systems/"+sys.ID+"/terminal", http.StatusSeeOther)
		return
	}
	if password == "" && !s.Core.Keys.Unsealed() {
		s.flash(r, "Catherium is sealed: unseal it to use the stored credentials, or log in with a password.", true)
		http.Redirect(w, r, "/systems/"+sys.ID+"/terminal", http.StatusSeeOther)
		return
	}
	tok := s.term.issue(&terminalTicket{sess: sessionFrom(r), systemID: sys.ID, user: user, password: password, expires: time.Now().Add(terminalTicketTTL)})
	// The page must allow inline <style> elements: xterm.js creates them for
	// its layout and colours. Scripts stay limited to 'self'.
	w.Header().Set("Content-Security-Policy", strings.Replace(csp, "style-src 'self'", "style-src 'self' 'unsafe-inline'", 1))
	s.render(w, r, "terminal", "Terminal: "+sys.Name, "systems", map[string]any{"Sys": sys, "User": user, "Ticket": tok})
}

type resizeMsg struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

// terminalSocket bridges a WebSocket to an SSH shell.
func (s *Server) terminalSocket(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	sys, err := s.Core.System(r.PathValue("id"))
	if err != nil || sess == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	tk, ok := s.term.redeem(r.URL.Query().Get("t"), sess, sys.ID)
	if !ok {
		http.Error(w, "this terminal link has expired: open the terminal again", http.StatusForbidden)
		return
	}
	if !s.term.acquire(sess.UserID) {
		http.Error(w, "too many open terminals", http.StatusTooManyRequests)
		return
	}
	defer s.term.release(sess.UserID)
	// The server's read and write timeouts must not end the terminal.
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Time{})
	rc.SetWriteDeadline(time.Time{})
	// Same-origin only (the library compares Origin with Host).
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 << 10)
	actor := s.actor(r)
	target := sys.Name + " as " + tk.user
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), terminalMax)
	defer cancel()

	fail := func(err error) {
		s.Core.Audit(actor, "terminal.open", target, "", err)
		c.Write(ctx, websocket.MessageBinary, []byte("\r\n\x1b[31mCatherium: "+err.Error()+"\x1b[0m\r\n"))
		c.Close(websocket.StatusNormalClosure, "")
	}
	dctx, dcancel := context.WithTimeout(ctx, 20*time.Second)
	client, err := s.Pool.Dial(dctx, sys, tk.user, tk.password)
	dcancel()
	tk.password = ""
	if err != nil {
		fail(err)
		return
	}
	defer client.Close()
	sh, err := client.NewSession()
	if err != nil {
		fail(err)
		return
	}
	defer sh.Close()
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	if err := sh.RequestPty("xterm-256color", 30, 100, modes); err != nil {
		fail(fmt.Errorf("the system refused a terminal (pty): %w", err))
		return
	}
	stdin, _ := sh.StdinPipe()
	stdout, _ := sh.StdoutPipe()
	stderr, _ := sh.StderrPipe()
	if err := sh.Shell(); err != nil {
		fail(err)
		return
	}
	s.Core.Audit(actor, "terminal.open", target, "", nil)
	var in, out atomic.Int64
	var lastInput atomic.Int64
	lastInput.Store(time.Now().UnixNano())

	// SSH → browser
	var wg sync.WaitGroup
	pump := func(rd io.Reader) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			n, err := rd.Read(buf)
			if n > 0 {
				out.Add(int64(n))
				if werr := c.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
					cancel()
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	wg.Add(2)
	go pump(stdout)
	go pump(stderr)
	go func() { // shell exits → close
		sh.Wait()
		wg.Wait()
		cancel()
	}()
	// Watchdog: idle limit and the web session (sign-out ends the terminal).
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				idle := time.Since(time.Unix(0, lastInput.Load()))
				if idle > terminalIdle || !s.sessions.alive(sess, idle < 30*time.Second) {
					c.Write(ctx, websocket.MessageBinary, []byte("\r\n\x1b[33mCatherium: terminal closed (idle or signed out)\x1b[0m\r\n"))
					cancel()
					return
				}
			}
		}
	}()
	// browser → SSH
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			break
		}
		lastInput.Store(time.Now().UnixNano())
		if typ == websocket.MessageText {
			var m resizeMsg
			if json.Unmarshal(data, &m) == nil && m.Cols > 0 && m.Cols <= 1000 && m.Rows > 0 && m.Rows <= 500 {
				sh.WindowChange(m.Rows, m.Cols)
			}
			continue
		}
		in.Add(int64(len(data)))
		if _, err := stdin.Write(data); err != nil {
			break
		}
	}
	cancel()
	reason := "closed"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		reason = "time limit reached"
	}
	s.Core.Audit(actor, "terminal.close", target, fmt.Sprintf("%s after %s, %d bytes in, %d bytes out",
		reason, time.Since(start).Round(time.Second), in.Load(), out.Load()), nil)
	c.Close(websocket.StatusNormalClosure, "")
}

// unixUserRe accepts common login names (also "admin@domain").
var unixUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$`)
