// Package notify delivers alert messages to e-mail, webhooks, ntfy and
// Gotify. It knows nothing about the database: core stores the target
// configuration (encrypted with the app key) and passes it in.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Target kinds.
const (
	KindEmail   = "email"
	KindWebhook = "webhook"
	KindNtfy    = "ntfy"
	KindGotify  = "gotify"
)

// Kinds lists the supported kinds in display order.
var Kinds = []string{KindEmail, KindWebhook, KindNtfy, KindGotify}

// SMTP security modes.
const (
	SMTPStartTLS = "starttls"
	SMTPTLS      = "tls"
	SMTPNone     = "none"
)

// Webhook formats.
var WebhookFormats = []string{"json", "slack", "discord"}

// Config is the configuration of one target. Only the fields of its kind
// are used. Secrets (SMTPPass, Secret, Token) never leave the server again
// once saved.
type Config struct {
	// e-mail
	SMTPHost     string `json:"smtp_host,omitempty"`
	SMTPPort     int    `json:"smtp_port,omitempty"`
	SMTPSecurity string `json:"smtp_security,omitempty"`
	SMTPUser     string `json:"smtp_user,omitempty"`
	SMTPPass     string `json:"smtp_pass,omitempty"`
	From         string `json:"from,omitempty"`
	To           string `json:"to,omitempty"` // comma separated
	// webhook, ntfy (server URL plus topic), gotify (server URL)
	URL    string `json:"url,omitempty"`
	Format string `json:"format,omitempty"` // webhook: json, slack, discord
	Secret string `json:"secret,omitempty"` // webhook: HMAC-SHA256 key
	Token  string `json:"token,omitempty"`  // ntfy access token, Gotify app token
}

// Validate checks a configuration for kind and fills in defaults.
func (c *Config) Validate(kind string) error {
	trim := func(p *string) { *p = strings.TrimSpace(*p) }
	for _, p := range []*string{&c.SMTPHost, &c.SMTPUser, &c.From, &c.To, &c.URL, &c.Format, &c.SMTPSecurity} {
		trim(p)
	}
	switch kind {
	case KindEmail:
		if c.SMTPHost == "" || strings.ContainsAny(c.SMTPHost, " /\r\n") {
			return errors.New("enter the SMTP server")
		}
		if c.SMTPSecurity == "" {
			c.SMTPSecurity = SMTPStartTLS
		}
		if c.SMTPPort == 0 {
			c.SMTPPort = map[string]int{SMTPStartTLS: 587, SMTPTLS: 465, SMTPNone: 25}[c.SMTPSecurity]
		}
		if c.SMTPSecurity != SMTPStartTLS && c.SMTPSecurity != SMTPTLS && c.SMTPSecurity != SMTPNone {
			return errors.New("unknown SMTP security mode")
		}
		if c.SMTPPort < 1 || c.SMTPPort > 65535 {
			return errors.New("the SMTP port must be between 1 and 65535")
		}
		if c.SMTPSecurity == SMTPNone && c.SMTPUser != "" {
			return errors.New("a password is never sent without TLS: choose STARTTLS or TLS, or remove the user name")
		}
		if _, err := mail.ParseAddress(c.From); err != nil {
			return errors.New("the sender address is not valid")
		}
		to, err := c.Recipients()
		if err != nil {
			return err
		}
		c.To = strings.Join(to, ", ")
	case KindWebhook, KindNtfy, KindGotify:
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return errors.New("enter an http:// or https:// URL without user name or password")
		}
		if kind == KindNtfy && strings.Trim(u.Path, "/") == "" {
			return errors.New("the ntfy URL must include the topic, e.g. https://ntfy.sh/my-topic")
		}
		if kind == KindGotify && c.Token == "" {
			return errors.New("enter the Gotify application token")
		}
		if kind == KindWebhook {
			if c.Format == "" {
				c.Format = "json"
			}
			ok := false
			for _, f := range WebhookFormats {
				ok = ok || f == c.Format
			}
			if !ok {
				return errors.New("unknown webhook format")
			}
		}
	default:
		return fmt.Errorf("unknown target kind %q", kind)
	}
	return nil
}

// Recipients parses the To field.
func (c Config) Recipients() ([]string, error) {
	var out []string
	for _, a := range strings.FieldsFunc(c.To, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' }) {
		addr, err := mail.ParseAddress(a)
		if err != nil {
			return nil, fmt.Errorf("recipient %q is not a valid address", a)
		}
		out = append(out, addr.Address)
	}
	if len(out) == 0 {
		return nil, errors.New("enter at least one recipient")
	}
	if len(out) > 20 {
		return nil, errors.New("at most 20 recipients")
	}
	return out, nil
}

// Redacted returns the configuration without secrets.
func (c Config) Redacted() Config {
	c.SMTPPass, c.Secret, c.Token = "", "", ""
	return c
}

// Message is one notification.
type Message struct {
	Event    string    `json:"event"`
	Severity string    `json:"severity"` // info, warning, critical
	State    string    `json:"state"`    // firing, resolved, test
	System   string    `json:"system,omitempty"`
	Summary  string    `json:"summary"`
	Detail   string    `json:"detail,omitempty"`
	Started  time.Time `json:"started"`
	Time     time.Time `json:"time"`
	URL      string    `json:"url,omitempty"`
	AlertID  int64     `json:"alert_id,omitempty"`
}

// Subject is a one-line title.
func (m Message) Subject() string {
	prefix := strings.ToUpper(m.Severity)
	switch m.State {
	case "resolved":
		prefix = "RESOLVED"
	case "test":
		prefix = "TEST"
	}
	s := "[" + prefix + "] "
	if m.System != "" {
		s += m.System + ": "
	}
	return oneLine(s + m.Summary)
}

// Text is the plain text body.
func (m Message) Text() string {
	var b strings.Builder
	b.WriteString(m.Summary + "\n\n")
	if m.Detail != "" {
		b.WriteString(m.Detail + "\n\n")
	}
	if m.System != "" {
		fmt.Fprintf(&b, "System:   %s\n", m.System)
	}
	fmt.Fprintf(&b, "Event:    %s\nSeverity: %s\nState:    %s\n", m.Event, m.Severity, m.State)
	if !m.Started.IsZero() {
		fmt.Fprintf(&b, "Since:    %s\n", m.Started.UTC().Format(time.RFC1123))
	}
	if m.URL != "" {
		fmt.Fprintf(&b, "\n%s\n", m.URL)
	}
	return b.String()
}

func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return strings.ToValidUTF8(s, "?")
}

// Sender delivers messages.
type Sender struct {
	Client  *http.Client
	Timeout time.Duration
	Host    string // name used in SMTP HELO and Message-ID
	// Dial is used for SMTP connections (tests can replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// TLSConfig for SMTP (tests can trust a local certificate).
	TLSConfig *tls.Config
}

// NewSender returns a sender with sane defaults. Redirects are not
// followed, so a webhook cannot be bounced to another host.
func NewSender(host string) *Sender {
	return &Sender{
		Host: host, Timeout: 20 * time.Second,
		Client: &http.Client{
			Timeout:       20 * time.Second,
			Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Send delivers m to one target.
func (s *Sender) Send(ctx context.Context, kind string, c Config, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	switch kind {
	case KindEmail:
		return s.sendMail(ctx, c, m)
	case KindWebhook:
		return s.sendWebhook(ctx, c, m)
	case KindNtfy:
		return s.sendNtfy(ctx, c, m)
	case KindGotify:
		return s.sendGotify(ctx, c, m)
	}
	return fmt.Errorf("unknown target kind %q", kind)
}

func (s *Sender) post(ctx context.Context, rawURL string, body []byte, hdr map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Catherium")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err // the URL may contain a secret path
		}
		return err
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, oneLine(string(snippet)))
	}
	return nil
}

func (s *Sender) sendWebhook(ctx context.Context, c Config, m Message) error {
	var body []byte
	switch c.Format {
	case "slack":
		body, _ = json.Marshal(map[string]string{"text": "*" + m.Subject() + "*\n" + m.Text()})
	case "discord":
		t := "**" + m.Subject() + "**\n" + m.Text()
		if len(t) > 1900 {
			t = t[:1900] + "…"
		}
		body, _ = json.Marshal(map[string]any{"content": t, "allowed_mentions": map[string]any{"parse": []string{}}})
	default:
		body, _ = json.Marshal(struct {
			Message
			Subject string `json:"subject"`
		}{m, m.Subject()})
	}
	hdr := map[string]string{"Content-Type": "application/json"}
	if c.Secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		hdr["X-Catherium-Timestamp"] = ts
		hdr["X-Catherium-Signature"] = "sha256=" + Sign(c.Secret, ts, body)
	}
	return s.post(ctx, c.URL, body, hdr)
}

// Sign computes the webhook signature: HMAC-SHA256 over "timestamp.body".
func Sign(secret, ts string, body []byte) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(ts + "."))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func priority(m Message, ntfy bool) int {
	if m.State == "resolved" || m.State == "test" {
		return 3
	}
	switch m.Severity {
	case "critical":
		if ntfy {
			return 5
		}
		return 8
	case "warning":
		if ntfy {
			return 4
		}
		return 5
	}
	if ntfy {
		return 3
	}
	return 2
}

func (s *Sender) sendNtfy(ctx context.Context, c Config, m Message) error {
	tag := map[string]string{"critical": "rotating_light", "warning": "warning", "info": "information_source"}[m.Severity]
	if m.State == "resolved" {
		tag = "white_check_mark"
	}
	hdr := map[string]string{
		"Title":    mime.QEncoding.Encode("utf-8", m.Subject()),
		"Priority": strconv.Itoa(priority(m, true)),
		"Tags":     tag,
	}
	if m.URL != "" {
		hdr["Click"] = m.URL
	}
	if c.Token != "" {
		hdr["Authorization"] = "Bearer " + c.Token
	}
	return s.post(ctx, c.URL, []byte(m.Text()), hdr)
}

func (s *Sender) sendGotify(ctx context.Context, c Config, m Message) error {
	body, _ := json.Marshal(map[string]any{"title": m.Subject(), "message": m.Text(), "priority": priority(m, false)})
	u := strings.TrimRight(c.URL, "/") + "/message"
	return s.post(ctx, u, body, map[string]string{"Content-Type": "application/json", "X-Gotify-Key": c.Token})
}

func (s *Sender) sendMail(ctx context.Context, c Config, m Message) error {
	to, err := c.Recipients()
	if err != nil {
		return err
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(c.SMTPHost, strconv.Itoa(c.SMTPPort))
	dial := s.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	tcfg := &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}
	if s.TLSConfig != nil {
		tcfg = s.TLSConfig.Clone()
		tcfg.ServerName = c.SMTPHost
	}
	if c.SMTPSecurity == SMTPTLS {
		tc := tls.Client(conn, tcfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return err
		}
		conn = tc
	}
	cl, err := smtp.NewClient(conn, c.SMTPHost)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	host := s.Host
	if host == "" {
		host = "localhost"
	}
	if err := cl.Hello(host); err != nil {
		return err
	}
	if c.SMTPSecurity == SMTPStartTLS {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("the server does not offer STARTTLS")
		}
		if err := cl.StartTLS(tcfg); err != nil {
			return err
		}
	}
	if c.SMTPUser != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.SMTPUser, c.SMTPPass, c.SMTPHost)); err != nil {
			return fmt.Errorf("SMTP login: %w", err)
		}
	}
	if err := cl.Mail(from.Address); err != nil {
		return err
	}
	for _, r := range to {
		if err := cl.Rcpt(r); err != nil {
			return fmt.Errorf("recipient %s: %w", r, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(buildMail(from, to, host, m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

func buildMail(from *mail.Address, to []string, host string, m Message) []byte {
	var b bytes.Buffer
	now := m.Time
	if now.IsZero() {
		now = time.Now()
	}
	id := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%d", m.AlertID, m.State, m.Summary, now.UnixNano())))
	fmt.Fprintf(&b, "From: %s\r\n", from.String())
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", m.Subject()))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(id[:12]), oneLine(host))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\nX-Mailer: Catherium\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	qp.Write([]byte(strings.ReplaceAll(m.Text(), "\n", "\r\n")))
	qp.Close()
	return b.Bytes()
}
