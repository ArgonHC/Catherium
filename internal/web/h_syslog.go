package web

import (
	"bytes"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
)

type severityOption struct {
	Value int
	Label string
}

var severityOptions = func() []severityOption {
	labels := []string{"emerg only", "alert and worse", "crit and worse", "err and worse", "warning and worse", "notice and worse", "info and worse", "everything (debug)"}
	out := make([]severityOption, len(labels))
	for i, l := range labels {
		out[i] = severityOption{i, l}
	}
	return out
}()

func logFilter(r *http.Request) core.LogFilter {
	q := r.URL.Query()
	f := core.LogFilter{SystemID: q.Get("system"), Severity: 7, Text: q.Get("q"), Limit: 200}
	if v, err := strconv.Atoi(q.Get("sev")); err == nil && v >= 0 && v <= 7 {
		f.Severity = v
	}
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	f.After, _ = strconv.ParseInt(q.Get("after"), 10, 64)
	if f.After > 0 {
		f.Before = 0
	}
	return f
}

func (s *Server) syslogPage(w http.ResponseWriter, r *http.Request) {
	f := logFilter(r)
	entries, err := s.Core.Logs(f)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	systems, _ := s.Core.Systems()
	var newest, oldest int64
	if len(entries) > 0 {
		newest, oldest = entries[0].ID, entries[len(entries)-1].ID
	}
	if newest == 0 {
		newest = f.Before - 1
		if newest < 0 {
			newest = 0
		}
	}
	data := map[string]any{
		"Entries": entries, "Systems": systems, "Filter": f, "Severities": severityOptions, "Newest": newest, "Oldest": oldest,
		"More": len(entries) == f.Limit, "Cfg": s.Cfg.Syslog, "Host": s.Cfg.Host(), "Paged": f.Before > 0,
	}
	if s.Syslog != nil {
		data["Stats"] = map[string]int64{"Accepted": s.Syslog.Accepted.Load(), "Dropped": s.Syslog.Dropped.Load(), "Refused": s.Syslog.Refused.Load()}
	}
	port := func(a string) string {
		if _, p, err := net.SplitHostPort(a); err == nil {
			return p
		}
		return ""
	}
	data["UDPPort"], data["TCPPort"], data["TLSPort"] = port(s.Cfg.Syslog.UDP), port(s.Cfg.Syslog.TCP), port(s.Cfg.Syslog.TLS)
	s.render(w, r, "syslog", "Syslog", "syslog", data)
}

// syslogRows returns new table rows as an HTML fragment for live updates.
func (s *Server) syslogRows(w http.ResponseWriter, r *http.Request) {
	f := logFilter(r)
	f.Since = time.Now().Add(-time.Hour)
	entries, err := s.Core.Logs(f)
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	t := s.pages["syslog"]
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "logrows", map[string]any{"Entries": entries, "ShowSystem": f.SystemID == ""}); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if len(entries) > 0 {
		w.Header().Set("X-Newest", strconv.FormatInt(entries[0].ID, 10))
	}
	w.Write(buf.Bytes())
}

// sevClass maps a syslog severity to a badge class.
func sevClass(sev int) string {
	switch {
	case sev <= 3:
		return "bad"
	case sev == 4:
		return "warn"
	case sev >= 6:
		return "neutral"
	}
	return "info"
}
