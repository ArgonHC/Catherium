// Package syslog receives syslog messages over UDP, TCP and TLS (RFC 5424,
// RFC 3164, RFC 6587 framing, RFC 5425) and hands them to core in batches.
package syslog

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Message is one parsed syslog message.
type Message struct {
	Received time.Time
	Time     time.Time // as reported by the sender (zero if unknown)
	Source   string    // sender IP
	SystemID string    // matched system ("" = allowed, but not a known system)
	Host     string
	Facility int
	Severity int
	App      string
	Msg      string
}

// Severity names (RFC 5424 section 6.2.1).
var SeverityNames = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

// FacilityNames (RFC 5424 section 6.2.1).
var FacilityNames = []string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
	"ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"}

// Parse parses one message. It never fails: text without a valid header
// is kept as the message with facility user and severity notice.
func Parse(b []byte, source string, now time.Time) Message {
	m := Message{Received: now, Source: source, Facility: 1, Severity: 5}
	s := strings.TrimRight(clean(b), "\r\n\x00 ")
	if pri, rest, ok := parsePRI(s); ok {
		m.Facility, m.Severity = pri/8, pri%8
		s = rest
		if strings.HasPrefix(s, "1 ") {
			parse5424(&m, s[2:])
			return m
		}
		parse3164(&m, s, now)
		return m
	}
	m.Msg = s
	return m
}

// clean makes the bytes valid UTF-8 and removes a leading BOM.
func clean(b []byte) string {
	s := string(b)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return strings.Replace(s, "\uFEFF", "", 1)
}

func parsePRI(s string) (int, string, bool) {
	if len(s) < 3 || s[0] != '<' {
		return 0, s, false
	}
	end := strings.IndexByte(s, '>')
	if end < 2 || end > 4 {
		return 0, s, false
	}
	pri, err := strconv.Atoi(s[1:end])
	if err != nil || pri < 0 || pri > 191 {
		return 0, s, false
	}
	return pri, s[end+1:], true
}

func nilValue(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// parse5424: TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [MSG]
func parse5424(m *Message, s string) {
	f := strings.SplitN(s, " ", 6)
	if len(f) < 6 {
		m.Msg = s
		return
	}
	if t, err := time.Parse(time.RFC3339Nano, f[0]); err == nil {
		m.Time = t
	}
	m.Host, m.App = nilValue(f[1]), nilValue(f[2])
	if p := nilValue(f[3]); p != "" && m.App != "" {
		m.App += "[" + p + "]"
	}
	rest := f[5]
	// Structured data: "-" or one or more [..] elements with escaped ']'.
	if strings.HasPrefix(rest, "-") {
		rest = strings.TrimPrefix(rest, "-")
	} else {
		for strings.HasPrefix(rest, "[") {
			i, inQuote := 1, false
			for ; i < len(rest); i++ {
				c := rest[i]
				if c == '\\' {
					i++
					continue
				}
				if c == '"' {
					inQuote = !inQuote
				} else if c == ']' && !inQuote {
					break
				}
			}
			if i >= len(rest) {
				rest = ""
				break
			}
			rest = rest[i+1:]
		}
	}
	m.Msg = strings.TrimPrefix(rest, " ")
}

var months = map[string]time.Month{"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

// parse3164: "Mmm dd hh:mm:ss HOST TAG[pid]: MSG" (BSD syslog), with many
// real-world variants (no host, ISO timestamp, no timestamp).
func parse3164(m *Message, s string, now time.Time) {
	rest := s
	if len(s) >= 16 && s[3] == ' ' && s[6] == ' ' && s[9] == ':' && s[12] == ':' {
		if mon, ok := months[s[:3]]; ok {
			day, _ := strconv.Atoi(strings.TrimSpace(s[4:6]))
			h, _ := strconv.Atoi(s[7:9])
			mi, _ := strconv.Atoi(s[10:12])
			se, _ := strconv.Atoi(s[13:15])
			t := time.Date(now.Year(), mon, day, h, mi, se, 0, time.Local)
			if t.After(now.Add(48 * time.Hour)) { // December message received in January
				t = t.AddDate(-1, 0, 0)
			}
			m.Time = t
			rest = strings.TrimPrefix(s[15:], " ")
			rest = hostAndTag(m, rest, true)
			m.Msg = rest
			return
		}
	}
	if sp := strings.IndexByte(s, ' '); sp > 18 {
		if t, err := time.Parse(time.RFC3339Nano, s[:sp]); err == nil {
			m.Time = t
			rest = hostAndTag(m, s[sp+1:], true)
			m.Msg = rest
			return
		}
	}
	m.Msg = hostAndTag(m, rest, false)
}

// hostAndTag takes an optional host name and a "tag[pid]:" prefix.
func hostAndTag(m *Message, s string, hostExpected bool) string {
	if hostExpected {
		if sp := strings.IndexByte(s, ' '); sp > 0 && !strings.HasSuffix(s[:sp], ":") && !strings.Contains(s[:sp], "[") {
			m.Host = s[:sp]
			s = s[sp+1:]
		}
	}
	if c := strings.Index(s, ": "); c > 0 && c <= 64 && !strings.ContainsAny(s[:c], " \t") {
		m.App = s[:c]
		return s[c+2:]
	}
	return s
}
