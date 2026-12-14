// Package cron parses five-field cron expressions ("minute hour day-of-month
// month day-of-week") and computes the next time they match.
//
// Supported: "*", numbers, ranges "a-b", steps "*/n" and "a-b/n", lists
// "a,b", month and weekday names (jan, mon, …), 7 as Sunday and the macros
// @hourly, @daily, @weekly, @monthly and @yearly. As in Vixie cron, when
// both day-of-month and day-of-week are restricted, a day matches if
// either matches.
package cron

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Schedule is a parsed expression.
type Schedule struct {
	expr                     string
	minute, hour, dom, month uint64
	dow                      uint64
	domStar, dowStar         bool
}

var macros = map[string]string{
	"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
	"@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *",
}

var monthNames = []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}
var dayNames = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// Parse parses expr.
func Parse(expr string) (*Schedule, error) {
	e := strings.ToLower(strings.TrimSpace(expr))
	if m, ok := macros[e]; ok {
		e = m
	}
	f := strings.Fields(e)
	if len(f) != 5 {
		return nil, fmt.Errorf("cron expression %q needs 5 fields (minute hour day month weekday) or a macro like @daily", expr)
	}
	s := &Schedule{expr: strings.Join(strings.Fields(strings.TrimSpace(expr)), " ")}
	var err error
	if s.minute, err = field(f[0], 0, 59, nil, "minute"); err != nil {
		return nil, err
	}
	if s.hour, err = field(f[1], 0, 23, nil, "hour"); err != nil {
		return nil, err
	}
	if s.dom, err = field(f[2], 1, 31, nil, "day of month"); err != nil {
		return nil, err
	}
	if s.month, err = field(f[3], 1, 12, monthNames, "month"); err != nil {
		return nil, err
	}
	if s.dow, err = field(f[4], 0, 7, dayNames, "weekday"); err != nil {
		return nil, err
	}
	if s.dow&(1<<7) != 0 { // 7 = Sunday
		s.dow = s.dow&^(1<<7) | 1
	}
	s.domStar = strings.HasPrefix(f[2], "*")
	s.dowStar = strings.HasPrefix(f[4], "*")
	return s, nil
}

func field(f string, lo, hi int, names []string, what string) (uint64, error) {
	var bits uint64
	for _, part := range strings.Split(f, ",") {
		rng, stepS, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			n, err := strconv.Atoi(stepS)
			if err != nil || n < 1 || n > hi-lo+1 {
				return 0, fmt.Errorf("invalid step %q in %s field", stepS, what)
			}
			step = n
		}
		var a, b int
		switch {
		case rng == "*":
			a, b = lo, hi
			if what == "weekday" {
				b = 6
			}
		case strings.Contains(rng, "-"):
			x, y, _ := strings.Cut(rng, "-")
			var err error
			if a, err = value(x, lo, hi, names, what); err != nil {
				return 0, err
			}
			if b, err = value(y, lo, hi, names, what); err != nil {
				return 0, err
			}
			if a > b {
				return 0, fmt.Errorf("invalid range %q in %s field", rng, what)
			}
		default:
			var err error
			if a, err = value(rng, lo, hi, names, what); err != nil {
				return 0, err
			}
			b = a
			if hasStep {
				b = hi
			}
		}
		for v := a; v <= b; v += step {
			bits |= 1 << uint(v)
		}
	}
	if bits == 0 {
		return 0, fmt.Errorf("empty %s field", what)
	}
	return bits, nil
}

func value(s string, lo, hi int, names []string, what string) (int, error) {
	for i, n := range names {
		if s == n {
			return i + lo, nil
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < lo || v > hi {
		return 0, fmt.Errorf("invalid %s %q (allowed %d-%d)", what, s, lo, hi)
	}
	return v, nil
}

// String returns the expression as written.
func (s *Schedule) String() string { return s.expr }

func (s *Schedule) dayMatches(t time.Time) bool {
	d := s.dom&(1<<uint(t.Day())) != 0
	w := s.dow&(1<<uint(t.Weekday())) != 0
	switch {
	case s.domStar && s.dowStar:
		return true
	case s.domStar:
		return w
	case s.dowStar:
		return d
	}
	return d || w
}

// ErrNever is returned for expressions that never match (such as 30 February).
var ErrNever = errors.New("the schedule never matches")

// Next returns the first matching minute after t, in t's location.
func (s *Schedule) Next(t time.Time) (time.Time, error) {
	t = t.Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(5, 0, 0)
	for t.Before(limit) {
		if s.month&(1<<uint(t.Month())) == 0 {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !s.dayMatches(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
			continue
		}
		if s.hour&(1<<uint(t.Hour())) == 0 {
			t = t.Truncate(time.Hour).Add(time.Hour)
			continue
		}
		if s.minute&(1<<uint(t.Minute())) == 0 {
			t = t.Add(time.Minute)
			continue
		}
		return t, nil
	}
	return time.Time{}, ErrNever
}
