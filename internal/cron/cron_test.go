package cron

import (
	"testing"
	"time"
)

func TestNext(t *testing.T) {
	base := time.Date(2026, 12, 14, 21, 7, 30, 0, time.UTC) // a Monday
	cases := []struct{ expr, want string }{
		{"* * * * *", "2026-12-14 21:08"},
		{"*/15 * * * *", "2026-12-14 21:15"},
		{"0 3 * * *", "2026-12-15 03:00"},
		{"@daily", "2026-12-15 00:00"},
		{"30 2 * * sun", "2026-12-20 02:30"},
		{"30 2 * * 7", "2026-12-20 02:30"},
		{"0 0 1 * *", "2027-01-01 00:00"},
		{"0 4 * * mon-fri", "2026-12-15 04:00"},
		{"0 12 29 2 *", "2028-02-29 12:00"},
		{"0 0 13 * 5", "2026-12-18 00:00"}, // the 13th OR a Friday
		{"5,10 22 * dec *", "2026-12-14 22:05"},
		{"0 9-17/4 * * *", "2026-12-15 09:00"},
	}
	for _, c := range cases {
		s, err := Parse(c.expr)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		got, err := s.Next(base)
		if err != nil || got.Format("2006-01-02 15:04") != c.want {
			t.Errorf("%s: got %v %v, want %s", c.expr, got, err, c.want)
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, e := range []string{"", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "5-1 * * * *", "a * * * *", "* * * * * *"} {
		if _, err := Parse(e); err == nil {
			t.Errorf("%q accepted", e)
		}
	}
	s, err := Parse("0 0 30 2 *")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Next(time.Now()); err != ErrNever {
		t.Errorf("30 February: %v", err)
	}
}
