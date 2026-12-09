package selfupdate

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"v0.3.0", "v0.2.0", true}, {"v0.2.0", "v0.2.0", false}, {"v0.2.1", "v0.2.0", true}, {"v1.0.0", "v0.9.9", true},
		{"v0.2.0", "v0.3.0", false}, {"v0.2.0", "v0.2.0-dev", true}, {"v0.2.0", "v0.2.0-3-gabc123", false},
		{"v0.2.0-rc1", "v0.2.0", false}, {"garbage", "v0.1.0", false}, {"v0.10.0", "v0.9.0", true},
	}
	for _, c := range cases {
		if got := Newer(c.latest, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.latest, c.current, got, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/ArgonHC/Catherium/releases/latest" {
			w.WriteHeader(404)
			return
		}
		w.Write([]byte(`{"tag_name":"v0.9.0","html_url":"https://github.com/ArgonHC/Catherium/releases/tag/v0.9.0","published_at":"2026-12-01T10:00:00Z"}`))
	}))
	defer srv.Close()
	c := New("ArgonHC/Catherium", "v0.3.0", true)
	c.API = srv.URL
	st := c.Check()
	if !st.Available || st.Latest.Tag != "v0.9.0" || st.Err != "" {
		t.Fatalf("%+v", st)
	}
	c.Enabled = false
	if st := New("x/y", "v1.0.0", false).Check(); st.Available || !st.Checked.IsZero() {
		t.Fatal("disabled checker made a request")
	}
}
