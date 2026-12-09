// Package selfupdate checks GitHub for newer Catherium releases.
package selfupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Release is the newest published release.
type Release struct {
	Tag       string    `json:"tag_name"`
	URL       string    `json:"html_url"`
	Published time.Time `json:"published_at"`
	Name      string    `json:"name"`
}

// Status is the result of the last check.
type Status struct {
	Current   string
	Latest    Release
	Available bool
	Checked   time.Time
	Err       string
	Enabled   bool
	Repo      string
}

// Checker polls the GitHub releases API.
type Checker struct {
	Repo    string // owner/name
	Current string // running version
	Enabled bool
	API     string // default https://api.github.com
	Client  *http.Client

	mu     sync.Mutex
	status Status
}

// New creates a checker.
func New(repo, current string, enabled bool) *Checker {
	return &Checker{Repo: repo, Current: current, Enabled: enabled, API: "https://api.github.com",
		Client: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}}
}

// Status returns the last result.
func (c *Checker) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.status
	st.Current, st.Enabled, st.Repo = c.Current, c.Enabled, c.Repo
	return st
}

// Check queries GitHub now.
func (c *Checker) Check() Status {
	if !c.Enabled || c.Repo == "" {
		return c.Status()
	}
	rel, err := c.fetch()
	c.mu.Lock()
	c.status.Checked = time.Now()
	if err != nil {
		c.status.Err = err.Error()
	} else {
		c.status.Err, c.status.Latest = "", rel
		c.status.Available = Newer(rel.Tag, c.Current)
	}
	c.mu.Unlock()
	return c.Status()
}

func (c *Checker) fetch() (Release, error) {
	var rel Release
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(c.API, "/"), c.Repo), nil)
	if err != nil {
		return rel, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Catherium/"+c.Current)
	resp, err := c.Client.Do(req)
	if err != nil {
		return rel, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return rel, errors.New("no published release found")
	case resp.StatusCode >= 300:
		return rel, fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return rel, err
	}
	if _, _, ok := parse(rel.Tag); !ok {
		return rel, fmt.Errorf("unexpected release tag %q", rel.Tag)
	}
	if !strings.HasPrefix(rel.URL, "https://github.com/") {
		rel.URL = "https://github.com/" + c.Repo + "/releases/tag/" + rel.Tag
	}
	return rel, nil
}

// parse returns major, minor, patch and whether a pre-release suffix exists.
func parse(v string) ([3]int, bool, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	core, suffix, hasSuffix := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return out, false, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false, false
		}
		out[i] = n
	}
	// "v0.2.0-dev", "v0.2.0-rc1" are pre-releases; "v0.2.0-5-gabc" (git describe) is a build after the tag.
	pre := hasSuffix && !isGitDescribe(suffix)
	return out, pre, true
}

func isGitDescribe(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) < 2 {
		return false
	}
	if _, err := strconv.Atoi(parts[0]); err != nil {
		return false
	}
	return strings.HasPrefix(parts[1], "g")
}

// Newer reports whether release tag latest is newer than current.
func Newer(latest, current string) bool {
	l, lpre, ok1 := parse(latest)
	c, cpre, ok2 := parse(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return cpre && !lpre // same numbers: a final release is newer than a pre-release
}
