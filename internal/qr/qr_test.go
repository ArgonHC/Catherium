package qr

import (
	"strings"
	"testing"
)

func TestEncodeVersionsAndStructure(t *testing.T) {
	for _, tc := range []struct {
		text    string
		version int
	}{{"hi", 1}, {strings.Repeat("a", 60), 4}, {strings.Repeat("b", 600), 19}} {
		c, err := Encode(tc.text)
		if err != nil {
			t.Fatal(err)
		}
		if c.Version != tc.version || c.Size != 4*tc.version+17 {
			t.Fatalf("%d bytes: version %d size %d, want version %d", len(tc.text), c.Version, c.Size, tc.version)
		}
		// finder pattern corners are dark, separators light
		for _, p := range [][2]int{{0, 0}, {c.Size - 1, 0}, {0, c.Size - 1}} {
			if !c.Modules[p[1]][p[0]] {
				t.Fatalf("finder corner %v not dark", p)
			}
		}
		if c.Modules[7][7] || !c.Modules[c.Size-8][8] {
			t.Fatal("separator or dark module wrong")
		}
	}
	if _, err := Encode(strings.Repeat("x", 700)); err == nil {
		t.Fatal("expected an error for too long input")
	}
	if !strings.HasPrefix(SVGString("https://example.internal/", 100), "<svg") {
		t.Fatal("no SVG")
	}
}
