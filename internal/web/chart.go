package web

import (
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
)

// Charts are rendered on the server as SVG, so they work without
// JavaScript and under the strict CSP. app.js adds a crosshair with a
// tooltip from the data-chart attribute.

type chartSeries struct {
	Name string
	Vals []float64 // NaN = no data
}

type chartSpec struct {
	Title  string
	Unit   string  // pct, bps, load, s, c, rpm
	Max    float64 // fixed maximum (0 = automatic)
	Times  []time.Time
	Series []chartSeries
	From   time.Time
	To     time.Time
}

// fromPoints builds up to three series from graph points: names select
// which of A, B, C are shown.
func fromPoints(pts []core.GraphPoint, names ...string) ([]time.Time, []chartSeries) {
	times := make([]time.Time, len(pts))
	ser := make([]chartSeries, len(names))
	for i, n := range names {
		ser[i] = chartSeries{Name: n, Vals: make([]float64, len(pts))}
	}
	for j, p := range pts {
		times[j] = p.T
		for i := range names {
			ser[i].Vals[j] = [3]float64{p.A, p.B, p.C}[i]
		}
	}
	return times, ser
}

func formatValue(unit string, v float64) string {
	if math.IsNaN(v) {
		return "—"
	}
	switch unit {
	case "pct":
		return fmt.Sprintf("%.0f %%", v)
	case "bps":
		return humanBytes(int64(v)) + "/s"
	case "s":
		return humanOffset(&v)
	case "c":
		return fmt.Sprintf("%.0f °C", v)
	case "rpm":
		return fmt.Sprintf("%.0f rpm", v)
	}
	return fmt.Sprintf("%.2f", v)
}

// niceMax rounds a maximum up to 1, 2, 2.5 or 5 times a power of ten
// (powers of 1024 for byte rates).
func niceMax(v float64, unit string) float64 {
	if v <= 0 || math.IsNaN(v) {
		return 1
	}
	base := 10.0
	if unit == "bps" && v >= 1024 {
		base = 1024
		p := math.Pow(base, math.Floor(math.Log(v)/math.Log(base)))
		for _, m := range []float64{1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024} {
			if m*p >= v {
				return m * p
			}
		}
		return v
	}
	p := math.Pow(base, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if m*p >= v {
			return m * p
		}
	}
	return v
}

func timeLabel(t time.Time, span time.Duration) string {
	t = t.Local()
	switch {
	case span <= 36*time.Hour:
		return t.Format("15:04")
	case span <= 10*24*time.Hour:
		return t.Format("Mon 15:04")
	}
	return t.Format("Jan 2")
}

const (
	cw, ch           = 640.0, 190.0
	padL, padR, padT = 64.0, 10.0, 10.0
	padB             = 24.0
)

func renderChart(c chartSpec) template.HTML {
	var b strings.Builder
	span := c.To.Sub(c.From)
	if span <= 0 {
		span = time.Hour
	}
	lo, hi := 0.0, c.Max
	auto := hi == 0
	for _, s := range c.Series {
		for _, v := range s.Vals {
			if math.IsNaN(v) {
				continue
			}
			if auto && v > hi {
				hi = v
			}
			if v < lo {
				lo = v
			}
		}
	}
	if auto {
		hi = niceMax(hi, c.Unit)
	}
	if lo < 0 {
		lo = -niceMax(-lo, c.Unit)
		if hi < -lo {
			hi = -lo
		}
	}
	if hi <= lo {
		hi = lo + 1
	}
	plotW, plotH := cw-padL-padR, ch-padT-padB
	x := func(t time.Time) float64 { return padL + plotW*t.Sub(c.From).Seconds()/span.Seconds() }
	y := func(v float64) float64 { return padT + plotH*(1-(v-lo)/(hi-lo)) }

	// Data for the crosshair (app.js).
	type jsSeries struct {
		N string     `json:"n"`
		V []*float64 `json:"v"`
	}
	js := struct {
		U  string     `json:"u"`
		T  []int64    `json:"t"`
		X  []float64  `json:"x"`
		S  []jsSeries `json:"s"`
		W  float64    `json:"w"`
		L  float64    `json:"l"`
		R  float64    `json:"r"`
		Lb []string   `json:"lb"`
	}{U: c.Unit, W: cw, L: padL, R: cw - padR}
	for _, t := range c.Times {
		js.T = append(js.T, t.Unix())
		js.X = append(js.X, math.Round(x(t)*10)/10)
		js.Lb = append(js.Lb, t.Local().Format("Mon 2 Jan 15:04"))
	}
	for _, s := range c.Series {
		js1 := jsSeries{N: s.Name}
		for _, v := range s.Vals {
			if math.IsNaN(v) {
				js1.V = append(js1.V, nil)
			} else {
				vv := math.Round(v*100) / 100
				js1.V = append(js1.V, &vv)
			}
		}
		js.S = append(js.S, js1)
	}
	data, _ := json.Marshal(js)

	fmt.Fprintf(&b, `<figure class="chart" data-chart="%s"><figcaption>%s</figcaption>`, template.HTMLEscapeString(string(data)), template.HTMLEscapeString(c.Title))
	fmt.Fprintf(&b, `<svg viewBox="0 0 %.0f %.0f" role="img" aria-label="%s">`, cw, ch, template.HTMLEscapeString(c.Title))
	// Grid and y labels: 4 intervals.
	for i := 0; i <= 4; i++ {
		v := lo + (hi-lo)*float64(i)/4
		yy := y(v)
		cls := "grid"
		if v == 0 {
			cls = "grid zero"
		}
		fmt.Fprintf(&b, `<line class="%s" x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f"/>`, cls, padL, cw-padR, yy, yy)
		fmt.Fprintf(&b, `<text class="ylab" x="%.1f" y="%.1f">%s</text>`, padL-6, yy+4, template.HTMLEscapeString(formatValue(c.Unit, v)))
	}
	// X labels: 5 evenly spaced.
	for i := 0; i <= 4; i++ {
		t := c.From.Add(time.Duration(float64(span) * float64(i) / 4))
		anchor := "middle"
		if i == 0 {
			anchor = "start"
		} else if i == 4 {
			anchor = "end"
		}
		fmt.Fprintf(&b, `<text class="xlab" text-anchor="%s" x="%.1f" y="%.1f">%s</text>`, anchor, x(t), ch-6, template.HTMLEscapeString(timeLabel(t, span)))
	}
	// Lines, broken at gaps longer than 2.5 times the typical step.
	gap := typicalStep(c.Times) * 5 / 2
	for i, s := range c.Series {
		var pts []string
		flush := func() {
			if len(pts) == 1 {
				fmt.Fprintf(&b, `<circle class="s%d" r="2" cx="%s" cy="%s"/>`, i+1, strings.Split(pts[0], ",")[0], strings.Split(pts[0], ",")[1])
			} else if len(pts) > 1 {
				fmt.Fprintf(&b, `<polyline class="s%d" points="%s"/>`, i+1, strings.Join(pts, " "))
			}
			pts = pts[:0]
		}
		for j, v := range s.Vals {
			if math.IsNaN(v) || (j > 0 && gap > 0 && c.Times[j].Sub(c.Times[j-1]) > gap) {
				flush()
				if math.IsNaN(v) {
					continue
				}
			}
			pts = append(pts, fmt.Sprintf("%.1f,%.1f", x(c.Times[j]), y(min(v, hi))))
		}
		flush()
	}
	fmt.Fprintf(&b, `<line class="xh" x1="0" x2="0" y1="%.1f" y2="%.1f" visibility="hidden"/>`, padT, ch-padB)
	b.WriteString(`</svg>`)
	// Legend with statistics (doubles as the text alternative).
	b.WriteString(`<div class="legend">`)
	for i, s := range c.Series {
		last, avg, mx := stats(s.Vals)
		fmt.Fprintf(&b, `<span class="key"><i class="s%d"></i>%s <span class="muted">last</span> %s <span class="muted">avg</span> %s <span class="muted">max</span> %s</span>`,
			i+1, template.HTMLEscapeString(s.Name), formatValue(c.Unit, last), formatValue(c.Unit, avg), formatValue(c.Unit, mx))
	}
	if len(c.Times) == 0 {
		b.WriteString(`<span class="muted">No data in this period.</span>`)
	}
	b.WriteString(`</div><div class="tip" hidden></div></figure>`)
	return template.HTML(b.String())
}

func typicalStep(ts []time.Time) time.Duration {
	if len(ts) < 3 {
		return 0
	}
	d := make([]time.Duration, 0, len(ts)-1)
	for i := 1; i < len(ts); i++ {
		d = append(d, ts[i].Sub(ts[i-1]))
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[len(d)/2]
}

func stats(v []float64) (last, avg, mx float64) {
	last, avg, mx = math.NaN(), math.NaN(), math.NaN()
	var sum float64
	n := 0
	for _, x := range v {
		if math.IsNaN(x) {
			continue
		}
		last = x
		sum += x
		n++
		if math.IsNaN(mx) || x > mx {
			mx = x
		}
	}
	if n > 0 {
		avg = sum / float64(n)
	}
	return
}
