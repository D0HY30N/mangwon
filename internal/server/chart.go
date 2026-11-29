package server

import (
	"fmt"
	"html"
	"html/template"
	"math"
	"slices"
	"strings"

	"github.com/D0HY30N/mangwon/internal/report"
	"github.com/D0HY30N/mangwon/internal/store"
)

// Charts are drawn on the server as inline SVG: no JavaScript library, no
// CDN, nothing for the strict CSP to allow. Colors come from CSS classes
// (s1…s6), because the CSP also forbids inline style attributes; sizes are
// SVG attributes, which the CSP does not restrict.
//
// Every string placed in the SVG is escaped and every number is formatted
// here. That is what makes returning template.HTML, which html/template
// will not escape again, safe.

type line struct {
	Name   string
	Class  string
	Values []int
	Area   bool // fill the area under the line
}

type segment struct {
	Label string
	Class string
	Value int
}

// total sums the segments (used by the legend).
func total(segs []segment) int {
	n := 0
	for _, s := range segs {
		n += s.Value
	}
	return n
}

func trendChart(trend []store.SnapshotCounts, t translator) template.HTML {
	pts := slices.Clone(trend)
	slices.Reverse(pts) // oldest first, left to right
	labels := make([]string, len(pts))
	in, alive, web := make([]int, len(pts)), make([]int, len(pts)), make([]int, len(pts))
	for i, c := range pts {
		labels[i] = fmt.Sprintf("#%d", c.Snapshot.ID)
		in[i], alive[i], web[i] = c.InScope, c.Alive, c.WebServices
	}
	return lineChart(labels, t("Asset counts per snapshot"), []line{
		{t("In scope"), "s1", in, true},
		{t("Alive"), "s2", alive, false},
		{t("Web services"), "s3", web, false},
	})
}

const (
	chartW, chartH = 760, 240
	padL, padR     = 40, 16
	padT, padB     = 14, 30
)

// niceMax rounds the axis maximum up to 1, 2 or 5 times a power of ten.
func niceMax(v int) int {
	if v <= 4 {
		return 4
	}
	mag := math.Pow(10, math.Floor(math.Log10(float64(v))))
	for _, m := range []float64{1, 2, 5, 10} {
		if float64(v) <= m*mag {
			return int(m * mag)
		}
	}
	return v
}

func lineChart(labels []string, title string, ls []line) template.HTML {
	if len(labels) == 0 {
		return ""
	}
	maxV := 0
	for _, l := range ls {
		for _, v := range l.Values {
			maxV = max(maxV, v)
		}
	}
	maxV = niceMax(maxV)
	plotW, plotH := float64(chartW-padL-padR), float64(chartH-padT-padB)
	x := func(i int) float64 {
		if len(labels) == 1 {
			return float64(padL) + plotW/2
		}
		return float64(padL) + plotW*float64(i)/float64(len(labels)-1)
	}
	y := func(v int) float64 { return float64(padT) + plotH*(1-float64(v)/float64(maxV)) }

	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %d %d" role="img" aria-label="%s">`, chartW, chartH, html.EscapeString(title))
	for q := 0; q <= 4; q++ { // horizontal grid
		v := maxV * q / 4
		fmt.Fprintf(&b, `<line class="grid" x1="%d" x2="%d" y1="%.1f" y2="%.1f"/>`, padL, chartW-padR, y(v), y(v))
		fmt.Fprintf(&b, `<text class="axis" x="%d" y="%.1f" text-anchor="end">%d</text>`, padL-8, y(v)+4, v)
	}
	step := max(1, len(labels)/10)
	for i, l := range labels {
		if i%step == 0 || i == len(labels)-1 {
			fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%d" text-anchor="middle">%s</text>`, x(i), chartH-8, html.EscapeString(l))
		}
	}
	// Areas first, then lines; lines in reverse so the first ends on top
	// where values coincide.
	for _, l := range ls {
		if !l.Area || len(l.Values) < 2 {
			continue
		}
		pts := []string{fmt.Sprintf("%.1f,%.1f", x(0), y(0))}
		for i, v := range l.Values {
			pts = append(pts, fmt.Sprintf("%.1f,%.1f", x(i), y(v)))
		}
		pts = append(pts, fmt.Sprintf("%.1f,%.1f", x(len(l.Values)-1), y(0)))
		fmt.Fprintf(&b, `<polygon class="area %s" points="%s"/>`, html.EscapeString(l.Class), strings.Join(pts, " "))
	}
	for n := len(ls) - 1; n >= 0; n-- {
		l := ls[n]
		pts := make([]string, len(l.Values))
		for i, v := range l.Values {
			pts[i] = fmt.Sprintf("%.1f,%.1f", x(i), y(v))
		}
		fmt.Fprintf(&b, `<polyline class="line %s" points="%s"/>`, html.EscapeString(l.Class), strings.Join(pts, " "))
		for i, v := range l.Values {
			fmt.Fprintf(&b, `<circle class="dot %s" cx="%.1f" cy="%.1f" r="3.5"><title>%s · %s: %d</title></circle>`,
				html.EscapeString(l.Class), x(i), y(v), html.EscapeString(labels[i]), html.EscapeString(l.Name), v)
		}
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// donut draws segments as arcs of one circle, using stroke-dasharray: each
// arc is a full circle whose visible dash is its share of the total.
func donut(segs []segment, t translator) template.HTML {
	sum := total(segs)
	const r, c = 52.0, 2 * math.Pi * 52.0
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="donut" viewBox="0 0 140 140" role="img" aria-label="%s">`, html.EscapeString(t("Assets by state")))
	fmt.Fprintf(&b, `<circle class="track" cx="70" cy="70" r="%.0f"/>`, r)
	offset := 0.0
	for _, s := range segs {
		if s.Value == 0 || sum == 0 {
			continue
		}
		dash := c * float64(s.Value) / float64(sum)
		// Rotated -90° so the first arc starts at 12 o'clock.
		fmt.Fprintf(&b, `<circle class="arc %s" cx="70" cy="70" r="%.0f" stroke-dasharray="%.2f %.2f" stroke-dashoffset="%.2f" transform="rotate(-90 70 70)"><title>%s: %d</title></circle>`,
			html.EscapeString(s.Class), r, dash, c-dash, -offset, html.EscapeString(s.Label), s.Value)
		offset += dash
	}
	fmt.Fprintf(&b, `<text class="donut-total" x="70" y="72" text-anchor="middle">%d</text><text class="donut-label" x="70" y="90" text-anchor="middle">%s</text>`, sum, html.EscapeString(t("assets")))
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// bars draws the most common technologies as horizontal bars.
func bars(items []report.TechCount, limit int, t translator) template.HTML {
	items = items[:min(limit, len(items))]
	if len(items) == 0 {
		return ""
	}
	const w, rowH, labelW = 360, 26, 150
	maxV := 1
	for _, it := range items {
		maxV = max(maxV, it.Count)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="bars" viewBox="0 0 %d %d" role="img" aria-label="%s">`, w, rowH*len(items), html.EscapeString(t("Most common technologies")))
	for i, it := range items {
		y := i * rowH
		bw := float64(w-labelW-34) * float64(it.Count) / float64(maxV)
		fmt.Fprintf(&b, `<text class="bar-label" x="0" y="%d">%s</text>`, y+17, html.EscapeString(truncate(it.Name, 22)))
		fmt.Fprintf(&b, `<rect class="bar-track" x="%d" y="%d" width="%d" height="12" rx="6"/>`, labelW, y+7, w-labelW-34)
		fmt.Fprintf(&b, `<rect class="bar s%d" x="%d" y="%d" width="%.1f" height="12" rx="6"><title>%s: %d</title></rect>`,
			i%3+1, labelW, y+7, max(bw, 6), html.EscapeString(it.Name), it.Count)
		fmt.Fprintf(&b, `<text class="bar-value" x="%d" y="%d" text-anchor="end">%d</text>`, w, y+17, it.Count)
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// sparkline is a tiny unlabeled trend line for cards and tables.
func sparkline(values []int, class string) template.HTML {
	if len(values) < 2 {
		return ""
	}
	const w, h = 120, 32
	lo, hi := values[0], values[0]
	for _, v := range values {
		lo, hi = min(lo, v), max(hi, v)
	}
	span := max(1, hi-lo)
	pts := make([]string, len(values))
	for i, v := range values {
		pts[i] = fmt.Sprintf("%.1f,%.1f", float64(w)*float64(i)/float64(len(values)-1), 3+float64(h-6)*(1-float64(v-lo)/float64(span)))
	}
	return template.HTML(fmt.Sprintf(`<svg class="spark" viewBox="0 0 %d %d" preserveAspectRatio="none" aria-hidden="true"><polyline class="line %s" points="%s"/></svg>`,
		w, h, html.EscapeString(class), strings.Join(pts, " ")))
}
