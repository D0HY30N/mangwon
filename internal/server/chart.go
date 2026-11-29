package server

import (
	"fmt"
	"html"
	"html/template"
	"slices"
	"strings"

	"github.com/D0HY30N/mangwon/internal/store"
)

// Charts are drawn on the server as inline SVG: no JavaScript library, no
// CDN, nothing for the strict CSP to allow. Colors come from CSS classes,
// because the CSP also forbids inline style attributes.

type series struct {
	Name   string
	Class  string // CSS class: line color
	Values []int
}

// inScopeSeries returns in-scope counts oldest first (Trend is newest first).
func inScopeSeries(trend []store.SnapshotCounts) []int {
	out := make([]int, len(trend))
	for i, c := range trend {
		out[len(trend)-1-i] = c.InScope
	}
	return out
}

func trendChart(trend []store.SnapshotCounts) template.HTML {
	t := slices.Clone(trend)
	slices.Reverse(t) // oldest first, left to right
	labels := make([]string, len(t))
	in, alive, web := make([]int, len(t)), make([]int, len(t)), make([]int, len(t))
	for i, c := range t {
		labels[i] = fmt.Sprintf("#%d", c.Snapshot.ID)
		in[i], alive[i], web[i] = c.InScope, c.Alive, c.WebServices
	}
	return lineChart(labels, []series{
		{"In scope", "s1", in},
		{"Alive", "s2", alive},
		{"Web services", "s3", web},
	})
}

const (
	chartW, chartH = 720, 220
	padL, padR     = 44, 12
	padT, padB     = 12, 28
)

// lineChart draws series over labeled points. Every string placed in the
// SVG is escaped; the numbers are formatted by us. That is what makes
// returning template.HTML (which html/template will not escape again) safe.
func lineChart(labels []string, ss []series) template.HTML {
	if len(labels) == 0 {
		return ""
	}
	maxV := 1
	for _, s := range ss {
		for _, v := range s.Values {
			maxV = max(maxV, v)
		}
	}
	plotW, plotH := float64(chartW-padL-padR), float64(chartH-padT-padB)
	x := func(i int) float64 {
		if len(labels) == 1 {
			return float64(padL) + plotW/2
		}
		return float64(padL) + plotW*float64(i)/float64(len(labels)-1)
	}
	y := func(v int) float64 { return float64(padT) + plotH*(1-float64(v)/float64(maxV)) }

	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %d %d" role="img" aria-label="Asset counts per snapshot">`, chartW, chartH)
	for _, frac := range []float64{0, 0.5, 1} { // horizontal grid with labels
		v := int(float64(maxV) * frac)
		fmt.Fprintf(&b, `<line class="grid" x1="%d" x2="%d" y1="%.1f" y2="%.1f"/>`, padL, chartW-padR, y(v), y(v))
		fmt.Fprintf(&b, `<text class="axis" x="%d" y="%.1f" text-anchor="end">%d</text>`, padL-6, y(v)+4, v)
	}
	step := max(1, len(labels)/8) // at most ~8 x labels
	for i, l := range labels {
		if i%step == 0 || i == len(labels)-1 {
			fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%d" text-anchor="middle">%s</text>`, x(i), chartH-8, html.EscapeString(l))
		}
	}
	// Draw in reverse so the first series ends up on top: where values are
	// equal, it would otherwise be hidden under the others.
	for n := len(ss) - 1; n >= 0; n-- {
		s := ss[n]
		pts := make([]string, len(s.Values))
		for i, v := range s.Values {
			pts[i] = fmt.Sprintf("%.1f,%.1f", x(i), y(v))
		}
		fmt.Fprintf(&b, `<polyline class="line %s" points="%s"/>`, html.EscapeString(s.Class), strings.Join(pts, " "))
		for i, v := range s.Values {
			fmt.Fprintf(&b, `<circle class="dot %s" cx="%.1f" cy="%.1f" r="3"><title>%s %s: %d</title></circle>`,
				html.EscapeString(s.Class), x(i), y(v), html.EscapeString(labels[i]), html.EscapeString(s.Name), v)
		}
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// sparkline is a tiny unlabeled trend line for tables.
func sparkline(values []int) template.HTML {
	if len(values) < 2 {
		return ""
	}
	const w, h = 120, 28
	maxV := 1
	for _, v := range values {
		maxV = max(maxV, v)
	}
	pts := make([]string, len(values))
	for i, v := range values {
		pts[i] = fmt.Sprintf("%.1f,%.1f", float64(w)*float64(i)/float64(len(values)-1), 2+float64(h-4)*(1-float64(v)/float64(maxV)))
	}
	return template.HTML(fmt.Sprintf(`<svg class="spark" viewBox="0 0 %d %d" aria-hidden="true"><polyline class="line s1" points="%s"/></svg>`,
		w, h, strings.Join(pts, " ")))
}
