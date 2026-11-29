package server

import (
	"fmt"
	"html/template"
	"slices"
	"strconv"
	"strings"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/report"
	"github.com/D0HY30N/mangwon/internal/store"
)

// View models: the numbers and highlights the templates show, computed
// here so the templates stay free of logic.

// KPI is one summary card.
type KPI struct {
	Label string
	Value int
	Delta int  // change since the baseline snapshot
	Shown bool // whether a baseline exists to compute Delta against
	// Good says whether an increase is good news. For attack surface it
	// usually is not: more exposed services means more to defend.
	Good  bool
	Spark template.HTML
	Hint  string
}

// DeltaText renders "+3", "−1" or "±0".
func (k KPI) DeltaText() string {
	switch {
	case k.Delta > 0:
		return "+" + strconv.Itoa(k.Delta)
	case k.Delta < 0:
		return "−" + strconv.Itoa(-k.Delta)
	default:
		return "±0"
	}
}

// DeltaClass colors the delta: up/down, and whether that direction is bad.
func (k KPI) DeltaClass() string {
	switch {
	case k.Delta == 0:
		return "flat"
	case (k.Delta > 0) == k.Good:
		return "good"
	default:
		return "bad"
	}
}

func series(trend []store.SnapshotCounts, pick func(store.SnapshotCounts) int) []int {
	out := make([]int, len(trend))
	for i, c := range trend {
		out[len(trend)-1-i] = pick(c) // trend is newest first
	}
	return out
}

// kpis builds the summary cards of a scope page. The baseline is the one
// the diff used, so the deltas agree with the "Changes" panel.
func kpis(doc report.Document, trend []store.SnapshotCounts, t translator) []KPI {
	var base *store.SnapshotCounts
	if doc.Diff.Base != nil {
		for i := range trend {
			if trend[i].Snapshot.ID == doc.Diff.Base.ID {
				base = &trend[i]
			}
		}
	}
	mk := func(label, hint string, cur int, good bool, pick func(store.SnapshotCounts) int, class string) KPI {
		k := KPI{Label: t(label), Value: cur, Good: good, Hint: t(hint), Spark: sparkline(series(trend, pick), class)}
		if base != nil {
			k.Delta, k.Shown = cur-pick(*base), true
		}
		return k
	}
	s := doc.Summary
	return []KPI{
		mk("In scope", "names inside scope.yaml", s.InScope, false, func(c store.SnapshotCounts) int { return c.InScope }, "s1"),
		mk("Alive", "resolving or answering", s.Alive, false, func(c store.SnapshotCounts) int { return c.Alive }, "s2"),
		mk("Web services", "endpoints that answered HTTP", s.WebServices, false, func(c store.SnapshotCounts) int { return c.WebServices }, "s3"),
		mk("Internal leaks", "in-scope names on private IPs", s.IPBlocked, false, func(c store.SnapshotCounts) int { return c.IPBlocked }, "s4"),
		mk("Out of scope", "recorded, never probed", s.OutOfScope, true, func(c store.SnapshotCounts) int { return c.OutOfScope }, "s5"),
	}
}

// Attention is one item of the "Needs attention" panel.
type Attention struct {
	Severity string // high, medium, low, info
	Title    string
	Asset    string // links to the asset page when set
	Detail   string
}

var severityRank = map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}

// attention picks the changes a tester should look at first. The rules are
// deliberately simple and explainable:
//
//	high    an endpoint that refused (4xx/5xx) or did not exist now answers 2xx
//	medium  a new web service appeared; an in-scope name points at a private IP
//	low     the technology stack or server banner changed (upgrades, swaps)
//	info    a passive source failed, so the picture may be incomplete
func attention(doc report.Document, t translator) []Attention {
	var out []Attention
	d := doc.Diff
	if !d.FirstScan {
		for _, c := range d.Added {
			if !c.InScope || c.New == nil {
				continue
			}
			for _, h := range c.New.HTTP {
				out = append(out, Attention{Severity: "medium", Title: t("New web service"), Asset: c.Value,
					Detail: strings.TrimSpace(fmt.Sprintf("%s → %d %s", h.URL, h.StatusCode, h.Title))})
			}
		}
		for _, c := range d.Changed {
			for _, f := range c.Fields {
				switch {
				case strings.HasSuffix(f.Field, " status") && !is2xx(f.Old) && is2xx(f.New):
					out = append(out, Attention{Severity: "high", Title: t("Newly reachable"), Asset: c.Value,
						Detail: fmt.Sprintf(t("%s now answers %s (was %s)"), strings.TrimSuffix(f.Field, " status"), f.New, f.Old)})
				case strings.HasSuffix(f.Field, " tech"), strings.HasSuffix(f.Field, " server"):
					out = append(out, Attention{Severity: "low", Title: t("Stack changed"), Asset: c.Value,
						Detail: fmt.Sprintf("%s → %s", orDash(f.Old), orDash(f.New))})
				case f.Field == "dns.cname":
					out = append(out, Attention{Severity: "medium", Title: t("CNAME changed"), Asset: c.Value,
						Detail: fmt.Sprintf(t("%s → %s (check for takeover if the target is unclaimed)"), orDash(f.Old), orDash(f.New))})
				}
			}
		}
	}
	for _, o := range doc.Assets {
		if o.ProbeState == model.ProbeIPBlocked {
			ips := []string{}
			if o.DNS != nil {
				ips = slices.Concat(o.DNS.A, o.DNS.AAAA)
			}
			out = append(out, Attention{Severity: "medium", Title: t("Internal address in public DNS"), Asset: o.Asset.Value,
				Detail: fmt.Sprintf(t("resolves to %s; refused by the IP gate"), strings.Join(ips, ", "))})
		}
	}
	for _, r := range doc.Collectors {
		if r.Error != "" {
			out = append(out, Attention{Severity: "info", Title: t("Source failed"), Detail: fmt.Sprintf(t("%s for %s: %s"), r.Collector, r.Domain, r.Error)})
		}
	}
	slices.SortStableFunc(out, func(a, b Attention) int { return severityRank[a.Severity] - severityRank[b.Severity] })
	return out
}

func is2xx(s string) bool { return len(s) == 3 && s[0] == '2' }

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// statusClass buckets an HTTP status for its color chip.
func statusClass(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "st2"
	case code >= 300 && code < 400:
		return "st3"
	case code >= 400 && code < 500:
		return "st4"
	case code >= 500:
		return "st5"
	}
	return "st0"
}

// donutSegments turns the summary into the asset-state chart.
func donutSegments(s report.Summary, t translator) []segment {
	return []segment{
		{t("Alive"), "s2", s.Alive},
		{t("Dead"), "s6", s.Dead},
		{t("Internal (IP policy)"), "s4", s.IPBlocked},
		{t("Out of scope"), "s5", s.OutOfScope},
	}
}

// changeCounts is used by the overview cards.
func changeCounts(d diff.Report) (added, removed, changed int) {
	for _, c := range d.Removed {
		if c.Suspect == "" {
			removed++
		}
	}
	return len(d.Added), removed, len(d.Changed)
}
