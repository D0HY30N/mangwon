package server

import (
	"strings"
	"testing"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/report"
	"github.com/D0HY30N/mangwon/internal/store"
)

func TestAttentionRules(t *testing.T) {
	doc := report.Document{
		Diff: diff.Report{
			Base: &model.Snapshot{ID: 1},
			Added: []diff.Change{
				{Value: "new.example.com", InScope: true, New: &model.Observation{HTTP: []model.HTTPResult{{URL: "https://new.example.com", StatusCode: 200, Title: "New"}}}},
				{Value: "outside.example.org", InScope: false, New: &model.Observation{}},
			},
			Changed: []diff.Change{{Value: "admin.example.com", Fields: []diff.FieldChange{
				{Field: "https://admin.example.com status", Old: "403", New: "200"},
				{Field: "https://admin.example.com tech", Old: "Nginx", New: "Nginx, React"},
				{Field: "dns.cname", Old: "", New: "x.herokudns.example.net"},
				{Field: "https://admin.example.com title", Old: "a", New: "b"}, // not flagged
			}}},
		},
		Assets: []model.Observation{
			{Asset: model.Asset{Value: "internal.example.com"}, ProbeState: model.ProbeIPBlocked, DNS: &model.DNSResult{A: []string{"10.0.0.5"}}},
		},
		Collectors: []model.CollectorRun{{Collector: "crtsh", Domain: "example.com", Error: "502"}},
	}
	got := attention(doc, english)
	var summary []string
	for _, a := range got {
		summary = append(summary, a.Severity+":"+a.Title)
	}
	want := []string{
		"high:Newly reachable",
		"medium:New web service",
		"medium:CNAME changed",
		"medium:Internal address in public DNS",
		"low:Stack changed",
		"info:Source failed",
	}
	if strings.Join(summary, "|") != strings.Join(want, "|") {
		t.Fatalf("attention =\n %v\nwant\n %v", summary, want)
	}
}

func TestAttentionStatusRules(t *testing.T) {
	for _, c := range []struct {
		old, new string
		flagged  bool
	}{
		{"403", "200", true},
		{"(none)", "204", true},
		{"200", "200", false},
		{"200", "403", false}, // closing is good news
		{"301", "302", false},
	} {
		doc := report.Document{Diff: diff.Report{Base: &model.Snapshot{}, Changed: []diff.Change{{Value: "x", Fields: []diff.FieldChange{{Field: "u status", Old: c.old, New: c.new}}}}}}
		if got := len(attention(doc, english)) == 1; got != c.flagged {
			t.Errorf("%s -> %s flagged = %v, want %v", c.old, c.new, got, c.flagged)
		}
	}
}

func TestKPIDeltasUseTheDiffBaseline(t *testing.T) {
	trend := []store.SnapshotCounts{ // newest first
		{Snapshot: model.Snapshot{ID: 3}, InScope: 12, WebServices: 9},
		{Snapshot: model.Snapshot{ID: 2, Degraded: true}, InScope: 4, WebServices: 3}, // skipped baseline
		{Snapshot: model.Snapshot{ID: 1}, InScope: 10, WebServices: 9},
	}
	doc := report.Document{Summary: report.Summary{InScope: 12, WebServices: 9}, Diff: diff.Report{Base: &model.Snapshot{ID: 1}}}
	k := kpis(doc, trend, english)
	if k[0].Delta != 2 || !k[0].Shown || k[0].DeltaText() != "+2" || k[0].DeltaClass() != "bad" {
		t.Errorf("in scope KPI = %+v (%s, %s); deltas must be against #1, not the degraded #2", k[0], k[0].DeltaText(), k[0].DeltaClass())
	}
	if k[2].Delta != 0 || k[2].DeltaText() != "±0" || k[2].DeltaClass() != "flat" {
		t.Errorf("web KPI = %+v", k[2])
	}
	first := kpis(report.Document{Diff: diff.Report{FirstScan: true}}, trend[:1], english)
	if first[0].Shown {
		t.Error("no baseline, no delta")
	}
}

func TestStatusClass(t *testing.T) {
	for code, want := range map[int]string{200: "st2", 204: "st2", 301: "st3", 403: "st4", 503: "st5", 0: "st0"} {
		if got := statusClass(code); got != want {
			t.Errorf("statusClass(%d) = %s, want %s", code, got, want)
		}
	}
}

func TestChartsEscapeAndHandleEdges(t *testing.T) {
	if lineChart(nil, "", nil) != "" || sparkline([]int{1}, "s1") != "" || bars(nil, 5, english) != "" {
		t.Error("empty inputs should render nothing")
	}
	svg := string(bars([]report.TechCount{{Name: `<script>x</script>`, Count: 2}}, 5, english))
	if strings.Contains(svg, "<script>") || !strings.Contains(svg, "&lt;script&gt;") {
		t.Errorf("bar labels must be escaped: %s", svg)
	}
	d := string(donut([]segment{{"A", "s1", 3}, {"B", "s2", 0}, {"C", "s3", 1}}, english))
	if strings.Count(d, `class="arc`) != 2 || !strings.Contains(d, ">4</text>") {
		t.Errorf("donut should draw non-zero segments and the total: %s", d)
	}
	for v, want := range map[int]int{0: 4, 3: 4, 7: 10, 18: 20, 40: 50, 120: 200} {
		if got := niceMax(v); got != want {
			t.Errorf("niceMax(%d) = %d, want %d", v, got, want)
		}
	}
}
