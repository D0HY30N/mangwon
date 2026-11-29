// Package report renders a snapshot (and its diff against the previous one)
// as JSON for machines and Markdown for people.
//
// Security note: titles, Server headers and CNAMEs are chosen by whoever
// runs the scanned host. When the target may be hostile, that text must not
// be able to inject links, HTML or table structure into the report, so all
// of it passes through escapeMD.
//
// Known limitation: GitHub's renderer turns bare URLs in plain text (such
// as "http://evil.test" inside a title) into clickable links on its own.
// Escaping cannot prevent that; the text is shown as-is, never as a
// disguised [label](url) link.
package report

import (
	"cmp"
	"context"
	_ "embed" // enables //go:embed for the template file
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/store"
	"github.com/D0HY30N/mangwon/internal/version"
)

// Document is the report's data model; the JSON output is exactly this.
type Document struct {
	Tool        string               `json:"tool"`
	Version     string               `json:"version"`
	GeneratedAt time.Time            `json:"generated_at"`
	Snapshot    model.Snapshot       `json:"snapshot"`
	Summary     Summary              `json:"summary"`
	Diff        diff.Report          `json:"diff"`
	Collectors  []model.CollectorRun `json:"collectors"`
	Assets      []model.Observation  `json:"assets"`
}

// Summary holds headline numbers.
type Summary struct {
	Total       int         `json:"total"`
	InScope     int         `json:"in_scope"`
	OutOfScope  int         `json:"out_of_scope"`
	Alive       int         `json:"alive"`
	Dead        int         `json:"dead"`
	IPBlocked   int         `json:"ip_blocked"`
	WebServices int         `json:"web_services"`
	TopTech     []TechCount `json:"top_tech"`
}

// TechCount is how many web services run a technology.
type TechCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Build loads a completed snapshot and diffs it against its baseline.
func Build(ctx context.Context, st store.Store, snapshotID int64, opts diff.Options, now time.Time) (Document, error) {
	d, err := diff.Load(ctx, st, 0, snapshotID, opts)
	if err != nil {
		return Document{}, err
	}
	obs, err := st.Observations(ctx, snapshotID)
	if err != nil {
		return Document{}, err
	}
	runs, err := st.CollectorRuns(ctx, snapshotID)
	if err != nil {
		return Document{}, err
	}
	return New(d.Head, obs, runs, d, now), nil
}

// New assembles a Document from already-loaded data (handy for tests).
func New(snap model.Snapshot, obs []model.Observation, runs []model.CollectorRun, d diff.Report, now time.Time) Document {
	return Document{
		Tool:        "mangwon",
		Version:     version.Version,
		GeneratedAt: now.UTC(),
		Snapshot:    snap,
		Summary:     summarize(obs),
		Diff:        d,
		Collectors:  runs,
		Assets:      obs,
	}
}

func summarize(obs []model.Observation) Summary {
	var s Summary
	tech := map[string]int{}
	for _, o := range obs {
		s.Total++
		if !o.InScope {
			s.OutOfScope++
			continue
		}
		s.InScope++
		switch o.ProbeState {
		case model.ProbeAlive:
			s.Alive++
		case model.ProbeDead:
			s.Dead++
		case model.ProbeIPBlocked:
			s.IPBlocked++
		}
		s.WebServices += len(o.HTTP)
		for _, h := range o.HTTP {
			for _, t := range h.Tech {
				name, _, _ := strings.Cut(t, ":") // "Nginx:1.25.3" -> "Nginx"
				tech[name]++
			}
		}
	}
	for name, n := range tech {
		s.TopTech = append(s.TopTech, TechCount{name, n})
	}
	slices.SortFunc(s.TopTech, func(a, b TechCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name)) // count desc, then name
	})
	if len(s.TopTech) > 10 {
		s.TopTech = s.TopTech[:10]
	}
	return s
}

// WriteJSON writes the document as indented JSON.
func WriteJSON(w io.Writer, d Document) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false) // keep "<" readable; JSON consumers don't render HTML
	return enc.Encode(d)
}

//go:embed report.md.tmpl
var mdTemplate string

// The template is parsed once at startup; template.Must panics on a syntax
// error, which tests catch immediately.
var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"md":       escapeMD,
	"code":     code,
	"list":     func(s []string) string { return escapeMD(strings.Join(s, ", ")) },
	"ts":       func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"duration": duration,
	"short":    func(s string) string { return s[:min(12, len(s))] },
	"ips":      func(d *model.DNSResult) []string { return slices.Concat(dnsField(d, "a"), dnsField(d, "aaaa")) },
	"cnames":   func(d *model.DNSResult) []string { return dnsField(d, "cname") },
	"web":      webRows,
	"filter":   filter,
	"ids": func(ids []int64) string {
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = "#" + strconv.FormatInt(id, 10)
		}
		return strings.Join(parts, ", ")
	},
	// head and more cap long tables. A real scan of a big domain can list
	// tens of thousands of out-of-scope names; the JSON report keeps them all.
	"head": func(n int, v any) any { return capList(v, n, true) },
	"more": func(n int, v any) int { return capList(v, n, false).(int) },
}).Parse(mdTemplate))

// Row limits for the Markdown report.
const (
	maxChangeRows     = 200
	maxOutOfScopeRows = 50
)

// capList returns the first n items of a []model.Observation or
// []diff.Change (first == true), or how many items were cut off.
func capList(v any, n int, first bool) any {
	switch l := v.(type) {
	case []model.Observation:
		if first {
			return l[:min(n, len(l))]
		}
		return max(0, len(l)-n)
	case []diff.Change:
		if first {
			return l[:min(n, len(l))]
		}
		return max(0, len(l)-n)
	}
	panic("report: head/more on unsupported type") // a template bug, caught by tests
}

// WriteMarkdown renders the document as GitHub-flavored Markdown.
func WriteMarkdown(w io.Writer, d Document) error {
	return tmpl.Execute(w, mdData{Document: d, MaxChanges: maxChangeRows, MaxOutOfScope: maxOutOfScopeRows})
}

// mdData adds presentation limits to the document for the template.
type mdData struct {
	Document
	MaxChanges    int
	MaxOutOfScope int
}

// mdEscaper neutralizes characters that would let untrusted text create
// links, images, emphasis, code spans, raw HTML or extra table cells.
var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`,
	"<", "&lt;", ">", "&gt;", "|", `\|`, "#", `\#`, "!", `\!`, "~", `\~`,
)

// escapeMD makes untrusted text safe inside Markdown paragraphs and table
// cells. text/template (not html/template) is used because the output is
// Markdown; html/template's contextual escaping targets HTML and would
// neither escape Markdown syntax nor leave the text readable.
func escapeMD(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' ' // a newline would end a table row
		case r < 0x20 || r == 0x7f:
			return -1 // other control characters, incl. terminal escape sequences
		}
		return r
	}, s)
	return mdEscaper.Replace(s)
}

// code renders a value as inline code. A backtick inside would end the code
// span early, so values containing one fall back to escaped text.
func code(s string) string {
	if s == "" {
		return ""
	}
	if strings.ContainsAny(s, "`\n\r|") {
		return escapeMD(s)
	}
	return "`" + s + "`"
}

func duration(s model.Snapshot) string {
	if s.FinishedAt == nil {
		return "running"
	}
	return s.FinishedAt.Sub(s.StartedAt).Round(time.Second).String()
}

func dnsField(d *model.DNSResult, f string) []string {
	if d == nil {
		return nil
	}
	switch f {
	case "a":
		return d.A
	case "aaaa":
		return d.AAAA
	default:
		return d.CNAME
	}
}

type webRow struct {
	Host string
	model.HTTPResult
}

func webRows(obs []model.Observation) []webRow {
	var out []webRow
	for _, o := range obs {
		for _, h := range o.HTTP {
			out = append(out, webRow{Host: o.Asset.Value, HTTPResult: h})
		}
	}
	return out
}

// filter returns observations in one of the given states.
func filter(obs []model.Observation, states ...string) []model.Observation {
	var out []model.Observation
	for _, o := range obs {
		if slices.Contains(states, string(o.ProbeState)) {
			out = append(out, o)
		}
	}
	return out
}
