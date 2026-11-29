package server

import (
	"bytes"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/report"
	"github.com/D0HY30N/mangwon/internal/store"
	"github.com/D0HY30N/mangwon/internal/version"
)

// Templates and assets are compiled into the binary.
//
//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

func staticHandler() http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err) // the embed pattern above guarantees the directory exists
	}
	files := http.StripPrefix("/static/", http.FileServerFS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r) // no directory listings
			return
		}
		files.ServeHTTP(w, r)
	})
}

// pages holds one parsed template set per page: the shared layout plus that
// page's "content" block.
//
// html/template (unlike text/template used for Markdown) escapes by
// context: the same title is HTML-escaped in a table cell, attribute-escaped
// in title="", and URL-escaped in href="". Scanned hosts choose those titles.
type pages struct {
	byName map[string]*template.Template
}

var funcs = template.FuncMap{
	// ts accepts time.Time and *time.Time: templates don't dereference
	// pointers for function arguments, and FinishedAt is a pointer.
	"ts": func(v any) string {
		switch t := v.(type) {
		case time.Time:
			return t.UTC().Format("2006-01-02 15:04 UTC")
		case *time.Time:
			if t != nil {
				return t.UTC().Format("2006-01-02 15:04 UTC")
			}
		}
		return "—"
	},
	"firstC": func(n int, cs []diff.Change) []diff.Change { return cs[:min(n, len(cs))] },
	"moreC": func(n int, lists ...[]diff.Change) int {
		cut := 0
		for _, l := range lists {
			cut += max(0, len(l)-n)
		}
		return cut
	},
	"dur": func(s model.Snapshot) string {
		if s.FinishedAt == nil {
			return "—"
		}
		return s.FinishedAt.Sub(s.StartedAt).Round(time.Second).String()
	},
	"list":  func(s []string) string { return strings.Join(s, ", ") },
	"short": func(s string) string { return s[:min(12, len(s))] },
	"ips": func(d *model.DNSResult) []string {
		if d == nil {
			return nil
		}
		return slices.Concat(d.A, d.AAAA)
	},
	"cnames": func(d *model.DNSResult) []string {
		if d == nil {
			return nil
		}
		return d.CNAME
	},
	"web":    webRows,
	"status": statusClass,
	"total":  total,
	// lower is used for CSS class names derived from enum values.
	"lower": strings.ToLower,
	// dict bundles values for a shared block: {{template "x" dict "A" 1 "B" 2}}.
	"dict": func(kv ...any) (map[string]any, error) {
		if len(kv)%2 != 0 {
			return nil, errors.New("dict: odd number of arguments")
		}
		m := make(map[string]any, len(kv)/2)
		for i := 0; i < len(kv); i += 2 {
			k, ok := kv[i].(string)
			if !ok {
				return nil, errors.New("dict: keys must be strings")
			}
			m[k] = kv[i+1]
		}
		return m, nil
	},
	"filter": filterStates,
	"first": func(n int, obs []model.Observation) []model.Observation {
		return obs[:min(n, len(obs))]
	},
	"more": func(n int, obs []model.Observation) int { return max(0, len(obs)-n) },
	// confirmed and suspects split removals: possibly false ones (their
	// sources failed) can number in the thousands after an outage and are
	// shown folded away.
	"confirmed": func(cs []diff.Change) []diff.Change {
		var out []diff.Change
		for _, c := range cs {
			if c.Suspect == "" {
				out = append(out, c)
			}
		}
		return out
	},
	"suspects": func(cs []diff.Change) []diff.Change {
		var out []diff.Change
		for _, c := range cs {
			if c.Suspect != "" {
				out = append(out, c)
			}
		}
		return out
	},
	"suspect": func(cs []diff.Change) int {
		n := 0
		for _, c := range cs {
			if c.Suspect != "" {
				n++
			}
		}
		return n
	},
}

func loadPages() (*pages, error) {
	base, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html")
	if err != nil {
		return nil, err
	}
	p := &pages{byName: map[string]*template.Template{}}
	for _, name := range []string{"index", "scope", "snapshot", "asset", "error"} {
		t, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := t.ParseFS(templateFS, "templates/"+name+".html"); err != nil {
			return nil, err
		}
		p.byName[name] = t
	}
	return p, nil
}

// render executes into a buffer first, so a template error produces a clean
// 500 instead of half a page with a 200 status.
func (p *pages) render(w http.ResponseWriter, status int, name string, data any) error {
	var buf bytes.Buffer
	if err := p.byName[name].ExecuteTemplate(&buf, "layout.html", data); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := w.Write(buf.Bytes())
	return err
}

func (p *pages) renderError(w http.ResponseWriter, status int, title, msg string) {
	// Error pages skip the sidebar's scope list (the store may be the
	// problem) but must still provide every key the layout reads.
	_ = p.render(w, status, "error", map[string]any{"Title": title, "Message": msg, "Status": status,
		"Active": "", "NavScopes": []string(nil), "Version": version.Version})
}

func (s *server) pageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.pages.renderError(w, http.StatusNotFound, "Not found", "There is no such scope, snapshot or asset.")
	case errors.Is(err, diff.ErrNotCompleted):
		s.pages.renderError(w, http.StatusConflict, "Snapshot not completed", err.Error())
	default:
		s.log.Error("page request failed", "err", err)
		s.pages.renderError(w, http.StatusInternalServerError, "Something went wrong", "See the server log.")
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

func filterStates(obs []model.Observation, states ...string) []model.Observation {
	var out []model.Observation
	for _, o := range obs {
		if slices.Contains(states, string(o.ProbeState)) {
			out = append(out, o)
		}
	}
	return out
}

// ---- handlers ------------------------------------------------------------

// page renders a page with the data every page needs: the scope list for
// the sidebar and which scope is active.
func (s *server) page(w http.ResponseWriter, r *http.Request, name, active string, data map[string]any) {
	scopes, err := s.cfg.Store.Scopes(r.Context())
	if err != nil {
		s.pageError(w, err)
		return
	}
	data["NavScopes"] = scopes
	data["Active"] = active
	data["Version"] = version.Version
	s.logRender(s.pages.render(w, http.StatusOK, name, data))
}

// ScopeCard is one scope on the overview page.
type ScopeCard struct {
	Name                    string
	Latest                  *store.SnapshotCounts
	Spark                   template.HTML
	Added, Removed, Changed int
}

func (s *server) indexPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	names, err := s.cfg.Store.Scopes(ctx)
	if err != nil {
		s.pageError(w, err)
		return
	}
	var cards []ScopeCard
	totals := map[string]int{}
	for _, n := range names {
		trend, err := s.cfg.Store.Trend(ctx, n, 30)
		if err != nil {
			s.pageError(w, err)
			return
		}
		card := ScopeCard{Name: n, Spark: sparkline(series(trend, func(c store.SnapshotCounts) int { return c.InScope }), "s1")}
		if len(trend) > 0 {
			card.Latest = &trend[0]
			if d, err := diff.Load(ctx, s.cfg.Store, 0, trend[0].Snapshot.ID, diff.Options{}); err == nil {
				card.Added, card.Removed, card.Changed = changeCounts(d)
			}
			totals["InScope"] += trend[0].InScope
			totals["Web"] += trend[0].WebServices
			totals["Leaks"] += trend[0].IPBlocked
			totals["Changes"] += card.Added + card.Removed + card.Changed
		}
		cards = append(cards, card)
	}
	s.page(w, r, "index", "", map[string]any{"Title": "Overview", "Cards": cards, "Totals": totals, "ScopeCount": len(names)})
}

func (s *server) scopePage(w http.ResponseWriter, r *http.Request) {
	ctx, name := r.Context(), r.PathValue("name")
	snaps, err := s.cfg.Store.ListSnapshots(ctx, name, 50)
	if err != nil {
		s.pageError(w, err)
		return
	}
	if len(snaps) == 0 {
		s.pageError(w, store.ErrNotFound)
		return
	}
	data := map[string]any{"Title": name, "Scope": name, "Snapshots": snaps}

	latest, err := s.cfg.Store.LatestCompleted(ctx, name, 0)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Only running or failed snapshots so far: show the list alone.
	case err != nil:
		s.pageError(w, err)
		return
	default:
		doc, err := report.Build(ctx, s.cfg.Store, latest.ID, diff.Options{}, s.cfg.Now())
		if err != nil {
			s.pageError(w, err)
			return
		}
		trend, err := s.cfg.Store.Trend(ctx, name, 30)
		if err != nil {
			s.pageError(w, err)
			return
		}
		segs := donutSegments(doc.Summary)
		data["Doc"] = doc
		data["KPIs"] = kpis(doc, trend)
		data["Chart"] = trendChart(trend)
		data["Donut"] = donut(segs)
		data["Segments"] = segs
		data["Bars"] = bars(doc.Summary.TopTech, 8)
		data["Attention"] = attention(doc)
	}
	s.page(w, r, "scope", name, data)
}

func (s *server) snapshotPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, ok := pathID(r)
	base, okBase := queryID(r, "base")
	if !ok || !okBase {
		s.pages.renderError(w, http.StatusBadRequest, "Bad request", "Invalid snapshot ID.")
		return
	}
	doc, err := report.Build(ctx, s.cfg.Store, id, diff.Options{}, s.cfg.Now())
	if err != nil {
		s.pageError(w, err)
		return
	}
	if base > 0 { // compare with a baseline the user picked
		if doc.Diff, err = diff.Load(ctx, s.cfg.Store, base, id, diff.Options{}); err != nil {
			s.pageError(w, err)
			return
		}
	}
	snaps, err := s.cfg.Store.ListSnapshots(ctx, doc.Snapshot.ScopeName, 50)
	if err != nil {
		s.pageError(w, err)
		return
	}
	var older []model.Snapshot // possible baselines: completed and older than this one
	for _, sn := range snaps {
		if sn.ID < id && sn.Status == model.SnapshotCompleted {
			older = append(older, sn)
		}
	}
	s.page(w, r, "snapshot", doc.Snapshot.ScopeName, map[string]any{
		"Title": "Snapshot #" + r.PathValue("id"), "Doc": doc, "Older": older, "Attention": attention(doc),
	})
}

type assetRow struct {
	Snapshot model.Snapshot
	Seen     bool
	Obs      model.Observation
}

func (s *server) assetPage(w http.ResponseWriter, r *http.Request) {
	ctx, name, value := r.Context(), r.PathValue("name"), r.PathValue("value")
	hist, err := s.cfg.Store.AssetHistory(ctx, name, model.KindHost, value)
	if err != nil {
		s.pageError(w, err)
		return
	}
	if len(hist) == 0 {
		s.pageError(w, store.ErrNotFound)
		return
	}
	snaps, err := s.cfg.Store.ListSnapshots(ctx, name, 200)
	if err != nil {
		s.pageError(w, err)
		return
	}
	byID := map[int64]store.HistoryEntry{}
	for _, h := range hist {
		byID[h.Snapshot.ID] = h
	}
	// Every completed snapshot since the asset was first seen, newest
	// first, including the ones where it was absent.
	var rows []assetRow
	for _, sn := range snaps {
		if sn.Status != model.SnapshotCompleted || sn.ID < hist[0].Snapshot.ID {
			continue
		}
		h, seen := byID[sn.ID]
		rows = append(rows, assetRow{Snapshot: sn, Seen: seen, Obs: h.Observation})
	}
	s.page(w, r, "asset", name, map[string]any{
		"Title": value, "Scope": name, "Value": value, "Rows": rows,
		"FirstSeen": hist[0].Snapshot, "LastSeen": hist[len(hist)-1].Snapshot,
		"Current": hist[len(hist)-1].Observation,
	})
}

func (s *server) logRender(err error) {
	if err != nil {
		s.log.Error("rendering page failed", "err", err)
	}
}
