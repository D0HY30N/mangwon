package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/D0HY30N/mangwon/internal/burp"
	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/report"
	"github.com/D0HY30N/mangwon/internal/store"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// apiError maps store and diff errors to HTTP status codes without leaking
// internals; unexpected errors are logged and reported as 500.
func (s *server) apiError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "not found")
	case errors.Is(err, diff.ErrNotCompleted):
		writeJSONError(w, http.StatusConflict, err.Error())
	default:
		s.log.Error("api request failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
	}
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func queryID(r *http.Request, key string) (int64, bool) {
	v := r.URL.Query().Get(key)
	if v == "" {
		return 0, true
	}
	id, err := strconv.ParseInt(v, 10, 64)
	return id, err == nil && id > 0
}

// ScopeSummary is one entry of GET /api/v1/scopes.
type ScopeSummary struct {
	Name   string                `json:"name"`
	Latest *store.SnapshotCounts `json:"latest,omitempty"` // newest completed snapshot
}

func (s *server) scopeSummaries(r *http.Request) ([]ScopeSummary, error) {
	names, err := s.cfg.Store.Scopes(r.Context())
	if err != nil {
		return nil, err
	}
	out := make([]ScopeSummary, 0, len(names))
	for _, n := range names {
		sum := ScopeSummary{Name: n}
		trend, err := s.cfg.Store.Trend(r.Context(), n, 1)
		if err != nil {
			return nil, err
		}
		if len(trend) > 0 {
			sum.Latest = &trend[0]
		}
		out = append(out, sum)
	}
	return out, nil
}

func (s *server) apiScopes(w http.ResponseWriter, r *http.Request) {
	out, err := s.scopeSummaries(r)
	if err != nil {
		s.apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) apiSnapshots(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Store.ListSnapshots(r.Context(), r.PathValue("name"), 200)
	if err != nil {
		s.apiError(w, err)
		return
	}
	if len(list) == 0 {
		s.apiError(w, store.ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *server) apiSnapshot(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid snapshot id")
		return
	}
	doc, err := report.Build(r.Context(), s.cfg.Store, id, diff.Options{}, s.cfg.Now())
	if err != nil {
		s.apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *server) apiDiff(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	base, okBase := queryID(r, "base")
	if !ok || !okBase {
		writeJSONError(w, http.StatusBadRequest, "invalid snapshot id")
		return
	}
	d, err := diff.Load(r.Context(), s.cfg.Store, base, id, diff.Options{IgnoreIPChanges: r.URL.Query().Get("ignore_ip") == "1"})
	if err != nil {
		s.apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// apiBurp exports the newest completed snapshot of a scope for Burp.
func (s *server) apiBurp(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	snap, err := s.cfg.Store.LatestCompleted(ctx, r.PathValue("name"), 0)
	if err != nil {
		s.apiError(w, err)
		return
	}
	obs, err := s.cfg.Store.Observations(ctx, snap.ID)
	if err != nil {
		s.apiError(w, err)
		return
	}
	d, err := diff.Load(ctx, s.cfg.Store, 0, snap.ID, diff.Options{})
	if err != nil {
		s.apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, burp.Build(snap, obs, &d, s.cfg.Now()))
}
