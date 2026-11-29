// Package server is mangwon's read-only local dashboard and JSON API
// (`mangwon serve`), used by people in a browser and by the Burp extension.
//
// What it serves is a map of someone's attack surface, so every request
// passes, in order:
//
//  1. hostCheck: the Host header must name the loopback listener. A web
//     page on evil.example can point its own DNS name at 127.0.0.1 (DNS
//     rebinding) and make the browser talk to us as "evil.example"; such
//     requests are refused before anything else runs.
//  2. securityHeaders: a strict CSP (no inline script, nothing third-party),
//     no framing, no referrer, no caching.
//  3. auth: a random token, sent as `Authorization: Bearer` (API clients)
//     or an HttpOnly, SameSite=Strict cookie set by opening the URL that
//     `mangwon serve` prints (browsers).
//
// There are no state-changing endpoints, so there is nothing to forge.
package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/D0HY30N/mangwon/internal/store"
)

// MinTokenLength guards against guessable tokens.
const MinTokenLength = 32

// Config holds the server's dependencies.
type Config struct {
	Store store.Store
	Token string
	// AllowedHosts are the accepted Host header values, e.g.
	// "127.0.0.1:7878" and "localhost:7878".
	AllowedHosts []string
	Logger       *slog.Logger
	Now          func() time.Time
}

type server struct {
	cfg     Config
	log     *slog.Logger
	allowed map[string]bool
	pages   *pages
}

// New returns the complete handler, middleware included.
func New(cfg Config) (http.Handler, error) {
	if cfg.Store == nil {
		return nil, errors.New("server: Store is required")
	}
	if len(cfg.Token) < MinTokenLength {
		return nil, fmt.Errorf("server: token must be at least %d characters", MinTokenLength)
	}
	if len(cfg.AllowedHosts) == 0 {
		return nil, errors.New("server: AllowedHosts is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &server{cfg: cfg, log: cfg.Logger, allowed: map[string]bool{}}
	for _, h := range cfg.AllowedHosts {
		s.allowed[strings.ToLower(h)] = true
	}
	var err error
	if s.pages, err = loadPages(); err != nil {
		return nil, err
	}

	// Go 1.22 patterns: method and path wildcards, no router library.
	// Requests with other methods get 405 automatically.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.indexPage)
	mux.HandleFunc("GET /scopes/{name}", s.scopePage)
	mux.HandleFunc("GET /scopes/{name}/assets/{value}", s.assetPage)
	mux.HandleFunc("GET /snapshots/{id}", s.snapshotPage)
	mux.Handle("GET /static/", staticHandler())

	mux.HandleFunc("GET /api/v1/scopes", s.apiScopes)
	mux.HandleFunc("GET /api/v1/scopes/{name}/snapshots", s.apiSnapshots)
	mux.HandleFunc("GET /api/v1/scopes/{name}/burp", s.apiBurp)
	mux.HandleFunc("GET /api/v1/snapshots/{id}", s.apiSnapshot)
	mux.HandleFunc("GET /api/v1/snapshots/{id}/diff", s.apiDiff)

	return s.hostCheck(securityHeaders(s.auth(langSwitch(mux)))), nil
}

// hostCheck defeats DNS rebinding: only requests addressed to our own
// loopback name and port are served.
func (s *server) hostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.allowed[strings.ToLower(r.Host)] {
			s.log.Warn("refused request with unexpected Host header", "host", r.Host, "remote", r.RemoteAddr)
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func isAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }
