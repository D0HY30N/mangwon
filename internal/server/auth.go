package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
)

const cookieName = "mangwon_session"

// NewToken returns 256 random bits, URL-safe encoded (43 characters).
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// tokenOK compares in constant time. Hashing first makes both sides the
// same length, so not even the token's length leaks through timing.
func (s *server) tokenOK(candidate string) bool {
	a := sha256.Sum256([]byte(candidate))
	b := sha256.Sum256([]byte(s.cfg.Token))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func (s *server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Browser login: the URL printed by `mangwon serve` carries ?token=.
		// Exchange it for a cookie and redirect to the same page without it,
		// so the token does not linger in the address bar or history.
		if t := r.URL.Query().Get("token"); t != "" && !isAPI(r) {
			if !s.tokenOK(t) {
				s.unauthorized(w, r)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     cookieName,
				Value:    s.cfg.Token,
				Path:     "/",
				HttpOnly: true,                    // invisible to JavaScript
				SameSite: http.SameSiteStrictMode, // never sent on cross-site requests
			})
			q := r.URL.Query()
			q.Del("token")
			dest := url.URL{Path: r.URL.Path, RawQuery: q.Encode()}
			http.Redirect(w, r, dest.String(), http.StatusSeeOther)
			return
		}
		if s.authenticated(r) {
			next.ServeHTTP(w, r)
			return
		}
		s.unauthorized(w, r)
	})
}

func (s *server) authenticated(r *http.Request) bool {
	if h := r.Header.Get("Authorization"); h != "" {
		t, ok := strings.CutPrefix(h, "Bearer ")
		return ok && s.tokenOK(t)
	}
	if c, err := r.Cookie(cookieName); err == nil {
		return s.tokenOK(c.Value)
	}
	return false
}

func (s *server) unauthorized(w http.ResponseWriter, r *http.Request) {
	if isAPI(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mangwon"`)
		writeJSONError(w, http.StatusUnauthorized, "missing or invalid token")
		return
	}
	s.pages.renderError(w, langOf(r), http.StatusUnauthorized, "Not signed in",
		"Open the URL that `mangwon serve` printed when it started (it contains the access token).")
}
