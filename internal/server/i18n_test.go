package server

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every interface string must have a Korean translation, or a Korean page
// would show stray English. The strings are collected from the templates
// and from the Go code that builds labels, so a newly added label without
// a translation fails here.
func TestEveryInterfaceStringIsTranslated(t *testing.T) {
	var keys []string
	tmpl := regexp.MustCompile(`\{\{-?\s*tf?\s+"((?:[^"\\]|\\.)*)"`)
	err := fs.WalkDir(templateFS, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := templateFS.ReadFile(path)
		for _, m := range tmpl.FindAllStringSubmatch(string(b), -1) {
			keys = append(keys, m[1])
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	goPatterns := []*regexp.Regexp{
		regexp.MustCompile(`\bt\("((?:[^"\\]|\\.)*)"\)`),                    // t("…")
		regexp.MustCompile(`mk\("([^"]+)", "([^"]+)"`),                      // KPI label and hint
		regexp.MustCompile(`renderError\([^"]*"([^"]+)",\s*"([^"]+)"\)`),    // error title and message
		regexp.MustCompile(`renderError\([^"]*"([^"]+)",\s*\n\s*"([^"]+)"`), // same, wrapped
	}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "i18n.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range goPatterns {
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				keys = append(keys, m[1:]...)
			}
		}
	}
	// Values translated at runtime with t (print .State) and friends.
	keys = append(keys, "alive", "dead", "completed", "running", "failed", "high", "medium", "low", "info")

	if len(keys) < 100 {
		t.Fatalf("only %d strings found; the extraction patterns are probably broken", len(keys))
	}
	for _, k := range keys {
		if _, ok := messages["ko"][k]; !ok && k != "%s" {
			t.Errorf("no Korean translation for %q", k)
		}
	}
}

func TestKoreanFormatStringsKeepTheirVerbs(t *testing.T) {
	verbs := regexp.MustCompile(`%(\[\d+\])?[sdv]`)
	for en, ko := range messages["ko"] {
		if a, b := len(verbs.FindAllString(en, -1)), len(verbs.FindAllString(ko, -1)); a != b {
			t.Errorf("%q has %d format verbs but its translation %q has %d", en, a, ko, b)
		}
	}
}

func TestLanguageSelection(t *testing.T) {
	h, _ := newTestServer(t)
	get := func(r req, header string) (int, string, *http.Response) {
		t.Helper()
		hr := newRequest(r)
		if header != "" {
			hr.Header.Set("Accept-Language", header)
		}
		resp := serve(h, hr)
		return resp.StatusCode, body(t, resp), resp
	}

	_, en, _ := get(req{path: "/scopes/acme", cookie: token}, "")
	if !strings.Contains(en, `<html lang="en">`) || !strings.Contains(en, "Needs attention") {
		t.Error("English is the default")
	}
	_, ko, _ := get(req{path: "/scopes/acme", cookie: token}, "ko-KR,ko;q=0.9,en;q=0.8")
	for _, want := range []string{`<html lang="ko">`, "우선 확인", "웹 서비스", "추이", "상태별 자산", "스코프 내 호스트"} {
		if !strings.Contains(ko, want) {
			t.Errorf("Korean page lacks %q", want)
		}
	}
	for _, english := range []string{"Needs attention", "Web services", "Hosts in scope", "Assets by state"} {
		if strings.Contains(ko, english) {
			t.Errorf("Korean page still shows %q", english)
		}
	}

	// The switch stores the choice and drops the parameter.
	code, _, resp := get(req{path: "/scopes/acme?lang=ko&x=1", cookie: token}, "")
	if code != http.StatusSeeOther || resp.Header.Get("Location") != "/scopes/acme?x=1" {
		t.Fatalf("switch: %d → %q", code, resp.Header.Get("Location"))
	}
	var c *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == langCookie {
			c = ck
		}
	}
	if c == nil || c.Value != "ko" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("language cookie = %+v", c)
	}
	// The cookie wins over the browser's language.
	hr := newRequest(req{path: "/scopes/acme", cookie: token})
	hr.AddCookie(&http.Cookie{Name: langCookie, Value: "ko"})
	hr.Header.Set("Accept-Language", "en-US")
	if b := body(t, serve(h, hr)); !strings.Contains(b, "우선 확인") {
		t.Error("the language cookie should override Accept-Language")
	}

	// Unknown languages are ignored; the API is never redirected.
	if _, _, resp := get(req{path: "/?lang=xx", cookie: token}, ""); len(resp.Cookies()) != 0 {
		t.Error("an unknown language must not set a cookie")
	}
	if code, _, _ := get(req{path: "/api/v1/scopes?lang=ko", bearer: token}, ""); code != http.StatusOK {
		t.Errorf("API with ?lang: status %d", code)
	}
	// Error pages are translated too, even before sign-in.
	if code, b, _ := get(req{path: "/"}, "ko"); code != http.StatusUnauthorized || !strings.Contains(b, "로그인이 필요합니다") {
		t.Errorf("Korean 401 page: %d", code)
	}
}
