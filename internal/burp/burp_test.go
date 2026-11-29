package burp

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
)

func host(value string, state model.ProbeState, inScope bool, http ...model.HTTPResult) model.Observation {
	return model.Observation{Asset: model.Asset{Kind: model.KindHost, Value: value}, InScope: inScope, ProbeState: state, HTTP: http}
}

func fixture() ([]model.Observation, *diff.Report) {
	obs := []model.Observation{
		host("www.example.com", model.ProbeAlive, true,
			model.HTTPResult{URL: "https://www.example.com", IP: "192.0.2.10", StatusCode: 200, Title: "Home", Tech: []string{"Nginx"}},
			model.HTTPResult{URL: "http://www.example.com", IP: "192.0.2.10", StatusCode: 301}),
		host("admin.example.com", model.ProbeAlive, true,
			model.HTTPResult{URL: "https://admin.example.com:8443", IP: "192.0.2.20", StatusCode: 401, Title: "Admin"}),
		host("192.0.2.30", model.ProbeAlive, true, model.HTTPResult{URL: "http://192.0.2.30", IP: "192.0.2.30", StatusCode: 200}),
		host("dns-only.example.com", model.ProbeAlive, true), // resolves, no web service
		host("internal.example.com", model.ProbeIPBlocked, true),
		host("vpn.corp.example.com", model.ProbeSkipped, false),
		host("old.example.com", model.ProbeDead, true),
	}
	d := &diff.Report{
		Added:   []diff.Change{{Value: "admin.example.com"}},
		Changed: []diff.Change{{Value: "www.example.com"}},
	}
	return obs, d
}

func TestBuildExportsOnlyVerifiedTargets(t *testing.T) {
	obs, d := fixture()
	e := Build(model.Snapshot{ID: 7, ScopeName: "acme"}, obs, d, time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC))

	var got []string
	for _, tg := range e.Targets {
		got = append(got, tg.URL+" "+tg.Change)
	}
	want := []string{"http://192.0.2.30 ", "https://admin.example.com:8443 added", "http://www.example.com changed", "https://www.example.com changed"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("targets = %q\nwant      %q", got, want)
	}
	if e.Targets[1].Port != 8443 || e.Targets[1].Scheme != "https" || e.Targets[3].Port != 443 {
		t.Errorf("ports/schemes wrong: %+v", e.Targets)
	}

	inc := e.ProjectOptions.Target.Scope.Include
	if len(inc) != 4 || !e.ProjectOptions.Target.Scope.AdvancedMode {
		t.Fatalf("include rules = %+v", inc)
	}
	pins := e.ProjectOptions.Project.Connections.HostnameResolution
	if len(pins) != 2 || pins[0].Hostname != "www.example.com" || pins[0].IPAddress != "192.0.2.10" || pins[1].Hostname != "admin.example.com" {
		t.Fatalf("pins = %+v: one per hostname, none for IP literals", pins)
	}
}

func TestScopeRulesMatchExactlyTheHost(t *testing.T) {
	obs, _ := fixture()
	e := Build(model.Snapshot{}, obs, nil, time.Now())
	var rule ScopeRule
	for _, r := range e.ProjectOptions.Target.Scope.Include {
		if strings.Contains(r.Host, "www") {
			rule = r
		}
	}
	re := regexp.MustCompile(rule.Host)
	for h, want := range map[string]bool{
		"www.example.com":          true,
		"wwwXexample.com":          false, // the dot must be escaped
		"www.example.com.evil.net": false, // anchored at the end
		"evil.www.example.com":     false, // anchored at the start
	} {
		if re.MatchString(h) != want {
			t.Errorf("rule %q on %q = %v, want %v", rule.Host, h, !want, want)
		}
	}
}

func TestEmptyExportIsValidJSONWithArrays(t *testing.T) {
	e := Build(model.Snapshot{ID: 1, ScopeName: "acme"}, nil, nil, time.Now())
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	// Burp and the extension should see [] rather than null.
	for _, want := range []string{`"targets":[]`, `"include":[]`, `"exclude":[]`, `"hostname_resolution":[]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON lacks %s: %s", want, b)
		}
	}
}

func TestSchemePort(t *testing.T) {
	for u, want := range map[string]struct {
		scheme string
		port   int
		ok     bool
	}{
		"https://example.com":        {"https", 443, true},
		"http://example.com":         {"http", 80, true},
		"http://example.com:8080":    {"http", 8080, true},
		"https://[2001:db8::1]:8443": {"https", 8443, true},
		"https://[2001:db8::1]":      {"https", 443, true},
		"ftp://example.com":          {"", 0, false},
		"http://example.com:99999":   {"", 0, false},
	} {
		s, p, ok := schemePort(u)
		if s != want.scheme || p != want.port || ok != want.ok {
			t.Errorf("schemePort(%q) = %q, %d, %v", u, s, p, ok)
		}
	}
}
