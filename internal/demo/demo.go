// Package demo generates a sample database so anyone can explore the
// dashboard and the Burp extension without scanning anything.
//
// Everything in it is fictional: names are under example.com (reserved for
// documentation by RFC 2606), public addresses come from the documentation
// ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32
// (RFC 5737, RFC 3849), and private ones from RFC 1918. None of it is real.
//
// The data covers two weeks of drift so every view has something to show:
// hosts appearing (staging, an exposed Jenkins, a beta site), one
// disappearing, a version upgrade, a 403 turning into 200 on an admin
// console, internal names leaking into public DNS, and one scan where
// crt.sh failed (a degraded snapshot that diffs skip as a baseline).
package demo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/store"
)

// ScopeName is the scope the demo data is stored under.
const ScopeName = "demo"

// Snapshots is how many scans the demo contains, two days apart.
const Snapshots = 8

// degraded is the scan in which crt.sh "fails".
const degraded = 3

type web struct {
	scheme   string
	port     int
	status   int
	title    string
	server   string
	tech     []string
	location string
}

type host struct {
	name    string
	ip      string // public or private IPv4
	ip6     string
	cname   string
	state   model.ProbeState
	sources []string
	web     []web
}

func https(status int, title, server string, tech ...string) web {
	return web{scheme: "https", port: 443, status: status, title: title, server: server, tech: tech}
}

func redirect(to string) web {
	return web{scheme: "http", port: 80, status: 301, server: "nginx", location: to}
}

var (
	both       = []string{"crtsh", "subfinder:anubis"}
	crtshOnly  = []string{"crtsh"}
	passiveDNS = []string{"subfinder:hackertarget", "subfinder:anubis"}
)

// world returns what scan i (0-based) observes.
func world(i int) []host {
	h := []host{
		{name: "example.com", ip: "192.0.2.10", ip6: "2001:db8:10::10", state: model.ProbeAlive, sources: []string{"crtsh", "scope"},
			web: []web{https(200, "Example Corp — Cloud security for everyone", "nginx", "Nginx:1.25.3", "Next.js:14.1.0", "React"), redirect("https://example.com/")}},
		{name: "www.example.com", ip: "192.0.2.10", cname: "example.com", state: model.ProbeAlive, sources: both,
			web: []web{https(200, "Example Corp — Cloud security for everyone", "nginx", "Nginx:1.25.3", "Next.js:14.1.0", "React"), redirect("https://www.example.com/")}},
		{name: "app.example.com", ip: "192.0.2.20", state: model.ProbeAlive, sources: both,
			web: []web{https(200, "Example Console · Sign in", "nginx", "Nginx:1.25.3", "React", "Webpack")}},
		{name: "api.example.com", ip: "192.0.2.21", ip6: "2001:db8:10::21", state: model.ProbeAlive, sources: both,
			web: []web{https(401, "", "kong/3.5.0", "Kong:3.5.0")}},
		{name: "auth.example.com", ip: "192.0.2.22", state: model.ProbeAlive, sources: both,
			web: []web{https(200, "Sign in to Example Corp", "", "Keycloak:23.0.4", "Java")}},
		{name: "docs.example.com", ip: "198.51.100.40", cname: "example-docs.hosting.example.net", state: model.ProbeAlive, sources: both,
			web: []web{https(200, "Example Docs", "", "Docusaurus:3.1.0", "React")}},
		{name: "status.example.com", ip: "198.51.100.41", cname: "status.statuspage.example.net", state: model.ProbeAlive, sources: crtshOnly,
			web: []web{https(200, "Example Corp Status", "", "Atlassian Statuspage")}},
		{name: "shop.example.com", ip: "192.0.2.30", state: model.ProbeAlive, sources: both,
			web: []web{https(200, "Example Store", "Apache/2.4.58 (Ubuntu)", "WordPress:6.4.2", "WooCommerce:8.4.0", "PHP:8.2.13", "Apache HTTP Server:2.4.58")}},
		{name: "cdn.example.com", ip: "203.0.113.50", cname: "d111111abcdef8.cdn.example.net", state: model.ProbeAlive, sources: crtshOnly,
			web: []web{https(403, "ERROR: The request could not be satisfied", "CloudFront", "Amazon CloudFront")}},
		{name: "vpn.example.com", ip: "192.0.2.60", state: model.ProbeAlive, sources: both,
			web: []web{https(200, "GlobalProtect Portal", "", "Palo Alto GlobalProtect")}},
		{name: "mail.example.com", ip: "192.0.2.40", state: model.ProbeAlive, sources: both}, // DNS only
		{name: "m.example.com", ip: "192.0.2.10", cname: "www.example.com", state: model.ProbeAlive, sources: passiveDNS,
			web: []web{redirect("https://www.example.com/")}},
		{name: "old-api.example.com", state: model.ProbeDead, sources: crtshOnly},
		{name: "internal.example.com", ip: "10.20.0.15", state: model.ProbeIPBlocked, sources: passiveDNS},
		{name: "db-replica.example.com", ip: "172.16.4.20", state: model.ProbeIPBlocked, sources: crtshOnly},
	}

	grafana := host{name: "grafana.example.com", ip: "192.0.2.70", state: model.ProbeAlive, sources: both,
		web: []web{https(200, "Grafana", "", "Grafana:10.2.2", "Go")}}
	if i >= 5 {
		grafana.web = []web{https(200, "Grafana", "", "Grafana:10.4.1", "Go")} // upgraded
	}
	h = append(h, grafana)

	admin := host{name: "admin.example.com", ip: "192.0.2.25", state: model.ProbeAlive, sources: crtshOnly,
		web: []web{https(403, "403 Forbidden", "nginx", "Nginx:1.25.3")}}
	if i >= 7 {
		admin.web = []web{https(200, "Admin Console", "nginx", "Nginx:1.25.3", "React")} // newly reachable
	}
	h = append(h, admin)

	if i < 6 {
		h = append(h, host{name: "legacy.example.com", ip: "198.51.100.90", state: model.ProbeAlive, sources: crtshOnly,
			web: []web{{scheme: "http", port: 80, status: 200, title: "Index of /", server: "Apache/2.2.34", tech: []string{"Apache HTTP Server:2.2.34"}}}})
	}
	if i >= 2 {
		h = append(h, host{name: "staging.example.com", ip: "203.0.113.80", state: model.ProbeAlive, sources: crtshOnly,
			web: []web{https(200, "Example Corp (staging)", "nginx", "Nginx:1.25.3", "Next.js:14.1.0", "React")}})
	}
	if i >= 4 {
		h = append(h, host{name: "jenkins.example.com", ip: "203.0.113.81", state: model.ProbeAlive, sources: passiveDNS,
			web: []web{https(200, "Dashboard [Jenkins]", "Jetty(10.0.18)", "Jenkins:2.426.1", "Java")}})
	}
	if i >= 7 {
		h = append(h, host{name: "beta.example.com", ip: "203.0.113.82", state: model.ProbeAlive, sources: crtshOnly,
			web: []web{https(200, "Example Beta", "", "Vue.js:3.4.15", "Vite")}})
	}

	// Out of scope: names under the excluded corp.example.com.
	for n, w := range []string{"vpn", "sso", "git", "wiki", "jira", "hr", "payroll", "ldap", "fileshare", "print",
		"backup", "monitoring", "sentry", "vault", "k8s", "registry", "ci", "artifacts", "crm", "erp"} {
		src := both
		if n%2 == 0 {
			src = crtshOnly
		}
		h = append(h, host{name: w + ".corp.example.com", state: model.ProbeSkipped, sources: src})
	}

	// While crt.sh is down, only names another source also reports are seen.
	if i == degraded {
		kept := h[:0]
		for _, x := range h {
			for _, s := range x.sources {
				if s != "crtsh" {
					kept = append(kept, x)
					break
				}
			}
		}
		h = kept
	}
	return h
}

func observation(x host) model.Observation {
	o := model.Observation{
		Asset:      model.Asset{Kind: model.KindHost, Value: x.name},
		InScope:    x.state != model.ProbeSkipped,
		ProbeState: x.state,
		Sources:    x.sources,
	}
	if !o.InScope {
		return o // never resolved or probed
	}
	o.DNS = &model.DNSResult{Status: "NOERROR"}
	if x.state == model.ProbeDead {
		o.DNS.Status = "NXDOMAIN"
		return o
	}
	if x.ip != "" {
		o.DNS.A = []string{x.ip}
	}
	if x.ip6 != "" {
		o.DNS.AAAA = []string{x.ip6}
	}
	if x.cname != "" {
		o.DNS.CNAME = []string{x.cname}
	}
	for _, w := range x.web {
		u := w.scheme + "://" + x.name
		if (w.scheme == "https" && w.port != 443) || (w.scheme == "http" && w.port != 80) {
			u = fmt.Sprintf("%s:%d", u, w.port)
		}
		o.HTTP = append(o.HTTP, model.HTTPResult{
			URL: u, IP: x.ip, StatusCode: w.status, Location: w.location, Title: w.title,
			WebServer: w.server, Tech: w.tech, ContentLength: 2048 + len(w.title)*37,
		})
	}
	return o
}

// Seed writes the demo scans into st. now is the time of the last scan.
func Seed(ctx context.Context, st store.Store, now time.Time) error {
	sum := sha256.Sum256([]byte("demo scope: example.com, exclude *.corp.example.com"))
	hash := hex.EncodeToString(sum[:])
	start := now.UTC().Truncate(time.Hour).Add(-time.Duration(Snapshots-1) * 48 * time.Hour)

	for i := range Snapshots {
		started := start.Add(time.Duration(i) * 48 * time.Hour)
		snap, err := st.CreateSnapshot(ctx, ScopeName, hash, started)
		if err != nil {
			return err
		}
		hosts := world(i)
		obs := make([]model.Observation, 0, len(hosts))
		crtsh, subfinder := 0, 0
		for _, x := range hosts {
			obs = append(obs, observation(x))
			for _, s := range x.sources {
				switch {
				case s == "crtsh":
					crtsh++
				case len(s) > 10 && s[:10] == "subfinder:":
					subfinder++
				}
			}
		}
		if err := st.SaveObservations(ctx, snap, obs); err != nil {
			return err
		}
		runs := []model.CollectorRun{
			{Collector: "crtsh", Domain: "example.com", Found: crtsh, Elapsed: 2100 * time.Millisecond},
			{Collector: "subfinder", Domain: "example.com", Found: subfinder, Elapsed: 48 * time.Second},
		}
		if i == degraded {
			runs[0] = model.CollectorRun{Collector: "crtsh", Domain: "example.com",
				Error: "crtsh: giving up after 3 attempts: crtsh: unexpected HTTP status 502", Elapsed: 21 * time.Second}
		}
		if err := st.SaveCollectorRuns(ctx, snap.ID, runs); err != nil {
			return err
		}
		took := time.Duration(150+i*7) * time.Second
		if err := st.FinishSnapshot(ctx, snap.ID, model.SnapshotCompleted, started.Add(took)); err != nil {
			return err
		}
	}
	return nil
}
