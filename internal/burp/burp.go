// Package burp turns a snapshot into something Burp Suite can use: the list
// of verified web targets, and a project-options document that puts exactly
// those targets in Burp's scope and pins each hostname to the IP mangwon
// connected to.
//
// Only in-scope endpoints that actually answered are exported. Burp's scope
// is therefore never wider than what mangwon's gates approved, and with the
// hostname pinning Burp connects to the same addresses mangwon checked
// instead of resolving the names again.
package burp

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
)

// Target is one verified web endpoint.
type Target struct {
	URL    string   `json:"url"`
	Host   string   `json:"host"`
	Scheme string   `json:"scheme"`
	Port   int      `json:"port"`
	IP     string   `json:"ip"` // address mangwon connected to
	Status int      `json:"status"`
	Title  string   `json:"title,omitempty"`
	Server string   `json:"server,omitempty"`
	Tech   []string `json:"tech,omitempty"`
	// Change is "added" or "changed" relative to the snapshot's baseline,
	// so testers can start with what is new.
	Change string `json:"change,omitempty"`
}

// Export is what GET /api/v1/scopes/{name}/burp returns.
type Export struct {
	Scope       string    `json:"scope"`
	SnapshotID  int64     `json:"snapshot_id"`
	GeneratedAt time.Time `json:"generated_at"`
	Targets     []Target  `json:"targets"`
	// ProjectOptions can be loaded in Burp (Settings > Project > Load) or
	// imported by the extension via importProjectOptionsFromJson.
	ProjectOptions ProjectOptions `json:"project_options"`
}

// ProjectOptions mirrors the parts of Burp's project-options JSON we set.
// PortSwigger publishes no schema; the field names follow configurations
// saved from Burp itself, and the extension verifies after importing.
type ProjectOptions struct {
	Target  targetOptions  `json:"target"`
	Project projectSection `json:"project_options"`
}

type targetOptions struct {
	Scope scopeOptions `json:"scope"`
}

type scopeOptions struct {
	AdvancedMode bool        `json:"advanced_mode"`
	Include      []ScopeRule `json:"include"`
	Exclude      []ScopeRule `json:"exclude"`
}

// ScopeRule is one advanced-mode Burp scope rule. Host, Port and File are
// regular expressions.
type ScopeRule struct {
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     string `json:"port"`
	File     string `json:"file"`
}

type projectSection struct {
	Connections connections `json:"connections"`
}

type connections struct {
	HostnameResolution []HostnameOverride `json:"hostname_resolution"`
}

// HostnameOverride maps a hostname to a fixed IP in Burp.
type HostnameOverride struct {
	Enabled   bool   `json:"enabled"`
	Hostname  string `json:"hostname"`
	IPAddress string `json:"ip_address"`
}

// Build creates the export for one snapshot. d may be nil (no baseline).
func Build(snap model.Snapshot, obs []model.Observation, d *diff.Report, now time.Time) Export {
	change := map[string]string{}
	if d != nil && !d.FirstScan {
		for _, c := range d.Added {
			change[c.Value] = "added"
		}
		for _, c := range d.Changed {
			change[c.Value] = "changed"
		}
	}

	e := Export{Scope: snap.ScopeName, SnapshotID: snap.ID, GeneratedAt: now.UTC(), Targets: []Target{}}
	e.ProjectOptions.Target.Scope = scopeOptions{AdvancedMode: true, Include: []ScopeRule{}, Exclude: []ScopeRule{}}
	e.ProjectOptions.Project.Connections.HostnameResolution = []HostnameOverride{}

	pinned := map[string]bool{}
	for _, o := range obs {
		if !o.InScope || o.ProbeState != model.ProbeAlive || o.Asset.Kind != model.KindHost {
			continue
		}
		for _, h := range o.HTTP {
			scheme, port, ok := schemePort(h.URL)
			if !ok {
				continue
			}
			e.Targets = append(e.Targets, Target{
				URL: h.URL, Host: o.Asset.Value, Scheme: scheme, Port: port, IP: h.IP,
				Status: h.StatusCode, Title: h.Title, Server: h.WebServer, Tech: h.Tech,
				Change: change[o.Asset.Value],
			})
			e.ProjectOptions.Target.Scope.Include = append(e.ProjectOptions.Target.Scope.Include, ScopeRule{
				Enabled:  true,
				Protocol: scheme,
				// Anchored and escaped: "www.example.com" must not also
				// match "wwwXexample.com" or "www.example.com.evil.net".
				Host: "^" + regexp.QuoteMeta(o.Asset.Value) + "$",
				Port: "^" + strconv.Itoa(port) + "$",
				File: "^/.*",
			})
			// Pin each hostname once, to the address actually connected to.
			// IP-literal hosts need no pinning.
			if _, err := netip.ParseAddr(o.Asset.Value); err != nil && h.IP != "" && !pinned[o.Asset.Value] {
				pinned[o.Asset.Value] = true
				e.ProjectOptions.Project.Connections.HostnameResolution = append(e.ProjectOptions.Project.Connections.HostnameResolution,
					HostnameOverride{Enabled: true, Hostname: o.Asset.Value, IPAddress: h.IP})
			}
		}
	}
	slices.SortFunc(e.Targets, func(a, b Target) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Scheme, b.Scheme), cmp.Compare(a.Port, b.Port))
	})
	return e
}

// schemePort extracts scheme and effective port from the URLs the web
// prober produces ("https://host", "http://host:8080", "https://[::1]:8443").
var urlRE = regexp.MustCompile(`^(https?)://(?:\[[^\]]+\]|[^/:]+)(?::(\d+))?(?:/.*)?$`)

func schemePort(u string) (string, int, bool) {
	m := urlRE.FindStringSubmatch(u)
	if m == nil {
		return "", 0, false
	}
	if m[2] == "" {
		if m[1] == "https" {
			return m[1], 443, true
		}
		return m[1], 80, true
	}
	port, err := strconv.Atoi(m[2])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return m[1], port, true
}
