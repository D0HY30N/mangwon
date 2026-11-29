package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/D0HY30N/mangwon/internal/collector"
	"github.com/D0HY30N/mangwon/internal/collector/crtsh"
	"github.com/D0HY30N/mangwon/internal/collector/subfinder"
	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/pipeline"
	"github.com/D0HY30N/mangwon/internal/probe"
	"github.com/D0HY30N/mangwon/internal/probe/resolver"
	"github.com/D0HY30N/mangwon/internal/probe/web"
	"github.com/D0HY30N/mangwon/internal/report"
	"github.com/D0HY30N/mangwon/internal/scope"
)

type scanFlags struct {
	scopePath      string
	noCrtsh        bool
	noSubfinder    bool
	providerConfig string
	subfinderTime  time.Duration
	resolvers      []string
	dnsWorkers     int
	dnsRate        float64
	httpWorkers    int
	httpRate       float64
	httpPorts      string
	httpTimeout    time.Duration
	outDir         string
	failOnChange   bool
	ignoreIP       bool
}

func (a *app) scanCmd() *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Discover and probe assets in scope, store a snapshot, report changes",
		Example: `  mangwon scan -s scope.yaml
  mangwon scan -s scope.yaml --out reports/ --fail-on-change
  mangwon scan -s scope.yaml --no-subfinder --http-ports https:443,http:80,https:8443`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.runScan(cmd, f) },
	}
	fl := cmd.Flags()
	fl.StringVarP(&f.scopePath, "scope", "s", "", "scope file (required)")
	fl.BoolVar(&f.noCrtsh, "no-crtsh", false, "skip the crt.sh collector")
	fl.BoolVar(&f.noSubfinder, "no-subfinder", false, "skip the subfinder collector")
	fl.StringVar(&f.providerConfig, "provider-config", "", "subfinder API keys file (default: subfinder's own location)")
	fl.DurationVar(&f.subfinderTime, "subfinder-time", 10*time.Minute, "hard time limit per domain for subfinder")
	fl.StringSliceVar(&f.resolvers, "resolvers", nil, "DNS resolvers as IP or IP:port, e.g. 1.1.1.1,8.8.8.8:53 (default: Cloudflare, Google, Quad9)")
	fl.IntVar(&f.dnsWorkers, "dns-workers", 50, "concurrent DNS lookups")
	fl.Float64Var(&f.dnsRate, "dns-rate", 100, "DNS lookups per second (0 = unlimited)")
	fl.IntVar(&f.httpWorkers, "http-workers", 20, "concurrent HTTP probes")
	fl.Float64Var(&f.httpRate, "http-rate", 20, "hosts probed per second (0 = unlimited)")
	fl.StringVar(&f.httpPorts, "http-ports", "https:443,http:80", "scheme:port pairs to probe on every host")
	fl.DurationVar(&f.httpTimeout, "http-timeout", 10*time.Second, "per-request HTTP timeout")
	fl.StringVar(&f.outDir, "out", "", "also write <scope>-<snapshot>.md and .json reports to this directory")
	fl.BoolVar(&f.failOnChange, "fail-on-change", false, "exit with status 3 on changes since the previous snapshot (possibly false removals excluded)")
	fl.BoolVar(&f.ignoreIP, "ignore-ip-changes", false, "don't report A/AAAA changes (rotating CDN addresses)")
	cmd.MarkFlagRequired("scope")
	return cmd
}

func (a *app) runScan(cmd *cobra.Command, f scanFlags) error {
	ctx := cmd.Context()
	sc, err := scope.Load(f.scopePath)
	if err != nil {
		return err
	}
	st, err := a.openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()

	collectors, err := a.deps.collectors(f)
	if err != nil {
		return err
	}
	resolver, err := a.deps.resolver(f)
	if err != nil {
		return err
	}
	prober, err := a.deps.prober(sc, f)
	if err != nil {
		return err
	}

	res, err := pipeline.Run(ctx, pipeline.Config{
		Scope:      sc,
		Collectors: collectors,
		Resolver:   resolver,
		HTTP:       prober,
		Store:      st,
		Logger:     a.log,
		DNS:        pipeline.Limits{Workers: f.dnsWorkers, PerSecond: f.dnsRate},
		Web:        pipeline.Limits{Workers: f.httpWorkers, PerSecond: f.httpRate},
		Now:        a.deps.now,
	})
	if err != nil {
		return err
	}

	doc, err := report.Build(ctx, st, res.Snapshot.ID, diff.Options{IgnoreIPChanges: f.ignoreIP}, a.deps.now())
	if err != nil {
		return err
	}
	printScanSummary(a.stdout, res, doc.Diff)

	if f.outDir != "" {
		paths, err := writeReports(f.outDir, doc)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "Reports: %s\n", strings.Join(paths, ", "))
	}
	// Suspect removals (their sources failed this run) don't count: a crt.sh
	// outage must not page anyone.
	if f.failOnChange && !doc.Diff.FirstScan && doc.Diff.HasConfirmedChanges() {
		return &codeError{code: exitChanged}
	}
	return nil
}

func printScanSummary(w io.Writer, res pipeline.Result, d diff.Report) {
	s := res.Stats
	took := ""
	if res.Snapshot.FinishedAt != nil {
		took = " in " + res.Snapshot.FinishedAt.Sub(res.Snapshot.StartedAt).Round(time.Second).String()
	}
	fmt.Fprintf(w, "Snapshot #%d (%s) %s%s\n", res.Snapshot.ID, res.Snapshot.ScopeName, res.Snapshot.Status, took)
	fmt.Fprintf(w, "  discovered %d: %d in scope, %d out of scope (recorded only)\n", s.Discovered, s.InScope, s.OutOfScope)
	fmt.Fprintf(w, "  resolved %d, web %d, dead %d, refused by IP policy %d\n", s.Resolved, s.WebAlive, s.Dead, s.IPBlocked)
	for _, run := range res.Collectors {
		if run.Error != "" {
			fmt.Fprintf(w, "  ! source %s failed for %s: %s\n", run.Collector, run.Domain, strconv.Quote(run.Error))
		}
	}
	switch {
	case d.FirstScan:
		fmt.Fprintln(w, "First scan of this scope: no baseline to compare with yet.")
	case d.Empty():
		fmt.Fprintf(w, "No changes since snapshot #%d%s.\n", d.Base.ID, baselineNote(d))
	default:
		suspect := 0
		for _, c := range d.Removed {
			if c.Suspect != "" {
				suspect++
			}
		}
		fmt.Fprintf(w, "Changes since #%d%s: %d added, %d removed (%d possibly false), %d changed. Run `mangwon diff --scope %s` for details.\n",
			d.Base.ID, baselineNote(d), len(d.Added), len(d.Removed), suspect, len(d.Changed), res.Snapshot.ScopeName)
	}
	if res.Snapshot.Degraded {
		fmt.Fprintln(w, "This snapshot is degraded (a source failed) and will not be used as a baseline while a healthy one exists.")
	}
}

// baselineNote explains a non-obvious baseline choice in one parenthesis.
func baselineNote(d diff.Report) string {
	switch {
	case d.Base != nil && d.Base.Degraded:
		return " (degraded: no snapshot with all sources healthy yet)"
	case len(d.SkippedBaselines) > 0:
		return " (skipped degraded " + snapshotIDs(d.SkippedBaselines) + ")"
	}
	return ""
}

// snapshotIDs renders [2 3] as "#2, #3".
func snapshotIDs(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = "#" + strconv.FormatInt(id, 10)
	}
	return strings.Join(parts, ", ")
}

func writeReports(dir string, doc report.Document) ([]string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	base := filepath.Join(dir, fmt.Sprintf("%s-%d", doc.Snapshot.ScopeName, doc.Snapshot.ID))
	md, js := base+".md", base+".json"
	for _, out := range []struct {
		path  string
		write func(f *os.File) error
	}{
		{md, func(f *os.File) error { return report.WriteMarkdown(f, doc) }},
		{js, func(f *os.File) error { return report.WriteJSON(f, doc) }},
	} {
		// 0600: reports describe someone's attack surface.
		file, err := os.OpenFile(out.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		werr := out.write(file)
		if cerr := file.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return nil, werr
		}
	}
	return []string{md, js}, nil
}

// parseEndpoints reads "https:443,http:80" into web endpoints.
func parseEndpoints(spec string) ([]web.Endpoint, error) {
	var out []web.Endpoint
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		scheme, portStr, ok := strings.Cut(part, ":")
		port, err := strconv.Atoi(portStr)
		if !ok || err != nil || (scheme != "http" && scheme != "https") || port < 1 || port > 65535 {
			return nil, fmt.Errorf("--http-ports: %q is not scheme:port (http or https, 1-65535)", part)
		}
		out = append(out, web.Endpoint{Scheme: scheme, Port: port})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--http-ports: at least one scheme:port is required")
	}
	return out, nil
}

// defaultDeps wires the real network components.
func defaultDeps() deps {
	return deps{
		collectors: func(f scanFlags) ([]collector.Collector, error) {
			var cs []collector.Collector
			if !f.noCrtsh {
				cs = append(cs, crtsh.New())
			}
			if !f.noSubfinder {
				o := subfinder.DefaultOptions()
				o.ProviderConfig = f.providerConfig
				o.MaxEnumerationTime = f.subfinderTime
				sf, err := subfinder.New(o)
				if err != nil {
					return nil, err
				}
				cs = append(cs, sf)
			}
			return cs, nil
		},
		resolver: func(f scanFlags) (probe.Resolver, error) {
			o := resolver.DefaultOptions()
			o.Resolvers = f.resolvers
			return resolver.New(o)
		},
		prober: func(sc *scope.Scope, f scanFlags) (probe.HTTPProber, error) {
			eps, err := parseEndpoints(f.httpPorts)
			if err != nil {
				return nil, err
			}
			o := web.DefaultOptions()
			o.Endpoints = eps
			o.Timeout = f.httpTimeout
			return web.New(sc, o)
		},
		now: time.Now,
	}
}
