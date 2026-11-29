package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/report"
)

func (a *app) diffCmd() *cobra.Command {
	var (
		scopeName      string
		baseID, headID int64
		asJSON         bool
		ignoreIP       bool
	)
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Show what changed between two snapshots",
		Example: `  mangwon diff --scope acme            # latest snapshot vs. the one before
  mangwon diff --base 3 --head 7
  mangwon diff --scope acme --json | jq '.added[].value'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			st, err := a.openStore(ctx)
			if err != nil {
				return err
			}
			defer st.Close()
			head, err := latestID(ctx, st, scopeName, headID)
			if err != nil {
				return err
			}
			r, err := diff.Load(ctx, st, baseID, head, diff.Options{IgnoreIPChanges: ignoreIP})
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(a.stdout)
				enc.SetIndent("", "  ")
				enc.SetEscapeHTML(false)
				return enc.Encode(r)
			}
			printDiff(a.stdout, r)
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&scopeName, "scope", "", "scope name (uses its latest completed snapshot as head)")
	fl.Int64Var(&headID, "head", 0, "newer snapshot ID")
	fl.Int64Var(&baseID, "base", 0, "older snapshot ID (default: the newest earlier completed snapshot whose sources all succeeded)")
	fl.BoolVar(&asJSON, "json", false, "print JSON")
	fl.BoolVar(&ignoreIP, "ignore-ip-changes", false, "don't report A/AAAA changes")
	return cmd
}

// maxSuspectLines caps how many possibly false removals printDiff lists.
const maxSuspectLines = 20

// printDiff writes a terminal-friendly diff. Values from scanned hosts are
// printed with strconv.Quote, which escapes control characters: a page
// title must not be able to send escape sequences to the user's terminal.
func printDiff(w io.Writer, r diff.Report) {
	if r.FirstScan {
		fmt.Fprintf(w, "Snapshot #%d (%s) is the first scan of this scope: %d assets, all new.\n", r.Head.ID, r.Head.ScopeName, len(r.Added))
	} else {
		fmt.Fprintf(w, "Snapshot #%d -> #%d (%s): %d added, %d removed, %d changed\n",
			r.Base.ID, r.Head.ID, r.Head.ScopeName, len(r.Added), len(r.Removed), len(r.Changed))
	}
	if r.ScopeChanged {
		fmt.Fprintln(w, "! scope.yaml changed between these snapshots")
	}
	if len(r.SkippedBaselines) > 0 {
		fmt.Fprintf(w, "i skipped %s as baseline: degraded runs under-report because a passive source failed\n", snapshotIDs(r.SkippedBaselines))
	}
	if r.Base != nil && r.Base.Degraded {
		fmt.Fprintf(w, "! baseline #%d is itself degraded (no healthy snapshot yet): some additions may be assets returning after an outage\n", r.Base.ID)
	}
	for _, s := range r.FailedSources {
		fmt.Fprintf(w, "! source %s failed for %s: %s\n", s.Collector, s.Domain, strconv.Quote(s.Error))
	}
	if r.FirstScan {
		return // listing every asset as "+" is what `mangwon report` is for
	}
	for _, c := range r.Added {
		state := "out of scope"
		if c.InScope {
			state = string(c.New.ProbeState)
		}
		fmt.Fprintf(w, "+ %s (%s)\n", c.Value, state)
	}
	// Confirmed removals first. Suspect ones can number in the thousands
	// when a big source fails, so only a sample is listed.
	var suspect []diff.Change
	for _, c := range r.Removed {
		if c.Suspect != "" {
			suspect = append(suspect, c)
			continue
		}
		fmt.Fprintf(w, "- %s\n", c.Value)
	}
	for _, c := range suspect[:min(len(suspect), maxSuspectLines)] {
		fmt.Fprintf(w, "- %s  [possibly false: %s]\n", c.Value, c.Suspect)
	}
	if n := len(suspect) - maxSuspectLines; n > 0 {
		fmt.Fprintf(w, "  ...and %d more possibly false removals (their sources failed or did not run); see --json\n", n)
	}
	for _, c := range r.Changed {
		fmt.Fprintf(w, "~ %s\n", c.Value)
		for _, f := range c.Fields {
			fmt.Fprintf(w, "    %s: %s -> %s\n", f.Field, strconv.Quote(f.Old), strconv.Quote(f.New))
		}
	}
}

func (a *app) reportCmd() *cobra.Command {
	var (
		scopeName string
		id        int64
		format    string
		outPath   string
		ignoreIP  bool
	)
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Render a snapshot as Markdown or JSON",
		Example: `  mangwon report --scope acme > report.md
  mangwon report --snapshot 7 --format json -o report.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != "md" && format != "json" {
				return fmt.Errorf("--format must be md or json, not %q", format)
			}
			ctx := cmd.Context()
			st, err := a.openStore(ctx)
			if err != nil {
				return err
			}
			defer st.Close()
			sid, err := latestID(ctx, st, scopeName, id)
			if err != nil {
				return err
			}
			doc, err := report.Build(ctx, st, sid, diff.Options{IgnoreIPChanges: ignoreIP}, a.deps.now())
			if err != nil {
				return err
			}
			w := a.stdout
			if outPath != "" {
				f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if err != nil {
					return err
				}
				defer f.Close()
				w = f
			}
			if format == "json" {
				return report.WriteJSON(w, doc)
			}
			return report.WriteMarkdown(w, doc)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&scopeName, "scope", "", "scope name (uses its latest completed snapshot)")
	fl.Int64Var(&id, "snapshot", 0, "snapshot ID")
	fl.StringVarP(&format, "format", "f", "md", "md or json")
	fl.StringVarP(&outPath, "output", "o", "", "write to a file instead of stdout")
	fl.BoolVar(&ignoreIP, "ignore-ip-changes", false, "don't report A/AAAA changes")
	return cmd
}

func (a *app) snapshotsCmd() *cobra.Command {
	var (
		scopeName string
		limit     int
	)
	cmd := &cobra.Command{
		Use:   "snapshots",
		Short: "List stored snapshots of a scope, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			st, err := a.openStore(ctx)
			if err != nil {
				return err
			}
			defer st.Close()
			list, err := st.ListSnapshots(ctx, scopeName, limit)
			if err != nil {
				return err
			}
			if len(list) == 0 {
				fmt.Fprintf(a.stdout, "No snapshots for scope %q.\n", scopeName)
				return nil
			}
			// tabwriter aligns columns, like `docker ps`.
			tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSTATUS\tSOURCES\tSTARTED\tDURATION\tSCOPE HASH")
			for _, s := range list {
				dur := "-"
				if s.FinishedAt != nil {
					dur = s.FinishedAt.Sub(s.StartedAt).Round(time.Second).String()
				}
				sources := "ok"
				if s.Degraded {
					sources = "degraded"
				}
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.Status, sources, s.StartedAt.Format("2006-01-02 15:04"), dur, s.ScopeHash[:min(12, len(s.ScopeHash))])
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&scopeName, "scope", "", "scope name (required)")
	cmd.Flags().IntVar(&limit, "limit", 20, "maximum number of snapshots")
	cmd.MarkFlagRequired("scope")
	return cmd
}
