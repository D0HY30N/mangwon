// Package cli implements the mangwon command line with cobra.
//
//	mangwon scan      -s scope.yaml        run a scan, store a snapshot, show what changed
//	mangwon diff      --scope NAME         compare the latest snapshot with its baseline
//	mangwon report    --scope NAME         render a snapshot as Markdown or JSON
//	mangwon snapshots --scope NAME         list stored snapshots
//	mangwon serve                          read-only dashboard and API on localhost
//	mangwon demo                           sample database for trying the dashboard
//	mangwon version
//
// Results go to stdout and logs to stderr, so `mangwon report ... > out.md`
// and pipes behave.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/D0HY30N/mangwon/internal/collector"
	"github.com/D0HY30N/mangwon/internal/probe"
	"github.com/D0HY30N/mangwon/internal/scope"
	"github.com/D0HY30N/mangwon/internal/store"
	"github.com/D0HY30N/mangwon/internal/store/sqlite"
	"github.com/D0HY30N/mangwon/internal/version"
)

// Exit codes. 3 lets cron jobs and CI react to drift: `mangwon scan --fail-on-change`.
const (
	exitOK        = 0
	exitError     = 1
	exitChanged   = 3
	exitInterrupt = 130 // 128 + SIGINT, the shell convention
)

// deps builds the components that touch the network. Tests replace them
// with fakes and drive the real commands end to end.
type deps struct {
	collectors func(scanFlags) ([]collector.Collector, error)
	resolver   func(scanFlags) (probe.Resolver, error)
	prober     func(*scope.Scope, scanFlags) (probe.HTTPProber, error)
	now        func() time.Time
}

type app struct {
	dbPath    string
	logLevel  string
	logFormat string

	log    *slog.Logger
	stdout io.Writer
	stderr io.Writer
	deps   deps
}

// codeError carries an exit code other than 1 (and an optional message).
type codeError struct {
	code int
	err  error
}

func (e *codeError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit %d", e.code)
	}
	return e.err.Error()
}

// Execute runs the CLI and returns the process exit code.
//
// signal.NotifyContext cancels ctx on the first Ctrl+C, which propagates
// through every stage, so the scan stops promptly and its snapshot is
// marked failed. stop() restores default handling, so a second Ctrl+C
// kills the process immediately.
func Execute() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, os.Args[1:], os.Stdout, os.Stderr, defaultDeps())
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	a := &app{stdout: stdout, stderr: stderr, deps: d}
	root := a.rootCmd()
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.ExecuteContext(ctx)
	var ce *codeError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &ce):
		if ce.err != nil {
			fmt.Fprintln(stderr, "mangwon:", ce.err)
		}
		return ce.code
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(stderr, "mangwon: interrupted; the snapshot was marked failed")
		return exitInterrupt
	default:
		fmt.Fprintln(stderr, "mangwon:", err)
		return exitError
	}
}

func (a *app) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "mangwon",
		Short: "Attack surface management: discover, probe and track your external assets",
		Long: `mangwon discovers hostnames from passive sources (certificate transparency,
subfinder), actively probes only those inside scope.yaml (DNS, HTTP), stores
each run as a snapshot in SQLite, and reports what changed since the last one.

Only scan assets you own or have written permission to test.`,
		Version:       version.Version,
		SilenceUsage:  true, // don't dump usage for runtime errors, only for bad flags
		SilenceErrors: true, // run() prints errors once, consistently
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return a.setupLogger()
		},
	}
	pf := root.PersistentFlags()
	pf.StringVar(&a.dbPath, "db", "mangwon.db", "SQLite database file")
	pf.StringVar(&a.logLevel, "log-level", "info", "debug, info, warn or error")
	pf.StringVar(&a.logFormat, "log-format", "text", "text or json (logs go to stderr)")

	root.AddCommand(a.scanCmd(), a.diffCmd(), a.reportCmd(), a.snapshotsCmd(), a.serveCmd(), a.demoCmd(), a.versionCmd())
	return root
}

func (a *app) setupLogger() error {
	var level slog.Level
	if err := level.UnmarshalText([]byte(a.logLevel)); err != nil {
		return fmt.Errorf("--log-level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: level}
	switch a.logFormat {
	case "text":
		a.log = slog.New(slog.NewTextHandler(a.stderr, opts))
	case "json":
		a.log = slog.New(slog.NewJSONHandler(a.stderr, opts))
	default:
		return fmt.Errorf("--log-format must be text or json, not %q", a.logFormat)
	}
	return nil
}

func (a *app) openStore(ctx context.Context) (*sqlite.DB, error) {
	return sqlite.Open(ctx, a.dbPath)
}

// latestID resolves which snapshot a command works on: --snapshot if given,
// otherwise the newest completed snapshot of --scope.
func latestID(ctx context.Context, st store.Store, scopeName string, id int64) (int64, error) {
	if id > 0 {
		return id, nil
	}
	if scopeName == "" {
		return 0, errors.New("pass --scope NAME (or --snapshot ID)")
	}
	s, err := st.LatestCompleted(ctx, scopeName, 0)
	if errors.Is(err, store.ErrNotFound) {
		return 0, fmt.Errorf("no completed snapshot for scope %q yet; run `mangwon scan` first", scopeName)
	}
	return s.ID, err
}

func (a *app) versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(a.stdout, "mangwon", version.Version)
			return err
		},
	}
}
