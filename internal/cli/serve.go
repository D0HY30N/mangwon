package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/D0HY30N/mangwon/internal/server"
)

func (a *app) serveCmd() *cobra.Command {
	var (
		listen      string
		tokenFile   string
		rotateToken bool
	)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the read-only dashboard and API on localhost",
		Long: `serve starts a local dashboard (for browsers) and JSON API (for the Burp
extension) over the snapshots in --db.

It only listens on loopback addresses and requires a token, which is kept
in a file next to the database so it survives restarts. Open the printed
URL once to sign the browser in.`,
		Example: `  mangwon serve
  mangwon serve --listen 127.0.0.1:9000 --rotate-token`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if tokenFile == "" {
				tokenFile = a.dbPath + ".token"
			}
			return a.runServe(cmd.Context(), listen, tokenFile, rotateToken)
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:7878", "address to listen on (loopback only)")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "where the access token is kept (default: <db>.token)")
	cmd.Flags().BoolVar(&rotateToken, "rotate-token", false, "replace the stored token with a new one")
	return cmd
}

func (a *app) runServe(ctx context.Context, listen, tokenFile string, rotate bool) error {
	if err := checkLoopback(listen); err != nil {
		return err
	}
	tok, err := loadOrCreateToken(tokenFile, rotate)
	if err != nil {
		return err
	}
	st, err := a.openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	port := ln.Addr().(*net.TCPAddr).Port // the real port, also when --listen ends in :0
	p := strconv.Itoa(port)
	h, err := server.New(server.Config{
		Store:        st,
		Token:        tok,
		AllowedHosts: []string{"127.0.0.1:" + p, "localhost:" + p, "[::1]:" + p},
		Logger:       a.log,
		Now:          a.deps.now,
	})
	if err != nil {
		ln.Close()
		return err
	}
	srv := &http.Server{
		Handler: h,
		// Timeouts bound how long a client can hold a connection open
		// without finishing a request (slowloris), even on localhost.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
	}

	host := "127.0.0.1"
	if ap, err := netip.ParseAddrPort(ln.Addr().String()); err == nil && ap.Addr().Is6() {
		host = "[::1]"
	}
	fmt.Fprintf(a.stdout, "Dashboard: http://%s:%d/?token=%s\n", host, port, tok)
	fmt.Fprintf(a.stdout, "API token for the Burp extension is in %s\n", tokenFile)
	fmt.Fprintln(a.stdout, "Press Ctrl+C to stop.")

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		// Graceful shutdown: stop accepting, let in-flight requests finish.
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			return err
		}
		if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		fmt.Fprintln(a.stdout, "Stopped.")
		return nil
	}
}

// checkLoopback refuses anything but localhost and loopback IPs. The
// dashboard maps someone's attack surface; it must not be reachable from
// the network, even by accident (--listen :7878 would bind every interface).
func checkLoopback(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("--listen %q: %w", listen, err)
	}
	if host == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("--listen %q: refusing to listen on a non-loopback address; use 127.0.0.1 or [::1] (put a reverse proxy with real authentication in front if you need remote access)", listen)
	}
	return nil
}

// loadOrCreateToken reuses the token in path, creating it (mode 0600) if
// missing or if rotate is set. A token file readable by other users is
// refused rather than silently used.
func loadOrCreateToken(path string, rotate bool) (string, error) {
	if !rotate {
		info, err := os.Stat(path)
		switch {
		case err == nil:
			if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
				return "", fmt.Errorf("token file %s is accessible by other users (mode %v); run chmod 600 on it or use --rotate-token", path, info.Mode().Perm())
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			if tok := strings.TrimSpace(string(b)); len(tok) >= server.MinTokenLength {
				return tok, nil
			}
			return "", fmt.Errorf("token file %s does not contain a valid token; use --rotate-token", path)
		case !errors.Is(err, fs.ErrNotExist):
			return "", err
		}
	}
	tok, err := server.NewToken()
	if err != nil {
		return "", err
	}
	// Write to a temp file and rename, so a crash never leaves a half token.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tok, nil
}
