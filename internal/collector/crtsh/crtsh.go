// Package crtsh collects hostnames from crt.sh, a search engine over public
// Certificate Transparency logs. Every publicly trusted TLS certificate is
// logged, so CT reveals names (staging., vpn., old-api.) that never appear on
// the website itself.
package crtsh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/D0HY30N/mangwon/internal/collector"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/version"
)

// DefaultBaseURL is the public crt.sh endpoint.
const DefaultBaseURL = "https://crt.sh"

// Client is a crt.sh collector. Fields are exported so tests (and advanced
// callers) can point it at a fake server or tune retries.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	Limiter    *rate.Limiter // shared by all domains: crt.sh throttles aggressive clients
	Retries    int
	Backoff    time.Duration // multiplied by the attempt number
}

// Compile-time proof that *Client satisfies collector.Collector. If the
// interface changes, this line fails to build instead of a runtime surprise.
var _ collector.Collector = (*Client)(nil)

// New returns a Client with polite defaults: one request every 2 seconds,
// two retries.
func New() *Client {
	return &Client{
		BaseURL:    DefaultBaseURL,
		HTTPClient: &http.Client{Timeout: 90 * time.Second},
		Limiter:    rate.NewLimiter(rate.Every(2*time.Second), 1),
		Retries:    2,
		Backoff:    3 * time.Second,
	}
}

// Name implements collector.Collector.
func (c *Client) Name() string { return "crtsh" }

// StatusError is returned for non-200 responses.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("crtsh: unexpected HTTP status %d", e.Code) }

// retryable decides whether another attempt could succeed. errors.As looks
// through wrapped errors for a *StatusError.
func retryable(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.Code == http.StatusTooManyRequests || se.Code >= 500
	}
	return true // network errors and truncated JSON (common with crt.sh)
}

// Collect implements collector.Collector.
func (c *Client) Collect(ctx context.Context, domain string, out chan<- model.Discovery) error {
	domain, err := model.NormalizeHost(domain)
	if err != nil {
		return err
	}
	seen := make(map[string]struct{}) // spans retries so a re-fetch doesn't emit duplicates
	var lastErr error
	for attempt := 0; attempt <= c.Retries; attempt++ {
		if attempt > 0 {
			if err := sleep(ctx, c.Backoff*time.Duration(attempt)); err != nil {
				return err
			}
		}
		err := c.fetch(ctx, domain, seen, out)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil || !retryable(err) {
			return err
		}
		lastErr = err
	}
	return fmt.Errorf("crtsh: giving up after %d attempts: %w", c.Retries+1, lastErr)
}

type entry struct {
	NameValue  string `json:"name_value"` // newline-separated SANs
	CommonName string `json:"common_name"`
}

func (c *Client) fetch(ctx context.Context, domain string, seen map[string]struct{}, out chan<- model.Discovery) error {
	if c.Limiter != nil {
		if err := c.Limiter.Wait(ctx); err != nil { // blocks until a token is free, or ctx ends
			return err
		}
	}

	q := url.Values{"q": {"%." + domain}, "output": {"json"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close() // runs when fetch returns, on every path
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // lets the connection be reused
		return &StatusError{Code: resp.StatusCode}
	}

	// Popular domains return tens of MB. Decoding entry by entry keeps memory
	// flat and lets results flow downstream before the download finishes.
	dec := json.NewDecoder(resp.Body)
	tok, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return nil // empty body: no certificates
	}
	if err != nil {
		return fmt.Errorf("crtsh: decode: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return errors.New("crtsh: response is not a JSON array")
	}
	for dec.More() {
		var e entry
		if err := dec.Decode(&e); err != nil {
			return fmt.Errorf("crtsh: decode: %w", err)
		}
		for _, raw := range strings.Split(e.NameValue+"\n"+e.CommonName, "\n") {
			host, err := model.NormalizeHost(raw)
			if err != nil || !model.IsSubdomainOf(host, domain) {
				continue // emails, other domains in the same cert, junk
			}
			if _, dup := seen[host]; dup {
				continue
			}
			seen[host] = struct{}{}
			d := model.Discovery{Kind: model.KindHost, Value: host, Source: c.Name()}
			if err := collector.Send(ctx, out, d); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // closing ']': catches truncated responses
		return fmt.Errorf("crtsh: decode: %w", err)
	}
	return nil
}

// sleep waits for d or until ctx is cancelled, whichever comes first.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
