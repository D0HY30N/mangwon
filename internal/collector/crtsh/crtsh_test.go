package crtsh

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/model"
)

const fixture = `[
 {"name_value": "*.example.com\nexample.com", "common_name": "example.com"},
 {"name_value": "API.Example.com\nadmin@example.com", "common_name": "api.example.com"},
 {"name_value": "www.example.com\nexample.com.evil.net\nnotexample.com", "common_name": "www.example.com"},
 {"name_value": "staging.internal.example.com", "common_name": "other.org"}
]`

// newTestClient points a Client at an in-process fake server (httptest), so
// tests never touch the real crt.sh and run in milliseconds.
func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &Client{BaseURL: srv.URL, HTTPClient: srv.Client(), Retries: 2, Backoff: time.Millisecond}
}

func collect(t *testing.T, c *Client, ctx context.Context, domain string) ([]string, error) {
	t.Helper()
	out := make(chan model.Discovery, 100)
	err := c.Collect(ctx, domain, out)
	close(out)
	var hosts []string
	for d := range out {
		if d.Source != "crtsh" || d.Kind != model.KindHost {
			t.Errorf("unexpected discovery %+v", d)
		}
		hosts = append(hosts, d.Value)
	}
	slices.Sort(hosts)
	return hosts, err
}

func TestCollectParsesAndFilters(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("q"); got != "%.example.com" {
			t.Errorf("q = %q, want %%.example.com", got)
		}
		if r.URL.Query().Get("output") != "json" {
			t.Error("output=json missing")
		}
		if !strings.HasPrefix(r.UserAgent(), "mangwon/") {
			t.Errorf("User-Agent = %q", r.UserAgent())
		}
		w.Write([]byte(fixture))
	})
	hosts, err := collect(t, c, context.Background(), "Example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.example.com", "example.com", "staging.internal.example.com", "www.example.com"}
	if !slices.Equal(hosts, want) {
		t.Fatalf("hosts = %v, want %v", hosts, want)
	}
}

func TestCollectRetriesServerErrors(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "busy", http.StatusBadGateway)
			return
		}
		w.Write([]byte(fixture))
	})
	hosts, err := collect(t, c, context.Background(), "example.com")
	if err != nil || len(hosts) != 4 || calls.Load() != 3 {
		t.Fatalf("hosts=%v err=%v calls=%d, want 4 hosts after 3 calls", hosts, err, calls.Load())
	}
}

func TestCollectDoesNotRetryClientErrors(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "nope", http.StatusNotFound)
	})
	_, err := collect(t, c, context.Background(), "example.com")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 404 || calls.Load() != 1 {
		t.Fatalf("err=%v calls=%d, want one 404 StatusError", err, calls.Load())
	}
}

func TestCollectGivesUp(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	})
	_, err := collect(t, c, context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "giving up after 3 attempts") {
		t.Fatalf("err = %v", err)
	}
}

func TestCollectRecoversFromTruncatedJSONWithoutDuplicates(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Write([]byte(fixture[:len(fixture)/2])) // connection dropped mid-response
			return
		}
		w.Write([]byte(fixture))
	})
	hosts, err := collect(t, c, context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 4 {
		t.Fatalf("hosts = %v, want 4 unique hosts across both attempts", hosts)
	}
}

func TestCollectEmptyAndInvalidBodies(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wantErr    bool
	}{
		{"empty array", "[]", false},
		{"empty body", "", false},
		{"html error page", "<html>502</html>", true},
		{"json object", `{"error":"x"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(tc.body)) })
			c.Retries = 0
			hosts, err := collect(t, c, context.Background(), "example.com")
			if (err != nil) != tc.wantErr || len(hosts) != 0 {
				t.Fatalf("hosts=%v err=%v, wantErr %v", hosts, err, tc.wantErr)
			}
		})
	}
}

func TestCollectHonorsContext(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // hang until the client gives up
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := collect(t, c, ctx, "example.com")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("Collect ignored cancellation")
	}
}

func TestRetryable(t *testing.T) {
	cases := map[error]bool{
		&StatusError{Code: 429}: true,
		&StatusError{Code: 503}: true,
		&StatusError{Code: 400}: false,
		context.Canceled:        false,
		errors.New("reset"):     true,
	}
	for err, want := range cases {
		if got := retryable(err); got != want {
			t.Errorf("retryable(%v) = %v, want %v", err, got, want)
		}
	}
}
