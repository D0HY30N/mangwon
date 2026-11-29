package dnsx

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/retryabledns"

	"github.com/D0HY30N/asm/internal/model"
	"github.com/D0HY30N/asm/internal/probe"
	"github.com/D0HY30N/asm/internal/scope"
)

type fakeQuerier struct {
	data  map[string]*retryabledns.DNSData
	err   error
	delay time.Duration
	calls atomic.Int32
}

func (f *fakeQuerier) QueryMultiple(host string) (*retryabledns.DNSData, error) {
	f.calls.Add(1)
	time.Sleep(f.delay)
	if f.err != nil {
		return nil, f.err
	}
	if d, ok := f.data[host]; ok {
		return d, nil
	}
	return &retryabledns.DNSData{Host: host, StatusCode: "NXDOMAIN"}, nil
}

// targets are obtained the only legal way: through the scope gate.
func target(t *testing.T, value string) scope.Target {
	t.Helper()
	s, err := scope.Parse([]byte("name: t\nauthorized: true\ndomains: [example.com]\ncidrs: [192.0.2.0/24, '2001:db8::/32']\n"))
	if err != nil {
		t.Fatal(err)
	}
	tg, ok := s.Authorize(value)
	if !ok {
		t.Fatalf("%s should be in scope", value)
	}
	return tg
}

func TestResolveConvertsRecords(t *testing.T) {
	fq := &fakeQuerier{data: map[string]*retryabledns.DNSData{
		"www.example.com": {
			StatusCode: "NOERROR",
			A:          []string{"192.0.2.2", "192.0.2.1", "192.0.2.2", "bogus"},
			AAAA:       []string{"2001:db8::1", "::ffff:192.0.2.3"}, // mapped v4 is not a v6 answer
			CNAME:      []string{"WWW.CDN.Example.net.", "www.cdn.example.net"},
		},
	}}
	got, err := (&Resolver{q: fq}).Resolve(context.Background(), target(t, "www.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "NOERROR" ||
		!slices.Equal(got.A, []string{"192.0.2.1", "192.0.2.2"}) ||
		!slices.Equal(got.AAAA, []string{"2001:db8::1"}) ||
		!slices.Equal(got.CNAME, []string{"www.cdn.example.net"}) {
		t.Fatalf("got %+v", got)
	}
}

func TestResolveNXDOMAINIsNotAnError(t *testing.T) {
	got, err := (&Resolver{q: &fakeQuerier{}}).Resolve(context.Background(), target(t, "gone.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "NXDOMAIN" || len(got.Addrs()) != 0 {
		t.Fatalf("got %+v, want NXDOMAIN with no addresses", got)
	}
}

func TestResolveIPLiteralSkipsLookup(t *testing.T) {
	fq := &fakeQuerier{}
	r := &Resolver{q: fq}
	for value, want := range map[string]model.DNSResult{
		"192.0.2.7":   {Status: "NOERROR", A: []string{"192.0.2.7"}},
		"2001:db8::7": {Status: "NOERROR", AAAA: []string{"2001:db8::7"}},
	} {
		got, err := r.Resolve(context.Background(), target(t, value))
		if err != nil || !slices.Equal(got.A, want.A) || !slices.Equal(got.AAAA, want.AAAA) {
			t.Errorf("%s: got %+v, %v", value, got, err)
		}
	}
	if fq.calls.Load() != 0 {
		t.Fatal("IP literals must not trigger DNS queries")
	}
}

func TestResolveRejectsZeroTarget(t *testing.T) {
	fq := &fakeQuerier{}
	if _, err := (&Resolver{q: fq}).Resolve(context.Background(), scope.Target{}); !errors.Is(err, probe.ErrInvalidTarget) {
		t.Fatalf("err = %v, want ErrInvalidTarget", err)
	}
	if fq.calls.Load() != 0 {
		t.Fatal("no query may be sent for an unauthorized target")
	}
}

func TestResolveWrapsErrors(t *testing.T) {
	boom := errors.New("servfail")
	_, err := (&Resolver{q: &fakeQuerier{err: boom}}).Resolve(context.Background(), target(t, "www.example.com"))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveHonorsContext(t *testing.T) {
	r := &Resolver{q: &fakeQuerier{delay: time.Second}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := r.Resolve(ctx, target(t, "www.example.com")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("Resolve waited for the slow query instead of returning on cancellation")
	}

	cancelled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	fq := &fakeQuerier{}
	if _, err := (&Resolver{q: fq}).Resolve(cancelled, target(t, "www.example.com")); !errors.Is(err, context.Canceled) || fq.calls.Load() != 0 {
		t.Fatalf("already-cancelled ctx: err = %v, calls = %d; want no query", err, fq.calls.Load())
	}
}

// TestLive sends real DNS queries to public resolvers:
//
//	ASM_LIVE=1 go test -run TestLive -v ./internal/probe/dnsx/
func TestLive(t *testing.T) {
	if os.Getenv("ASM_LIVE") != "1" {
		t.Skip("set ASM_LIVE=1 to query public resolvers")
	}
	r, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	s, _ := scope.Parse([]byte("name: t\nauthorized: true\ndomains: [example.com, github.com, asm-zz9-nonexistent-4821.com]\n"))
	for _, host := range []string{"example.com", "www.github.com", "does-not-exist-asm-test.example.com", "asm-zz9-nonexistent-4821.com"} {
		tg, _ := s.Authorize(host)
		res, err := r.Resolve(context.Background(), tg)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		t.Logf("%-40s %+v", host, *res)
	}
}
