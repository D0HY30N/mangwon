package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/probe"
	"github.com/D0HY30N/mangwon/internal/scope"
)

// fakeDNS is a real DNS server on 127.0.0.1 (UDP and TCP on one port) whose
// answers come from a function, so tests speak the actual wire protocol.
type fakeDNS struct {
	addr    string
	queries sync.Map // "udp A www.example.com." -> *atomic.Int32
}

type answerFunc func(network string, q dns.Question, reply *dns.Msg)

func startDNS(t *testing.T, answer answerFunc) *fakeDNS {
	t.Helper()
	f := &fakeDNS{}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		q := req.Question[0]
		network := w.RemoteAddr().Network()
		n, _ := f.queries.LoadOrStore(fmt.Sprintf("%s %s %s", network, dns.TypeToString[q.Qtype], q.Name), new(atomic.Int32))
		n.(*atomic.Int32).Add(1)
		reply := new(dns.Msg)
		reply.SetReply(req)
		answer(network, q, reply)
		w.WriteMsg(reply)
	})

	var pc net.PacketConn
	var l net.Listener
	for range 10 { // pick a port free for both UDP and TCP
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
	}
	if l == nil {
		t.Fatal("no port free for both UDP and TCP")
	}
	var started sync.WaitGroup
	started.Add(2)
	servers := []*dns.Server{
		{PacketConn: pc, Handler: handler, NotifyStartedFunc: started.Done},
		{Listener: l, Handler: handler, NotifyStartedFunc: started.Done},
	}
	for _, s := range servers {
		go s.ActivateAndServe()
	}
	started.Wait()
	t.Cleanup(func() {
		for _, s := range servers {
			s.Shutdown()
		}
	})
	f.addr = pc.LocalAddr().String()
	return f
}

func (f *fakeDNS) count(network, qtype, name string) int32 {
	n, ok := f.queries.Load(fmt.Sprintf("%s %s %s", network, qtype, name))
	if !ok {
		return 0
	}
	return n.(*atomic.Int32).Load()
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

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

func newResolver(t *testing.T, servers ...string) *Resolver {
	t.Helper()
	r, err := New(Options{Resolvers: servers, Retries: 2, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestResolveFollowsCNAMEChainAndIgnoresStrayRecords(t *testing.T) {
	f := startDNS(t, func(_ string, q dns.Question, m *dns.Msg) {
		if q.Name != "www.example.com." {
			return
		}
		// Chain listed out of order: www -> edge -> cdn.
		m.Answer = append(m.Answer,
			rr(t, "edge.example.net. 60 IN CNAME cdn.example.net."),
			rr(t, "www.example.com. 60 IN CNAME edge.example.net."),
			rr(t, "evil.test. 60 IN A 6.6.6.6"), // not on the chain: must be ignored
		)
		switch q.Qtype {
		case dns.TypeA:
			m.Answer = append(m.Answer, rr(t, "cdn.example.net. 60 IN A 192.0.2.2"), rr(t, "cdn.example.net. 60 IN A 192.0.2.1"))
		case dns.TypeAAAA:
			m.Answer = append(m.Answer, rr(t, "cdn.example.net. 60 IN AAAA 2001:db8::1"), rr(t, "evil.test. 60 IN AAAA 2001:db8::bad"))
		}
	})
	got, err := newResolver(t, f.addr).Resolve(context.Background(), target(t, "www.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "NOERROR" ||
		!slices.Equal(got.A, []string{"192.0.2.1", "192.0.2.2"}) ||
		!slices.Equal(got.AAAA, []string{"2001:db8::1"}) ||
		!slices.Equal(got.CNAME, []string{"edge.example.net", "cdn.example.net"}) {
		t.Fatalf("got %+v", got)
	}
}

func TestNXDOMAINSkipsAAAA(t *testing.T) {
	f := startDNS(t, func(_ string, q dns.Question, m *dns.Msg) { m.Rcode = dns.RcodeNameError })
	got, err := newResolver(t, f.addr).Resolve(context.Background(), target(t, "gone.example.com"))
	if err != nil || got.Status != "NXDOMAIN" || len(got.Addrs()) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if n := f.count("udp", "AAAA", "gone.example.com."); n != 0 {
		t.Errorf("AAAA asked %d times for a name that does not exist", n)
	}
}

func TestNoDataIsNotAnError(t *testing.T) {
	f := startDNS(t, func(string, dns.Question, *dns.Msg) {}) // NOERROR, empty answer
	got, err := newResolver(t, f.addr).Resolve(context.Background(), target(t, "empty.example.com"))
	if err != nil || got.Status != "NOERROR" || len(got.Addrs()) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestServerFailureTriesAnotherResolver(t *testing.T) {
	bad := startDNS(t, func(_ string, _ dns.Question, m *dns.Msg) { m.Rcode = dns.RcodeServerFailure })
	good := startDNS(t, func(_ string, q dns.Question, m *dns.Msg) {
		if q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, rr(t, "www.example.com. 60 IN A 192.0.2.7"))
		}
	})
	if _, err := newResolver(t, bad.addr).Resolve(context.Background(), target(t, "www.example.com")); err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("only a failing resolver: err = %v, want SERVFAIL", err)
	}
	for range 4 { // whichever resolver the round-robin starts with
		got, err := newResolver(t, bad.addr, good.addr).Resolve(context.Background(), target(t, "www.example.com"))
		if err != nil || !slices.Equal(got.A, []string{"192.0.2.7"}) {
			t.Fatalf("got %+v, %v", got, err)
		}
	}
}

func TestTruncatedUDPRetriesOverTCP(t *testing.T) {
	f := startDNS(t, func(network string, q dns.Question, m *dns.Msg) {
		if network == "udp" {
			m.Truncated = true // "too big for UDP, ask again over TCP"
			return
		}
		if q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, rr(t, "big.example.com. 60 IN A 192.0.2.8"))
		}
	})
	got, err := newResolver(t, f.addr).Resolve(context.Background(), target(t, "big.example.com"))
	if err != nil || !slices.Equal(got.A, []string{"192.0.2.8"}) {
		t.Fatalf("got %+v, %v", got, err)
	}
	if f.count("tcp", "A", "big.example.com.") != 1 {
		t.Error("the truncated answer was not re-asked over TCP")
	}
}

func TestReplyForAnotherQuestionIsRejected(t *testing.T) {
	f := startDNS(t, func(_ string, q dns.Question, m *dns.Msg) {
		m.Question[0].Name = "other.example.com."
		m.Answer = append(m.Answer, rr(t, "other.example.com. 60 IN A 192.0.2.66"))
	})
	if got, err := newResolver(t, f.addr).Resolve(context.Background(), target(t, "www.example.com")); err == nil {
		t.Fatalf("accepted a reply to a different question: %+v", got)
	}
}

func TestResolveHonorsContext(t *testing.T) {
	f := startDNS(t, func(string, dns.Question, *dns.Msg) { time.Sleep(2 * time.Second) })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := newResolver(t, f.addr).Resolve(ctx, target(t, "slow.example.com"))
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("err = %v after %s; want the context deadline, promptly", err, time.Since(start))
	}
}

func TestNoQueriesForZeroTargetOrIPLiteral(t *testing.T) {
	f := startDNS(t, func(string, dns.Question, *dns.Msg) { panic("no query expected") })
	r := newResolver(t, f.addr)
	if _, err := r.Resolve(context.Background(), scope.Target{}); !errors.Is(err, probe.ErrInvalidTarget) {
		t.Fatalf("zero target: err = %v", err)
	}
	for value, want := range map[string]model.DNSResult{
		"192.0.2.7":   {A: []string{"192.0.2.7"}},
		"2001:db8::7": {AAAA: []string{"2001:db8::7"}},
	} {
		got, err := r.Resolve(context.Background(), target(t, value))
		if err != nil || !slices.Equal(got.A, want.A) || !slices.Equal(got.AAAA, want.AAAA) {
			t.Errorf("%s: got %+v, %v", value, got, err)
		}
	}
}

func TestParseServer(t *testing.T) {
	for in, want := range map[string]string{
		"1.1.1.1":               "1.1.1.1:53",
		"8.8.8.8:5353":          "8.8.8.8:5353",
		"2606:4700::1111":       "[2606:4700::1111]:53",
		"[2606:4700::1111]:853": "[2606:4700::1111]:853",
	} {
		if got, err := parseServer(in); err != nil || got != want {
			t.Errorf("parseServer(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := New(Options{Resolvers: []string{"dns.google"}}); err == nil {
		t.Error("hostnames as resolvers must be rejected")
	}
}

// TestLive queries the public default resolvers:
//
//	ASM_LIVE=1 go test -run TestLive -v ./internal/probe/resolver/
func TestLive(t *testing.T) {
	if os.Getenv("ASM_LIVE") != "1" {
		t.Skip("set ASM_LIVE=1 to query public resolvers")
	}
	r, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	s, _ := scope.Parse([]byte("name: t\nauthorized: true\ndomains: [example.com, github.com, mangwon-zz9-nonexistent-4821.com]\n"))
	for _, host := range []string{"example.com", "www.github.com", "mangwon-zz9-nonexistent-4821.com"} {
		tg, _ := s.Authorize(host)
		res, err := r.Resolve(context.Background(), tg)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		t.Logf("%-32s %+v", host, *res)
	}
}
