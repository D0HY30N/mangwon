package model

import (
	"slices"
	"testing"
)

func TestDNSResultAddrs(t *testing.T) {
	var nilResult *DNSResult
	if got := nilResult.Addrs(); got != nil {
		t.Fatalf("nil result Addrs() = %v, want nil", got)
	}
	r := &DNSResult{A: []string{"192.0.2.1", "garbage"}, AAAA: []string{"2001:db8::1", "::ffff:192.0.2.9"}}
	var got []string
	for _, a := range r.Addrs() {
		got = append(got, a.String())
	}
	want := []string{"192.0.2.1", "2001:db8::1", "192.0.2.9"}
	if !slices.Equal(got, want) {
		t.Fatalf("Addrs() = %v, want %v", got, want)
	}
}
