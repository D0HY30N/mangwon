package crtsh

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestLive queries the real crt.sh. It is skipped unless ASM_LIVE=1, so CI and
// normal runs stay offline and deterministic:
//
//	ASM_LIVE=1 go test -run TestLive -v ./internal/collector/crtsh/
func TestLive(t *testing.T) {
	if os.Getenv("ASM_LIVE") != "1" {
		t.Skip("set ASM_LIVE=1 to query the real crt.sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	hosts, err := collect(t, New(), ctx, "example.com")
	if err != nil {
		t.Fatalf("crt.sh: %v", err)
	}
	t.Logf("%d hosts, e.g. %v", len(hosts), hosts[:min(5, len(hosts))])
	if len(hosts) == 0 {
		t.Fatal("expected at least one host for example.com")
	}
}
