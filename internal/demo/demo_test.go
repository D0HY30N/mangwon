package demo

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/store/sqlite"
)

func seeded(t *testing.T) *sqlite.DB {
	t.Helper()
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "demo.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Seed(ctx, db, time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	return db
}

func values(cs []diff.Change) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Value)
	}
	return out
}

func TestSeedTellsAStory(t *testing.T) {
	db := seeded(t)
	ctx := context.Background()

	trend, err := db.Trend(ctx, ScopeName, 20)
	if err != nil || len(trend) != Snapshots {
		t.Fatalf("trend = %d snapshots, %v", len(trend), err)
	}
	if !trend[Snapshots-1-degraded].Snapshot.Degraded {
		t.Error("the crt.sh outage snapshot should be degraded")
	}

	latest, err := diff.Load(ctx, db, 0, int64(Snapshots), diff.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(values(latest.Added), []string{"beta.example.com"}) || !slices.Equal(values(latest.Changed), []string{"admin.example.com"}) {
		t.Errorf("latest diff: added %v, changed %v", values(latest.Added), values(latest.Changed))
	}

	// The scan after the outage skips it as a baseline and still sees Jenkins appear.
	afterOutage, err := diff.Load(ctx, db, 0, degraded+2, diff.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(afterOutage.SkippedBaselines, []int64{degraded + 1}) || !slices.Contains(values(afterOutage.Added), "jenkins.example.com") {
		t.Errorf("after outage: skipped %v, added %v", afterOutage.SkippedBaselines, values(afterOutage.Added))
	}
	if len(afterOutage.Removed) != 0 {
		t.Errorf("compared with the healthy baseline nothing was removed, got %v", values(afterOutage.Removed))
	}
}

// The demo must never contain anything that could be mistaken for a real
// asset: only example.com names and documentation or private addresses.
func TestSeedUsesOnlyReservedNamesAndAddresses(t *testing.T) {
	db := seeded(t)
	docs := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
	}
	allowed := func(ip string) bool {
		a := netip.MustParseAddr(ip)
		if a.IsPrivate() {
			return true
		}
		for _, p := range docs {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	reserved := func(name string) bool {
		return model.IsSubdomainOf(name, "example.com") || model.IsSubdomainOf(name, "example.net")
	}
	for id := int64(1); id <= Snapshots; id++ {
		obs, err := db.Observations(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			if !reserved(o.Asset.Value) {
				t.Errorf("non-reserved name %q", o.Asset.Value)
			}
			if o.DNS != nil {
				for _, ip := range append(append([]string{}, o.DNS.A...), o.DNS.AAAA...) {
					if !allowed(ip) {
						t.Errorf("%s resolves to non-documentation address %s", o.Asset.Value, ip)
					}
				}
				for _, c := range o.DNS.CNAME {
					if !reserved(c) {
						t.Errorf("%s has non-reserved CNAME %s", o.Asset.Value, c)
					}
				}
			}
			for _, h := range o.HTTP {
				if !strings.Contains(h.URL, ".example.com") && !strings.HasSuffix(h.URL, "//example.com") {
					t.Errorf("unexpected URL %s", h.URL)
				}
			}
		}
	}
}
