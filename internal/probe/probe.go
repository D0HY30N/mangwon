// Package probe defines the active stages. Every method takes a scope type,
// never a string, so only assets that passed the scope gate can be probed.
//
//	Resolver:   scope.Target         (host gate passed)      -> DNS records
//	HTTPProber: scope.ResolvedTarget (host + IP gates passed) -> web endpoints
//
// Extension point (phase 2): a port scanner (naabu) and a vulnerability
// scanner (nuclei) would be further interfaces here taking
// scope.ResolvedTarget, run by the pipeline on the same worker pool.
package probe

import (
	"context"
	"errors"

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/scope"
)

// ErrInvalidTarget is returned for a zero-value target. Go cannot stop
// another package from writing scope.Target{}, so implementations re-check
// at runtime (defense in depth on top of the type-level gate).
var ErrInvalidTarget = errors.New("probe: target did not come from the scope gate")

// Resolver performs DNS resolution for in-scope hosts.
//
// A name that does not exist is not an error: it returns a result with no
// addresses. Judge liveness by len(Addrs()), not by Status: zones using
// DNSSEC "black lies" (e.g. Cloudflare) answer NOERROR with no records
// instead of NXDOMAIN. Errors mean the lookup itself failed (timeouts,
// SERVFAIL), so the answer is unknown.
type Resolver interface {
	Resolve(ctx context.Context, t scope.Target) (*model.DNSResult, error)
}

// ErrBlockedByPolicy means the dialer refused to connect because the
// address no longer satisfied the scope (e.g. DNS changed after the gate).
var ErrBlockedByPolicy = errors.New("probe: connection blocked by scope dial policy")

// HTTPProber fingerprints web endpoints on hosts that passed both gates.
//
// A port that doesn't answer is not an error (there is simply no web
// service). Errors are reserved for cancellation and ErrBlockedByPolicy.
type HTTPProber interface {
	Probe(ctx context.Context, t scope.ResolvedTarget) ([]model.HTTPResult, error)
}
