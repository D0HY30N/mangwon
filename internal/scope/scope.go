// Package scope loads scope.yaml and is the only place that can authorize
// active scanning.
//
// Active stages never accept plain strings. They accept Target (DNS allowed)
// or ResolvedTarget (HTTP allowed), and those types can only be produced by
// Scope.Authorize and Scope.AuthorizeResolved, because their fields are
// unexported. Out-of-scope assets therefore cannot reach a prober without
// going through this package.
package scope

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/D0HY30N/mangwon/internal/model"
)

// fileConfig mirrors scope.yaml. It is unexported: the rest of the program
// only ever sees a validated *Scope, never raw YAML values.
type fileConfig struct {
	Name       string   `yaml:"name"`
	Authorized bool     `yaml:"authorized"`
	Domains    []string `yaml:"domains"`
	CIDRs      []string `yaml:"cidrs"`
	Exclude    []string `yaml:"exclude"`
	StrictIP   bool     `yaml:"strict_ip"`
}

// Scope is a validated, read-only scan scope.
type Scope struct {
	name         string
	domains      []string
	cidrs        []netip.Prefix
	excludeHosts []hostPattern
	excludeNets  []netip.Prefix
	strictIP     bool
	hash         string
}

type hostPattern struct {
	value    string
	wildcard bool // "*.corp.example.com": any name under corp.example.com, not the name itself
}

func (p hostPattern) match(host string) bool {
	if p.wildcard {
		return strings.HasSuffix(host, "."+p.value)
	}
	return host == p.value
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Load reads and validates a scope file.
func Load(path string) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scope: %w", err)
	}
	return Parse(data)
}

// Parse validates scope YAML. Unknown keys are rejected so a typo such as
// "exlude:" fails loudly instead of silently scanning more than intended.
func Parse(data []byte) (*Scope, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg fileConfig
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("parse scope: file is empty")
		}
		// %w wraps the cause so callers can still inspect it with errors.Is/As.
		return nil, fmt.Errorf("parse scope: %w", err)
	}
	return fromConfig(cfg)
}

func fromConfig(cfg fileConfig) (*Scope, error) {
	// Collect every problem and report them together with errors.Join,
	// so the user can fix the whole file in one pass.
	var errs []error
	if !cfg.Authorized {
		errs = append(errs, errors.New(`"authorized: true" is required: only scan assets you own or have written permission to test`))
	}
	if !nameRE.MatchString(cfg.Name) {
		errs = append(errs, fmt.Errorf("name %q: use letters, digits, '.', '_' or '-'", cfg.Name))
	}

	s := &Scope{name: cfg.Name, strictIP: cfg.StrictIP}

	for _, raw := range cfg.Domains {
		if strings.Contains(raw, "*") {
			errs = append(errs, fmt.Errorf("domain %q: list the root domain without '*'; subdomains are included automatically", raw))
			continue
		}
		d, err := model.NormalizeHost(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("domain: %w", err))
			continue
		}
		if !strings.Contains(d, ".") {
			errs = append(errs, fmt.Errorf("domain %q: a single label (like a TLD) would put far too much in scope", raw))
			continue
		}
		if !slices.Contains(s.domains, d) {
			s.domains = append(s.domains, d)
		}
	}

	for _, raw := range cfg.CIDRs {
		p, err := parsePrefix(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("cidr: %w", err))
			continue
		}
		s.cidrs = append(s.cidrs, p)
	}

	for _, raw := range cfg.Exclude {
		if p, err := parsePrefix(raw); err == nil {
			s.excludeNets = append(s.excludeNets, p)
			continue
		}
		wildcard := strings.HasPrefix(strings.TrimSpace(raw), "*.")
		h, err := model.NormalizeHost(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("exclude: %q is not a host, *.host, IP or CIDR", raw))
			continue
		}
		s.excludeHosts = append(s.excludeHosts, hostPattern{value: h, wildcard: wildcard})
	}

	if len(s.domains) == 0 && len(s.cidrs) == 0 {
		errs = append(errs, errors.New("scope needs at least one domain or cidr"))
	}
	if s.strictIP && len(cfg.CIDRs) == 0 {
		// strict_ip allows only listed ranges; with none, nothing could ever
		// be probed, which is almost certainly a mistake.
		errs = append(errs, errors.New("strict_ip: true requires at least one entry in cidrs"))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("invalid scope:\n%w", err)
	}
	s.hash = s.computeHash()
	return s, nil
}

// parsePrefix accepts "192.0.2.0/24" or a bare address ("192.0.2.7" -> /32).
func parsePrefix(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// computeHash fingerprints the effective scope, independent of list order, so
// a diff can warn when two snapshots were taken with different scopes.
func (s *Scope) computeHash() string {
	var parts []string
	for _, d := range s.domains {
		parts = append(parts, "d:"+d)
	}
	for _, p := range s.cidrs {
		parts = append(parts, "c:"+p.String())
	}
	for _, h := range s.excludeHosts {
		parts = append(parts, fmt.Sprintf("xh:%v:%s", h.wildcard, h.value))
	}
	for _, p := range s.excludeNets {
		parts = append(parts, "xn:"+p.String())
	}
	parts = append(parts, fmt.Sprintf("strict:%v", s.strictIP))
	slices.Sort(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}

// Name returns the scope name.
func (s *Scope) Name() string { return s.name }

// Hash returns the scope fingerprint.
func (s *Scope) Hash() string { return s.hash }

// Domains returns a copy of the root domains, so callers can't mutate the scope.
func (s *Scope) Domains() []string { return slices.Clone(s.domains) }
