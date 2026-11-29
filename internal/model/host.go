package model

import (
	"fmt"
	"regexp"
	"strings"
)

// hostRE accepts LDH labels (plus '_', which shows up in real DNS such as
// _dmarc). Unicode names must already be punycode (xn--...).
var hostRE = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$`)

// NormalizeHost canonicalizes a hostname so the same asset always has the
// same key: lowercase, no surrounding space, no trailing dot, no leading "*.".
//
// Go functions return errors as ordinary values; callers decide what to do
// with an invalid name instead of the program panicking.
func NormalizeHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "*.")
	if h == "" || len(h) > 253 || !hostRE.MatchString(h) {
		return "", fmt.Errorf("invalid hostname %q", raw)
	}
	return h, nil
}

// IsSubdomainOf reports whether host equals domain or sits under it.
// Both arguments must already be normalized. The "." check stops
// "notexample.com" from matching "example.com".
func IsSubdomainOf(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}
