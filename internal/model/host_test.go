package model

import "testing"

// Table-driven tests are the idiomatic Go style: one slice of cases, one loop,
// and t.Run gives each case its own name in the output.
func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "Example.COM", want: "example.com"},
		{in: "  www.example.com.  ", want: "www.example.com"},
		{in: "*.api.example.com", want: "api.example.com"},
		{in: "_dmarc.example.com", want: "_dmarc.example.com"},
		{in: "xn--bcher-kva.example", want: "xn--bcher-kva.example"},
		{in: "", wantErr: true},
		{in: "bad name.example.com", wantErr: true},
		{in: "-start.example.com", wantErr: true},
		{in: "a..b", wantErr: true},
		{in: "*.*.example.com", wantErr: true},
		{in: "example.com/path", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := NormalizeHost(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("NormalizeHost(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("NormalizeHost(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsSubdomainOf(t *testing.T) {
	tests := []struct {
		host, domain string
		want         bool
	}{
		{"example.com", "example.com", true},
		{"a.b.example.com", "example.com", true},
		{"notexample.com", "example.com", false},
		{"example.com.evil.net", "example.com", false},
		{"com", "example.com", false},
	}
	for _, tt := range tests {
		if got := IsSubdomainOf(tt.host, tt.domain); got != tt.want {
			t.Errorf("IsSubdomainOf(%q, %q) = %v, want %v", tt.host, tt.domain, got, tt.want)
		}
	}
}
