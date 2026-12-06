package provider_test

import (
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

func TestNormaliseCIDR(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		// A bare address is the common case: users paste an IP, not a prefix.
		{name: "bare IPv4 becomes a single host", input: "203.0.113.7", want: "203.0.113.7/32"},
		{name: "bare IPv6 becomes a single host", input: "2001:db8::1", want: "2001:db8::1/128"},
		{name: "canonical IPv4 prefix is unchanged", input: "203.0.113.0/24", want: "203.0.113.0/24"},
		{name: "canonical IPv6 prefix is unchanged", input: "2001:db8::/32", want: "2001:db8::/32"},
		{name: "allow-any is preserved", input: "0.0.0.0/0", want: "0.0.0.0/0"},
		// An IPv4-mapped IPv6 range denotes IPv4 addresses, and a provider
		// may apply it as the IPv4 range it maps; it is normalised to that
		// range, so it is checked and stored as what it grants.
		{name: "mapped bare address is IPv4", input: "::ffff:203.0.113.7", want: "203.0.113.7/32"},
		{name: "mapped host is IPv4", input: "::ffff:203.0.113.7/128", want: "203.0.113.7/32"},
		{name: "mapped range is IPv4", input: "::ffff:203.0.113.0/120", want: "203.0.113.0/24"},
		{name: "mapped /96 is every IPv4 address", input: "::ffff:0.0.0.0/96", want: "0.0.0.0/0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := provider.NormaliseCIDR(tt.input)
			if err != nil {
				t.Fatalf("NormaliseCIDR(%q) = %v, want nil", tt.input, err)
			}

			if got != tt.want {
				t.Errorf("NormaliseCIDR(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNormaliseCIDR_Rejects(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		"",
		"not-an-ip",
		// Host bits set: ambiguous between one address and 256, so rejected
		// rather than silently widened.
		"203.0.113.7/24",
		"2001:db8::1/32",
		// A mapped range shorter than /96 reaches beyond IPv4.
		"::ffff:0.0.0.0/80",
		"::ffff:0:0/95",
	} {
		t.Run(input, func(t *testing.T) {
			t.Parallel()

			if _, err := provider.NormaliseCIDR(input); err == nil {
				t.Errorf("NormaliseCIDR(%q) = nil error, want a rejection", input)
			}
		})
	}
}

func TestCoversEverything(t *testing.T) {
	t.Parallel()

	for cidr, want := range map[string]bool{
		"0.0.0.0/0":         true,
		"::/0":              true,
		"0.0.0.0/1":         false,
		"203.0.113.0/24":    false,
		"2001:db8::/32":     false,
		"not-a-cidr":        false,
		"203.0.113.7/32":    false,
		"::ffff:0.0.0.0/0":  true,
		"::ffff:0.0.0.0/96": true,
		"::ffff:0.0.0.0/97": false,
	} {
		if got := provider.CoversEverything(cidr); got != want {
			t.Errorf("CoversEverything(%q) = %v, want %v", cidr, got, want)
		}
	}
}

// TestNormaliseCIDR_MappedEverythingNeedsConfirmation: every IPv4 address,
// written as an IPv4-mapped range, is still recognised as the whole internet
// once normalised, so it cannot skip the confirmation 0.0.0.0/0 needs.
func TestNormaliseCIDR_MappedEverythingNeedsConfirmation(t *testing.T) {
	t.Parallel()

	cidr, err := provider.NormaliseCIDR("::ffff:0.0.0.0/96")
	if err != nil {
		t.Fatalf("NormaliseCIDR: %v", err)
	}

	if !provider.CoversEverything(cidr) {
		t.Errorf("CoversEverything(%q) = false, want true", cidr)
	}
}
