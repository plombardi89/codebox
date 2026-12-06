package provider_test

import (
	"strings"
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
		"203.0.113.999",
		"203.0.113.0/33",
		"203.0.113.0/-1",
		// Host bits set: ambiguous between one address and 256, so rejected
		// rather than silently widened.
		"203.0.113.7/24",
		"2001:db8::1/32",
		"example.com",
		"203.0.113.0 /24",
	} {
		t.Run(input, func(t *testing.T) {
			t.Parallel()

			if _, err := provider.NormaliseCIDR(input); err == nil {
				t.Errorf("NormaliseCIDR(%q) = nil error, want a rejection", input)
			}
		})
	}
}

// TestNormaliseCIDR_ErrorNamesTheInput keeps the failure actionable when a
// user is mid-incident trying to restore access to a box.
func TestNormaliseCIDR_ErrorNamesTheInput(t *testing.T) {
	t.Parallel()

	_, err := provider.NormaliseCIDR("bogus")
	if err == nil {
		t.Fatal("expected an error")
	}

	if !strings.Contains(err.Error(), "bogus") {
		t.Errorf("error %q does not name the offending input", err)
	}
}

// TestAllowAnyCIDR_IsTheFullInternet pins the constant: it is used to gate a
// deliberately dangerous option and must not drift.
func TestAllowAnyCIDR_IsTheFullInternet(t *testing.T) {
	t.Parallel()

	if provider.AllowAnyCIDR != "0.0.0.0/0" {
		t.Errorf("AllowAnyCIDR = %q, want 0.0.0.0/0", provider.AllowAnyCIDR)
	}

	got, err := provider.NormaliseCIDR(provider.AllowAnyCIDR)
	if err != nil {
		t.Fatalf("AllowAnyCIDR is not itself a valid CIDR: %v", err)
	}

	if got != provider.AllowAnyCIDR {
		t.Errorf("AllowAnyCIDR normalised to %q, want it unchanged", got)
	}
}

func TestCoversEverything(t *testing.T) {
	t.Parallel()

	for cidr, want := range map[string]bool{
		"0.0.0.0/0":        true,
		"::/0":             true,
		"0.0.0.0/1":        false,
		"203.0.113.0/24":   false,
		"2001:db8::/32":    false,
		"not-a-cidr":       false,
		"203.0.113.7/32":   false,
		"::ffff:0.0.0.0/0": true,
	} {
		if got := provider.CoversEverything(cidr); got != want {
			t.Errorf("CoversEverything(%q) = %v, want %v", cidr, got, want)
		}
	}
}
