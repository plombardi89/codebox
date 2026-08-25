package mutagen

import "testing"

func TestVersionAtLeast(t *testing.T) {
	t.Parallel()

	tests := []struct {
		version string
		minimum string
		want    bool
	}{
		{"0.18.1", "0.12", true},
		{"0.12.0", "0.12", true},
		{"0.12", "0.12", true},
		{"1.0.0", "0.12", true},
		{"0.11.8", "0.12", false},
		{"0.9.0", "0.12", false},
		{"0.18.1-beta", "0.12", true},
		{"0.11.0-beta", "0.12", false},
		// Unparseable input is accepted rather than blocking the user on a
		// version-string format change.
		{"weird", "0.12", true},
		{"", "0.12", true},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			t.Parallel()

			if got := versionAtLeast(tt.version, tt.minimum); got != tt.want {
				t.Errorf("versionAtLeast(%q, %q) = %v, want %v", tt.version, tt.minimum, got, tt.want)
			}
		})
	}
}
