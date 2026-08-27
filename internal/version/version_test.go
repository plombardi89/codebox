package version_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/version"
)

func TestGet_AlwaysPopulatesFields(t *testing.T) {
	t.Parallel()

	info := version.Get()

	// Without ldflags these fall back to build info or the Unknown sentinel,
	// but they must never be empty: an unidentifiable build is a bug.
	if info.Version == "" {
		t.Error("Version is empty; expected a value or the Unknown sentinel")
	}

	if info.Commit == "" {
		t.Error("Commit is empty; expected a value or the Unknown sentinel")
	}

	if info.Date == "" {
		t.Error("Date is empty; expected a value or the Unknown sentinel")
	}

	if info.GoVersion != runtime.Version() {
		t.Errorf("GoVersion = %q, want %q", info.GoVersion, runtime.Version())
	}

	want := runtime.GOOS + "/" + runtime.GOARCH
	if info.Platform != want {
		t.Errorf("Platform = %q, want %q", info.Platform, want)
	}
}

func TestInfoString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		info        version.Info
		wantSubstrs []string
		notSubstr   string
	}{
		{
			name: "clean build",
			info: version.Info{
				Version:   "v1.2.3",
				Commit:    "abc123",
				Date:      "2026-01-01T00:00:00Z",
				GoVersion: "go1.26.7",
				Platform:  "linux/amd64",
			},
			wantSubstrs: []string{"codebox v1.2.3", "abc123", "2026-01-01T00:00:00Z", "go1.26.7", "linux/amd64"},
			notSubstr:   "dirty",
		},
		{
			name: "modified working tree is marked dirty",
			info: version.Info{
				Version:  "v1.2.3",
				Commit:   "abc123",
				Modified: true,
			},
			wantSubstrs: []string{"abc123 (dirty)"},
		},
		{
			// Appending "(dirty)" to an unknown commit would be misleading.
			name: "unknown commit is never marked dirty",
			info: version.Info{
				Version:  "v1.2.3",
				Commit:   version.Unknown,
				Modified: true,
			},
			notSubstr: "dirty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := tt.info.String()

			for _, want := range tt.wantSubstrs {
				if !strings.Contains(got, want) {
					t.Errorf("String() = %q, want it to contain %q", got, want)
				}
			}

			if tt.notSubstr != "" && strings.Contains(got, tt.notSubstr) {
				t.Errorf("String() = %q, want it NOT to contain %q", got, tt.notSubstr)
			}
		})
	}
}

func TestInfoString_EndsWithNewline(t *testing.T) {
	t.Parallel()

	// The root command uses this verbatim as its version template, so a
	// trailing newline is required for well-formed `codebox --version` output.
	got := version.Info{Version: "v1"}.String()
	if !strings.HasSuffix(got, "\n") {
		t.Errorf("String() = %q, want it to end with a newline", got)
	}
}
