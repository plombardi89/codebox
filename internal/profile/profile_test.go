package profile_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/profile"
)

// writeProfile writes <dataDir>/profiles/<name>.yaml.
func writeProfile(t *testing.T, dataDir, name, content string) {
	t.Helper()

	dir := filepath.Join(dataDir, "profiles")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(content), 0o600); err != nil {
		t.Fatalf("writing profile: %v", err)
	}
}

func TestLoad_Valid(t *testing.T) {
	dir := t.TempDir()
	writeProfile(t, dir, "webdev", "packages:\n  - nodejs\n  - docker\n  - python3\n")

	p, err := profile.Load(dir, "webdev")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []string{"nodejs", "docker", "python3"}
	if len(p.Packages) != len(want) {
		t.Fatalf("got %d packages, want %d", len(p.Packages), len(want))
	}

	for i, pkg := range want {
		if p.Packages[i] != pkg {
			t.Errorf("Packages[%d] = %q, want %q", i, p.Packages[i], pkg)
		}
	}
}

func TestLoad_MissingFile(t *testing.T) {
	dir := t.TempDir()

	_, err := profile.Load(dir, "nonexistent")
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

// TestLoad_RejectsUnknownFields covers a silent-failure mode: a mistyped key
// such as "packagess:" previously parsed cleanly and produced an empty
// profile, so the box came up missing every tool the user asked for.
func TestLoad_RejectsUnknownFields(t *testing.T) {
	dataDir := t.TempDir()
	writeProfile(t, dataDir, "typo", "packagess:\n  - git\n")

	if _, err := profile.Load(dataDir, "typo"); err == nil {
		t.Error("Load = nil error, want a rejection for the mistyped key")
	}
}

func TestLoad_EmptyFileIsValid(t *testing.T) {
	dataDir := t.TempDir()
	writeProfile(t, dataDir, "empty", "")

	p, err := profile.Load(dataDir, "empty")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if len(p.Packages) != 0 {
		t.Errorf("Packages = %v, want empty", p.Packages)
	}
}

// TestValidateName: a profile's name is recorded in a label on every
// resource of a box, so it is what every provider's labels can hold; any
// other is refused before anything is read.
func TestValidateName(t *testing.T) {
	for _, name := range []string{"go", "Py3", "web.dev_2-x", "a", strings.Repeat("a", 63)} {
		if err := profile.ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) = %v, want it taken", name, err)
		}
	}

	for _, name := range []string{"", "-go", "go-", ".hidden", "a b", "../etc/passwd", "x/y", "é", strings.Repeat("a", 64)} {
		if err := profile.ValidateName(name); err == nil {
			t.Errorf("ValidateName(%q) accepted it", name)
		}

		if _, err := profile.Load(t.TempDir(), name); err == nil || !strings.Contains(err.Error(), "invalid profile name") {
			t.Errorf("Load(%q) = %v, want the name refused", name, err)
		}
	}
}
