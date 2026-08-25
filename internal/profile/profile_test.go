package profile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/plombardi89/codebox/internal/profile"
)

func TestLoad_Valid(t *testing.T) {
	dir := t.TempDir()

	profDir := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	content := []byte("packages:\n  - nodejs\n  - docker\n  - python3\n")
	if err := os.WriteFile(filepath.Join(profDir, "webdev.yaml"), content, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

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

func TestLoad_EmptyPackages(t *testing.T) {
	dir := t.TempDir()

	profDir := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	content := []byte("packages: []\n")
	if err := os.WriteFile(filepath.Join(profDir, "empty.yaml"), content, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	p, err := profile.Load(dir, "empty")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(p.Packages) != 0 {
		t.Errorf("got %d packages, want 0", len(p.Packages))
	}
}

func TestLoad_MissingFile(t *testing.T) {
	dir := t.TempDir()

	_, err := profile.Load(dir, "nonexistent")
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestLoad_MalformedYAML(t *testing.T) {
	dir := t.TempDir()

	profDir := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	content := []byte("packages: [not valid yaml!!!{{{")
	if err := os.WriteFile(filepath.Join(profDir, "bad.yaml"), content, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	_, err := profile.Load(dir, "bad")
	if err == nil {
		t.Fatal("expected error for malformed YAML, got nil")
	}
}

func TestLoad_EmptyName(t *testing.T) {
	dir := t.TempDir()

	_, err := profile.Load(dir, "")
	if err == nil {
		t.Fatal("expected error for empty name, got nil")
	}
}

func TestDir(t *testing.T) {
	got := profile.Dir("/home/user/.codebox")

	want := filepath.Join("/home/user/.codebox", "profiles")
	if got != want {
		t.Errorf("Dir() = %q, want %q", got, want)
	}
}

func TestPath(t *testing.T) {
	got := profile.Path("/home/user/.codebox", "webdev")

	want := filepath.Join("/home/user/.codebox", "profiles", "webdev.yaml")
	if got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
}

// TestLoad_RejectsPathTraversal covers reading an arbitrary file via
// --profile: the name was joined onto the profiles directory unvalidated.
func TestLoad_RejectsPathTraversal(t *testing.T) {
	dataDir := t.TempDir()

	attacks := []string{
		"../../../etc/passwd",
		"..",
		"../secret",
		"/etc/passwd",
		`..\..\secret`,
		"foo/bar",
		"",
	}

	for _, name := range attacks {
		if _, err := profile.Load(dataDir, name); err == nil {
			t.Errorf("Load(%q) = nil error, want a rejection", name)
		}
	}
}

// TestLoad_RejectsUnknownFields covers a silent-failure mode: a mistyped key
// such as "packagess:" previously parsed cleanly and produced an empty
// profile, so the box came up missing every tool the user asked for.
func TestLoad_RejectsUnknownFields(t *testing.T) {
	dataDir := t.TempDir()
	profilesDir := profile.Dir(dataDir)

	if err := os.MkdirAll(profilesDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	typos := map[string]string{
		"typo-plural":   "packagess:\n  - git\n",
		"typo-singular": "package:\n  - git\n",
		"wrong-key":     "pkgs:\n  - git\n",
	}

	for name, content := range typos {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(profilesDir, name+".yaml")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("writing profile: %v", err)
			}

			if _, err := profile.Load(dataDir, name); err == nil {
				t.Errorf("Load(%q) = nil error, want a rejection for the mistyped key", name)
			}
		})
	}
}

func TestLoad_EmptyFileIsValid(t *testing.T) {
	dataDir := t.TempDir()
	profilesDir := profile.Dir(dataDir)

	if err := os.MkdirAll(profilesDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(filepath.Join(profilesDir, "empty.yaml"), nil, 0o600); err != nil {
		t.Fatalf("writing profile: %v", err)
	}

	p, err := profile.Load(dataDir, "empty")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if len(p.Packages) != 0 {
		t.Errorf("Packages = %v, want empty", p.Packages)
	}
}
