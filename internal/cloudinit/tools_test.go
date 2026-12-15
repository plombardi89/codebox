package cloudinit_test

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/plombardi89/codebox/internal/boxsetup/setuptest"
	"github.com/plombardi89/codebox/internal/cloudinit"
)

func fullConfig() cloudinit.Config {
	return cloudinit.Config{TailScaleAuth: authKey, BoxName: "mybox", ExtraPackages: []string{"python3"}}
}

func generate(t *testing.T, cfg cloudinit.Config) string {
	t.Helper()

	out, err := cloudinit.Generate(cfg)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	return out
}

// document is the part of the user-data these tests read.
type document struct {
	WriteFiles []struct {
		Path        string `yaml:"path"`
		Permissions string `yaml:"permissions"`
		Content     string `yaml:"content"`
	} `yaml:"write_files"`
	RunCmd []string       `yaml:"runcmd"`
	Other  map[string]any `yaml:",inline"`
}

func documentFor(t *testing.T, cfg cloudinit.Config) document {
	t.Helper()

	var doc document
	if err := yaml.Unmarshal([]byte(generate(t, cfg)), &doc); err != nil {
		t.Fatalf("parsing user-data: %v", err)
	}

	return doc
}

// runScript joins the decoded commands as cloud-init does, one per line in
// a single shell. Tests see shell quoting, independent of YAML escaping.
func runScript(t *testing.T, cfg cloudinit.Config) string {
	t.Helper()

	return strings.Join(documentFor(t, cfg).RunCmd, "\n")
}

// TestGenerate_InstallsGHApartFromTheBasePackages: gh is installed in a
// transaction of its own, so that a failure to fetch it cannot cost the base
// set. It comes before the rest of the setup, so that it is on the box as
// soon as the box answers on SSH.
func TestGenerate_InstallsGHApartFromTheBasePackages(t *testing.T) {
	doc := documentFor(t, fullConfig())
	out := strings.Join(doc.RunCmd, "\n")

	if base := findLine(t, out, "dnf install -y '"); strings.Contains(base, "'gh'") {
		t.Errorf("base package install %q installs gh in the same transaction", base)
	}

	assertOrder(t, out,
		"dnf install -y '",
		"dnf install -y gh",
		"opencode.ai/install",
	)

	if want := `dnf install -y gh || codebox_failed="$codebox_failed gh-install"`; !slices.Contains(doc.RunCmd, want) {
		t.Errorf("runcmd has no entry %q", want)
	}
}

// boxsetup tests the unit file itself. A VM must also start the service
// and wait for its loopback endpoint before installing profile packages.
func TestGenerate_PaseoRunsAsAServiceOnLocalhost(t *testing.T) {
	assertOrder(t, runScript(t, fullConfig()),
		"paseo-unit",
		"systemctl --user start paseo.service",
		"curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:6767/api/health",
		"dnf install -y --skip-unavailable",
	)
}

// TestGenerate_PutsLocalBinOnThePath runs the profile script that puts
// ~/.local/bin, where Herdr and Paseo are installed, on the PATH of login
// shells: zsh, unlike Fedora's bash, does not. A PATH that has it already is
// left as it is.
func TestGenerate_PutsLocalBinOnThePath(t *testing.T) {
	s := setuptest.New(t)
	if run := s.Run(t, runScript(t, fullConfig())); run.Err != nil {
		t.Fatalf("runcmd: %v: %s", run.Err, run.Stderr)
	}

	profile := filepath.Join(s.Root, "etc/profile.d/local-bin.sh")

	for path, want := range map[string]string{
		"/usr/bin":                      "/home/dev/.local/bin:/usr/bin",
		"/home/dev/.local/bin:/usr/bin": "/home/dev/.local/bin:/usr/bin",
		"/usr/bin:/home/dev/.local/bin": "/usr/bin:/home/dev/.local/bin",
	} {
		cmd := exec.CommandContext(t.Context(), s.Sh, "-c", `. "$1" && printf %s "$PATH"`, "sh", profile)
		cmd.Env = []string{"PATH=" + path, "HOME=/home/dev"}

		got, err := cmd.Output()
		if err != nil {
			t.Fatalf("running the profile script: %v", err)
		}

		if string(got) != want {
			t.Errorf("PATH %q became %q, want %q", path, got, want)
		}
	}
}
