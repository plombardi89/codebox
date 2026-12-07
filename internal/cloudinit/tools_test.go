package cloudinit_test

import (
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/plombardi89/codebox/internal/cloudinit"
)

// fullDocument renders the user-data of a box with every option set.
func fullDocument(t *testing.T) string {
	t.Helper()

	out, err := cloudinit.Generate(cloudinit.Config{
		SSHPubKey:     pubKey,
		TailScaleAuth: "tskey-auth-example",
		BoxName:       "mybox",
		ExtraPackages: []string{"python3"},
	}, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	return out
}

// document is the part of the user-data these tests read.
type document struct {
	WriteFiles []struct {
		Path    string `yaml:"path"`
		Content string `yaml:"content"`
	} `yaml:"write_files"`
	RunCmd []string `yaml:"runcmd"`
}

func parseDocument(t *testing.T, out string) document {
	t.Helper()

	var doc document
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("parsing user-data: %v", err)
	}

	return doc
}

// TestGenerate_InstallsGHWithTheBasePackages: gh comes with the base set,
// which is installed before SSH is set up, so that it is on the box as soon as
// the box answers on SSH, not only once the rest of the setup has finished.
func TestGenerate_InstallsGHWithTheBasePackages(t *testing.T) {
	if base := findLine(t, fullDocument(t), "dnf install -y '"); !strings.Contains(base, "'gh'") {
		t.Errorf("base package install %q does not install gh", base)
	}
}

// TestGenerate_PaseoRunsAsAServiceOnLocalhost covers Paseo's unit. It starts
// on every boot and runs the daemon in the foreground, as systemd needs. A
// service gets no login shell's PATH, so the unit's own must reach OpenCode,
// which the daemon runs, and dev's ~/.local/bin, where Paseo and other agents'
// CLIs are installed. Nothing in it sets a listen address or turns the relay
// on, so the daemon keeps Paseo's defaults: 127.0.0.1:6767, no relay.
func TestGenerate_PaseoRunsAsAServiceOnLocalhost(t *testing.T) {
	var unit string

	for _, cmd := range parseDocument(t, fullDocument(t)).RunCmd {
		if !strings.Contains(cmd, "> ~/.config/systemd/user/paseo.service") {
			continue
		}

		_, printed, _ := strings.Cut(cmd, `printf "`)
		printed, _, _ = strings.Cut(printed, `" >`)
		unit = strings.ReplaceAll(printed, `\n`, "\n")
	}

	if unit == "" {
		t.Fatal("no runcmd entry writes paseo.service")
	}

	lines := strings.Split(unit, "\n")

	for _, want := range []string{
		"ExecStart=/home/dev/.local/bin/paseo daemon run",
		"Restart=on-failure",
		"WantedBy=default.target",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("paseo.service has no line %q:\n%s", want, unit)
		}
	}

	var path []string

	for _, line := range lines {
		if value, ok := strings.CutPrefix(line, "Environment=PATH="); ok {
			path = strings.Split(value, ":")
		}
	}

	for _, dir := range []string{"/home/dev/.local/bin", "/home/dev/.opencode/bin", "/usr/bin"} {
		if !slices.Contains(path, dir) {
			t.Errorf("paseo.service's PATH %q does not include %s", path, dir)
		}
	}

	if strings.Contains(unit, "PASEO_") {
		t.Errorf("paseo.service overrides a Paseo setting; the daemon must keep its defaults:\n%s", unit)
	}
}

// TestGenerate_PutsLocalBinOnThePath runs the profile script that puts
// ~/.local/bin, where Herdr and Paseo are installed, on the PATH of login
// shells: zsh, unlike Fedora's bash, does not. A PATH that has it already is
// left as it is.
func TestGenerate_PutsLocalBinOnThePath(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}

	var script string

	for _, f := range parseDocument(t, fullDocument(t)).WriteFiles {
		if f.Path == "/etc/profile.d/local-bin.sh" {
			script = f.Content
		}
	}

	if script == "" {
		t.Fatal("no /etc/profile.d/local-bin.sh is written")
	}

	for path, want := range map[string]string{
		"/usr/bin":                      "/home/dev/.local/bin:/usr/bin",
		"/home/dev/.local/bin:/usr/bin": "/home/dev/.local/bin:/usr/bin",
		"/usr/bin:/home/dev/.local/bin": "/usr/bin:/home/dev/.local/bin",
	} {
		cmd := exec.CommandContext(t.Context(), shell, "-c", script+`printf %s "$PATH"`)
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
