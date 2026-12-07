package cloudinit_test

import (
	"os"
	"os/exec"
	"path/filepath"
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

// TestGenerate_InstallsGHApartFromTheBasePackages: gh is installed in a
// transaction of its own, so that a failure to fetch it cannot cost the base
// set semanage, without which sshd cannot move to port 2222. It comes before
// the SSH setup, so that it is on the box as soon as the box answers on SSH.
func TestGenerate_InstallsGHApartFromTheBasePackages(t *testing.T) {
	out := fullDocument(t)

	if base := findLine(t, out, "dnf install -y '"); strings.Contains(base, "'gh'") {
		t.Errorf("base package install %q installs gh in the same transaction", base)
	}

	assertOrder(t, out,
		"dnf install -y '",
		"dnf install -y gh",
		"semanage port -a -t ssh_port_t -p tcp 2222",
		"systemctl restart sshd",
	)

	if want := `dnf install -y gh || codebox_failed="$codebox_failed gh-install"`; !slices.Contains(
		parseDocument(t, out).RunCmd, want) {
		t.Errorf("runcmd has no entry %q", want)
	}
}

// TestGenerate_PaseoRunsAsAServiceOnLocalhost covers Paseo's unit. It starts
// on every boot and runs the daemon in the foreground, as systemd needs. A
// service gets no login shell's PATH, so the unit's own must reach OpenCode,
// which the daemon runs, and dev's ~/.local/bin, where Paseo and other agents'
// CLIs are installed. The unit sets the address the daemon listens on, the
// box's loopback alone, where neither ~/.paseo/config.json nor a later
// release's default can move it; it sets no other Paseo setting, so the relay
// stays dev's to turn on.
func TestGenerate_PaseoRunsAsAServiceOnLocalhost(t *testing.T) {
	var unit string

	for _, cmd := range parseDocument(t, fullDocument(t)).RunCmd {
		if !strings.Contains(cmd, "> ~/.config/systemd/user/paseo.service") {
			continue
		}

		// The unit is printed as dev, by a printf whose format is quoted
		// within su's quoted script.
		_, printed, _ := strings.Cut(cmd, `printf '\''`)
		printed, _, _ = strings.Cut(printed, `'\'' >`)
		unit = strings.ReplaceAll(printed, `\n`, "\n")
	}

	if unit == "" {
		t.Fatal("no runcmd entry writes paseo.service")
	}

	lines := strings.Split(unit, "\n")

	for _, want := range []string{
		"ExecStart=/home/dev/.local/bin/paseo daemon run",
		"Environment=PASEO_LISTEN=127.0.0.1:6767",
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

	if strings.Count(unit, "PASEO_") != 1 {
		t.Errorf("paseo.service sets a Paseo setting besides its listen address:\n%s", unit)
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

	// The runcmd entry that writes the profile script, run with the script
	// put under the test's directory.
	const profile = "/etc/profile.d/local-bin.sh"

	var write string

	for _, cmd := range parseDocument(t, fullDocument(t)).RunCmd {
		if strings.HasSuffix(cmd, "> "+profile) {
			write = cmd
		}
	}

	if write == "" {
		t.Fatalf("no runcmd entry writes %s", profile)
	}

	written := filepath.Join(t.TempDir(), "local-bin.sh")

	if out, err := exec.CommandContext(t.Context(), shell, "-c",
		strings.Replace(write, profile, written, 1)).CombinedOutput(); err != nil {
		t.Fatalf("writing the profile script: %v: %s", err, out)
	}

	data, err := os.ReadFile(written)
	if err != nil {
		t.Fatal(err)
	}

	script := string(data)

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
