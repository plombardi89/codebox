package cloudinit_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/cloudinit"
)

// TestGenerate_RuncmdReportsFailedSteps runs the rendered runcmd and checks
// its exit status, which is what 'cloud-init status' reports. The script runs
// without -e, so a failed step neither stops it nor, unless it is the last,
// decides its exit status: each required step has to record its own failure
// for the last one to report. Whatever fails, the guest agent -- the way in
// when the tailnet join fails -- and the upgrade still run.
func TestGenerate_RuncmdReportsFailedSteps(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh and scripts that run by their #! line")
	}

	full := cloudinit.Config{
		TailScaleAuth: authKey,
		BoxName:       "mybox",
		ExtraPackages: []string{"python3"},
		GuestAgent:    true,
	}

	for _, tt := range []struct {
		name   string
		cfg    cloudinit.Config
		fail   []string // patterns for the stubbed calls that fail, as "command args"
		failed string   // the steps reported as failed; empty if setup succeeds
		joins  int      // 'tailscale up' attempts
	}{
		{name: "everything succeeds", cfg: full, joins: 1},
		{name: "a minimal config succeeds", cfg: cloudinit.Config{TailScaleAuth: authKey}, joins: 1},
		{
			name:   "sshd cannot be turned off",
			cfg:    full,
			fail:   []string{"systemctl mask sshd.service sshd.socket"},
			failed: "sshd-off",
			joins:  1,
		},
		{
			name:   "the guest agent does not start",
			cfg:    full,
			fail:   []string{"systemctl enable --now qemu-guest-agent"},
			failed: "guest-agent",
			joins:  1,
		},
		{
			name:   "the tailnet join fails",
			cfg:    full,
			fail:   []string{"tailscale up *"},
			failed: "tailscale-join",
			joins:  5,
		},
		{
			name:   "Tailscale does not install",
			cfg:    full,
			fail:   []string{"curl *tailscale.com/install.sh", "tailscale up *"},
			failed: "tailscale-install tailscale-join",
			joins:  5,
		},
		{
			name:   "the GitHub CLI does not install",
			cfg:    full,
			fail:   []string{"dnf install -y gh"},
			failed: "gh-install",
			joins:  1,
		},
		{
			name:   "the OpenCode service does not start",
			cfg:    full,
			fail:   []string{"su *start opencode-serve.service"},
			failed: "opencode-service",
			joins:  1,
		},
		{
			name:   "OpenCode never answers",
			cfg:    full,
			fail:   []string{"curl *127.0.0.1:4096/global/health"},
			failed: "opencode-health",
			joins:  1,
		},
		{
			name:   "the OpenCode unit is not written",
			cfg:    full,
			fail:   []string{"su *ExecStart=/home/dev/.opencode/bin/opencode serve*"},
			failed: "opencode-unit",
			joins:  1,
		},
		{
			name:   "Herdr does not install",
			cfg:    full,
			fail:   []string{"su *herdr.dev/install.sh*"},
			failed: "herdr-install",
			joins:  1,
		},
		{
			name:   "Herdr's OpenCode integration does not install",
			cfg:    full,
			fail:   []string{"su *herdr integration install opencode"},
			failed: "herdr-opencode",
			joins:  1,
		},
		{
			name:   "Node.js does not install",
			cfg:    full,
			fail:   []string{"dnf install -y nodejs npm"},
			failed: "paseo-node",
			joins:  1,
		},
		{
			name:   "Paseo does not install",
			cfg:    full,
			fail:   []string{"su *@getpaseo/cli*"},
			failed: "paseo-install",
			joins:  1,
		},
		{
			name:   "the Paseo unit is not written",
			cfg:    full,
			fail:   []string{"su *ExecStart=/home/dev/.local/bin/paseo daemon run*"},
			failed: "paseo-unit",
			joins:  1,
		},
		{
			name:   "the Paseo service does not start",
			cfg:    full,
			fail:   []string{"su *start paseo.service"},
			failed: "paseo-service",
			joins:  1,
		},
		{
			name:   "Paseo never answers",
			cfg:    full,
			fail:   []string{"curl *127.0.0.1:6767/api/health"},
			failed: "paseo-health",
			joins:  1,
		},
		{
			name:   "Herdr and Paseo both fail",
			cfg:    full,
			fail:   []string{"su *herdr.dev/install.sh*", "su *start paseo.service"},
			failed: "herdr-install paseo-service",
			joins:  1,
		},
		{
			name:   "the dev user does not linger",
			cfg:    full,
			fail:   []string{"loginctl enable-linger dev"},
			failed: "linger",
			joins:  1,
		},
		{
			name:  "Go and the shell setup are best-effort",
			cfg:   full,
			fail:  []string{"curl *go.dev/dl/*", "su *ohmyzsh*", "usermod *"},
			joins: 1,
		},
		{
			name:  "profile packages are best-effort",
			cfg:   full,
			fail:  []string{"dnf install -y --skip-unavailable *"},
			joins: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			userData, err := cloudinit.Generate(tt.cfg, discardLogger())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}

			run := runRuncmd(t, shell, userData, tt.fail)

			wantStderr := ""
			if tt.failed != "" {
				wantStderr = "codebox setup failed: " + tt.failed + "; see /var/log/cloud-init-output.log\n"
			}

			if run.stderr != wantStderr {
				t.Errorf("stderr = %q, want %q", run.stderr, wantStderr)
			}

			if (run.err != nil) != (tt.failed != "") {
				t.Errorf("runcmd exited with %v, want a failure: %t", run.err, tt.failed != "")
			}

			calls := []string{
				"systemctl mask sshd.service sshd.socket",
				"systemd-run --unit=codebox-upgrade --description=codebox deferred package upgrade dnf -y upgrade",
				// Go for the box's own architecture.
				"curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/go.tar.gz " +
					"https://go.dev/dl/go" + boxsetup.GoVersion + ".linux-amd64.tar.gz",
			}

			if tt.cfg.GuestAgent {
				calls = append(calls, "systemctl enable --now qemu-guest-agent")
			}

			for _, call := range calls {
				if !slices.Contains(run.calls, call) {
					t.Errorf("%q was not run; calls:\n%s", call, strings.Join(run.calls, "\n"))
				}
			}

			var joins int

			for _, call := range run.calls {
				if strings.HasPrefix(call, "tailscale up ") {
					joins++
				}
			}

			if joins != tt.joins {
				t.Errorf("'tailscale up' ran %d times, want %d", joins, tt.joins)
			}
		})
	}
}

// TestGenerate_RuncmdWaitsForTheServices: starting a service succeeds whether
// or not its daemon then comes up, so OpenCode and Paseo are each asked for
// their health until they answer -- once, when they do at once -- and for a
// minute at most, 30 tries 2 seconds apart, before the setup reports them.
func TestGenerate_RuncmdWaitsForTheServices(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh and scripts that run by their #! line")
	}

	userData, err := cloudinit.Generate(cloudinit.Config{TailScaleAuth: authKey}, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	for _, health := range []string{
		"curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:4096/global/health",
		"curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:6767/api/health",
	} {
		for fails, want := range map[bool]int{false: 1, true: 30} {
			var fail []string
			if fails {
				fail = []string{health}
			}

			run := runRuncmd(t, shell, userData, fail)

			var asked, slept int

			for _, call := range run.calls {
				switch call {
				case health:
					asked++
				case "sleep 2":
					slept++
				}
			}

			if asked != want {
				t.Errorf("%q ran %d times when the service answers: %t, want %d", health, asked, !fails, want)
			}

			if fails && slept < want-1 {
				t.Errorf("%d sleeps between %d tries of %q, want them 2 seconds apart", slept, want, health)
			}
		}
	}
}

// runcmdRun is what one run of the runcmd script left behind.
type runcmdRun struct {
	err    error // nil if the script exited 0
	stderr string
	calls  []string // each stubbed command run, as "command args"
}

// stub stands in for every command the runcmd script runs outside the shell.
// It records its call and fails if the call matches a pattern in the fail
// file. It uses shell builtins alone, as PATH holds nothing but the stubs.
const stub = `
printf '%s\n' "${0##*/} $*" >> "$STUB_LOG"
while IFS= read -r pattern; do
	case "${0##*/} $*" in
	$pattern) exit 1 ;;
	esac
done < "$STUB_FAIL"
exit 0
`

// absoluteRedirect matches a redirection to an absolute path: a write the
// shell makes itself, so no stub can keep it off the host.
var absoluteRedirect = regexp.MustCompile(`(>>?)[ \t]*(/[^\s;&|<>()]+)`)

// runRuncmd runs the runcmd entries of userData as cloud-init does: one per
// line, in order, as a single /bin/sh script. Every command the script runs is
// a stub, and PATH holds nothing else, so a command left without a stub fails
// as not found rather than reaching the host. Redirections to absolute paths
// are moved under the test's directory.
func runRuncmd(t *testing.T, shell, userData string, fail []string) runcmdRun {
	t.Helper()

	var doc struct {
		RunCmd []string `yaml:"runcmd"`
	}

	if err := yaml.Unmarshal([]byte(userData), &doc); err != nil {
		t.Fatalf("parsing user-data: %v", err)
	}

	root := t.TempDir()
	bin := filepath.Join(root, "bin")

	for _, name := range []string{
		"curl", "dnf", "loginctl", "rm", "sh", "sleep", "ssh-keygen", "su",
		"systemctl", "systemd-run", "tailscale", "tar", "usermod",
	} {
		writeFile(t, filepath.Join(bin, name), "#!"+shell+"\n"+stub, 0o755)
	}

	// The box is an x86_64 machine.
	writeFile(t, filepath.Join(bin, "uname"), "#!"+shell+"\nprintf 'x86_64\\n'\n"+stub, 0o755)

	var script strings.Builder

	script.WriteString("#!/bin/sh\n")

	for _, cmd := range doc.RunCmd {
		script.WriteString(cmd + "\n")
	}

	sandboxed := absoluteRedirect.ReplaceAllStringFunc(script.String(), func(redirect string) string {
		m := absoluteRedirect.FindStringSubmatch(redirect)
		target := filepath.Join(root, "fs", m[2])

		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}

		return m[1] + " '" + target + "'"
	})

	scriptPath := filepath.Join(root, "runcmd")
	logPath := filepath.Join(root, "calls")
	failPath := filepath.Join(root, "fail")

	writeFile(t, scriptPath, sandboxed, 0o600)

	var patterns strings.Builder

	for _, pattern := range fail {
		patterns.WriteString(pattern + "\n")
	}

	writeFile(t, failPath, patterns.String(), 0o600)

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	var stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, shell, scriptPath)
	cmd.Dir = root
	cmd.Env = []string{"PATH=" + bin, "HOME=" + root, "STUB_LOG=" + logPath, "STUB_FAIL=" + failPath}
	cmd.Stderr = &stderr

	err := cmd.Run()

	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("running the runcmd script: %v", err)
	}

	calls, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatalf("reading the stubs' calls: %v", readErr)
	}

	return runcmdRun{
		err:    err,
		stderr: stderr.String(),
		calls:  strings.Split(strings.TrimSuffix(string(calls), "\n"), "\n"),
	}
}

func writeFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
}
