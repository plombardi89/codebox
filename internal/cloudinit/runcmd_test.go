package cloudinit_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/boxsetup/setuptest"
	"github.com/plombardi89/codebox/internal/cloudinit"
)

// TestGenerate_RuncmdReportsFailedSteps runs the rendered runcmd and checks
// its exit status, which is what 'cloud-init status' reports. The script runs
// without -e, so a failed step neither stops it nor, unless it is the last,
// decides its exit status: each required step has to record its own failure
// for the last one to report. Whatever fails, the guest agent -- the way in
// when the tailnet join fails -- and update scheduling are still attempted.
func TestGenerate_RuncmdReportsFailedSteps(t *testing.T) {
	cfg := fullConfig()
	cfg.GuestAgent = true
	full := runScript(t, cfg)
	minimal := runScript(t, cloudinit.Config{TailScaleAuth: authKey})

	for _, tt := range []struct {
		name    string
		minimal bool
		fail    []string // patterns for the stubbed calls that fail, as "command args"
		failed  string   // the steps reported as failed; empty if setup succeeds
		joins   int      // 'tailscale up' attempts
	}{
		{name: "everything succeeds", joins: 1},
		{name: "a minimal config succeeds", minimal: true, joins: 1},
		{
			name:   "sshd cannot be turned off",
			fail:   []string{"systemctl mask sshd.service sshd.socket"},
			failed: "sshd-off",
			joins:  1,
		},
		{
			name:   "the guest agent does not start",
			fail:   []string{"systemctl enable --now qemu-guest-agent"},
			failed: "guest-agent",
			joins:  1,
		},
		{
			name:   "the tailnet join fails",
			fail:   []string{"tailscale up *"},
			failed: "tailscale-join",
			joins:  5,
		},
		{
			name:   "Tailscale does not install",
			fail:   []string{"curl *tailscale.com/install.sh", "tailscale up *"},
			failed: "tailscale-install tailscale-join",
			joins:  5,
		},
		{
			name:   "the GitHub CLI does not install",
			fail:   []string{"dnf install -y gh"},
			failed: "gh-install",
			joins:  1,
		},
		{
			name:   "the OpenCode service does not start",
			fail:   []string{"su *start opencode-serve.service"},
			failed: "opencode-service",
			joins:  1,
		},
		{
			name:   "OpenCode never answers",
			fail:   []string{"curl *127.0.0.1:4096/global/health"},
			failed: "opencode-health",
			joins:  1,
		},
		{
			name:   "the OpenCode unit is not written",
			fail:   []string{"su *ExecStart=/home/dev/.opencode/bin/opencode serve*"},
			failed: "opencode-unit",
			joins:  1,
		},
		{
			name:   "Herdr does not install",
			fail:   []string{"su *herdr.dev/install.sh*"},
			failed: "herdr-install",
			joins:  1,
		},
		{
			name:   "Herdr's OpenCode integration does not install",
			fail:   []string{"su *herdr integration install opencode"},
			failed: "herdr-opencode",
			joins:  1,
		},
		{
			name:   "Node.js does not install",
			fail:   []string{"dnf install -y nodejs npm"},
			failed: "paseo-node",
			joins:  1,
		},
		{
			name:   "Paseo does not install",
			fail:   []string{"su *@getpaseo/cli*"},
			failed: "paseo-install",
			joins:  1,
		},
		{
			name:   "the Paseo unit is not written",
			fail:   []string{"su *ExecStart=/home/dev/.local/bin/paseo daemon run*"},
			failed: "paseo-unit",
			joins:  1,
		},
		{
			name:   "the Paseo service does not start",
			fail:   []string{"su *start paseo.service"},
			failed: "paseo-service",
			joins:  1,
		},
		{
			name:   "Paseo never answers",
			fail:   []string{"curl *127.0.0.1:6767/api/health"},
			failed: "paseo-health",
			joins:  1,
		},
		{
			name:   "Herdr and Paseo both fail",
			fail:   []string{"su *herdr.dev/install.sh*", "su *start paseo.service"},
			failed: "herdr-install paseo-service",
			joins:  1,
		},
		{
			name:   "the dev user does not linger",
			fail:   []string{"loginctl enable-linger dev"},
			failed: "linger",
			joins:  1,
		},
		{
			name:  "Go and the shell setup are best-effort",
			fail:  []string{"curl *go.dev/dl/*", "su *ohmyzsh*", "usermod *"},
			joins: 1,
		},
		{
			name:  "profile packages are best-effort",
			fail:  []string{"dnf install -y --skip-unavailable *"},
			joins: 1,
		},
		{
			name:   "initial security update fails",
			fail:   []string{"dnf *upgrade --security"},
			failed: "security-updates",
			joins:  1,
		},
		{
			name:   "the update plugin cannot be installed",
			fail:   []string{"dnf install -y dnf5-plugin-automatic"},
			failed: "automatic-updates",
			joins:  1,
		},
		{
			name:   "the update timer cannot be enabled",
			fail:   []string{"systemctl enable --now dnf5-automatic.timer"},
			failed: "automatic-updates",
			joins:  1,
		},
		{
			name:   "both initial and recurring updates fail",
			fail:   []string{"dnf *upgrade --security", "dnf install -y dnf5-plugin-automatic"},
			failed: "security-updates automatic-updates",
			joins:  1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			script := full
			if tt.minimal {
				script = minimal
			}

			run := setuptest.New(t).Run(t, script, tt.fail...)

			wantStderr := ""
			if tt.failed != "" {
				wantStderr = "codebox setup failed: " + tt.failed + "; see /var/log/cloud-init-output.log\n"
			}

			if run.Stderr != wantStderr {
				t.Errorf("stderr = %q, want %q", run.Stderr, wantStderr)
			}

			if (run.Err != nil) != (tt.failed != "") {
				t.Errorf("runcmd exited with %v, want a failure: %t", run.Err, tt.failed != "")
			}

			calls := []string{
				"systemctl mask sshd.service sshd.socket",
				boxsetup.SecurityUpgrade,
				"dnf install -y dnf5-plugin-automatic",
				// Go for the box's own architecture.
				"curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/go.tar.gz " +
					"https://go.dev/dl/go" + boxsetup.GoVersion + ".linux-amd64.tar.gz",
			}

			if !tt.minimal {
				calls = append(calls, "systemctl enable --now qemu-guest-agent")
			}

			if !slices.Contains(tt.fail, "dnf install -y dnf5-plugin-automatic") {
				calls = append(calls, "systemctl enable --now dnf5-automatic.timer")
			}

			for _, call := range calls {
				if !slices.Contains(run.Calls, call) {
					t.Errorf("%q was not run; calls:\n%s", call, strings.Join(run.Calls, "\n"))
				}
			}

			var joins int

			for _, call := range run.Calls {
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
	script := runScript(t, cloudinit.Config{TailScaleAuth: authKey})

	for _, health := range []string{
		"curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:4096/global/health",
		"curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:6767/api/health",
	} {
		for fails, want := range map[bool]int{false: 1, true: 30} {
			var fail []string
			if fails {
				fail = []string{health}
			}

			run := setuptest.New(t).Run(t, script, fail...)

			var asked, slept int

			for _, call := range run.Calls {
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
