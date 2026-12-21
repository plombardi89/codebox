package boxsetup_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/boxsetup/setuptest"
)

// fullBox is a box with everything a box can have of its own.
var fullBox = boxsetup.Config{BoxName: "mybox", ExtraPackages: []string{"python3", "gcc-c++"}}

// allSteps returns every step of setting up the box cfg describes.
func allSteps(t *testing.T, cfg boxsetup.Config) []boxsetup.Step {
	t.Helper()

	boxSteps, err := boxsetup.BoxSteps(cfg)
	if err != nil {
		t.Fatalf("BoxSteps: %v", err)
	}

	return append(boxsetup.Steps(), boxSteps...)
}

// step returns the step called name.
func step(t *testing.T, cfg boxsetup.Config, name string) boxsetup.Step {
	t.Helper()

	for _, s := range allSteps(t, cfg) {
		if s.Name == name {
			return s
		}
	}

	t.Fatalf("there is no step %q", name)

	return boxsetup.Step{}
}

// TestSteps_AreOneLineEach: a Containerfile's RUN instruction, as a runcmd
// entry, takes a step only as one line. Each step has a name of its own, to
// report it by.
func TestSteps_AreOneLineEach(t *testing.T) {
	seen := map[string]bool{}

	for _, s := range allSteps(t, fullBox) {
		if strings.ContainsAny(s.Script, "\r\n") {
			t.Errorf("step %s is more than one line: %q", s.Name, s.Script)
		}

		if s.Name == "" || seen[s.Name] {
			t.Errorf("step name %q is empty or not unique", s.Name)
		}

		seen[s.Name] = true
	}
}

// TestSteps_Required: a box is not usable without gh, OpenCode, Herdr and
// Paseo; the rest it can do without. gh alone is wanted as soon as the box
// answers, and OpenCode and Paseo are the services a box runs.
func TestSteps_Required(t *testing.T) {
	var required, early, services []string

	for _, s := range allSteps(t, fullBox) {
		if s.Required {
			required = append(required, s.Name)
		}

		if s.Early {
			early = append(early, s.Name)
		}

		if s.Service != nil {
			services = append(services, s.Name+":"+s.Service.Unit)
		}
	}

	if want := []string{
		"gh-install", "opencode-install", "opencode-unit", "herdr-install", "herdr-opencode",
		"paseo-node", "paseo-install", "paseo-unit",
	}; !slices.Equal(required, want) {
		t.Errorf("required steps = %q, want %q", required, want)
	}

	if want := []string{"gh-install"}; !slices.Equal(early, want) {
		t.Errorf("early steps = %q, want %q", early, want)
	}

	if want := []string{"opencode-unit:opencode-serve.service", "paseo-unit:paseo.service"}; !slices.Equal(services, want) {
		t.Errorf("services = %q, want %q", services, want)
	}
}

func TestBoxSteps(t *testing.T) {
	if steps, err := boxsetup.BoxSteps(boxsetup.Config{}); err != nil || len(steps) != 0 {
		t.Errorf("a box with nothing of its own: steps %v, error %v; want none", steps, err)
	}

	if got := step(t, fullBox, "profile-packages").Script; got != "dnf install -y --skip-unavailable 'python3' 'gcc-c++'" {
		t.Errorf("profile packages step = %q", got)
	}

	if _, err := boxsetup.BoxSteps(boxsetup.Config{ExtraPackages: []string{"python3", "x; rm -rf /"}}); err == nil {
		t.Error("a package name a shell would read as more: want an error")
	}
}

func TestValidatePackage(t *testing.T) {
	for _, name := range []string{"python3", "gcc-c++", "@development-tools", "perl:5.40", "lib_x.y"} {
		if err := boxsetup.ValidatePackage(name); err != nil {
			t.Errorf("ValidatePackage(%q) = %v, want nil", name, err)
		}
	}

	for _, name := range []string{"", "-y", "a b", "a;b", "$(id)", "`id`", "a'b", "a\nb", "a|b", "a>b"} {
		if err := boxsetup.ValidatePackage(name); err == nil {
			t.Errorf("ValidatePackage(%q) = nil, want an error", name)
		}
	}
}

// userShell runs only the file-writing steps as dev, in a temporary home.
func userShell(t *testing.T) *setuptest.Shell {
	t.Helper()

	s := setuptest.New(t)
	s.Stub(t, "su", `exec "$SH" -c "$4"`)

	// mkdir and ln do their work, under the sandbox's home.
	for _, name := range []string{"mkdir", "ln"} {
		real, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("needs %s", name)
		}

		if err := os.Symlink(real, filepath.Join(s.Root, "bin", name)); err != nil {
			t.Fatal(err)
		}
	}

	return s
}

func readFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}

	return string(data)
}

// TestGoStep_InstallsForTheBoxsArchitecture: Go is downloaded for the
// architecture the box reports, and put on every login shell's PATH. A box
// of an architecture Go is not known for here gets none, rather than one
// that does not run.
func TestGoStep_InstallsForTheBoxsArchitecture(t *testing.T) {
	const profile = "/etc/profile.d/golang.sh"

	for machine, goarch := range map[string]string{"x86_64": "amd64", "aarch64": "arm64", "riscv64": ""} {
		t.Run(machine, func(t *testing.T) {
			s := setuptest.New(t)
			s.Stub(t, "uname", "echo "+machine)

			run := s.Run(t, step(t, boxsetup.Config{}, "go").Script)
			if (run.Err == nil) != (goarch != "") {
				t.Fatalf("Go setup for %s: %v: %s", machine, run.Err, run.Stderr)
			}

			download := "curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o go-archive " +
				"https://go.dev/dl/go" + boxsetup.GoVersion + ".linux-" + goarch + ".tar.gz"

			if goarch == "" {
				if slices.ContainsFunc(run.Calls, func(c string) bool { return strings.HasPrefix(c, "curl ") }) {
					t.Errorf("Go was downloaded: %q", run.Calls)
				}

				return
			}

			want := []string{"uname -m", "mktemp", download, "sha256sum -c -", "tar -C /usr/local -xzf go-archive", "rm -f go-archive"}
			if got := run.Calls; !slices.Equal(got, want) {
				t.Errorf("calls = %q, want %q", got, want)
			}

			if got := readFile(t, filepath.Join(s.Root, profile)); got != `export PATH="/usr/local/go/bin:$PATH"`+"\n" {
				t.Errorf("%s = %q", profile, got)
			}
		})
	}
}

func TestGoStep_RejectsUnverifiedDownloads(t *testing.T) {
	for _, fail := range []string{"curl *", "sha256sum *"} {
		t.Run(fail, func(t *testing.T) {
			s := setuptest.New(t)
			run := s.Run(t, step(t, fullBox, "go").Script, fail)

			if run.Err == nil || slices.ContainsFunc(run.Calls, func(c string) bool { return strings.HasPrefix(c, "tar ") }) {
				t.Fatalf("expected failure before extraction: %v, %q", run.Err, run.Calls)
			}

			if !slices.Contains(run.Calls, "rm -f go-archive") {
				t.Errorf("archive not cleaned up: %q", run.Calls)
			}

			if _, err := os.Stat(filepath.Join(s.Root, "etc/profile.d/golang.sh")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("unexpected Go profile after failed download: %v", err)
			}
		})
	}
}

// TestUnitSteps_WriteAndEnableTheUnits: each service's unit is written, as
// it is, in the dev user's own units, and enabled for that user alone, by the
// link 'systemctl --user enable' makes, which needs no running systemd.
func TestUnitSteps_WriteAndEnableTheUnits(t *testing.T) {
	for _, tt := range []struct {
		step, unit, want string
	}{
		{"opencode-unit", "opencode-serve.service", `[Unit]
Description=OpenCode headless server
After=network-online.target

[Service]
ExecStart=/home/dev/.opencode/bin/opencode serve --port 4096 --hostname 127.0.0.1
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`},
		{"paseo-unit", "paseo.service", `[Unit]
Description=Paseo daemon
After=network-online.target

[Service]
Environment=PATH=/home/dev/.local/bin:/home/dev/.opencode/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin
Environment=PASEO_LISTEN=127.0.0.1:6767
ExecStart=/home/dev/.local/bin/paseo daemon run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`},
	} {
		t.Run(tt.step, func(t *testing.T) {
			s := userShell(t)

			run := s.Run(t, step(t, boxsetup.Config{}, tt.step).Script)
			if run.Err != nil {
				t.Fatalf("%s: %v: %s", tt.step, run.Err, run.Stderr)
			}

			units := filepath.Join(s.Home, ".config", "systemd", "user")

			if got := readFile(t, filepath.Join(units, tt.unit)); got != tt.want {
				t.Errorf("unit = %q, want %q", got, tt.want)
			}

			link, err := os.Readlink(filepath.Join(units, "default.target.wants", tt.unit))
			if err != nil || link != "../"+tt.unit {
				t.Errorf("the unit is enabled by a link to %q (%v), want ../%s", link, err, tt.unit)
			}

			for _, call := range run.Calls {
				if strings.HasPrefix(call, "systemctl ") {
					t.Errorf("ran %q, which needs a running systemd", call)
				}
			}
		})
	}
}

// TestPromptStep_AddsTheBoxNameToThePrompt: the prompt is set, as the dev
// user, in a file of its own that .zshrc sources, after whatever .zshrc set.
func TestPromptStep_AddsTheBoxNameToThePrompt(t *testing.T) {
	s := userShell(t)

	zshrc := filepath.Join(s.Home, ".zshrc")
	if err := os.WriteFile(zshrc, []byte("ZSH_THEME=\"aphrodite\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := s.Run(t, step(t, fullBox, "prompt").Script)
	if run.Err != nil {
		t.Fatalf("prompt: %v: %s", run.Err, run.Stderr)
	}

	if got, want := readFile(t, filepath.Join(s.Home, ".codebox-prompt.zsh")),
		`PROMPT="[codebox:mybox] ${PROMPT}"`+"\n"; got != want {
		t.Errorf(".codebox-prompt.zsh = %q, want %q", got, want)
	}

	if got, want := readFile(t, zshrc),
		"ZSH_THEME=\"aphrodite\"\nsource ~/.codebox-prompt.zsh\n"; got != want {
		t.Errorf(".zshrc = %q, want %q", got, want)
	}

	if got := run.Calls; len(got) != 1 || !strings.HasPrefix(got[0], "su - dev -c ") {
		t.Errorf("calls = %q, want the prompt set as dev", got)
	}
}

// TestHealthCheck_GivesUpOnAServiceThatNeverAnswers: a service that is
// starting can accept a connection and never answer it; the check gives up
// on it in seconds, rather than hold whatever waits on it forever.
func TestHealthCheck_GivesUpOnAServiceThatNeverAnswers(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs curl")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	accepted := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case accepted <- struct{}{}:
		default:
		}

		<-r.Context().Done() // Leave the request unanswered until curl gives up.
	}))
	defer srv.Close()

	svc := boxsetup.Service{Name: "silent", Health: srv.URL + "/health"}

	// curl goes to the service itself, whatever proxy this machine has.
	cmd := exec.CommandContext(ctx, "sh", "-c", svc.HealthCheck())

	cmd.Env = append(os.Environ(), "http_proxy=", "HTTP_PROXY=", "all_proxy=", "ALL_PROXY=")

	start := time.Now()
	err := cmd.Run()

	// curl reports a timeout with exit status 28.
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 28 || ctx.Err() != nil || time.Since(start) > 15*time.Second {
		t.Errorf("check = %v after %v, want it timed out within seconds", err, time.Since(start).Round(time.Second))
	}

	select {
	case <-accepted:
	default:
		t.Error("the check never reached the service")
	}
}
