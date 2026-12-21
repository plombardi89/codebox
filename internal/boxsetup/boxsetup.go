// Package boxsetup defines what every codebox has, whatever runs it: the dev
// user, its tools and shell, and the services coding agents use -- OpenCode,
// Herdr, Paseo and the GitHub CLI. A cloud VM is set up from it as it first
// boots, by the user-data package cloudinit renders, and a local container
// from the image the podman provider builds.
//
// Its steps are POSIX shell, run as root on Fedora. Each is one line, which
// both a cloud-init runcmd entry and a Containerfile RUN instruction take,
// and works on a running box as in an image build, where no systemd runs:
// none of them starts a service. A step that installs one says so, for a
// running box to start it.
package boxsetup

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	// User is the account a box is used through, on every box.
	User = "dev"

	// UserSudo is what User may run with sudo: anything, with no password,
	// which User does not have.
	UserSudo = "ALL=(ALL) NOPASSWD:ALL"

	// PodmanMarker is a file a podman box's image has, and a VM does not: a
	// podman box is set up as its image is built, and cloud-init, which sets
	// up a VM, has nothing to say of it. What waits for a box to be ready
	// asks cloud-init how a box's setup went unless the box has it.
	PodmanMarker = "/etc/codebox/podman"

	// OpenCodePort is the port the OpenCode server listens on, on the box's
	// loopback interface.
	OpenCodePort = 4096

	// PaseoPort is the port the Paseo daemon listens on, on the box's
	// loopback interface.
	PaseoPort = 6767

	// GoVersion and the Linux archive checksums from https://go.dev/dl/.
	// Update all three together when changing the guest toolchain.
	GoVersion     = "1.27.5"
	goAMD64SHA256 = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
	goARM64SHA256 = "6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb"

	// SecurityUpgrade checks the installed RPMs after profile packages are
	// in place. Unavailable Fedora updates must fail setup, not look like
	// a successful check with nothing to install.
	SecurityUpgrade = "dnf -y --refresh --setopt=updates.skip_if_unavailable=False upgrade --security"
)

// Packages are the Fedora packages every box has. Whatever sets a box up
// installs them, along with its own.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var Packages = []string{"zsh", "git", "curl", "tar"}

// Step is one step of setting a box up.
type Step struct {
	// Name identifies the step where its failure is reported.
	Name string

	// Script is one line of POSIX shell, run as root, whose commands are
	// joined with && so that it fails if any of them does.
	Script string

	// Required is set for a step a box cannot be used without. A VM's setup
	// goes on past a step that fails, and reports the required ones that
	// did. A container image is not built if any step fails, since a
	// failed step's layer would be reused by every box built after it.
	Required bool

	// Early marks a step that is wanted as soon as the box can be reached:
	// a VM, reached once its SSH setup is done, runs it before that.
	Early bool

	// Service is the service the step installs and enables, if any.
	Service *Service
}

// Service is a systemd user service of User's, which runs from boot, since
// User lingers. A step that installs one only enables it; a running box,
// once the step is done, starts it, and asks Health until it answers.
type Service struct {
	// Name names the steps that start and check the service:
	// <name>-service and <name>-health.
	Name string

	// Unit is the unit's file name, in User's ~/.config/systemd/user.
	Unit string

	// Health is a URL on the box that answers once the service is up.
	Health string
}

// HealthCheck returns the command, run on the box, that asks s once whether
// it is up. It gives up on an answer after a few seconds: a service that is
// starting can accept a connection and never answer it, which would hold a
// check without a limit, and so whatever waits on it, forever.
func (s Service) HealthCheck() string {
	return "curl -fsS --max-time 5 -o /dev/null " + s.Health
}

// openCodeUnit is the unit of the OpenCode server.
var openCodeUnit = `[Unit]
Description=OpenCode headless server
After=network-online.target

[Service]
ExecStart=/home/` + User + `/.opencode/bin/opencode serve --port ` + strconv.Itoa(OpenCodePort) + ` --hostname 127.0.0.1
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`

// paseoUnit is the unit of the Paseo daemon. A service gets no login shell's
// PATH, so the unit sets one that reaches OpenCode, which the daemon runs,
// and whatever User installs in ~/.local/bin. It sets the address the daemon
// listens on, which a setting in ~/.paseo/config.json, or a later release's
// default, cannot then change, and no other Paseo setting: the relay stays
// off until User pairs a device.
var paseoUnit = `[Unit]
Description=Paseo daemon
After=network-online.target

[Service]
Environment=PATH=/home/` + User + `/.local/bin:/home/` + User + `/.opencode/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin
Environment=PASEO_LISTEN=127.0.0.1:` + strconv.Itoa(PaseoPort) + `
ExecStart=/home/` + User + `/.local/bin/paseo daemon run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`

// localBinProfile puts ~/.local/bin, where Herdr and Paseo are installed, on
// the PATH of login shells: zsh, unlike Fedora's bash, does not add it.
const localBinProfile = `case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac` + "\n"

// Services are the services every box runs.
//
//nolint:gochecknoglobals // Effectively constants.
var (
	OpenCode = Service{
		Name: "opencode", Unit: "opencode-serve.service",
		Health: "http://127.0.0.1:" + strconv.Itoa(OpenCodePort) + "/global/health",
	}
	Paseo = Service{
		Name: "paseo", Unit: "paseo.service",
		Health: "http://127.0.0.1:" + strconv.Itoa(PaseoPort) + "/api/health",
	}
)

// Steps returns the steps that set up every box, in order. They come before
// a box's own, BoxSteps, so that an image built from them can be shared.
//
//   - gh is installed in a transaction of its own, and early, so that it is
//     on a box, ready to be logged in to GitHub, as soon as the box answers.
//   - Go is downloaded for the box's own architecture, which only the box
//     knows: a VM's user-data is rendered on the machine that creates it.
//     A subshell keeps the download's cleanup trap local to this step.
//   - The OpenCode, Herdr and Paseo installs check for the binary they put
//     in place: piping curl to a shell exits 0 when the download fails.
//   - Herdr and Paseo come after OpenCode: Herdr's OpenCode integration
//     needs OpenCode's config directory, and Paseo's daemon runs OpenCode.
//     Node.js for Paseo is installed apart from the base set.
//   - Both install into ~/.local/bin. npm's global prefix is ~/.local as
//     well, so that User updates Paseo, and installs other agents' CLIs,
//     without sudo.
func Steps() []Step {
	return []Step{
		{Name: "gh-install", Required: true, Early: true, Script: "dnf install -y gh"},
		{Name: "local-bin-path", Script: writeFile("/etc/profile.d/local-bin.sh", localBinProfile)},
		{
			Name: "go",
			Script: `(case "$(uname -m)" in` +
				` x86_64) goarch=amd64; checksum=` + goAMD64SHA256 + ` ;;` +
				` aarch64) goarch=arm64; checksum=` + goARM64SHA256 + ` ;;` +
				` *) exit 1 ;; esac` +
				` && archive=$(mktemp) && trap 'rm -f "$archive"' EXIT` +
				` && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "$archive"` +
				` "https://go.dev/dl/go` + GoVersion + `.linux-$goarch.tar.gz"` +
				` && printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c -` +
				` && tar -C /usr/local -xzf "$archive")` +
				` && ` + writeFile("/etc/profile.d/golang.sh", `export PATH="/usr/local/go/bin:$PATH"`+"\n"),
		},
		{
			Name: "oh-my-zsh",
			Script: AsUser(
				`curl -fsSL -o ~/.ohmyzsh-install.sh https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh` +
					` && sh ~/.ohmyzsh-install.sh --unattended && rm -f ~/.ohmyzsh-install.sh` +
					` && curl -fsSL -o ~/.oh-my-zsh/custom/themes/aphrodite.zsh-theme` +
					` https://raw.githubusercontent.com/win0err/aphrodite-terminal-theme/master/aphrodite.zsh-theme` +
					` && sed -i 's/^ZSH_THEME=.*/ZSH_THEME="aphrodite"/' ~/.zshrc`),
		},
		{Name: "login-shell", Script: "usermod -s /usr/bin/zsh " + User},
		{
			Name: "opencode-install", Required: true,
			Script: AsUser("curl -fsSL https://opencode.ai/install | bash && test -x ~/.opencode/bin/opencode"),
		},
		{Name: "opencode-unit", Required: true, Script: AsUser(enableUnit(OpenCode.Unit, openCodeUnit)), Service: &OpenCode},
		{
			Name: "herdr-install", Required: true,
			Script: AsUser("curl -fsSL https://herdr.dev/install.sh | sh && test -x ~/.local/bin/herdr"),
		},
		{
			Name: "herdr-opencode", Required: true,
			Script: AsUser("mkdir -p ~/.config/opencode && ~/.local/bin/herdr integration install opencode"),
		},
		{Name: "paseo-node", Required: true, Script: "dnf install -y nodejs npm"},
		{
			Name: "paseo-install", Required: true,
			Script: AsUser("npm config set prefix ~/.local && npm install -g @getpaseo/cli && test -x ~/.local/bin/paseo"),
		},
		{Name: "paseo-unit", Required: true, Script: AsUser(enableUnit(Paseo.Unit, paseoUnit)), Service: &Paseo},
	}
}

// Services returns the services every box runs, in the order Steps installs
// them.
func Services() []Service {
	var services []Service

	for _, step := range Steps() {
		if step.Service != nil {
			services = append(services, *step.Service)
		}
	}

	return services
}

// enableUnit returns a command, run as User, that writes the user unit file
// with content, and enables it, without the user manager, which an image
// build does not run: as 'systemctl --user enable' does, with a link from
// default.target's wants.
func enableUnit(file, content string) string {
	dir := "~/.config/systemd/user"

	return "mkdir -p " + dir + "/default.target.wants && " + writeFile(dir+"/"+file, content) +
		" && ln -sf ../" + file + " " + dir + "/default.target.wants/" + file
}

// Config holds what sets one box apart from another.
type Config struct {
	// BoxName is shown in the shell prompt; empty for no change to it.
	BoxName string

	// ExtraPackages are installed from the box's profile, if available.
	ExtraPackages []string
}

// BoxSteps returns the steps that set up the box cfg describes, after Steps.
// Profile packages are installed last, and those unavailable skipped, so
// that a bad one holds up nothing else and fails nothing. A package name a
// shell would read as more than one is refused.
func BoxSteps(cfg Config) ([]Step, error) {
	var steps []Step

	// The prompt is added to the .zshrc oh-my-zsh wrote, which sets the
	// theme the prompt is added to.
	if cfg.BoxName != "" {
		prompt := fmt.Sprintf(`PROMPT="[codebox:%s] ${PROMPT}"`, cfg.BoxName)

		steps = append(steps, Step{
			Name: "prompt",
			Script: AsUser("printf '%s\\n' " + shellQuote(prompt) + " > ~/.codebox-prompt.zsh" +
				" && printf '%s\\n' 'source ~/.codebox-prompt.zsh' >> ~/.zshrc"),
		})
	}

	if len(cfg.ExtraPackages) > 0 {
		quoted := make([]string, len(cfg.ExtraPackages))

		for i, pkg := range cfg.ExtraPackages {
			if err := ValidatePackage(pkg); err != nil {
				return nil, fmt.Errorf("profile package: %w", err)
			}

			quoted[i] = shellQuote(pkg)
		}

		steps = append(steps, Step{
			Name:   "profile-packages",
			Script: "dnf install -y --skip-unavailable " + strings.Join(quoted, " "),
		})
	}

	return steps, nil
}

// AsUser returns a command that runs script as User, in a login shell.
func AsUser(script string) string {
	return "su - " + User + " -c " + shellQuote(script)
}

// shellQuote quotes s as a single argument a POSIX shell takes literally.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// writeFile returns a command, on one line, that writes content to path.
func writeFile(path, content string) string {
	format := strings.NewReplacer(`\`, `\\`, "%", "%%", "\n", `\n`).Replace(content)

	return "printf " + shellQuote(format) + " > " + path
}

// packagePattern matches an installable package or group name. It admits
// what dnf accepts in practice -- including "@group" and "gcc-c++" -- and
// nothing a shell would interpret. A leading dash would be read as an option.
var packagePattern = regexp.MustCompile(`^[A-Za-z0-9@_][A-Za-z0-9@._+:-]*$`)

// ValidatePackage reports whether name can be installed on a box.
func ValidatePackage(name string) error {
	if !packagePattern.MatchString(name) {
		return fmt.Errorf("%q is not a valid package name", name)
	}

	return nil
}
