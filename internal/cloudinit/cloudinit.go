// Package cloudinit generates cloud-init user-data YAML for codebox VMs.
package cloudinit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"

	"github.com/plombardi89/codebox/internal/boxname"
)

// Config holds the parameters for generating cloud-init user-data.
type Config struct {
	SSHPubKey     string   // public key in authorized_keys format
	TailScaleAuth string   // TailScale auth key (empty = skip TailScale setup)
	ExtraPackages []string // additional OS packages from a box profile
	BoxName       string   // box name shown in the shell prompt (empty = no prompt customization)
}

// TailscaleHostname returns the MagicDNS hostname a box joins the tailnet
// under.
//
// It is derived from the box name, which is validated as a DNS label, so the
// resulting hostname is always resolvable. Clients reach a box by this name
// rather than by public IP, which is what allows the cloud firewall to deny
// inbound SSH entirely.
func TailscaleHostname(boxName string) string {
	return boxname.HostPrefix + boxName
}

// authKeyPath is where the Tailscale auth key is written for 'tailscale up'.
// /run is a tmpfs, so this copy never reaches the disk. cloud-init keeps the
// whole user-data, key included, under /var/lib/cloud, readable only by root.
const authKeyPath = "/run/codebox/ts-authkey"

// basePackages are installed on every box.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var basePackages = []string{"zsh", "git", "curl", "tar", "fail2ban", "firewalld", "policycoreutils-python-utils"}

// cloudInitTemplate is the user-data document. It holds no YAML comments:
// they would ship in every box's user-data and count against
// MaxUserDataBytes. The reasons for its order are given here instead.
//
//   - Packages are installed from runcmd, not the packages module, which
//     cloud-init runs before any runcmd: that held the tailnet join behind
//     every package.
//   - The tailnet join comes first. The cloud firewall denies public SSH, so
//     the tailnet is the only way to reach the box and nothing else can be
//     checked until the join succeeds. Each step retries, because a transient
//     failure leaves the box unreachable.
//   - The Tailscale auth key is handed over in a root-only file on tmpfs and
//     deleted once used, keeping it off a command line that every process on
//     the box could read.
//   - Profile packages are installed apart from the base set, once SSH and
//     OpenCode are set up, skipping any that are unavailable. Installed
//     together, a large profile held up the SSH setup, and one unavailable
//     name failed the whole transaction -- semanage included, leaving sshd
//     unable to move to port 2222.
//   - gh is installed right after the base set, in a transaction of its own
//     for the same reason: a failure to fetch it must not cost semanage. It
//     comes before the SSH setup, so that it is on the box, ready to be
//     logged in to GitHub, as soon as the box answers on SSH.
//   - cloud-init joins the runcmd entries, one per line, into a single
//     /bin/sh script that it runs without -e. Every step runs whatever failed
//     before it -- the SSH setup in particular, which is the way in when the
//     tailnet join fails -- but the script's exit status is its last
//     command's alone. So each required step adds its name to codebox_failed
//     when it fails, and the last entry names them on stderr and exits
//     non-zero, which 'cloud-init status' reports as an error. Go, the zsh
//     setup and profile packages are best-effort and are not tracked.
//   - The OpenCode, Herdr and Paseo installs check for the binary they put
//     in place. Piping curl to a shell exits 0 when the download fails, and
//     so does starting a service whose binary is missing.
//   - Herdr and Paseo come after OpenCode: Herdr's OpenCode integration
//     needs OpenCode's config directory, and Paseo's daemon runs OpenCode.
//     Node.js for Paseo is installed then too, apart from the base set, so
//     that it does not hold up the SSH setup.
//   - Both install into ~/.local/bin, which /etc/profile.d puts on the PATH
//     of login shells; zsh, unlike Fedora's bash, does not add it. npm's
//     global prefix is ~/.local as well, so that dev updates Paseo, and
//     installs other agents' CLIs, without sudo.
//   - Paseo's daemon runs as a user service, kept up by the same linger as
//     OpenCode's. A service's PATH is not a login shell's, so the unit sets
//     one that reaches OpenCode and whatever dev installs in ~/.local/bin.
//     The unit also sets the address the daemon listens on, 127.0.0.1:6767,
//     which a setting in ~/.paseo/config.json, or a later release's default,
//     cannot then change. Its relay is off until dev pairs a device.
//   - Starting a service succeeds whether or not its daemon then comes up,
//     so OpenCode's and Paseo's are each asked for their health endpoint
//     until they answer, for a minute at most.
//   - A full upgrade starts last, before the failures are reported, detached
//     with systemd-run so that it outlives cloud-init: it takes minutes, and
//     the box is usable without it.
const cloudInitTemplate = `#cloud-config
disable_root: true
ssh_pwauth: false

users:
  - name: dev
    shell: /bin/bash
    groups: wheel
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys:
      - {{yamlString .SSHPubKey}}

write_files:
{{- if .TailScaleAuth}}
  - path: ` + authKeyPath + `
    permissions: "0600"
    content: {{yamlString .TailScaleAuth}}
{{- end}}
  - path: /etc/fail2ban/jail.d/codebox.conf
    content: |
      [sshd]
      enabled = true
      port = 2222
  - path: /etc/profile.d/golang.sh
    content: |
      export PATH="/usr/local/go/bin:$PATH"
  - path: /etc/profile.d/local-bin.sh
    content: |
      case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac

runcmd:
  - codebox_failed=""
{{- if .TailScaleAuth}}
  - curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/tailscale-install.sh https://tailscale.com/install.sh && sh /tmp/tailscale-install.sh || codebox_failed="$codebox_failed tailscale-install"
  - |
    for attempt in 1 2 3 4 5; do
      tailscale up --auth-key=file:` + authKeyPath + ` --hostname={{.TailscaleHostname}} --ssh=false --timeout=60s && break
      if [ "$attempt" = 5 ]; then codebox_failed="$codebox_failed tailscale-join"; else sleep 10; fi
    done
  - rm -f ` + authKeyPath + `
{{- end}}
  - dnf install -y{{range .BasePackages}} {{shellQuote .}}{{end}} || codebox_failed="$codebox_failed base-packages"
  - dnf install -y gh || codebox_failed="$codebox_failed gh-install"
  - systemctl mask systemd-binfmt.service
  - systemctl enable --now firewalld || codebox_failed="$codebox_failed firewalld"
  - firewall-cmd --permanent --add-port=2222/tcp || codebox_failed="$codebox_failed firewalld-port-2222"
  - firewall-cmd --permanent --remove-service=ssh || codebox_failed="$codebox_failed firewalld-remove-ssh"
  - firewall-cmd --reload || codebox_failed="$codebox_failed firewalld-reload"
  - semanage port -a -t ssh_port_t -p tcp 2222 || codebox_failed="$codebox_failed selinux-port-2222"
  - printf 'Port 2222\nPermitRootLogin no\nPasswordAuthentication no\n' > /etc/ssh/sshd_config.d/99-codebox.conf || codebox_failed="$codebox_failed sshd-config"
  - systemctl restart sshd || codebox_failed="$codebox_failed sshd-restart"
  - systemctl enable --now fail2ban || codebox_failed="$codebox_failed fail2ban"
  - curl -fsSL https://go.dev/dl/go1.24.4.linux-amd64.tar.gz -o /tmp/go.tar.gz && tar -C /usr/local -xzf /tmp/go.tar.gz && rm /tmp/go.tar.gz
  - su - dev -c 'sh -c "$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)" "" --unattended'
  - su - dev -c 'curl -fsSL https://raw.githubusercontent.com/win0err/aphrodite-terminal-theme/master/aphrodite.zsh-theme -o ~/.oh-my-zsh/custom/themes/aphrodite.zsh-theme'
  - su - dev -c "sed -i 's/ZSH_THEME=\"robbyrussell\"/ZSH_THEME=\"aphrodite\"/' ~/.zshrc"
{{- if .BoxName}}
  - su - dev -c 'printf "PROMPT=\"[codebox:{{.BoxName}}] \${PROMPT}\"\n" > ~/.codebox-prompt.zsh'
  - su - dev -c 'echo "source ~/.codebox-prompt.zsh" >> ~/.zshrc'
{{- end}}
  - chsh -s /usr/bin/zsh dev
  - su - dev -c 'curl -fsSL https://opencode.ai/install | bash && test -x ~/.opencode/bin/opencode' || codebox_failed="$codebox_failed opencode-install"
  - loginctl enable-linger dev || codebox_failed="$codebox_failed opencode-linger"
  - su - dev -c 'mkdir -p ~/.config/systemd/user && printf "[Unit]\nDescription=OpenCode headless server\nAfter=network-online.target\n\n[Service]\nExecStart=/home/dev/.opencode/bin/opencode serve --port 4096 --hostname 127.0.0.1\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n" > ~/.config/systemd/user/opencode-serve.service' || codebox_failed="$codebox_failed opencode-unit"
  - su - dev -c 'systemctl --user daemon-reload && systemctl --user enable --now opencode-serve.service' || codebox_failed="$codebox_failed opencode-service"
  - |
    attempt=1
    until curl -fsS -o /dev/null http://127.0.0.1:4096/global/health; do
      if [ "$attempt" -ge 30 ]; then codebox_failed="$codebox_failed opencode-health"; break; fi
      attempt=$((attempt + 1)); sleep 2
    done
  - su - dev -c 'curl -fsSL https://herdr.dev/install.sh | sh && test -x ~/.local/bin/herdr' || codebox_failed="$codebox_failed herdr-install"
  - su - dev -c 'mkdir -p ~/.config/opencode && ~/.local/bin/herdr integration install opencode' || codebox_failed="$codebox_failed herdr-opencode"
  - dnf install -y nodejs npm || codebox_failed="$codebox_failed paseo-node"
  - su - dev -c 'npm config set prefix ~/.local && npm install -g @getpaseo/cli && test -x ~/.local/bin/paseo' || codebox_failed="$codebox_failed paseo-install"
  - su - dev -c 'printf "[Unit]\nDescription=Paseo daemon\nAfter=network-online.target\n\n[Service]\nEnvironment=PATH=/home/dev/.local/bin:/home/dev/.opencode/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin\nEnvironment=PASEO_LISTEN=127.0.0.1:6767\nExecStart=/home/dev/.local/bin/paseo daemon run\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n" > ~/.config/systemd/user/paseo.service' || codebox_failed="$codebox_failed paseo-unit"
  - su - dev -c 'systemctl --user daemon-reload && systemctl --user enable --now paseo.service' || codebox_failed="$codebox_failed paseo-service"
  - |
    attempt=1
    until curl -fsS -o /dev/null http://127.0.0.1:6767/api/health; do
      if [ "$attempt" -ge 30 ]; then codebox_failed="$codebox_failed paseo-health"; break; fi
      attempt=$((attempt + 1)); sleep 2
    done
{{- if .ExtraPackages}}
  - dnf install -y --skip-unavailable{{range .ExtraPackages}} {{shellQuote .}}{{end}}
{{- end}}
  - systemctl reset-failed
  - systemd-run --unit=codebox-upgrade --description="codebox deferred package upgrade" dnf -y upgrade
  - |
    if [ -n "$codebox_failed" ]; then
      echo "codebox setup failed:$codebox_failed; see /var/log/cloud-init-output.log" >&2
      exit 1
    fi
`

var tmpl = template.Must(template.New("cloud-init").Funcs(template.FuncMap{
	"shellQuote": func(s string) string { return "'" + s + "'" },
	"yamlString": yamlString,
}).Parse(cloudInitTemplate))

// yamlString renders s as a YAML double-quoted scalar that decodes back to
// exactly s, whatever it contains.
//
// Values such as the Tailscale auth key are opaque: codebox passes them on
// without judging their form, so they must be escaped rather than pasted in.
// A JSON string is a valid YAML double-quoted scalar, with the same escapes.
func yamlString(s string) (string, error) {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(s); err != nil {
		return "", err
	}

	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// packagePattern matches an installable package or group name. It admits
// what dnf accepts in practice -- including "@group" and "gcc-c++" -- and
// nothing a shell would interpret. A leading dash would be read as an option.
var packagePattern = regexp.MustCompile(`^[A-Za-z0-9@_][A-Za-z0-9@._+:-]*$`)

// ValidatePackage reports whether name can be installed from cloud-init.
func ValidatePackage(name string) error {
	if !packagePattern.MatchString(name) {
		return fmt.Errorf("%q is not a valid package name", name)
	}

	return nil
}

// MaxUserDataBytes is the largest cloud-init document codebox will emit.
//
// Hetzner caps user_data at 32 KiB. Azure allows 64 KiB before base64
// encoding. The lower of the two is used so a profile behaves the same on
// either provider.
const MaxUserDataBytes = 32 * 1024

// Generate renders cloud-init user-data YAML from the given config.
// It returns an error if SSHPubKey is empty or the rendered output is not
// valid YAML.
func Generate(cfg Config, log *slog.Logger) (string, error) {
	if cfg.SSHPubKey == "" {
		return "", errors.New("SSHPubKey must not be empty")
	}

	for _, pkg := range cfg.ExtraPackages {
		if err := ValidatePackage(pkg); err != nil {
			return "", fmt.Errorf("profile package: %w", err)
		}
	}

	data := struct {
		Config
		TailscaleHostname string
		BasePackages      []string
	}{
		Config:            cfg,
		TailscaleHostname: TailscaleHostname(cfg.BoxName),
		BasePackages:      basePackages,
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", err
	}

	out := buf.String()

	// Validate the rendered YAML. The #cloud-config line parses as a comment.
	var check any
	if err := yaml.Unmarshal([]byte(out), &check); err != nil {
		return "", fmt.Errorf("rendered cloud-init is not valid YAML: %w", err)
	}

	// A cloud-init document that exceeds the provider limit is rejected by the
	// cloud API, and on Azure that happens only after the resource group,
	// network, NIC and public IP have already been created and billed. Fail
	// here instead, before anything exists.
	if len(out) > MaxUserDataBytes {
		return "", fmt.Errorf(
			"cloud-init user-data is %d bytes, which exceeds the %d byte provider limit; "+
				"reduce the number of packages in the box profile",
			len(out), MaxUserDataBytes,
		)
	}

	return out, nil
}
