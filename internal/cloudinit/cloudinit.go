// Package cloudinit generates cloud-init user-data YAML for codebox VMs.
package cloudinit

import (
	"bytes"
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

// TailscaleHostname returns the MagicDNS hostname the box joins the tailnet
// under.
//
// It is derived from the box name, which is validated as a DNS label, so the
// resulting hostname is always resolvable. Clients reach a box by this name
// rather than by public IP, which is what allows the cloud firewall to deny
// inbound SSH entirely.
func (c Config) TailscaleHostname() string {
	return TailscaleHostname(c.BoxName)
}

// TailscaleHostname returns the MagicDNS hostname for a box name.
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
      - "{{.SSHPubKey}}"

# Packages are installed from runcmd, after the tailnet join, rather than
# through the packages module: cloud-init installs those before any runcmd
# starts, which held the join -- the only way to reach the box -- behind every
# package in the profile. Profile packages come last of all, and a full
# upgrade is started in the background after them.

write_files:
{{- if .TailScaleAuth}}
  # The key is written to tmpfs, readable only by root, and deleted once used.
  # On the command line it was visible to every process on the box.
  - path: ` + authKeyPath + `
    permissions: "0600"
    content: "{{.TailScaleAuth}}"
{{- end}}
  - path: /etc/fail2ban/jail.d/codebox.conf
    content: |
      [sshd]
      enabled = true
      port = 2222
  - path: /etc/profile.d/golang.sh
    content: |
      export PATH="/usr/local/go/bin:$PATH"

runcmd:
{{- if .TailScaleAuth}}
  # First: the tailnet is how the box is reached. The cloud firewall denies
  # public SSH, so nothing else can be verified until this succeeds. Each step
  # retries, because a transient failure here leaves the box unreachable.
  - curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/tailscale-install.sh https://tailscale.com/install.sh && sh /tmp/tailscale-install.sh
  - |
    for attempt in 1 2 3 4 5; do
      tailscale up --auth-key=file:` + authKeyPath + ` --hostname={{.TailscaleHostname}} --ssh=false --timeout=60s && break
      sleep 10
    done
  - rm -f ` + authKeyPath + `
{{- end}}
  - dnf install -y{{range .BasePackages}} {{shellQuote .}}{{end}}
  - systemctl mask systemd-binfmt.service
  - systemctl enable --now firewalld
  - firewall-cmd --permanent --add-port=2222/tcp
  - firewall-cmd --permanent --remove-service=ssh
  - firewall-cmd --reload
  - semanage port -a -t ssh_port_t -p tcp 2222
  - printf 'Port 2222\nPermitRootLogin no\nPasswordAuthentication no\n' > /etc/ssh/sshd_config.d/99-codebox.conf
  - systemctl restart sshd
  - systemctl enable --now fail2ban
  - curl -fsSL https://go.dev/dl/go1.24.4.linux-amd64.tar.gz -o /tmp/go.tar.gz && tar -C /usr/local -xzf /tmp/go.tar.gz && rm /tmp/go.tar.gz
  - su - dev -c 'sh -c "$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)" "" --unattended'
  - su - dev -c 'curl -fsSL https://raw.githubusercontent.com/win0err/aphrodite-terminal-theme/master/aphrodite.zsh-theme -o ~/.oh-my-zsh/custom/themes/aphrodite.zsh-theme'
  - su - dev -c "sed -i 's/ZSH_THEME=\"robbyrussell\"/ZSH_THEME=\"aphrodite\"/' ~/.zshrc"
{{- if .BoxName}}
  - su - dev -c 'printf "PROMPT=\"[codebox:{{.BoxName}}] \${PROMPT}\"\n" > ~/.codebox-prompt.zsh'
  - su - dev -c 'echo "source ~/.codebox-prompt.zsh" >> ~/.zshrc'
{{- end}}
  - chsh -s /usr/bin/zsh dev
  - su - dev -c 'curl -fsSL https://opencode.ai/install | bash'
  - loginctl enable-linger dev
  - su - dev -c 'mkdir -p ~/.config/systemd/user && printf "[Unit]\nDescription=OpenCode headless server\nAfter=network-online.target\n\n[Service]\nExecStart=/home/dev/.opencode/bin/opencode serve --port 4096 --hostname 127.0.0.1\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n" > ~/.config/systemd/user/opencode-serve.service'
  - su - dev -c 'systemctl --user daemon-reload && systemctl --user enable --now opencode-serve.service'
{{- if .ExtraPackages}}
  # Profile packages are installed apart from the base set, once SSH and
  # OpenCode are set up. Installed together, a large profile held up the SSH
  # setup, and a single unavailable name failed the whole transaction --
  # semanage included, leaving sshd unable to move to port 2222. An
  # unavailable package is now skipped rather than failing the rest.
  - dnf install -y --skip-unavailable{{range .ExtraPackages}} {{shellQuote .}}{{end}}
{{- end}}
  - systemctl reset-failed
  # Last, and detached: a full upgrade takes minutes and the box is already
  # usable. systemd-run keeps it alive past the end of cloud-init.
  - systemd-run --unit=codebox-upgrade --description="codebox deferred package upgrade" dnf -y upgrade
`

var tmpl = template.Must(template.New("cloud-init").Funcs(template.FuncMap{
	"shellQuote": func(s string) string { return "'" + s + "'" },
}).Parse(cloudInitTemplate))

// authKeyPattern matches a Tailscale auth key: "tskey-" followed by letters,
// digits and dashes.
var authKeyPattern = regexp.MustCompile(`^tskey-[A-Za-z0-9-]+$`)

// ValidateAuthKey reports whether key is a Tailscale auth key codebox can use.
//
// The key is written into the cloud-init document, so its form is checked
// strictly rather than escaped: anything else is a mistake worth reporting
// before a box is created around it.
func ValidateAuthKey(key string) error {
	if strings.HasPrefix(key, "tskey-client-") {
		return errors.New("TAILSCALE_AUTHKEY holds an OAuth client secret, which codebox does not support; " +
			"generate a pre-authorized auth key in the Tailscale admin console instead")
	}

	if !authKeyPattern.MatchString(key) {
		return errors.New("TAILSCALE_AUTHKEY does not look like a Tailscale auth key (expected tskey-auth-...)")
	}

	return nil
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

	if cfg.TailScaleAuth != "" {
		if err := ValidateAuthKey(cfg.TailScaleAuth); err != nil {
			return "", err
		}
	}

	for _, pkg := range cfg.ExtraPackages {
		if err := ValidatePackage(pkg); err != nil {
			return "", fmt.Errorf("profile package: %w", err)
		}
	}

	log.Debug("generating cloud-init")

	if len(cfg.ExtraPackages) > 0 {
		log.Debug("extra packages from profile", "packages", cfg.ExtraPackages)
	}

	if cfg.TailScaleAuth != "" {
		log.Debug("tailscale enabled")
	} else {
		log.Debug("tailscale disabled")
	}

	data := struct {
		Config
		TailscaleHostname string
		BasePackages      []string
	}{
		Config:            cfg,
		TailscaleHostname: cfg.TailscaleHostname(),
		BasePackages:      basePackages,
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", err
	}

	out := buf.String()

	// Validate the rendered YAML (skip the #cloud-config directive line).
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
