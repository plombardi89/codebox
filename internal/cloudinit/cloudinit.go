// Package cloudinit generates cloud-init user-data YAML for codebox VMs.
package cloudinit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/provider"
)

// Config holds the parameters for generating cloud-init user-data.
type Config struct {
	TailScaleAuth string   // Tailscale auth key the box joins the tailnet with
	ExtraPackages []string // additional OS packages from a box profile
	BoxName       string   // box name shown in the shell prompt (empty = no prompt customization)

	// GuestAgent is set for a VM whose cloud resets its root password, for
	// its web console, through the QEMU guest agent, which is installed
	// and enabled: Hetzner's.
	GuestAgent bool
}

// ForVM renders a cloud provider's creation inputs during both rebuild
// preflight and creation. The document contains the key, so keep it secret
// until the provider sends it to the cloud.
func ForVM(req provider.Request, guestAgent bool) (provider.Secret, error) {
	if req.Create == nil {
		return provider.Secret{}, provider.ErrNeedsCreate
	}

	data, err := Generate(Config{
		BoxName: req.Box.Name, TailScaleAuth: req.Create.AuthKey.Reveal(),
		ExtraPackages: req.Create.Packages, GuestAgent: guestAgent,
	})
	if err != nil {
		return provider.Secret{}, fmt.Errorf("generating cloud-init: %w", err)
	}

	return provider.NewSecret(data), nil
}

// authKeyPath is where the Tailscale auth key is written for 'tailscale up'.
// /run is a tmpfs, so this copy never reaches the disk. cloud-init keeps the
// whole user-data, key included, under /var/lib/cloud, readable only by root.
const authKeyPath = "/run/codebox/ts-authkey"

// guestAgentPackage is the QEMU guest agent, which lets a cloud reset the
// root password, for its web console: the way into a VM that cannot join
// the tailnet, short of rebuilding it.
const guestAgentPackage = "qemu-guest-agent"

// cloudInitTemplate is the user-data document. It holds no YAML comments:
// they would ship in every box's user-data and count against
// MaxUserDataBytes. The reasons for its order are given here instead.
//
//   - Packages are installed from runcmd, not the packages module, which
//     cloud-init runs before any runcmd: that held the tailnet join behind
//     every package.
//   - The tailnet join comes first. The cloud firewall denies everything
//     inbound, so the tailnet is the only way to reach the box and nothing
//     else can be checked until the join succeeds. Each step retries,
//     because a transient failure leaves the box unreachable.
//   - The Tailscale auth key is handed over in a root-only file on tmpfs and
//     deleted once used, keeping it off a command line that every process on
//     the box could read.
//   - The system's SSH host keys are made before Tailscale is installed, so
//     that Tailscale SSH, run as root, presents them rather than keys of its
//     own. cloud-init has usually made them already. Should it fail,
//     Tailscale SSH is enabled all the same, with keys of its own.
//   - sshd is stopped, disabled and masked, with its socket: Tailscale SSH
//     answers on the tailnet, and nothing else is to listen for SSH.
//   - The guest agent, where there is one, comes before the Tailscale
//     install, in a transaction of its own: it is the way in when the join
//     fails, or stalls, and no other package can cost it. It holds the join
//     up only for as long as the package takes to install: the Tailscale
//     install, which uses dnf too, would fetch the package metadata anyway.
//   - What every box has, VM or container, is set up by boxsetup's steps,
//     but for those wanted as soon as the box answers -- gh, ready to be
//     logged in to GitHub -- which come right after the base set. Each is in
//     a transaction of its own, so that a failure to fetch one cannot cost
//     the base set.
//   - A container's image only enables the services boxsetup installs; a VM
//     starts each right after the step that installs it. The dev user
//     lingers first, so that its manager runs from boot. Starting a service
//     succeeds whether or not its daemon then comes up, so each is asked for
//     its health until it answers, 30 times, 2 seconds apart, each asking
//     for an answer within 5 seconds.
//   - The box's own steps come last: profile packages, installed apart from
//     the base set, skipping any that are unavailable. Installed together, a
//     large profile held up everything else, and one unavailable name failed
//     the whole transaction.
//   - cloud-init joins the runcmd entries, one per line, into a single
//     /bin/sh script that it runs without -e. Every step runs whatever failed
//     before it -- the guest agent in particular, which is the way in when
//     the tailnet join fails -- but the script's exit status is its last
//     command's alone. So each required step adds its name to codebox_failed
//     when it fails, and the last entry names them on stderr and exits
//     non-zero, which 'cloud-init status' reports as an error. A step
//     boxsetup does not mark required -- Go, the zsh setup, profile packages
//     -- is best-effort and is not tracked.
//   - RPM transactions can block shutdown. Schedule security updates away
//     from boot, including after a restart. Count from timer activation:
//     on Azure even a new guest can report hours of uptime. Clear Fedora's
//     calendar schedule and catch-up behavior so a missed run cannot fire
//     immediately.
const cloudInitTemplate = `#cloud-config
disable_root: true
ssh_pwauth: false

users:
  - name: {{.User}}
    shell: /bin/bash
    groups: wheel
    sudo: {{yamlString .UserSudo}}
    lock_passwd: true

write_files:
  - path: ` + authKeyPath + `
    permissions: "0600"
    content: {{yamlString .TailScaleAuth}}
  - path: /etc/dnf/automatic.conf
    content: |
      [commands]
      upgrade_type = security
      download_updates = yes
      apply_updates = yes
      reboot = never
  - path: /etc/systemd/system/dnf5-automatic.timer.d/codebox.conf
    content: |
      [Timer]
      OnCalendar=
      OnActiveSec=30min
      OnUnitActiveSec=1d
      RandomizedDelaySec=0
      Persistent=false

runcmd:
  - codebox_failed=""
  - ssh-keygen -A || codebox_failed="$codebox_failed ssh-host-keys"
{{- if .GuestAgent}}
  - dnf install -y ` + guestAgentPackage + ` && systemctl enable --now ` + guestAgentPackage + ` || codebox_failed="$codebox_failed guest-agent"
{{- end}}
  - curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /tmp/tailscale-install.sh https://tailscale.com/install.sh && sh /tmp/tailscale-install.sh || codebox_failed="$codebox_failed tailscale-install"
  - |
    for attempt in 1 2 3 4 5; do
      tailscale up --auth-key=file:` + authKeyPath + ` --hostname={{.TailscaleHostname}} --ssh --timeout=60s && break
      if [ "$attempt" = 5 ]; then codebox_failed="$codebox_failed tailscale-join"; else sleep 10; fi
    done
  - rm -f ` + authKeyPath + `
  - systemctl disable --now sshd.service sshd.socket && systemctl mask sshd.service sshd.socket || codebox_failed="$codebox_failed sshd-off"
  - dnf install -y{{range .BasePackages}} {{shellQuote .}}{{end}} || codebox_failed="$codebox_failed base-packages"
{{- range .Early}}
  - {{yamlString .}}
{{- end}}
  - systemctl mask systemd-binfmt.service
{{- range .Setup}}
  - {{yamlString .}}
{{- end}}
  - systemctl reset-failed
  - dnf install -y dnf5-plugin-automatic && systemctl enable --now dnf5-automatic.timer || codebox_failed="$codebox_failed security-updates"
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

// failed returns script, which records the step called name as failed if
// it fails, when required is set.
func failed(name, script string, required bool) string {
	if !required {
		return script
	}

	return script + ` || codebox_failed="$codebox_failed ` + name + `"`
}

// healthAttempts and healthInterval are how often, and how far apart in
// seconds, a service's health is asked for before it is reported.
const (
	healthAttempts = "30"
	healthInterval = "2"
)

// setupEntries returns the runcmd entries of steps, in order. A service a
// step installs is started right after it, once the dev user lingers, and
// asked for its health until it answers.
func setupEntries(steps []boxsetup.Step) []string {
	var (
		entries  []string
		lingered bool
	)

	for _, step := range steps {
		entries = append(entries, failed(step.Name, step.Script, step.Required))

		svc := step.Service
		if svc == nil {
			continue
		}

		if !lingered {
			entries = append(entries, failed("linger", "loginctl enable-linger "+boxsetup.User, true))
			lingered = true
		}

		entries = append(entries,
			failed(svc.Name+"-service", boxsetup.AsUser(
				"systemctl --user daemon-reload && systemctl --user start "+svc.Unit), true),
			`attempt=1; until `+svc.HealthCheck()+`; do `+
				`if [ "$attempt" -ge `+healthAttempts+` ]; then codebox_failed="$codebox_failed `+svc.Name+`-health"; break; fi; `+
				`attempt=$((attempt + 1)); sleep `+healthInterval+`; done`,
		)
	}

	return entries
}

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

// MaxUserDataBytes is the largest cloud-init document codebox will emit.
//
// Hetzner caps user_data at 32 KiB. Azure allows 64 KiB before base64
// encoding. The lower of the two is used so a profile behaves the same on
// either provider.
const MaxUserDataBytes = 32 * 1024

// Generate renders cloud-init user-data YAML from the given config.
// It returns an error if TailScaleAuth is empty, a profile package is not a
// package name, or the rendered output is not valid YAML.
func Generate(cfg Config) (string, error) {
	if cfg.TailScaleAuth == "" {
		return "", errors.New("a Tailscale auth key is required: the box is reached over the tailnet alone")
	}

	boxSteps, err := boxsetup.BoxSteps(boxsetup.Config{BoxName: cfg.BoxName, ExtraPackages: cfg.ExtraPackages})
	if err != nil {
		return "", err
	}

	var early, later []boxsetup.Step

	for _, step := range boxsetup.Steps() {
		if step.Early {
			early = append(early, step)
		} else {
			later = append(later, step)
		}
	}

	data := struct {
		Config
		TailscaleHostname string
		BasePackages      []string
		User              string
		UserSudo          string
		Early             []string
		Setup             []string
	}{
		Config:            cfg,
		TailscaleHostname: boxname.Hostname(cfg.BoxName),
		BasePackages:      boxsetup.Packages,
		User:              boxsetup.User,
		UserSudo:          boxsetup.UserSudo,
		Early:             setupEntries(early),
		Setup:             setupEntries(slices.Concat(later, boxSteps)),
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
