// Package podman runs codeboxes as rootless podman containers on this
// machine, reached over the tailnet with Tailscale SSH.
package podman

import (
	"path"
	"slices"
	"strings"

	"github.com/plombardi89/codebox/internal/boxsetup"
)

// baseImage is the image every box's image is built from: the Fedora release
// the cloud VMs run.
const baseImage = "registry.fedoraproject.org/fedora:45"

// imagePackages are installed in every box's image, with boxsetup.Packages:
// systemd, which runs the box as on a VM, Tailscale, which the box is reached
// through, su and sudo, and the everyday tools a cloud image has and the
// container image lacks.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var imagePackages = []string{
	"systemd", "tailscale", "sudo", "util-linux", "openssh-clients",
	"procps-ng", "iproute", "iputils", "findutils", "diffutils", "less", "which", "vim-minimal",
	"hostname", "gzip", "unzip",
}

// maskedUnits are units that fail in a container: they need what the
// container does not give them, and the box needs none of them.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var maskedUnits = []string{
	"systemd-oomd.service", "systemd-oomd.socket", "systemd-resolved.service",
	"systemd-resolved-monitor.socket", "systemd-resolved-varlink.socket",
}

// tailscaleMTU is the MTU Tailscale runs at in a box. Tailscale's own 1280,
// carried over a link of 1280 -- as WSL 2 copies from the Windows Tailscale
// adapter -- leaves no room for the WireGuard header, and the larger packets
// of an SSH key exchange are lost.
const tailscaleMTU = "1200"

// containerfile returns the Containerfile of the image of the box cfg
// describes.
//
// Everything every box has is built first, in steps the same for every box,
// which podman builds once and reuses; the box's own steps follow. Each
// step is a RUN of its own, so that a step that fails fails the build, and
// no layer of a failed step is kept, to be reused.
//
// Tailscale runs in userspace mode, which needs no access to the host's
// network devices, at tailscaleMTU. systemd runs as PID 1, and stops when
// podman sends it the signal systemd takes for a clean shutdown. The image
// has boxsetup.PodmanMarker, which tells it from a cloud VM.
func containerfile(cfg boxsetup.Config) (string, error) {
	boxSteps, err := boxsetup.BoxSteps(cfg)
	if err != nil {
		return "", err
	}

	user := boxsetup.User

	var b strings.Builder

	run := func(script string) {
		b.WriteString("RUN " + script + "\n")
	}

	b.WriteString("FROM " + baseImage + "\n")

	run("curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o /etc/yum.repos.d/tailscale.repo " +
		"https://pkgs.tailscale.com/stable/fedora/tailscale.repo" +
		" && dnf -y install " + strings.Join(slices.Concat(boxsetup.Packages, imagePackages), " ") +
		" && dnf clean all")
	run("useradd -m -s /bin/bash -G wheel " + user +
		" && printf '%s\\n' '" + user + " " + boxsetup.UserSudo + "' > /etc/sudoers.d/" + user +
		" && chmod 0440 /etc/sudoers.d/" + user)
	run("systemctl mask " + strings.Join(maskedUnits, " ") +
		` && sed -i 's/^FLAGS=.*/FLAGS="--tun=userspace-networking"/' /etc/default/tailscaled` +
		" && printf 'TS_DEBUG_MTU=" + tailscaleMTU + "\\n' >> /etc/default/tailscaled" +
		" && systemctl enable tailscaled.service" +
		" && mkdir -p /var/lib/systemd/linger && touch /var/lib/systemd/linger/" + user +
		" && mkdir -p " + path.Dir(boxsetup.PodmanMarker) + " && touch " + boxsetup.PodmanMarker)

	for _, step := range slices.Concat(boxsetup.Steps(), boxSteps) {
		run(step.Script)
	}

	// This build argument changes on each invocation. Declare it here so only
	// the security check and subsequent metadata miss the layer cache.
	b.WriteString("ARG CODEBOX_SECURITY_CHECK\n")
	run(boxsetup.SecurityUpgrade + " && dnf clean all")

	b.WriteString("STOPSIGNAL SIGRTMIN+3\n")
	b.WriteString(`CMD ["/sbin/init"]` + "\n")

	return b.String(), nil
}
