package podman

import (
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/boxsetup"
)

// instructions returns the Containerfile's lines, failing on one that is not
// an instruction of its own: a step of more than one line would continue a
// RUN on the next.
func instructions(t *testing.T, cfg boxsetup.Config) []string {
	t.Helper()

	out, err := containerfile(cfg)
	if err != nil {
		t.Fatalf("containerfile: %v", err)
	}

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")

	for _, line := range lines {
		keyword, _, _ := strings.Cut(line, " ")
		if !slices.Contains([]string{"FROM", "RUN", "STOPSIGNAL", "CMD"}, keyword) || strings.HasSuffix(line, `\`) {
			t.Errorf("line %q is not an instruction of its own", line)
		}
	}

	return lines
}

// runs returns the RUN instruction of each step.
func runs(steps []boxsetup.Step) []string {
	out := make([]string, len(steps))

	for i, s := range steps {
		out[i] = "RUN " + s.Script
	}

	return out
}

// TestContainerfile_BuildsEveryBoxSetupStep: a box's image is built from the
// base image with every step every box has, in order, then its own, each a
// RUN of its own, and runs systemd, which stops on the signal it takes for a
// clean shutdown.
func TestContainerfile_BuildsEveryBoxSetupStep(t *testing.T) {
	box := boxsetup.Config{BoxName: "mybox", ExtraPackages: []string{"python3"}}
	lines := instructions(t, box)

	boxSteps, err := boxsetup.BoxSteps(box)
	if err != nil {
		t.Fatalf("BoxSteps: %v", err)
	}

	if lines[0] != "FROM "+baseImage {
		t.Errorf("first line = %q, want FROM %s", lines[0], baseImage)
	}

	steps := runs(slices.Concat(boxsetup.Steps(), boxSteps))
	tail := append(slices.Clone(steps), "STOPSIGNAL SIGRTMIN+3", `CMD ["/sbin/init"]`)

	if len(lines) < len(tail) || !slices.Equal(lines[len(lines)-len(tail):], tail) {
		t.Errorf("Containerfile ends\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(tail, "\n"))
	}
}

// TestContainerfile_BoxesShareEverythingButTheirOwnSteps: what every box has
// is built by the same instructions for every box, ahead of any of a box's
// own, so that podman builds it once.
func TestContainerfile_BoxesShareEverythingButTheirOwnSteps(t *testing.T) {
	plain := instructions(t, boxsetup.Config{})
	named := instructions(t, boxsetup.Config{BoxName: "mybox", ExtraPackages: []string{"python3"}})

	shared := len(plain) - 2 // all but STOPSIGNAL and CMD

	if !slices.Equal(plain[:shared], named[:shared]) {
		t.Errorf("the boxes' images differ before their own steps:\n%s\n\n%s",
			strings.Join(plain[:shared], "\n"), strings.Join(named[:shared], "\n"))
	}

	if !slices.Contains(plain, runs(boxsetup.Steps())[len(boxsetup.Steps())-1]) {
		t.Error("the shared instructions do not include every box's steps")
	}
}

// TestContainerfile_SetsUpTheBox covers what only a container needs: the dev
// user, with sudo; Tailscale in userspace mode, at an MTU a WSL 2 link
// carries, started at boot; the dev user's manager started at boot, to run
// OpenCode; and none of the units that fail in a container.
func TestContainerfile_SetsUpTheBox(t *testing.T) {
	out, err := containerfile(boxsetup.Config{})
	if err != nil {
		t.Fatalf("containerfile: %v", err)
	}

	for _, want := range []string{
		"dnf -y install " + strings.Join(slices.Concat(boxsetup.Packages, imagePackages), " "),
		"https://pkgs.tailscale.com/stable/fedora/tailscale.repo",
		"useradd -m -s /bin/bash -G wheel dev",
		"'dev ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/dev",
		"chmod 0440 /etc/sudoers.d/dev",
		`FLAGS="--tun=userspace-networking"`,
		"TS_DEBUG_MTU=1200",
		"systemctl enable tailscaled.service",
		"touch /var/lib/systemd/linger/dev",
		"systemctl mask " + strings.Join(maskedUnits, " "),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Containerfile has no %q:\n%s", want, out)
		}
	}

	for _, pkg := range slices.Concat(boxsetup.Packages, imagePackages) {
		if err := boxsetup.ValidatePackage(pkg); err != nil {
			t.Errorf("image package: %v", err)
		}
	}
}

func TestContainerfile_RefusesABadProfilePackage(t *testing.T) {
	if _, err := containerfile(boxsetup.Config{ExtraPackages: []string{"$(id)"}}); err == nil {
		t.Error("want an error")
	}
}

// TestContainerfile_MarksTheImage: every box's image has the file that tells
// a box codebox's readiness check reads no cloud-init status on, in a step
// every box shares.
func TestContainerfile_MarksTheImage(t *testing.T) {
	lines := instructions(t, boxsetup.Config{})

	// All but STOPSIGNAL and CMD, which every box shares (see
	// TestContainerfile_BoxesShareEverythingButTheirOwnSteps).
	shared := lines[:len(lines)-2]
	if !slices.ContainsFunc(shared, func(line string) bool {
		return strings.HasPrefix(line, "RUN ") && strings.Contains(line, "mkdir -p /etc/codebox && touch /etc/codebox/podman")
	}) {
		t.Errorf("no step of every box's makes %s:\n%s", boxsetup.PodmanMarker, strings.Join(lines, "\n"))
	}
}
