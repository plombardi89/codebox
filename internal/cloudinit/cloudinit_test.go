package cloudinit_test

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/cloudinit"
	"gopkg.in/yaml.v3"
)

const authKey = "tskey-auth-example"

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// TestGenerate_Order pins the steps that depend on the ones before them.
// The host keys are made before Tailscale SSH presents them, and sshd is
// turned off once the tailnet join is done; OpenCode must be installed, and its binary found, before its unit is
// enabled, and the unit enabled before the dev user's manager is started by
// its lingering, which starts the unit, and before the unit is started;
// Herdr's OpenCode integration needs OpenCode's config directory, and
// Paseo's daemon runs OpenCode, so both come after it, each installed and
// its binary found before it is used; profile packages come after OpenCode,
// Herdr and Paseo so that a bad one cannot hold them up; the
// upgrade starts after the rest, and the failed steps are reported once every
// step has run. The theme and prompt are set in the .zshrc oh-my-zsh writes,
// after it is written.
func TestGenerate_Order(t *testing.T) {
	cfg := cloudinit.Config{
		TailScaleAuth: authKey,
		BoxName:       "mybox",
		ExtraPackages: []string{"python3"},
	}

	out, err := cloudinit.Generate(cfg, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	assertOrder(t, out,
		"ssh-keygen -A",
		"tailscale up",
		"--ssh ",
		"systemctl disable --now sshd.service sshd.socket && systemctl mask sshd.service sshd.socket",
		"dnf install -y '",
		"dnf install -y gh",
		"opencode.ai/install",
		"test -x ~/.opencode/bin/opencode",
		"default.target.wants/opencode-serve.service",
		"loginctl enable-linger dev",
		"systemctl --user start opencode-serve.service",
		"curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:4096/global/health",
		"herdr.dev/install.sh",
		"test -x ~/.local/bin/herdr",
		"mkdir -p ~/.config/opencode && ~/.local/bin/herdr integration install opencode",
		"dnf install -y nodejs npm",
		"npm config set prefix ~/.local && npm install -g @getpaseo/cli",
		"test -x ~/.local/bin/paseo",
		"> ~/.config/systemd/user/paseo.service",
		"systemctl --user start paseo.service",
		"curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:6767/api/health",
		"dnf install -y --skip-unavailable",
		"systemd-run --unit=codebox-upgrade",
		"codebox setup failed",
	)

	assertOrder(t, out,
		"ohmyzsh/master/tools/install.sh",
		"ZSH_THEME",
		"source ~/.codebox-prompt.zsh",
	)

	assertOrder(t, out,
		"dnf install -y '",
		"usermod -s /usr/bin/zsh dev",
	)
}

// TestGenerate_GuestAgent: a VM whose cloud resets its root password
// through the QEMU guest agent gets it, installed and enabled in a step of
// its own before the Tailscale install, so that neither a join that fails
// or stalls nor another package keeps it from the VM; any other VM does not.
func TestGenerate_GuestAgent(t *testing.T) {
	for _, agent := range []bool{true, false} {
		out, err := cloudinit.Generate(cloudinit.Config{TailScaleAuth: authKey, GuestAgent: agent}, discardLogger())
		if err != nil {
			t.Fatalf("Generate (guest agent %v): %v", agent, err)
		}

		if !agent {
			if strings.Contains(out, "qemu-guest-agent") {
				t.Errorf("without the guest agent, it is installed:\n%s", out)
			}

			continue
		}

		if base := findLine(t, out, "dnf install -y '"); strings.Contains(base, "qemu-guest-agent") {
			t.Errorf("base packages %q hold the guest agent, which a failure of theirs would cost", base)
		}

		assertOrder(t, out,
			"ssh-keygen -A",
			`dnf install -y qemu-guest-agent && systemctl enable --now qemu-guest-agent || `+
				`codebox_failed="$codebox_failed guest-agent"`,
			"tailscale-install",
			"tailscale-join",
		)
	}
}

// TestGenerate_NoSSHD: nothing but Tailscale SSH answers SSH on a VM: the
// document neither sets sshd up nor authorizes a key for it, and turns it
// off, socket and all, reporting a failure to.
func TestGenerate_NoSSHD(t *testing.T) {
	out, err := cloudinit.Generate(cloudinit.Config{TailScaleAuth: authKey}, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	for _, gone := range []string{"ssh_authorized_keys", "2222", "fail2ban", "firewall-cmd", "semanage", "sshd_config"} {
		if strings.Contains(out, gone) {
			t.Errorf("the document has %q:\n%s", gone, out)
		}
	}

	if !strings.Contains(out, `systemctl mask sshd.service sshd.socket || codebox_failed="$codebox_failed sshd-off"`) {
		t.Errorf("sshd is not turned off:\n%s", out)
	}
}

// assertOrder fails unless every step appears in out, each after the one
// before it.
func assertOrder(t *testing.T, out string, steps ...string) {
	t.Helper()

	last := -1

	for i, step := range steps {
		at := strings.Index(out, step)
		if at < 0 {
			t.Errorf("%q is missing", step)
			continue
		}

		if at < last {
			t.Errorf("%q runs before %q", step, steps[i-1])
		}

		last = at
	}
}

// TestGenerate_AuthKeyIsOpaque covers keys of any form: codebox passes the
// key on without judging it, so it must reach the box byte for byte and never
// alter the document around it. Pasted into a quoted scalar, a quote or a
// newline in the value could end the string and add entries of its own.
//
// The key is delivered in a root-only file. As an argument to 'tailscale up'
// it was visible in the process list to every process on the box.
func TestGenerate_AuthKeyIsOpaque(t *testing.T) {
	for _, key := range []string{
		"tskey-auth-ordinary",
		`with "quotes" and a \ backslash`,
		"colon: space # and a hash",
		"line one\nruncmd: [x]",
		"  leading and trailing spaces  ",
		"non-ASCII: ключ <&>",
		"tskey-auth-abc?ephemeral=false&preauthorized=true",
	} {
		cfg := cloudinit.Config{
			TailScaleAuth: key,
		}

		out, err := cloudinit.Generate(cfg, discardLogger())
		if err != nil {
			t.Errorf("Generate with key %q: %v", key, err)
			continue
		}

		var doc struct {
			WriteFiles []struct {
				Path        string `yaml:"path"`
				Permissions string `yaml:"permissions"`
				Content     string `yaml:"content"`
			} `yaml:"write_files"`
			RunCmd []string `yaml:"runcmd"`
		}

		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Errorf("key %q: output is not valid YAML: %v", key, err)
			continue
		}

		var keyFiles int

		for _, f := range doc.WriteFiles {
			if f.Path != "/run/codebox/ts-authkey" {
				continue
			}

			keyFiles++

			if f.Content != key {
				t.Errorf("auth key file content = %q, want %q unchanged", f.Content, key)
			}

			if f.Permissions != "0600" {
				t.Errorf("auth key file permissions = %q, want 0600", f.Permissions)
			}
		}

		if keyFiles != 1 {
			t.Errorf("key %q: %d auth key files, want exactly one", key, keyFiles)
		}

		for _, cmd := range doc.RunCmd {
			if strings.Contains(cmd, key) || cmd == "x" {
				t.Errorf("key %q reached runcmd: %q", key, cmd)
			}
		}
	}
}

// TestGenerate_NeedsAnAuthKey: a VM is reached over the tailnet alone, so
// one that would not join it is not set up.
func TestGenerate_NeedsAnAuthKey(t *testing.T) {
	if _, err := cloudinit.Generate(cloudinit.Config{BoxName: "mybox"}, discardLogger()); err == nil {
		t.Fatal("expected an error for no auth key, got nil")
	}
}

func TestGenerate_WithExtraPackages(t *testing.T) {
	cfg := cloudinit.Config{
		TailScaleAuth: authKey,
		ExtraPackages: []string{"nodejs", "@development-tools", "gcc-c++"},
	}

	out, err := cloudinit.Generate(cfg, discardLogger())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Profile packages are installed separately, after the rest is set
	// up, and an unavailable one is skipped: installed with the base set,
	// one bad name failed the whole transaction.
	base := findLine(t, out, "dnf install -y '")
	profile := findLine(t, out, "dnf install -y --skip-unavailable")

	for _, pkg := range cfg.ExtraPackages {
		if strings.Contains(base, "'"+pkg+"'") {
			t.Errorf("profile package %q is installed with the base set", pkg)
		}

		if !strings.Contains(profile, "'"+pkg+"'") {
			t.Errorf("profile install line %q does not install %q", profile, pkg)
		}
	}
}

// TestGenerate_RejectsUnsafePackageNames ensures a profile cannot inject shell
// into the root-run install command, and that a mistake is reported before a
// box is created around it.
func TestGenerate_RejectsUnsafePackageNames(t *testing.T) {
	for _, pkg := range []string{"vim; rm -rf /", "$(curl x)", "-y", "two words", "it's", ""} {
		cfg := cloudinit.Config{
			TailScaleAuth: authKey,
			ExtraPackages: []string{pkg},
		}

		if _, err := cloudinit.Generate(cfg, discardLogger()); err == nil {
			t.Errorf("Generate accepted package %q", pkg)
		}
	}
}

func findLine(t *testing.T, out, substr string) string {
	t.Helper()

	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, substr) {
			return line
		}
	}

	t.Fatalf("no line containing %q in the output", substr)

	return ""
}

func TestGenerate_WithBoxName(t *testing.T) {
	cfg := cloudinit.Config{
		TailScaleAuth: authKey,
		BoxName:       "mybox",
	}

	out, err := cloudinit.Generate(cfg, discardLogger())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(out, `[codebox:mybox]`) {
		t.Error("output should contain PROMPT with box name")
	}
}

// TestGenerate_RunsEveryBoxSetupStep: a VM is set up with every step every
// box has, and its own, each as it is, a required one recording its failure,
// and a best-effort one not.
func TestGenerate_RunsEveryBoxSetupStep(t *testing.T) {
	box := boxsetup.Config{BoxName: "mybox", ExtraPackages: []string{"python3"}}

	out, err := cloudinit.Generate(cloudinit.Config{
		TailScaleAuth: authKey, BoxName: box.BoxName, ExtraPackages: box.ExtraPackages,
	}, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	var doc struct {
		RunCmd []string `yaml:"runcmd"`
	}

	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("parsing user-data: %v", err)
	}

	boxSteps, err := boxsetup.BoxSteps(box)
	if err != nil {
		t.Fatalf("BoxSteps: %v", err)
	}

	for _, step := range append(boxsetup.Steps(), boxSteps...) {
		want := step.Script
		if step.Required {
			want += ` || codebox_failed="$codebox_failed ` + step.Name + `"`
		}

		if !slices.Contains(doc.RunCmd, want) {
			t.Errorf("runcmd has no entry %q for step %s", want, step.Name)
		}
	}
}

// TestGenerate_MinimalConfigOmitsOptionalBlocks covers a box with no name
// and no profile.
func TestGenerate_MinimalConfigOmitsOptionalBlocks(t *testing.T) {
	out, err := cloudinit.Generate(cloudinit.Config{TailScaleAuth: authKey}, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	for _, block := range []string{".codebox-prompt", "--skip-unavailable"} {
		if strings.Contains(out, block) {
			t.Errorf("%q appears in the document of a minimal config:\n%s", block, out)
		}
	}
}

// TestGenerate_HasNoComments keeps explanations in the Go source: a comment
// in the template ships in every box's user-data and counts against
// MaxUserDataBytes.
func TestGenerate_HasNoComments(t *testing.T) {
	cfg := cloudinit.Config{
		TailScaleAuth: authKey,
		BoxName:       "mybox",
		ExtraPackages: []string{"python3"},
	}

	out, err := cloudinit.Generate(cfg, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	for i, line := range strings.Split(out, "\n")[1:] {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			t.Errorf("line %d is a comment: %q", i+2, line)
		}
	}
}

// TestGenerate_RejectsOversizedUserData covers a late-failure mode: an
// oversized document is rejected by the cloud API, and on Azure that happens
// only after the resource group, VNet, NIC and public IP already exist and are
// billing. Failing during generation costs nothing.
func TestGenerate_RejectsOversizedUserData(t *testing.T) {
	packages := make([]string, 4000)
	for i := range packages {
		packages[i] = fmt.Sprintf("some-rather-long-package-name-%05d", i)
	}

	cfg := cloudinit.Config{
		TailScaleAuth: authKey,
		ExtraPackages: packages,
	}

	_, err := cloudinit.Generate(cfg, discardLogger())
	if err == nil {
		t.Fatal("Generate accepted an oversized document, want an error")
	}

	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error = %q, want it to explain the size limit", err)
	}

	// A document that goes to no cloud's API is not held to its limit.
	cfg.Unsent = true

	if out, err := cloudinit.Generate(cfg, discardLogger()); err != nil || len(out) <= cloudinit.MaxUserDataBytes {
		t.Errorf("Generate of an unsent document = %d bytes, %v; want it all", len(out), err)
	}
}

// TestGenerate_TailscaleRunsBeforeSlowSetup pins the ordering that makes
// `codebox up --wait` viable. The cloud firewall denies everything, so the box
// is unreachable until it joins the tailnet. Package installation is part of
// the slow setup, and cloud-init runs its package modules to completion before
// any runcmd, so using them would delay the join whatever runcmd's order.
func TestGenerate_TailscaleRunsBeforeSlowSetup(t *testing.T) {
	cfg := cloudinit.Config{
		BoxName:       "mybox",
		TailScaleAuth: authKey,
		ExtraPackages: []string{"python3"},
	}

	out, err := cloudinit.Generate(cfg, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	for _, want := range []string{
		"--auth-key=file:/run/codebox/ts-authkey",
		"--hostname=codebox-mybox",
		// Without a timeout, a key that needs device approval blocked the
		// rest of runcmd forever.
		"--timeout=",
		"rm -f /run/codebox/ts-authkey",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q", want)
		}
	}

	tailscale := strings.Index(out, "tailscale up")
	if tailscale < 0 {
		t.Fatal("tailscale up is missing from the rendered document")
	}

	for _, slow := range []string{
		"dnf install",
		"go.dev/dl/",
		"ohmyzsh",
		"opencode.ai/install",
		"herdr.dev/install.sh",
		"@getpaseo/cli",
		"codebox-upgrade",
	} {
		at := strings.Index(out, slow)
		if at < 0 {
			t.Errorf("expected %q in the rendered document", slow)
			continue
		}

		if at < tailscale {
			t.Errorf("%q runs before 'tailscale up'; the box is unreachable until the tailnet is joined", slow)
		}
	}

	var doc map[string]any
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("parsing output: %v", err)
	}

	for _, module := range []string{"packages", "package_update", "package_upgrade"} {
		if _, ok := doc[module]; ok {
			t.Errorf("the %s module runs before runcmd and delays the tailnet join", module)
		}
	}
}
