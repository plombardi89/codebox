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

const pubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test@example"

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// TestGenerate_Order pins the steps that depend on the ones before them.
// semanage must label port 2222 before sshd is moved there and restarted;
// OpenCode must be installed, and its binary found, before its unit is
// enabled, and the unit enabled before the dev user's manager is started by
// its lingering, which starts the unit, and before the unit is started;
// Herdr's OpenCode integration needs OpenCode's config directory, and
// Paseo's daemon runs OpenCode, so both come after it, each installed and
// its binary found before it is used; profile packages come after SSH,
// OpenCode, Herdr and Paseo so that a bad one cannot hold them up; the
// upgrade starts after the rest, and the failed steps are reported once every
// step has run. The theme and prompt are set in the .zshrc oh-my-zsh writes,
// after it is written.
func TestGenerate_Order(t *testing.T) {
	cfg := cloudinit.Config{
		SSHPubKey:     pubKey,
		TailScaleAuth: "tskey-auth-example",
		BoxName:       "mybox",
		ExtraPackages: []string{"python3"},
	}

	out, err := cloudinit.Generate(cfg, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	assertOrder(t, out,
		"tailscale up",
		"dnf install -y '",
		"dnf install -y gh",
		"semanage port -a -t ssh_port_t -p tcp 2222",
		"printf 'Port 2222",
		"systemctl restart sshd",
		"opencode.ai/install",
		"test -x ~/.opencode/bin/opencode",
		"default.target.wants/opencode-serve.service",
		"loginctl enable-linger dev",
		"systemctl --user start opencode-serve.service",
		"curl -fsS -o /dev/null http://127.0.0.1:4096/global/health",
		"herdr.dev/install.sh",
		"test -x ~/.local/bin/herdr",
		"mkdir -p ~/.config/opencode && ~/.local/bin/herdr integration install opencode",
		"dnf install -y nodejs npm",
		"npm config set prefix ~/.local && npm install -g @getpaseo/cli",
		"test -x ~/.local/bin/paseo",
		"> ~/.config/systemd/user/paseo.service",
		"systemctl --user start paseo.service",
		"curl -fsS -o /dev/null http://127.0.0.1:6767/api/health",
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

// TestGenerate_TailscaleSSH: a box reached with Tailscale SSH joins the
// tailnet with it, once the system's SSH host keys are made, which Tailscale
// SSH then presents, as sshd does; a failure to make them is reported, and
// the join goes ahead. sshd is still set up, on port 2222, for the
// break-glass path. Any other tailnet box joins without Tailscale SSH.
func TestGenerate_TailscaleSSH(t *testing.T) {
	const keygen = `ssh-keygen -A || codebox_failed="$codebox_failed ssh-host-keys"`

	for _, tailscaleSSH := range []bool{true, false} {
		out, err := cloudinit.Generate(cloudinit.Config{
			SSHPubKey: pubKey, TailScaleAuth: "tskey-auth-example", BoxName: "mybox", TailscaleSSH: tailscaleSSH,
		}, discardLogger())
		if err != nil {
			t.Fatalf("Generate (Tailscale SSH %v): %v", tailscaleSSH, err)
		}

		if !tailscaleSSH {
			if strings.Contains(out, "ssh-keygen") || !strings.Contains(out, "--ssh=false") {
				t.Errorf("without Tailscale SSH: want no host keys made, and --ssh=false:\n%s", out)
			}

			continue
		}

		assertOrder(t, out,
			keygen,
			"tailscale-install.sh",
			"tailscale up",
			"--ssh=true",
			"printf 'Port 2222",
			"systemctl restart sshd",
			"systemctl enable --now fail2ban",
		)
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
			SSHPubKey:     pubKey,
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

func TestGenerate_EmptyPubKey(t *testing.T) {
	if _, err := cloudinit.Generate(cloudinit.Config{}, discardLogger()); err == nil {
		t.Fatal("expected an error for empty SSHPubKey, got nil")
	}
}

func TestGenerate_WithExtraPackages(t *testing.T) {
	cfg := cloudinit.Config{
		SSHPubKey:     pubKey,
		ExtraPackages: []string{"nodejs", "@development-tools", "gcc-c++"},
	}

	out, err := cloudinit.Generate(cfg, discardLogger())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Profile packages are installed separately, after SSH is set up, and
	// an unavailable one is skipped: installed with the base set, one bad
	// name failed the transaction, semanage with it, and sshd could not
	// move to port 2222.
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
			SSHPubKey:     pubKey,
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
		SSHPubKey: pubKey,
		BoxName:   "mybox",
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
		SSHPubKey: pubKey, BoxName: box.BoxName, ExtraPackages: box.ExtraPackages,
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

// TestGenerate_MinimalConfigOmitsOptionalBlocks covers a box with no name,
// no auth key (--no-tailscale) and no profile.
func TestGenerate_MinimalConfigOmitsOptionalBlocks(t *testing.T) {
	out, err := cloudinit.Generate(cloudinit.Config{SSHPubKey: pubKey}, discardLogger())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	for _, block := range []string{".codebox-prompt", "tailscale", "ts-authkey", "--skip-unavailable"} {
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
		SSHPubKey:     pubKey,
		TailScaleAuth: "tskey-auth-example",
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
		SSHPubKey:     pubKey,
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
// `codebox up --wait` viable. The cloud firewall denies public SSH, so the box
// is unreachable until it joins the tailnet. Package installation is part of
// the slow setup, and cloud-init runs its package modules to completion before
// any runcmd, so using them would delay the join whatever runcmd's order.
func TestGenerate_TailscaleRunsBeforeSlowSetup(t *testing.T) {
	cfg := cloudinit.Config{
		SSHPubKey:     pubKey,
		BoxName:       "mybox",
		TailScaleAuth: "tskey-auth-example",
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
