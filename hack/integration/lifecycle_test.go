// Package integration exercises the built codebox CLI against one real
// provider. Ordinary go test runs never create boxes.
package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/provider/podman"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

var target = flag.String("provider", "", "live provider to test (creates and deletes real resources)")

func liveProvider(t *testing.T) provider.Provider {
	t.Helper()

	if *target == "" {
		t.Skip("run make integration PROVIDER=azure|hetzner|podman")
	}

	log := slog.New(slog.DiscardHandler)

	var p provider.Provider

	switch *target {
	case azure.Name:
		p = azure.New(log)
	case hetzner.Name:
		p = hetzner.New(log)
	case podman.Name:
		p = podman.New(log)
	default:
		t.Fatalf("unknown provider %q", *target)
	}

	if p.Name() != azure.Name {
		t.Setenv("AZURE_SUBSCRIPTION_ID", "")
	}

	if p.Name() != hetzner.Name {
		t.Setenv("HCLOUD_TOKEN", "")
	}

	return p
}

func codebox(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "../../bin/codebox", args...)
	// Only the independent provider checks use the ambient subscription.
	// The binary must find its subscription in the isolated config file.
	cmd.Env = append(os.Environ(), "AZURE_SUBSCRIPTION_ID=")
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = time.Minute

	return cmd
}

func TestLifecycle(t *testing.T) {
	p := liveProvider(t)

	key := os.Getenv("TAILSCALE_AUTHKEY")
	if key == "" {
		t.Fatal("set TAILSCALE_AUTHKEY to a reusable, tagged test key")
	}

	// Resume must work without a key. Only the create commands get it.
	t.Setenv("TAILSCALE_AUTHKEY", "")

	// Only the test process needs the management credential, never a box,
	// the CLI or any of its child processes.
	apiKey := os.Getenv("TAILSCALE_API_KEY")

	t.Setenv("TAILSCALE_API_KEY", "")

	for _, tool := range []string{"tailscale", "ssh", "scp", "mutagen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(err)
		}
	}

	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()

	var id [6]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}

	name := "it-" + hex.EncodeToString(id[:])
	t.Logf("Testing %s on %s", name, p.Name())

	// Use Find for independent observations: ls can succeed with a warning
	// when a provider is unreachable, and deleted VMs can remain on the tailnet.
	if b, err := p.Find(ctx, nil, name); err != nil || b != nil {
		t.Fatalf("cannot confirm %s is unused on %s: %v", name, p.Name(), err)
	}

	api := tailscaleAPI{base: "https://api.tailscale.com/api/v2", key: apiKey}
	if apiKey != "" {
		if err := api.checkUnused(ctx, name); err != nil {
			t.Fatal(err)
		}
	}

	data := t.TempDir()
	t.Setenv("CODEBOX_DATA_DIR", data)

	st, err := tailnet.Read(ctx)
	if err != nil || st.Domain == "" {
		t.Fatalf("cannot identify the active tailnet: %v", err)
	}

	if err := codebox(ctx, "config", "tailnet", "add", "testnet", "--domain", st.Domain, "--auth-key", "env://CODEBOX_TEST_KEY").Run(); err != nil {
		t.Fatalf("config tailnet add: %v", err)
	}

	// Both aliases point to the same account. The box's recorded instance
	// must survive switching the default without appearing twice in ls.
	for _, alias := range []string{"live", "other"} {
		args := []string{"config", "provider", "add", alias, "--type", p.Name(), "--tailnet", "testnet"}
		if p.Name() == azure.Name {
			args = append(args, "--azure-subscription-id", os.Getenv("AZURE_SUBSCRIPTION_ID"))
		}

		if err := codebox(ctx, args...).Run(); err != nil {
			t.Fatalf("config provider add %s: %v", alias, err)
		}
	}

	if err := os.Mkdir(filepath.Join(data, "profiles"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(data, "profiles", "tools.yaml"), []byte("packages: [tree]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	local := t.TempDir()

	var first string

	// A failed or interrupted test must still remove its partial box.
	t.Cleanup(func() {
		// rm clears the current pin. Recreating the box already replaced the
		// first one, so retain both aliases as evidence of which nodes joined.
		last, pinErr := readPin(data)

		// Azure can spend more than 15 minutes deleting a resource group
		// even after the virtual machine and disk are gone.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Minute)
		defer cancel()

		// A failed create may have left no resources to delete.
		if !t.Failed() || !boxGone(cleanup, p, name) {
			t.Logf("Deleting %s", name)

			if err := codebox(cleanup, "rm", name, "--yes", "--wait").Run(); err != nil {
				t.Errorf("rm failed: %v", err)
			}
		}

		// Even if rm used its entire deadline, check what actually remains.
		verify, stopVerify := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer stopVerify()

		if b, err := p.Find(verify, nil, name); err != nil || b != nil {
			t.Errorf("cleanup unconfirmed (%v); check bin/codebox rm %s --provider %s", err, name, p.Name())

			return
		}

		if apiKey == "" {
			t.Logf("Check Tailscale for %s and remove its test machines manually", name)

			return
		}

		if pinErr != nil && !errors.Is(pinErr, os.ErrNotExist) {
			t.Errorf("reading final SSH pin: %v", pinErr)
		}

		devices, stopDevices := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer stopDevices()

		if err := api.cleanup(devices, name, first, last); err != nil {
			t.Errorf("Tailscale cleanup: %v; check %s in the admin console", err, name)
		} else {
			t.Logf("Verified Tailscale cleanup for %s", name)
		}
	})

	up := func(args ...string) *exec.Cmd {
		cmd := codebox(ctx, append([]string{"up", name}, args...)...)
		cmd.Env = append(cmd.Env, "CODEBOX_TEST_KEY="+key)

		return cmd
	}

	// Interrupt a real create once its first resource is visible. Avoid
	// depending on log messages or how long a particular cloud takes.
	interruptCreate(t, ctx, p, name, up("--provider", "live"))
	run(t, codebox(ctx, "config", "set", "default-provider", "other"))
	run(t, up())
	first = pinnedNode(t, data)
	checkListing(t, ctx, name, "up", "")

	if table := run(t, codebox(ctx, "ls")); !strings.Contains(table, name) {
		t.Fatalf("%s missing from ls", name)
	}

	ssh := func(script string) {
		t.Helper()

		cmd := codebox(ctx, "ssh", name)

		cmd.Stdin = strings.NewReader("set -e\n" + script + "\necho integration-ok\n")
		if !strings.Contains(run(t, cmd), "integration-ok") {
			t.Fatal("remote checks did not finish")
		}
	}

	// Check the installed toolchain, not one downloaded by Go on demand.
	health := `test "$(id -un)" = dev
test "$(GOTOOLCHAIN=local /usr/local/go/bin/go env GOVERSION)" = go` + boxsetup.GoVersion + `
curl -fsS --max-time 10 -o /dev/null http://127.0.0.1:4096/global/health
curl -fsS --max-time 10 -o /dev/null http://127.0.0.1:6767/api/health`

	// Fedora's calendar timer catches up on missed runs after a restart.
	if p.Name() != podman.Name {
		health += `
systemctl is-enabled --quiet dnf5-automatic.timer
systemctl is-active --quiet dnf5-automatic.timer
test "$(systemctl show dnf5-automatic.service -p LoadState --value)" = loaded
test "$(systemctl show dnf5-automatic.timer -p Persistent --value)" = yes
test -n "$(systemctl show dnf5-automatic.timer -p TimersCalendar --value)"`
	}

	// check-upgrade exits 100 if an advisory still applies to the new box.
	const patched = `sudo -n dnf -q --setopt=updates.skip_if_unavailable=False check-upgrade --security`

	ssh(health + "\n" + patched + "\ntouch ~/.integration-marker")

	checkSync(t, ctx, name, data, local, ssh)
	run(t, codebox(ctx, "down", name))
	checkListing(t, ctx, name, "down", "")
	run(t, codebox(ctx, "up", name))
	ssh(health + "\ntest -f ~/.integration-marker")

	if pinnedNode(t, data) != first {
		t.Fatal("resuming the box changed its SSH identity")
	}

	run(t, up("--recreate", "--yes", "--profile", "tools"))
	checkListing(t, ctx, name, "up", "tools")
	ssh(health + "\n" + patched + "\ntest ! -e ~/.integration-marker\nrpm -q tree")

	if pinnedNode(t, data) == first {
		t.Fatal("the rebuilt box still uses the old SSH identity")
	}
}

func boxGone(ctx context.Context, p provider.Provider, name string) bool {
	b, err := p.Find(ctx, nil, name)

	return err == nil && b == nil
}

func pinnedNode(t *testing.T, data string) string {
	t.Helper()

	node, err := readPin(data)
	if err != nil {
		t.Fatal(err)
	}

	return node
}

// The test has its own data directory, so all pins must refer to one node.
func readPin(data string) (string, error) {
	hosts, err := os.ReadFile(sshconfig.KnownHostsPath(data))
	if err != nil {
		return "", err
	}

	if len(hosts) == 0 {
		return "", errors.New("missing SSH host keys")
	}

	var node string

	for line := range strings.Lines(string(hosts)) {
		fields := strings.Fields(line)
		if len(fields) < 3 || (node != "" && node != fields[0]) {
			return "", errors.New("expected host keys for exactly one node")
		}

		node = fields[0]
	}

	return node, nil
}

func checkSync(t *testing.T, ctx context.Context, name, data, local string, ssh func(string)) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(local, "from-local"), []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}

	run(t, codebox(ctx, "filesync", "start", name, local+":/home/dev/integration-sync"))

	flush := func() {
		flushCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()

		cmd := exec.CommandContext(flushCtx, "mutagen", "sync", "flush", "--label-selector", mutagen.Selector(name))

		cmd.Env = append(os.Environ(), "MUTAGEN_DATA_DIRECTORY="+mutagen.Dir(data))
		cmd.Stderr = os.Stderr
		run(t, cmd)
	}
	flush()
	ssh("cp ~/integration-sync/from-local ~/integration-sync/from-box")
	flush()

	if got, err := os.ReadFile(filepath.Join(local, "from-box")); err != nil || string(got) != name {
		t.Fatalf("file sync round trip failed: %v", err)
	}

	run(t, codebox(ctx, "filesync", "stop", name))
}

func run(t *testing.T, cmd *exec.Cmd) string {
	t.Helper()
	t.Log(strings.Join(cmd.Args, " "))

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v", cmd.Args[1], err)
	}

	return string(out)
}

func checkListing(t *testing.T, ctx context.Context, name, status, profile string) {
	t.Helper()

	var rows []struct{ Name, Provider, Type, Status, Profile, Tailnet, Tailscale, Host string }
	if err := json.Unmarshal([]byte(run(t, codebox(ctx, "ls", "--json"))), &rows); err != nil {
		t.Fatal(err)
	}

	var matches int

	for _, row := range rows {
		if row.Name == name && row.Provider == "live" && row.Type == *target && row.Status == status && row.Profile == profile &&
			row.Tailnet == "testnet" && (status != "up" || (row.Tailscale == "online" && row.Host != "")) {
			matches++
		} else if row.Name == name {
			t.Fatalf("unexpected provider or status for %s: %s (%s), %s", name, row.Provider, row.Type, row.Status)
		}
	}

	if matches != 1 {
		t.Fatalf("expected one %s on %s, status %s, profile %q", name, *target, status, profile)
	}
}

func interruptCreate(t *testing.T, ctx context.Context, p provider.Provider, name string, cmd *exec.Cmd) {
	t.Helper()
	t.Log("Interrupting initial creation")

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	for {
		select {
		case err := <-done:
			t.Fatalf("up ended before the interrupt: %v", err)
		case <-tick.C:
			b, err := p.Find(ctx, nil, name)
			if err == nil && b == nil {
				continue
			}

			signalErr := cmd.Process.Signal(syscall.SIGTERM)
			waitErr := <-done

			exit, ok := errors.AsType[*exec.ExitError](waitErr)
			if err != nil || signalErr != nil || !ok || exit.ExitCode() != 143 {
				t.Fatalf("interrupting up: lookup %v, signal %v, exit %v", err, signalErr, waitErr)
			}

			left, err := p.Find(ctx, nil, name)
			if err != nil || left == nil {
				t.Fatalf("cannot verify partial creation of %s: %v", name, err)
			}

			t.Logf("Retrying %s from status %s", name, left.Status)

			return
		}
	}
}
