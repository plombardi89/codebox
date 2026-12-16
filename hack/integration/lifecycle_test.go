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

	"github.com/plombardi89/codebox/internal/mutagen"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/provider/podman"
	"github.com/plombardi89/codebox/internal/sshconfig"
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

	data := t.TempDir()
	t.Setenv("CODEBOX_DATA_DIR", data)

	if err := os.Mkdir(filepath.Join(data, "profiles"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(data, "profiles", "tools.yaml"), []byte("packages: [tree]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	local := t.TempDir()

	// A failed or interrupted test must still remove its partial box.
	t.Cleanup(func() {
		// Azure can spend more than 15 minutes deleting a resource group
		// even after the virtual machine and disk are gone.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Minute)
		defer cancel()

		if t.Failed() {
			// Creation may have failed before making any resources.
			if b, err := p.Find(cleanup, nil, name); err == nil && b == nil {
				return
			}
		}

		t.Logf("Deleting %s", name)

		if err := codebox(cleanup, "rm", name, "--provider", p.Name(), "--yes").Run(); err != nil {
			t.Errorf("rm failed: %v", err)
		}

		// Even if rm used its entire deadline, check what actually remains.
		verify, stopVerify := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer stopVerify()

		if b, err := p.Find(verify, nil, name); err != nil || b != nil {
			t.Errorf("cleanup unconfirmed (%v); check bin/codebox rm %s --provider %s", err, name, p.Name())
		}
	})

	up := func(args ...string) *exec.Cmd {
		cmd := codebox(ctx, append([]string{"up", name, "--provider", p.Name()}, args...)...)
		cmd.Env = append(os.Environ(), "TAILSCALE_AUTHKEY="+key)

		return cmd
	}

	// Interrupt a real create once its first resource is visible. Avoid
	// depending on log messages or how long a particular cloud takes.
	interruptCreate(t, ctx, p, name, up())
	run(t, up())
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

	const health = `test "$(id -un)" = dev
curl -fsS --max-time 10 -o /dev/null http://127.0.0.1:4096/global/health
curl -fsS --max-time 10 -o /dev/null http://127.0.0.1:6767/api/health`
	ssh(health + "\ntouch ~/.integration-marker")

	first := pinnedNode(t, data)
	checkSync(t, ctx, name, data, local, ssh)
	run(t, codebox(ctx, "down", name, "--provider", p.Name()))
	checkListing(t, ctx, name, "down", "")
	run(t, codebox(ctx, "up", name, "--provider", p.Name()))
	ssh(health + "\ntest -f ~/.integration-marker")

	if pinnedNode(t, data) != first {
		t.Fatal("resuming the box changed its SSH identity")
	}

	run(t, up("--recreate", "--yes", "--profile", "tools"))
	checkListing(t, ctx, name, "up", "tools")
	ssh(health + "\ntest ! -e ~/.integration-marker\nrpm -q tree")

	if pinnedNode(t, data) == first {
		t.Fatal("the rebuilt box still uses the old SSH identity")
	}
}

// The test has its own data directory, so all pins must refer to one node.
func pinnedNode(t *testing.T, data string) string {
	t.Helper()

	hosts, err := os.ReadFile(sshconfig.KnownHostsPath(data))
	if err != nil || len(hosts) == 0 {
		t.Fatalf("missing SSH host keys: %v", err)
	}

	var node string

	for line := range strings.Lines(string(hosts)) {
		fields := strings.Fields(line)
		if len(fields) < 3 || (node != "" && node != fields[0]) {
			t.Fatal("expected host keys for exactly one node")
		}

		node = fields[0]
	}

	return node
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

	var rows []struct{ Name, Provider, Status, Profile, Tailnet, Host string }
	if err := json.Unmarshal([]byte(run(t, codebox(ctx, "ls", "--json"))), &rows); err != nil {
		t.Fatal(err)
	}

	for _, row := range rows {
		if row.Name == name && row.Provider == *target && row.Status == status && row.Profile == profile &&
			(status != "up" || (row.Tailnet == "online" && row.Host != "")) {
			return
		}
	}

	t.Fatalf("expected %s on %s, status %s, profile %q", name, *target, status, profile)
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
