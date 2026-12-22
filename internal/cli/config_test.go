package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
	"github.com/plombardi89/codebox/internal/provider/podman"
	"github.com/plombardi89/codebox/internal/tailnet"
)

func TestConfigCommands(t *testing.T) {
	log := discardLog()
	env := newTestEnvWith(t, azure.New(log), hetzner.New(log), podman.New(log))
	t.Setenv("MY_TOKEN", "private-token-value")
	t.Setenv("CODEBOX_DATA_DIR", t.TempDir())

	if err := env.run("config", "list"); err != nil || !strings.Contains(env.out.String(), "No config.yaml") || !strings.Contains(env.out.String(), "HCLOUD_TOKEN") {
		t.Fatalf("built-in providers: %v, %s", err, env.out)
	}

	if _, err := os.Stat(config.Path(env.dataDir)); !os.IsNotExist(err) {
		t.Fatal("listing defaults must not create the configuration file")
	}

	for _, args := range [][]string{
		{"provider", "add", "work", "--type", "azure", "--azure-subscription-id", devID},
		{"provider", "add", "home", "--type", "hetzner", "--token", "env://MY_TOKEN", "--hetzner-location", "fsn1"},
		{"provider", "add", "local", "--type", "podman"},
		{"set", "default-provider", "work"},
		{"set", "providers.work.vm-size", "large"},
		{"set", "tailscale.tag", "tag:dev"},
		{"validate"},
		{"list"},
	} {
		if err := env.run(append([]string{"config"}, args...)...); err != nil {
			t.Fatal(err)
		}
	}

	listing := strings.Join(strings.Fields(env.out.String()), " ")
	if strings.Contains(listing, devID) || strings.Contains(listing, "private-token-value") {
		t.Fatal("configuration listing exposed an account ID or token")
	}

	for _, want := range []string{"Default provider work", "Tailscale tag tag:dev", "work azure canadacentral large " + azure.DefaultImage, "home hetzner fsn1 cx33 " + hetzner.DefaultImage + " env://MY_TOKEN"} {
		if !strings.Contains(listing, want) {
			t.Errorf("listing missing %q", want)
		}
	}

	for key, want := range map[string]string{"providers.home.token": "env://MY_TOKEN", "providers.work.subscription-id": devID, "default-provider": "work", "providers.local.type": "podman", "tailscale.tag": "tag:dev"} {
		if err := env.run("config", "get", key); err != nil || env.out.String() != want+"\n" {
			t.Errorf("get %s: %v", key, err)
		}
	}

	if err := env.run("config", "path"); err != nil || env.out.String() != config.Path(env.dataDir)+"\n" {
		t.Errorf("config path: %v", err)
	}

	if err := env.execute([]string{"config", "path"}); err != nil || env.out.String() != config.Path(os.Getenv("CODEBOX_DATA_DIR"))+"\n" {
		t.Errorf("env config path: %v", err)
	}

	for _, args := range [][]string{
		{"provider", "remove", "work"},
		{"provider", "add", "missing-type"},
		{"provider", "add", "local", "--type", "podman"},
		{"provider", "add", "bad", "--type", "podman", "--azure-location", "eastus"},
		{"set", "default-provider", "bogus"},
		{"set", "providers.home.token", "private-token-value"},
		{"set", "providers.work.type", "podman"},
		{"set", "providers.work.server-type", "cx33"},
		{"unset", "providers.missing.type"},
		{"get", "unknown"},
	} {
		err := env.run(append([]string{"config"}, args...)...)
		if err == nil || strings.Contains(err.Error(), "private-token-value") {
			t.Errorf("expected a safe error from %s", args[0])
		}
	}

	if err := env.execute([]string{"__complete", "up", "--data-dir", env.dataDir, "--provider", "w"}); err != nil || !strings.Contains(env.out.String(), "work\n") {
		t.Fatalf("completion %v: %s", err, env.out)
	}

	for _, args := range [][]string{{"unset", "providers.work.vm-size"}, {"unset", "default-provider"}, {"provider", "remove", "work"}} {
		if err := env.run(append([]string{"config"}, args...)...); err != nil {
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(config.Path(env.dataDir))
	if err != nil || strings.Contains(string(data), "work") || strings.Contains(string(data), "private-token-value") {
		t.Fatal("unexpected stored configuration")
	}
}

func TestSessionsUseConfiguredTagWithoutProviderAccess(t *testing.T) {
	env := newTestEnv(t)
	peer := boxPeer("mybox", testNode)
	peer.Tags = []string{"tag:testing"}
	env.tailnet.add(peer)

	if err := os.WriteFile(config.Path(env.dataDir), []byte("tailscale: {tag: 'tag:testing'}\nproviders: {bad: {type: missing}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := env.run("ls"); err == nil {
		t.Fatal("ls accepted invalid providers")
	}

	if err := env.run("ssh", "mybox", "--manual"); err != nil {
		t.Fatal(err)
	}

	if err := env.runComplete("ssh", "my"); err != nil || !strings.Contains(env.out.String(), "mybox") {
		t.Errorf("tag completion: %v %q", err, env.out)
	}

	t.Setenv(tailnet.TagEnv, tailnet.DefaultTag)

	if err := env.run("ssh", "mybox", "--manual"); err == nil {
		t.Fatal("tag override ignored")
	}
}
