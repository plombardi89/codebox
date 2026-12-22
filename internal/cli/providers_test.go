package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
	"github.com/plombardi89/codebox/internal/provider/hetzner"
)

// Use the backend's real flag parser with separate in-memory accounts.
type accountsProvider struct {
	provider.Provider
	account func(provider.Config) *fakeProvider
}

func (s accountsProvider) Find(ctx context.Context, cfg provider.Config, name string) (*provider.Box, error) {
	return s.account(cfg).Find(ctx, cfg, name)
}

func (s accountsProvider) List(ctx context.Context, cfg provider.Config) ([]*provider.Box, error) {
	return s.account(cfg).List(ctx, cfg)
}

func (s accountsProvider) Up(ctx context.Context, req provider.Request) error {
	return s.account(req.Config).Up(ctx, req)
}

func (s accountsProvider) Down(ctx context.Context, req provider.Request) error {
	return s.account(req.Config).Down(ctx, req)
}

func (s accountsProvider) Delete(ctx context.Context, req provider.Request) error {
	return s.account(req.Config).Delete(ctx, req)
}

func (s accountsProvider) DestroyVM(ctx context.Context, req provider.Request) error {
	return s.account(req.Config).DestroyVM(ctx, req)
}

func (s accountsProvider) CheckRebuild(ctx context.Context, req provider.Request) error {
	return s.account(req.Config).CheckRebuild(ctx, req)
}

func twoSubscriptions(t *testing.T) (*testEnv, *fakeProvider, *fakeProvider) {
	t.Helper()

	dev, test := newFakeProvider("azure"), newFakeProvider("azure")
	accounts := map[string]*fakeProvider{devID: dev, testID: test}
	env := newTestEnvWith(t, accountsProvider{azure.New(discardLog()), func(cfg provider.Config) *fakeProvider {
		return accounts[strings.ToLower(cfg.(*azure.Config).SubscriptionID)]
	}})
	t.Setenv("AZURE_SUBSCRIPTION_ID", testID)
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	for _, args := range [][]string{
		{"config", "provider", "add", "dev", "--type", "azure", "--azure-subscription-id", devID, "--azure-vm-size", "small"},
		{"config", "provider", "add", "test", "--type", "azure", "--azure-subscription-id", testID, "--azure-location", "eastus2"},
	} {
		if err := env.run(args...); err != nil {
			t.Fatal(err)
		}
	}

	return env, dev, test
}

var (
	devID  = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", 1, 2, 3, 4, 10)
	testID = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", 1, 2, 3, 4, 11)
)

func TestNamedAzureLifecycle(t *testing.T) {
	env, dev, test := twoSubscriptions(t)
	if err := env.run("up", "one", "--wait", "0"); err == nil || !strings.Contains(err.Error(), "default-provider") {
		t.Fatalf("ambiguous creation: %v", err)
	}

	for _, args := range [][]string{
		{"config", "set", "default-provider", "dev"},
		{"up", "one", "--wait", "0"},
		{"up", "two", "--provider", "test", "--azure-vm-size", "large", "--wait", "0"},
		{"ls", "--json"},
	} {
		if err := env.run(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}

	var rows []listedBox
	if err := json.Unmarshal(env.out.Bytes(), &rows); err != nil || len(rows) != 2 || rows[0].Provider != "dev" ||
		rows[1].Provider != "test" || rows[0].Type != "azure" || rows[1].Type != "azure" || strings.Contains(env.out.String(), devID) {
		t.Fatalf("unexpected JSON listing: %v, %v", rows, err)
	}

	a, b := dev.upRequests[0].Config.(*azure.Config), test.upRequests[0].Config.(*azure.Config)
	if a.VMSize != "small" || a.VMSizeSet || b.VMSize != "large" || !b.VMSizeSet || b.Location != "eastus2" || b.LocationSet {
		t.Fatal("instance defaults and explicit overrides were mixed")
	}

	if err := env.run("ls"); err != nil || !strings.HasPrefix(lsRow(env, "two"), "two up test azure") {
		t.Fatalf("named provider table: %v, %s", err, env.out)
	}

	for _, args := range [][]string{
		{"rm", "two", "--yes", "--provider", "dev"},
		{"rm", "two", "--yes", "--azure-subscription-id", devID},
		{"up", "one", "--provider", "dev", "--azure-subscription-id", testID, "--wait", "0"},
	} {
		if err := env.run(args...); err == nil {
			t.Errorf("accepted conflicting selection: %v", args[:2])
		}
	}

	for _, args := range [][]string{
		{"down", "two"},
		{"up", "two", "--wait", "0"},
		{"up", "two", "--recreate", "--yes", "--wait", "0"},
		{"rm", "two", "--yes"},
	} {
		if err := env.run(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}

	if dev.calls() != "up=1 down=0 delete=0 destroy=0" || test.calls() != "up=3 down=1 delete=1 destroy=1" || len(test.rebuildRequests) != 1 {
		t.Errorf("wrong account: dev %s, test %s", dev.calls(), test.calls())
	}
}

func TestDiscoveryAccounts(t *testing.T) {
	env, dev, test := twoSubscriptions(t)
	if err := env.run("config", "provider", "add", "large", "--type", "azure", "--azure-subscription-id", strings.ToUpper(devID), "--azure-vm-size", "big"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("up", "one", "--provider", "large", "--wait", "0"); err != nil {
		t.Fatal(err)
	}

	if len(dev.findCalls) != 1 || len(test.findCalls) != 1 || dev.upRequests[0].Config.(*azure.Config).VMSize != "big" {
		t.Fatal("did not deduplicate discovery while retaining selected defaults")
	}

	if err := env.run("ls"); err != nil || !strings.HasPrefix(lsRow(env, "one"), "one up large azure") || strings.Count(env.out.String(), "one ") != 1 {
		t.Fatalf("listing: %v %s", err, env.out)
	}

	if err := env.run("config", "provider", "remove", "large"); err != nil {
		t.Fatal(err)
	}

	// Reassign the recorded name to a different subscription. The only
	// remaining local name for the original account is dev.
	if err := env.run("config", "provider", "add", "large", "--type", "azure", "--azure-subscription-id", testID); err != nil {
		t.Fatal(err)
	}

	if err := env.run("rm", "one", "--provider", "large", "--yes"); err == nil || !strings.Contains(err.Error(), "--provider dev") {
		t.Fatalf("accepted a reassigned alias: %v", err)
	}

	if err := env.run("down", "one"); err != nil || len(dev.downRequests) != 1 || dev.downRequests[0].Box.Instance != "large" {
		t.Fatalf("rediscovery after rename: %v", err)
	}

	test.addBox("one", provider.StatusDown)
	test.boxes["one"].Instance = "test"

	if err := env.run("rm", "one", "--provider", "dev", "--yes"); err == nil || !strings.Contains(err.Error(), "dev, test") {
		t.Fatalf("ambiguous removal: %v", err)
	}

	if len(dev.deleteRequests)+len(test.deleteRequests) != 0 {
		t.Fatal("deleted an ambiguous box")
	}
}

func TestHetznerProjects(t *testing.T) {
	home, work := newFakeProvider("hetzner"), newFakeProvider("hetzner")
	env := newTestEnvWith(t, accountsProvider{hetzner.New(discardLog()), func(raw provider.Config) *fakeProvider {
		switch raw.(*hetzner.Config).Token.Reveal() {
		case "home-credential":
			return home
		case "work-credential":
			return work
		default:
			panic("unexpected credential")
		}
	}})
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
	t.Setenv("HCLOUD_TOKEN", "home-credential")
	t.Setenv("WORK_TOKEN", "work-credential")
	t.Setenv("SECOND_TOKEN", "work-credential")

	for _, args := range [][]string{
		{"config", "provider", "add", "home", "--type", "hetzner"},
		{"config", "provider", "add", "work", "--type", "hetzner", "--token", "env://WORK_TOKEN"},
		{"config", "provider", "add", "build", "--type", "hetzner", "--token", "env://SECOND_TOKEN", "--hetzner-server-type", "cx43"},
		{"up", "one", "--provider", "work", "--wait", "0"},
		{"up", "two", "--provider", "home", "--wait", "0"},
		{"down", "one"},
		{"ls", "--json"},
	} {
		if err := env.run(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}

		if strings.Contains(env.out.String()+env.errOut.String(), "-credential") {
			t.Fatal("credential in output")
		}
	}

	if len(home.findCalls) != 3 || len(work.findCalls) != 3 || len(home.downRequests) != 0 || len(work.downRequests) != 1 {
		t.Fatal("expected one query per project and a stop only on work")
	}

	if cfg := work.downRequests[0].Config.(*hetzner.Config); cfg.TokenEnv != "WORK_TOKEN" || cfg.ServerType != hetzner.DefaultServerType {
		t.Fatal("used another alias's settings")
	}

	if strings.Count(env.out.String(), `"provider": "work"`) != 1 || strings.Count(env.out.String(), `"provider": "home"`) != 1 {
		t.Fatal("incorrect project listing")
	}
}

func TestNamedProviderFailure(t *testing.T) {
	env, dev, test := twoSubscriptions(t)
	dev.addBox("one", provider.StatusUp)

	test.notConfigured = true

	if err := env.run("config", "set", "default-provider", "dev"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("ls", "--json"); err != nil || !strings.Contains(env.errOut.String(), "test:") || !strings.Contains(env.out.String(), `"provider": "dev"`) {
		t.Fatalf("partial results: %v, %s, %s", err, env.out, env.errOut)
	}

	if err := env.run("down", "one"); !errors.Is(err, errNotSearched) || len(dev.downRequests) != 0 {
		t.Fatalf("default bypassed incomplete search: %v", err)
	}

	if err := env.run("down", "one", "--provider", "dev"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("up", "new", "--wait", "0"); !errors.Is(err, errNotSearched) {
		t.Fatalf("created with partial search: %v", err)
	}

	if err := env.run("up", "new", "--wait", "0", "--provider", "test"); !errors.Is(err, provider.ErrNotConfigured) || !strings.Contains(err.Error(), "test") {
		t.Fatalf("failed selection: %v", err)
	}

	if len(dev.upRequests)+len(test.upRequests) != 0 {
		t.Fatal("created on failed discovery")
	}
}

func TestNamedProvidersAuthoritative(t *testing.T) {
	env, dev, test := twoSubscriptions(t)
	if err := env.run("config", "provider", "remove", "test"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("up", "one", "--wait", "0"); err != nil || len(dev.upRequests) != 1 || len(test.findCalls) != 0 {
		t.Fatalf("unexpected implicit provider: %v", err)
	}

	if err := env.run("up", "two", "--provider", "azure", "--wait", "0"); err == nil || len(dev.findCalls) != 1 {
		t.Fatalf("unknown alias was searched: %v", err)
	}

	if err := os.WriteFile(config.Path(env.dataDir), []byte("providers: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := env.run("ls", "--json"); err != nil || env.out.String() != "[]\n" {
		t.Fatalf("empty map: %v %s", err, env.out)
	}
}

func TestActiveSubscription(t *testing.T) {
	env, dev, test := twoSubscriptions(t)
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	t.Setenv("PATH", bin)
	t.Setenv("AZ_CALLS", calls)
	t.Setenv("AZ_CURRENT", strings.ToUpper(devID))

	const script = `#!/bin/sh
echo "$*" >> "$AZ_CALLS"
test "$*" = 'account show --query id --output tsv --only-show-errors' || exit 1
echo "$AZ_CURRENT"
`
	if err := os.WriteFile(filepath.Join(bin, "az"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"config", "provider", "add", "work", "--type", "azure", "--azure-subscription-id", "active"},
		{"config", "provider", "add", "second", "--type", "azure", "--azure-subscription-id", "active"},
		{"config", "set", "default-provider", "work"},
		{"config", "validate"},
		{"config", "list"},
	} {
		if err := env.run(args...); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := os.Stat(calls); !os.IsNotExist(err) || !strings.Contains(env.out.String(), "active (az)") {
		t.Fatal("local config commands should show active without calling az")
	}

	if err := env.run("up", "one", "--wait", "0", "--azure-subscription-id", "active"); err != nil {
		t.Fatal(err)
	}

	if len(dev.findCalls) != 1 || len(test.findCalls) != 1 || len(dev.upRequests) != 1 || !dev.upRequests[0].Config.(*azure.Config).UseCLI {
		t.Fatal("expected one search per subscription and creation on the CLI account")
	}

	if data, err := os.ReadFile(calls); err != nil || strings.Count(string(data), "\n") != 1 {
		t.Fatal("expected a single az lookup for both aliases and the flag")
	}

	t.Setenv("AZ_CURRENT", testID)

	if err := env.run("up", "two", "--wait", "0"); err != nil || len(test.upRequests) != 1 {
		t.Fatalf("did not follow the new active subscription: %v", err)
	}

	if err := env.run("rm", "one", "--provider", "work", "--yes"); err == nil {
		t.Fatal("the old resource label redirected a deletion to the new account")
	}

	if err := env.run("down", "one"); err != nil || len(dev.downRequests) != 1 || dev.downRequests[0].Config.(*azure.Config).UseCLI {
		t.Fatalf("old box should be found by its fixed provider: %v", err)
	}

	if err := env.run("config", "get", "providers.work.subscription-id"); err != nil || env.out.String() != "active\n" {
		t.Fatal("active setting was replaced by a resolved subscription")
	}
}

func TestActiveSubscriptionWithoutCLI(t *testing.T) {
	env, dev, test := twoSubscriptions(t) // PATH is empty, AZURE_SUBSCRIPTION_ID points at test.
	dev.addBox("one", provider.StatusUp)

	if err := env.run("config", "set", "providers.test.subscription-id", "active"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("ls", "--json"); err != nil || !strings.Contains(env.out.String(), `"provider": "dev"`) ||
		!strings.Contains(env.errOut.String(), "test: could not find Azure CLI (az)") {
		t.Fatalf("expected a partial listing and an actionable warning: %v, %s", err, env.errOut)
	}

	if err := env.run("up", "new", "--provider", "test", "--wait", "0"); err == nil || !strings.Contains(err.Error(), "Install Azure CLI") {
		t.Fatalf("unavailable selected provider: %v", err)
	}

	if err := env.run("down", "one"); !errors.Is(err, errNotSearched) || len(dev.downRequests) != 0 {
		t.Fatalf("failed to protect incomplete lookup: %v", err)
	}

	if err := env.run("down", "one", "--provider", "dev"); err != nil || len(dev.downRequests) != 1 {
		t.Fatalf("explicit fixed provider unavailable: %v", err)
	}

	if len(test.findCalls) != 0 || len(test.upRequests) != 0 {
		t.Fatal("active subscription fell back to AZURE_SUBSCRIPTION_ID")
	}
}

func TestActiveSubscriptionWithoutConfig(t *testing.T) {
	dev := newFakeProvider("azure")
	env := newTestEnvWith(t, accountsProvider{azure.New(discardLog()), func(raw provider.Config) *fakeProvider {
		cfg := raw.(*azure.Config)
		if !cfg.UseCLI || cfg.SubscriptionID != devID {
			t.Error("expected the explicit CLI account, not the environment")
		}

		return dev
	}})
	t.Setenv("AZURE_SUBSCRIPTION_ID", testID)
	t.Setenv("PATH", env.home)

	if err := os.WriteFile(filepath.Join(env.home, "az"), []byte("#!/bin/sh\necho "+devID+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	dev.addBox("one", provider.StatusUp)

	if err := env.run("down", "one", "--azure-subscription-id", "active"); err != nil || len(dev.downRequests) != 1 {
		t.Fatalf("one-off active subscription: %v", err)
	}
}
