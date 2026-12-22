package cli

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

func twoTailnets(t *testing.T) *testEnv {
	t.Helper()
	env := newTestEnv(t)
	env.tailnet.domain, env.tailnet.stableID = "tail.ts.net", "netWork"

	t.Setenv("TAILSCALE_AUTHKEY", "unrelated-key")
	t.Setenv("OFFICE_KEY", "office-key")
	t.Setenv("HOME_KEY", "home-key")

	for _, args := range [][]string{
		{"tailnet", "add", "work", "--domain", "tail.ts.net", "--auth-key", "env://OFFICE_KEY"},
		{"tailnet", "add", "home", "--domain", "home.ts.net", "--auth-key", "env://HOME_KEY", "--tag", "tag:personal"},
		{"provider", "add", "cloud", "--type", "hetzner", "--tailnet", "work"},
		{"set", "default-tailnet", "home"},
	} {
		if err := env.run(append([]string{"config"}, args...)...); err != nil {
			t.Fatal(err)
		}
	}

	return env
}

func TestTailnetSelection(t *testing.T) {
	env := twoTailnets(t)
	if err := env.run("up", "one", "--wait", "0"); err != nil {
		t.Fatal(err)
	}

	if req := env.provider.upRequests[0]; req.Create.AuthKey.Reveal() != "office-key" || req.Box.Network != (provider.Network{Name: "work", Domain: "tail.ts.net", ID: "netWork"}) {
		t.Fatal("creation did not use the provider's tailnet")
	}

	env.tailnet.domain, env.tailnet.stableID = "home.ts.net", "netHome"
	if err := env.run("up", "two", "--tailnet", "home", "--wait", "0"); err != nil {
		t.Fatal(err)
	}

	if req := env.provider.upRequests[1]; req.Create.AuthKey.Reveal() != "home-key" || req.Box.Network.Name != "home" {
		t.Fatal("explicit tailnet did not override the provider's")
	}

	for _, args := range [][]string{
		{"config", "unset", "providers.cloud.tailnet"},
		{"up", "three", "--wait", "0"},
		{"config", "unset", "default-tailnet"},
	} {
		if err := env.run(args...); err != nil {
			t.Fatal(err)
		}
	}

	if env.provider.box("three").Network.Name != "home" {
		t.Fatal("global default was ignored")
	}

	if err := env.run("up", "four", "--wait", "0"); err == nil || !strings.Contains(err.Error(), "--tailnet") {
		t.Fatalf("ambiguous tailnet: %v", err)
	}

	if err := env.run("config", "tailnet", "remove", "work"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("up", "four", "--wait", "0"); err != nil || env.provider.box("four").Network.Name != "home" {
		t.Fatalf("sole tailnet: %v", err)
	}

	if err := env.run("up", "one", "--recreate", "--yes", "--wait", "0"); err == nil || len(env.provider.destroyRequests) != 0 {
		t.Fatal("removed network fell back to another tailnet")
	}

	data, err := os.ReadFile(config.Path(env.dataDir))
	if err != nil || strings.Contains(string(data), "home-key") || strings.Contains(string(data), "office-key") {
		t.Fatal("configuration must store references only")
	}
}

func TestWrongNetworkBlocksCreationAndRebuild(t *testing.T) {
	env := twoTailnets(t)
	if err := env.run("up", "other", "--tailnet", "home", "--wait", "0"); !errors.Is(err, errWrongTailnet) || len(env.provider.upRequests) != 0 {
		t.Fatalf("wrong network create: %v", err)
	}

	if err := env.run("up", "one", "--wait", "0"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("config", "set", "providers.cloud.tailnet", "home"); err != nil {
		t.Fatal(err)
	}

	rebuild := []string{"up", "one", "--recreate", "--yes", "--wait", "0"}
	if err := env.run(append(rebuild, "--tailnet", "home")...); err == nil {
		t.Fatal("rebuild accepted a different network")
	}

	t.Setenv("OFFICE_KEY", "")

	if err := env.run(rebuild...); err == nil || !strings.Contains(err.Error(), "OFFICE_KEY") {
		t.Fatalf("missing key did not stop rebuild: %v", err)
	}

	t.Setenv("OFFICE_KEY", "new-office-key")

	env.tailnet.stableID = "different"
	if err := env.run(rebuild...); !errors.Is(err, errWrongTailnet) || len(env.provider.destroyRequests) != 0 {
		t.Fatalf("changed network identity before rebuild: %v", err)
	}

	env.tailnet.stableID = "netWork"
	if err := env.run(rebuild...); err != nil || env.provider.upRequests[1].Create.AuthKey.Reveal() != "new-office-key" {
		t.Fatalf("rebuild changed network after the default changed: %v", err)
	}

	env.provider.needsJoin = true
	if err := env.run("up", "one", "--wait", "0"); err != nil || env.provider.upRequests[3].RejoinKey.Reveal() != "new-office-key" {
		t.Fatalf("wrong key for rejoin: %v", err)
	}
}

func TestInactiveTailnet(t *testing.T) {
	env := twoTailnets(t)
	if err := env.run("up", "one", "--wait", "0"); err != nil {
		t.Fatal(err)
	}

	env.tailnet.domain, env.tailnet.stableID = "home.ts.net", "netHome"
	peer := boxPeer("one", "different-node")
	peer.Tags = []string{"tag:personal"}
	peer.DNSName = "codebox-one.home.ts.net"
	env.tailnet.add(peer)

	if err := env.run("ls", "--json"); err != nil {
		t.Fatal(err)
	}

	var rows []listedBox
	if err := json.Unmarshal(env.out.Bytes(), &rows); err != nil || len(rows) != 1 || rows[0].Tailnet != "work" || rows[0].Tailscale != "inactive" || rows[0].Host != "" {
		t.Fatalf("wrong-network listing: %v, %s", err, env.out)
	}

	if err := env.run("ls"); err != nil || !strings.Contains(lsRow(env, "one"), "work inactive -") {
		t.Fatalf("inactive table: %v, %s", err, env.out)
	}

	if err := env.run("up", "one"); !errors.Is(err, errWrongTailnet) || len(env.provider.upRequests) != 1 {
		t.Fatalf("wrong network resume: %v", err)
	}

	if err := env.run("down", "one"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("rm", "one", "--yes"); err != nil || strings.Contains(env.errOut.String(), peer.DNSName) {
		t.Fatalf("wrong network deletion advice: %v, %s", err, env.errOut)
	}
}

func TestConnectionPinnedToTailnet(t *testing.T) {
	env := twoTailnets(t)
	env.onTailnet()

	env.provider.notConfigured = true
	if err := env.run("ssh", "mybox", "--manual"); err == nil || !strings.Contains(err.Error(), "--tailnet") {
		t.Fatalf("first connection guessed the network: %v", err)
	}

	if err := env.run("ssh", "mybox", "--tailnet", "work", "--manual"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("ssh", "mybox", "--manual"); err != nil || len(env.provider.findCalls) != 0 {
		t.Fatalf("connection requires cloud access: %v", err)
	}

	env.tailnet.stableID = "otherNetwork"
	env.tailnet.set(boxPeer("mybox", "otherNode"))

	if err := env.run("ssh", "mybox", "--manual", "--wait", "1m"); !errors.Is(err, errWrongTailnet) || !strings.Contains(err.Error(), "tailscale switch") {
		t.Fatalf("matched a namesake on the wrong network: %v", err)
	}

	if err := env.run("ssh", "mybox", "--manual", "--tailnet", "home"); err == nil {
		t.Fatal("overrode a known network")
	}

	if domain, id, err := sshconfig.BoxTailnet(env.dataDir, "mybox"); err != nil || domain != "tail.ts.net" || id != "netWork" {
		t.Fatal("wrong-network connection overwrote the SSH pin")
	}

	mutagen := fakeMutagen(t)
	if err := env.run("filesync", "resume", "mybox"); !errors.Is(err, errWrongTailnet) || len(mutagen()) != 0 {
		t.Fatalf("resumed file sync on the wrong network: %v", err)
	}

	env.tailnet.fail(tailnet.ErrNotRunning)

	if err := env.run("config", "validate"); err != nil {
		t.Fatal(err)
	}
}

func TestImplicitTailnetAndRename(t *testing.T) {
	env := newTestEnv(t)
	env.tailnet.domain, env.tailnet.stableID = "tail.ts.net", "netA"

	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	if err := env.run("up", "one", "--wait", "0"); err != nil {
		t.Fatal(err)
	}

	env.tailnet.domain, env.tailnet.stableID = "other.ts.net", "netB"
	if err := env.run("up", "one", "--recreate", "--yes", "--wait", "0"); !errors.Is(err, errWrongTailnet) {
		t.Fatalf("implicit network changed: %v", err)
	}

	for _, args := range [][]string{
		{"config", "tailnet", "add", "office", "--domain", "tail.ts.net"},
		{"config", "provider", "add", "work", "--type", "hetzner"},
		{"ls"},
	} {
		if err := env.run(args...); err != nil {
			t.Fatal(err)
		}
	}

	if !strings.Contains(lsRow(env, "one"), "office inactive") {
		t.Fatalf("did not recognize the recorded domain: %s", env.out)
	}

	env.tailnet.domain, env.tailnet.stableID = "tail.ts.net", "netA"
	if err := env.run("up", "one", "--recreate", "--yes", "--wait", "0"); err != nil {
		t.Fatal(err)
	}

	if len(env.provider.destroyRequests) != 1 || env.provider.upRequests[1].Box.Network.Name != "" {
		t.Fatal("a local alias change rewrote the box's recorded network")
	}
}

func TestSwitchBeforeDestruction(t *testing.T) {
	env := twoTailnets(t)
	if err := env.run("up", "one", "--wait", "0"); err != nil {
		t.Fatal(err)
	}

	switchAt := env.tailnet.reads + 2

	env.tailnet.onRead = func(n int) {
		if n == switchAt {
			env.tailnet.domain, env.tailnet.stableID = "home.ts.net", "netHome"
		}
	}
	if err := env.run("up", "one", "--recreate", "--yes", "--wait", "0"); !errors.Is(err, errWrongTailnet) || len(env.provider.destroyRequests) != 0 {
		t.Fatalf("rebuild continued across a client switch: %v", err)
	}
}

func TestTailnetCommandsAndCompletion(t *testing.T) {
	env := twoTailnets(t)
	if err := env.run("config", "tailnet", "remove", "home"); err == nil {
		t.Fatal("removed the default network")
	}

	if err := env.run("config", "tailnet", "remove", "work"); err == nil {
		t.Fatal("removed the provider's network")
	}

	if err := env.execute([]string{"__complete", "up", "--data-dir", env.dataDir, "--tailnet", "w"}); err != nil || !strings.Contains(env.out.String(), "work\n") {
		t.Fatalf("tailnet completion: %v, %s", err, env.out)
	}

	if err := env.run("config", "unset", "tailnets.work.auth-key"); err != nil {
		t.Fatal(err)
	}

	if err := env.run("up", "one", "--wait", "0"); err != nil || env.provider.upRequests[0].Create.AuthKey.Reveal() != "unrelated-key" {
		t.Fatalf("conventional variable after unset: %v", err)
	}

	if err := env.run("config", "set", "tailnets.work.tag", "tag:work"); err != nil {
		t.Fatal(err)
	}

	work := boxPeer("one", "nodeWork")
	work.Tags = []string{"tag:work"}
	env.tailnet.add(work, boxPeer("other", "nodeHome"))

	if err := env.runComplete("ssh", ""); err != nil || !strings.Contains(env.out.String(), "one\t") || strings.Contains(env.out.String(), "other") {
		t.Fatalf("expected only work machines in completion: %v, %s", err, env.out)
	}

	if err := env.run("ls"); err != nil || !strings.Contains(lsRow(env, "one"), "work online "+work.DNSName) {
		t.Fatalf("active tailnet listing: %v, %s", err, env.out)
	}
}

func TestOlderClientKeepsTheSSHNetworkPin(t *testing.T) {
	env := twoTailnets(t)
	env.onTailnet()

	if err := env.run("ssh", "mybox", "--manual", "--tailnet", "work"); err != nil {
		t.Fatal(err)
	}

	env.provider.addBox("mybox", provider.StatusUp)
	env.provider.boxes["mybox"].Network = provider.Network{Domain: "tail.ts.net", Name: "work", ID: "netWork"}

	env.tailnet.stableID = ""
	if err := env.run("ls"); err != nil || !strings.Contains(lsRow(env, "mybox"), "work online") {
		t.Fatalf("matching domain without stable ID: %v, %s", err, env.out)
	}

	if err := env.run("ssh", "mybox", "--manual"); err != nil {
		t.Fatal(err)
	}

	if _, id, err := sshconfig.BoxTailnet(env.dataDir, "mybox"); err != nil || id != "netWork" {
		t.Fatal("client without StableID removed a known ID")
	}
}

func TestReusedBoxNameRefreshesStalePinOnlyOnUp(t *testing.T) {
	env := twoTailnets(t)
	env.onTailnet()

	if err := env.run("ssh", "mybox", "--manual", "--tailnet", "work"); err != nil {
		t.Fatal(err)
	}

	env.tailnet.domain, env.tailnet.stableID = "home.ts.net", "netHome"
	_, peer := env.readyMachine(t, "mybox", "newNode")
	peer.DNSName, peer.Tags = "codebox-mybox.home.ts.net", []string{"tag:personal"}
	env.tailnet.set(peer)
	env.provider.addBox("mybox", provider.StatusUp)

	env.provider.boxes["mybox"].Network = provider.Network{Domain: "home.ts.net", Name: "home", ID: "netHome"}
	if err := env.run("ssh", "mybox", "--tailnet", "home", "--manual"); err == nil || !strings.Contains(err.Error(), "codebox up mybox") {
		t.Fatalf("expected guidance to verify replacement: %v", err)
	}

	if err := env.run("up", "mybox", "--wait", "5s"); err != nil {
		t.Fatal(err)
	}

	if domain, id, err := sshconfig.BoxTailnet(env.dataDir, "mybox"); err != nil || domain != "home.ts.net" || id != "netHome" {
		t.Fatal("verified replacement did not replace stale SSH pin")
	}
}

func TestUnavailableTailnetDoesNotBlockCloudOnlyOperations(t *testing.T) {
	env := twoTailnets(t)
	env.provider.addBox("one", provider.StatusDown)

	env.provider.boxes["one"].Network = provider.Network{Name: "work", Domain: "other.ts.net", ID: "anotherID"}
	if err := env.run("ls"); err != nil || !strings.Contains(lsRow(env, "one"), "other.ts.net inactive") {
		t.Fatalf("misleading local alias: %v, %s", err, env.out)
	}

	env.tailnet.fail(tailnet.ErrNotRunning)

	if err := env.run("up", "one", "--wait", "0"); err != nil || len(env.provider.upRequests) != 1 {
		t.Fatalf("cloud-only resume: %v", err)
	}

	env.provider.needsJoin = true
	if err := env.run("up", "one", "--wait", "0"); err == nil || len(env.provider.upRequests) != 2 {
		t.Fatal("sent a key for an unknown network")
	}
}

func TestResumeSyncWithExplicitTailnet(t *testing.T) {
	env := twoTailnets(t)

	calls := fakeMutagen(t)
	if err := env.run("filesync", "resume", "one"); err == nil || !strings.Contains(err.Error(), "--tailnet") {
		t.Fatalf("unpinned session: %v", err)
	}

	if err := env.run("filesync", "resume", "one", "--tailnet", "work"); err != nil || len(calls()) != 1 {
		t.Fatalf("explicit resume: %v", err)
	}
}
