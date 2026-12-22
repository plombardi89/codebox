package config_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/plombardi89/codebox/internal/config"
	"github.com/plombardi89/codebox/internal/provider"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	if f, err := config.Load(dir); err != nil || f != nil {
		t.Fatalf("missing file: %v, %v", f, err)
	}

	for _, text := range []string{
		"", "providers: [", "providers: {}\n---\nproviders: {}", "default-provider: absent", "unknown: true",
		"null", "providers: null", "providers: {true: {type: azure}}", "default-provider: null", "tailscale: {tag: null}",
		"tailscale: {tga: 'tag:dev'}", "providers: {work: {type: azure, vm-size: 24}}",
		"providers: {work: {type: azure}, work: {type: podman}}", "providers: {work: {type: azure, type: podman}}",
		"providers: {work: {type: unknown}}", "providers: {work: {type: podman, location: test}}",
		"providers: {work: {type: azure, subscription-id: null}}", "providers: {work: {type: azure, subscription-id: invalid}}",
		"providers: {work: {type: azure, vm-sze: small}}", "providers: {work: {type: hetzner, token-env: 'not valid'}}",
		"providers: {work: {type: hetzner, token: private-value}}", "tailscale: {auth-key: private-value}",
		"providers: {bad.name: {type: podman}}", "tailscale: {tag: no-prefix}",
		"tailnets: {work: {}}", "tailnets: {wrong.name: {domain: work.ts.net}}",
		"tailnets: {work: {domain: ../work.ts.net}}", "tailnets: {work: {domain: work.ts.net, tag: invalid}}",
		"tailnets: {work: {domain: work.ts.net, auth-key: private-value}}",
		"tailnets: {work: {domain: work.ts.net, auth-key: 'env://VAR/path'}}",
		"tailnets: {work: {domain: work.ts.net, key: private-value}}",
		"providers: {work: {type: hetzner, token: 'env://1BAD'}}", "providers: {work: {type: hetzner, token: 'bw://item'}}",
		"tailnets: {a: {domain: work.ts.net}, b: {domain: work.ts.net}}", "default-tailnet: work",
		"providers: {local: {type: podman, tailnet: work}}",
		"tailnets: {a: {domain: a.ts.net}, b: {domain: b.ts.net}}",
		"tailnets: {a: {domain: a.ts.net}, b: {domain: b.ts.net, auth-key: 'env://TAILSCALE_AUTHKEY'}}",
		"tailnets: {a: {domain: a.ts.net, auth-key: 'env://SHARED'}, b: {domain: b.ts.net, auth-key: 'env://SHARED'}}",
	} {
		if err := os.WriteFile(config.Path(dir), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}

		err := config.Update(t.Context(), dir, func(*config.File) error {
			t.Fatalf("accepted %q", text)
			return nil
		})
		if err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatalf("expected safe validation error for %q", text)
		}

		if got, err := os.ReadFile(config.Path(dir)); err != nil || string(got) != text {
			t.Fatal("overwrote invalid configuration")
		}
	}
}

func TestConcurrentEdits(t *testing.T) {
	dir := t.TempDir()

	var wg sync.WaitGroup
	for n := range 6 {
		wg.Go(func() {
			if err := config.Update(t.Context(), dir, func(f *config.File) error {
				f.Providers[fmt.Sprintf("box-%d", n)] = provider.Settings{"type": "podman"}
				return nil
			}); err != nil {
				t.Error(err)
			}
		})
	}

	wg.Wait()

	f, err := config.Load(dir)
	if err != nil || len(f.Providers) != 6 {
		t.Fatalf("lost an update: %v, %v", f, err)
	}

	info, err := os.Stat(config.Path(dir))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions: %v, %v", info, err)
	}

	bad := errors.New("stop")
	if err := config.Update(context.Background(), dir, func(f *config.File) error {
		clear(f.Providers)
		return bad
	}); !errors.Is(err, bad) {
		t.Errorf("failed edit returned %v", err)
	}

	if f, err := config.Load(dir); err != nil || len(f.Providers) != 6 {
		t.Fatal("failed edit changed configuration")
	}
}
