package provider_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// fakeProvider is a minimal Provider for exercising the registry.
type fakeProvider struct{ name string }

func (f fakeProvider) Name() string                 { return f.name }
func (f fakeProvider) RegisterFlags(*pflag.FlagSet) {}
func (f fakeProvider) ParseConfig(*pflag.FlagSet) (provider.Config, error) {
	return nil, nil
}

func (f fakeProvider) Up(context.Context, provider.Request) error { return nil }

func (f fakeProvider) Down(context.Context, provider.Request) error      { return nil }
func (f fakeProvider) Delete(context.Context, provider.Request) error    { return nil }
func (f fakeProvider) DestroyVM(context.Context, provider.Request) error { return nil }
func (f fakeProvider) Status(context.Context, provider.Request) error    { return nil }

func (f fakeProvider) CheckRebuild(context.Context, provider.Request) error { return nil }

func (f fakeProvider) OpenFirewall(context.Context, provider.Request) (provider.BoxFirewall, error) {
	return nil, nil
}

// TestSecret_NeverRendersItsValue checks that a credential cannot be printed
// by accident, whether through fmt verbs, a struct that carries it, or
// structured logging.
func TestSecret_NeverRendersItsValue(t *testing.T) {
	t.Parallel()

	const material = "SUPERSECRETKEYMATERIAL"

	s := provider.NewSecret(material)
	req := provider.Request{UserData: s}

	var logged bytes.Buffer

	slog.New(slog.NewTextHandler(&logged, nil)).Info("request", "user_data", s)

	// Each verb is exercised deliberately: the point of the test is that no
	// formatting path can expose the value, including the ones a linter would
	// otherwise suggest simplifying away. A positive match on the placeholder
	// also catches an encoded leak, such as %x printing the value in hex.
	renderings := map[string]string{
		"String":     s.String(),
		"Sprint":     fmt.Sprint(s),
		"%v":         fmt.Sprintf("%v", s),
		"%+v":        fmt.Sprintf("%+v", s),
		"%s":         fmt.Sprintf("%s", s), //nolint:staticcheck // S1025: verifying the %s path specifically.
		"%q":         fmt.Sprintf("%q", s),
		"%#v":        fmt.Sprintf("%#v", s),
		"%d":         fmt.Sprintf("%d", s),
		"%x":         fmt.Sprintf("%x", s),
		"struct %+v": fmt.Sprintf("%+v", req),
		"struct %#v": fmt.Sprintf("%#v", req),
		"slog":       logged.String(),
	}

	for name, got := range renderings {
		if strings.Contains(got, material) || !strings.Contains(got, "[REDACTED]") {
			t.Errorf("%s rendered %q, want the placeholder and not the secret", name, got)
		}
	}

	// It must still be retrievable where it is genuinely needed.
	if s.Reveal() != material {
		t.Errorf("Reveal() = %q, want the original value", s.Reveal())
	}
}

func TestRegistry(t *testing.T) {
	t.Parallel()

	reg := provider.NewRegistry()
	reg.MustRegister(fakeProvider{name: "hetzner"})
	reg.MustRegister(fakeProvider{name: "azure"})

	if got, want := reg.Names(), []string{"azure", "hetzner"}; !slices.Equal(got, want) {
		t.Errorf("Names() = %v, want %v (sorted)", got, want)
	}

	if all := reg.All(); len(all) != 2 || all[0].Name() != "azure" || all[1].Name() != "hetzner" {
		t.Errorf("All() = %v, want azure then hetzner", all)
	}

	if p, err := reg.Get("azure"); err != nil || p.Name() != "azure" {
		t.Errorf("Get(azure) = (%v, %v), want the azure provider", p, err)
	}

	// The user is told what the valid values are.
	_, err := reg.Get("gcp")
	if err == nil {
		t.Fatal("Get on an unknown provider returned nil error")
	}

	for _, want := range []string{"gcp", "azure", "hetzner"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// TestRequest_SaveCheckpoint: a request without a Checkpoint has nothing to
// save, and a Checkpoint's failure is returned, naming the box.
func TestRequest_SaveCheckpoint(t *testing.T) {
	t.Parallel()

	req := provider.Request{Box: &state.Box{Name: "mybox"}}

	if err := req.SaveCheckpoint(); err != nil {
		t.Errorf("SaveCheckpoint without a Checkpoint = %v", err)
	}

	saves := 0
	req.Checkpoint = func() error {
		saves++
		return nil
	}

	if err := req.SaveCheckpoint(); err != nil || saves != 1 {
		t.Errorf("SaveCheckpoint = %v after %d saves, want one save", err, saves)
	}

	errSave := errors.New("disk full")
	req.Checkpoint = func() error { return errSave }

	if err := req.SaveCheckpoint(); !errors.Is(err, errSave) || !strings.Contains(err.Error(), `"mybox"`) {
		t.Errorf("SaveCheckpoint = %v, want the failure, naming the box", err)
	}
}
