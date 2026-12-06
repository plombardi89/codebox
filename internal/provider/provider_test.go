package provider_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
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

func TestSecret_ZeroValue(t *testing.T) {
	t.Parallel()

	var s provider.Secret

	if !s.IsZero() {
		t.Error("zero Secret should report IsZero")
	}

	// An unset secret renders empty rather than "[REDACTED]", so logs do not
	// imply a credential exists where none does.
	if s.String() != "" {
		t.Errorf("zero Secret rendered %q, want empty", s.String())
	}
}

func TestRegistry_RegisterAndGet(t *testing.T) {
	t.Parallel()

	reg := provider.NewRegistry()

	if err := reg.Register(fakeProvider{name: "alpha"}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	got, err := reg.Get("alpha")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	if got.Name() != "alpha" {
		t.Errorf("Name() = %q, want alpha", got.Name())
	}
}

// TestRegistry_RejectsDuplicate covers a silent-overwrite hazard: a second
// registration under the same name previously replaced the first with no
// indication.
func TestRegistry_RejectsDuplicate(t *testing.T) {
	t.Parallel()

	reg := provider.NewRegistry()

	if err := reg.Register(fakeProvider{name: "alpha"}); err != nil {
		t.Fatalf("first Register: %v", err)
	}

	if err := reg.Register(fakeProvider{name: "alpha"}); err == nil {
		t.Error("duplicate Register returned nil, want an error")
	}
}

func TestRegistry_RejectsEmptyName(t *testing.T) {
	t.Parallel()

	if err := provider.NewRegistry().Register(fakeProvider{name: ""}); err == nil {
		t.Error("Register with an empty name returned nil, want an error")
	}
}

// TestRegistry_GetUnknownIsIdentifiableAndHelpful checks both that callers can
// branch on the failure and that the user is told what the valid values are.
func TestRegistry_GetUnknownIsIdentifiableAndHelpful(t *testing.T) {
	t.Parallel()

	reg := provider.NewRegistry()
	reg.MustRegister(fakeProvider{name: "azure"})
	reg.MustRegister(fakeProvider{name: "hetzner"})

	_, err := reg.Get("gcp")
	if err == nil {
		t.Fatal("Get on an unknown provider returned nil error")
	}

	if !errors.Is(err, provider.ErrUnknownProvider) {
		t.Errorf("error does not wrap ErrUnknownProvider: %v", err)
	}

	for _, want := range []string{"azure", "hetzner"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not list the valid provider %q", err, want)
		}
	}
}

func TestRegistry_NamesAreSorted(t *testing.T) {
	t.Parallel()

	reg := provider.NewRegistry()
	reg.MustRegister(fakeProvider{name: "hetzner"})
	reg.MustRegister(fakeProvider{name: "azure"})

	names := reg.Names()

	want := []string{"azure", "hetzner"}
	if len(names) != len(want) {
		t.Fatalf("Names() = %v, want %v", names, want)
	}

	for i := range want {
		if names[i] != want[i] {
			t.Errorf("Names() = %v, want %v (sorted)", names, want)
		}
	}
}

func TestRegistry_AllIsSorted(t *testing.T) {
	t.Parallel()

	reg := provider.NewRegistry()
	reg.MustRegister(fakeProvider{name: "hetzner"})
	reg.MustRegister(fakeProvider{name: "azure"})

	all := reg.All()
	if len(all) != 2 {
		t.Fatalf("All() returned %d providers, want 2", len(all))
	}

	if all[0].Name() != "azure" || all[1].Name() != "hetzner" {
		t.Errorf("All() = [%s %s], want [azure hetzner]", all[0].Name(), all[1].Name())
	}
}
