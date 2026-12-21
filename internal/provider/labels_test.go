package provider_test

import (
	"maps"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/provider"
)

// TestLabels: a resource's labels mark it as the box's, this codebox's, and
// record what the box was created with; an empty setting is left out, as
// label rules may refuse an empty value.
func TestLabels(t *testing.T) {
	t.Parallel()

	got := provider.Labels("mybox", "python", "work", map[string]string{"codebox-size": "small", "codebox-region": ""})
	want := map[string]string{
		provider.LabelManaged: "true", provider.LabelBox: "mybox", provider.LabelSchema: provider.Schema,
		provider.LabelProvider: "work", provider.LabelProfile: "python", "codebox-size": "small",
	}

	if !maps.Equal(got, want) {
		t.Errorf("Labels = %v, want %v", got, want)
	}

	if labels := provider.Labels("mybox", "", "work", nil); labels[provider.LabelProfile] != "" || len(labels) != 4 {
		t.Errorf("Labels with no profile = %v, want the marks alone", labels)
	}
}

func TestOwnedBy(t *testing.T) {
	t.Parallel()

	labels := provider.Labels("mybox", "", "work", nil)

	if !provider.OwnedBy(labels, "mybox") || provider.Unrecognized(labels, "mybox") {
		t.Errorf("OwnedBy/Unrecognized(%v) = false/true for the labels Labels gives the box", labels)
	}

	if provider.OwnedBy(labels, "other") {
		t.Error("OwnedBy = true for another box")
	}

	// Each mark must be there, and be the box's.
	for _, key := range []string{provider.LabelManaged, provider.LabelBox, provider.LabelSchema, provider.LabelProvider} {
		for _, value := range []string{"", "something else"} {
			changed := maps.Clone(labels)
			changed[key] = value

			if provider.OwnedBy(changed, "mybox") {
				t.Errorf("OwnedBy(%v) = true with %s=%q", changed, key, value)
			}
		}
	}
}

// TestIsLegacy: an earlier codebox's resources are marked managed, for a
// box, but with no schema -- or another one -- and are told apart.
func TestIsLegacy(t *testing.T) {
	t.Parallel()

	legacy := map[string]string{provider.LabelManaged: "true", provider.LabelBox: "mybox", "codebox-key": "0123"}

	if !provider.Unrecognized(legacy, "mybox") || provider.OwnedBy(legacy, "mybox") {
		t.Errorf("Unrecognized/OwnedBy(%v) = false/true for an earlier codebox's resource", legacy)
	}

	for _, labels := range []map[string]string{
		provider.Labels("mybox", "", "work", nil),
		{provider.LabelBox: "mybox"},
		{provider.LabelManaged: "true", provider.LabelBox: "other"},
	} {
		if provider.Unrecognized(labels, "mybox") {
			t.Errorf("Unrecognized(%v) = true", labels)
		}
	}
}

func TestBoxOf(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		labels map[string]string
		want   string
		ok     bool
	}{
		{provider.Labels("mybox", "", "work", nil), "mybox", true},
		{map[string]string{provider.LabelManaged: "true", provider.LabelBox: "old"}, "old", true},
		{map[string]string{provider.LabelBox: "mybox"}, "", false},
		{map[string]string{provider.LabelManaged: "true", provider.LabelBox: "../x"}, "", false},
		{nil, "", false},
	} {
		if got, ok := provider.BoxOf(tt.labels); got != tt.want || ok != tt.ok {
			t.Errorf("BoxOf(%v) = %q, %v; want %q, %v", tt.labels, got, ok, tt.want, tt.ok)
		}
	}
}

// TestThrowawayKey: a fresh public key each time, parseable, named for the
// box.
func TestThrowawayKey(t *testing.T) {
	t.Parallel()

	a, err := provider.ThrowawayKey("mybox")
	if err != nil {
		t.Fatal(err)
	}

	b, err := provider.ThrowawayKey("mybox")
	if err != nil {
		t.Fatal(err)
	}

	if a == b {
		t.Error("two throwaway keys are the same")
	}

	if _, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(a)); err != nil || comment != "codebox-mybox" ||
		!strings.HasPrefix(a, "ssh-ed25519 ") {
		t.Errorf("ThrowawayKey = %q (%v), want an ed25519 public key named for the box", a, err)
	}
}
