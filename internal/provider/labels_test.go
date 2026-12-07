package provider_test

import (
	"maps"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

func TestOwnedBy(t *testing.T) {
	t.Parallel()

	const name, keyID = "mybox", "0123456789abcdef"

	labels := provider.OwnerLabels(name, keyID)

	if !provider.OwnedBy(labels, name, keyID) {
		t.Errorf("OwnedBy(%v) = false for the labels OwnerLabels gives the box", labels)
	}

	// Each mark must be there, and be the box's.
	for _, key := range []string{provider.LabelManaged, provider.LabelBox, provider.LabelKey} {
		for _, value := range []string{"", "something else"} {
			changed := maps.Clone(labels)
			changed[key] = value

			if provider.OwnedBy(changed, name, keyID) {
				t.Errorf("OwnedBy(%v) = true with %s=%q", changed, key, value)
			}
		}
	}

	if provider.OwnedBy(provider.OwnerLabels(name, ""), name, "") {
		t.Error("OwnedBy = true without a key ID to tell the box by")
	}
}
