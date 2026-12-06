package azureutil_test

import (
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/azureutil"
)

func TestKeyVaultName_Deterministic(t *testing.T) {
	rgID := "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/codebox-mybox"

	name1 := azureutil.KeyVaultName(rgID)
	name2 := azureutil.KeyVaultName(rgID)

	if name1 != name2 {
		t.Errorf("KeyVaultName() not deterministic: %q != %q", name1, name2)
	}
}

func TestKeyVaultName_CaseInsensitive(t *testing.T) {
	lower := "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/codebox-mybox"
	upper := "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/CODEBOX-MYBOX"

	if azureutil.KeyVaultName(lower) != azureutil.KeyVaultName(upper) {
		t.Error("KeyVaultName() should be case-insensitive")
	}
}

func TestKeyVaultName_Format(t *testing.T) {
	rgID := "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/codebox-mybox"
	name := azureutil.KeyVaultName(rgID)

	if !strings.HasPrefix(name, "cb-") {
		t.Errorf("KeyVaultName() = %q, want prefix %q", name, "cb-")
	}

	// 3 (prefix) + 16 (hex) = 19. Key Vault names are globally unique across
	// all of Azure, so this must stay wide; 8 hex chars is only 32 bits.
	if len(name) != 19 {
		t.Errorf("KeyVaultName() length = %d, want 19", len(name))
	}

	// Must be within Azure Key Vault name limits (3-24 chars).
	if len(name) < 3 || len(name) > 24 {
		t.Errorf("KeyVaultName() length %d outside Azure limit [3, 24]", len(name))
	}
}

// TestKeyVaultName_EntropyWidth pins the hash width. Narrowing it would
// reintroduce a collision risk in a global namespace, where a collision both
// breaks vault creation and points the purge path at another tenant's vault.
func TestKeyVaultName_EntropyWidth(t *testing.T) {
	name := azureutil.KeyVaultName("/subscriptions/sub1/resourceGroups/codebox-a")

	hexPart := strings.TrimPrefix(name, "cb-")
	if len(hexPart) != 16 {
		t.Errorf("hash portion = %d hex chars (%d bits), want 16 (64 bits)", len(hexPart), len(hexPart)*4)
	}

	for _, r := range hexPart {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Errorf("hash portion %q contains a non-hex character %q", hexPart, r)
		}
	}
}

func TestKeyVaultName_DifferentInputsDifferentNames(t *testing.T) {
	name1 := azureutil.KeyVaultName("/subscriptions/sub1/resourceGroups/codebox-a")
	name2 := azureutil.KeyVaultName("/subscriptions/sub1/resourceGroups/codebox-b")

	if name1 == name2 {
		t.Errorf("different inputs should produce different names: both got %q", name1)
	}
}

func TestKeyVaultURL(t *testing.T) {
	url := azureutil.KeyVaultURL("cb-abc123")

	want := "https://cb-abc123.vault.azure.net"
	if url != want {
		t.Errorf("KeyVaultURL() = %q, want %q", url, want)
	}
}

// TestSSHPrivateKeySecretName checks the constant against Azure's secret
// naming rules: 1-127 characters of alphanumerics and dashes only. A name that
// violates them would fail at runtime, when the key is already being stored.
func TestSSHPrivateKeySecretName(t *testing.T) {
	name := azureutil.SSHPrivateKeySecretName

	if name == "" {
		t.Fatal("SSHPrivateKeySecretName must not be empty")
	}

	if len(name) > 127 {
		t.Errorf("SSHPrivateKeySecretName length = %d, want <= 127", len(name))
	}

	for _, r := range name {
		isAlphanumeric := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlphanumeric && r != '-' {
			t.Errorf("SSHPrivateKeySecretName %q contains %q; Azure allows only alphanumerics and dashes", name, r)
		}
	}
}
