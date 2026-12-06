package logging_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/logging"
)

// realisticPrivateKey mimics the shape of the ed25519 private key codebox
// generates for each box.
const realisticPrivateKey = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
SUPERSECRETKEYMATERIAL
-----END OPENSSH PRIVATE KEY-----`

func TestIsSensitiveKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		key  string
		want bool
	}{
		// Naming-style variations must all be caught.
		{"ssh-private-key", true},
		{"SSHPrivateKey", true},
		{"user-data", true},
		{"TAILSCALE_AUTHKEY", true},
		{"HCLOUD_TOKEN", true},
		{"password", true},
		{"api-key", true},
		{"client-secret", true},
		// Benign keys must not be redacted, or logs become useless. Those
		// mentioning a key are the likeliest false positives.
		{"name", false},
		{"keyPath", false},
		{"KeyVaultName", false},
		{"ssh-public-key", false},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			t.Parallel()

			if got := logging.IsSensitiveKey(tt.key); got != tt.want {
				t.Errorf("IsSensitiveKey(%q) = %v, want %v", tt.key, got, tt.want)
			}
		})
	}
}

// TestLoggerRedactsSensitiveAttrs is the regression test for the credential
// leak in `codebox up --provider azure -v`, where the SSH private key and the
// Tailscale auth key were written to stderr.
func TestLoggerRedactsSensitiveAttrs(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	levelVar := new(slog.LevelVar)
	levelVar.Set(slog.LevelDebug)

	log := logging.New(&buf, levelVar)

	log.Debug("provider opts",
		"ssh-private-key", realisticPrivateKey,
		"user-data", "tailscale up --authkey=tskey-auth-SUPERSECRET",
		"vm-size", "standard_d2ads_v6",
	)

	out := buf.String()

	for _, leaked := range []string{"SUPERSECRETKEYMATERIAL", "tskey-auth-SUPERSECRET", "BEGIN OPENSSH PRIVATE KEY"} {
		if strings.Contains(out, leaked) {
			t.Errorf("log output leaked %q\nfull output: %s", leaked, out)
		}
	}

	if !strings.Contains(out, logging.Placeholder) {
		t.Errorf("expected %q in output, got: %s", logging.Placeholder, out)
	}

	if !strings.Contains(out, "standard_d2ads_v6") {
		t.Errorf("non-sensitive attribute was dropped, got: %s", out)
	}
}
