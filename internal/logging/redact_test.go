package logging_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/logging"
)

// realisticPrivateKey mimics the shape of the ed25519 key that
// buildProviderOpts reads off disk and hands to the Azure provider.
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
		// The exact keys used by buildProviderOpts.
		{"ssh-private-key", true},
		{"user-data", true},
		// Naming-style variations must all be caught.
		{"SSHPrivateKey", true},
		{"ssh_private_key", true},
		{"userdata", true},
		{"UserData", true},
		{"authkey", true},
		{"auth-key", true},
		{"TAILSCALE_AUTHKEY", true},
		{"token", true},
		{"HCLOUD_TOKEN", true},
		{"password", true},
		{"api-key", true},
		{"credential", true},
		{"client-secret", true},
		// Benign keys must not be redacted, or logs become useless.
		{"name", false},
		{"provider", false},
		{"location", false},
		{"vm-size", false},
		{"server-type", false},
		{"image", false},
		{"subscription-id", false},
		{"ip", false},
		{"keyPath", false},
		{"KeyVaultName", false},
		{"ssh-public-key", false},
		{"server_id", false},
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

func TestRedactMap(t *testing.T) {
	t.Parallel()

	// This is exactly the map buildProviderOpts produces for the Azure path.
	opts := map[string]string{
		"user-data":       "#cloud-config\nruncmd:\n  - tailscale up --authkey=tskey-auth-SUPERSECRET",
		"ssh-private-key": realisticPrivateKey,
		"vm-size":         "standard_d2ads_v6",
		"location":        "canadacentral",
		"subscription-id": "0000-1111",
	}

	got := logging.RedactMap(opts)

	if got["ssh-private-key"] != logging.Placeholder {
		t.Errorf("ssh-private-key = %q, want %q", got["ssh-private-key"], logging.Placeholder)
	}

	if got["user-data"] != logging.Placeholder {
		t.Errorf("user-data = %q, want %q", got["user-data"], logging.Placeholder)
	}

	// Non-sensitive values must survive so the log stays useful.
	if got["vm-size"] != "standard_d2ads_v6" {
		t.Errorf("vm-size = %q, want it preserved", got["vm-size"])
	}

	if got["location"] != "canadacentral" {
		t.Errorf("location = %q, want it preserved", got["location"])
	}

	// The input must not be mutated; the caller still needs the real values.
	if opts["ssh-private-key"] != realisticPrivateKey {
		t.Error("RedactMap mutated its input; the caller's secrets were destroyed")
	}
}

func TestRedactMap_Nil(t *testing.T) {
	t.Parallel()

	if got := logging.RedactMap(nil); got != nil {
		t.Errorf("RedactMap(nil) = %v, want nil", got)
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

	log := logging.NewWithWriter(&buf, levelVar)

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

// TestLoggerRedactsMapValues covers the case the ReplaceAttr hook cannot see:
// a map logged under a benign key, which is how the original leak occurred.
func TestLoggerRedactsMapValues(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	levelVar := new(slog.LevelVar)
	levelVar.Set(slog.LevelDebug)

	log := logging.NewWithWriter(&buf, levelVar)

	opts := map[string]string{
		"ssh-private-key": realisticPrivateKey,
		"vm-size":         "standard_d2ads_v6",
	}

	log.Debug("provider opts", "opts", logging.RedactMap(opts))

	if out := buf.String(); strings.Contains(out, "SUPERSECRETKEYMATERIAL") {
		t.Errorf("log output leaked private key material\nfull output: %s", out)
	}
}
