// Package logging creates a *slog.Logger whose level can be adjusted at
// runtime via a *slog.LevelVar.
//
// All loggers created here redact attributes whose keys look sensitive. That
// is a defense-in-depth safety net, not a license to log secrets: callers must
// still avoid passing credentials to the logger in the first place, because
// redaction can only act on the attribute key, never on a value that has
// already been formatted into an opaque string.
package logging

import (
	"io"
	"log/slog"
	"strings"
)

// Placeholder replaces the value of any attribute considered sensitive.
const Placeholder = "[REDACTED]"

// sensitiveNeedles are matched against attribute keys after normalization
// (lowercased, with "-" and "_" removed). Matching is substring-based so that
// "ssh-private-key", "SSHPrivateKey" and "priv_key_pem" all match.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const slices.
var sensitiveNeedles = []string{
	"privatekey",
	"secret",
	"token",
	"password",
	"passwd",
	"authkey",
	"credential",
	"apikey",
	// Cloud-init user-data embeds the Tailscale auth key and other bootstrap
	// material, so it is treated as sensitive in its entirety.
	"userdata",
}

// normalizeKey lowercases a key and strips separators so that naming style
// does not affect whether a key is recognized as sensitive.
func normalizeKey(key string) string {
	key = strings.ToLower(key)
	key = strings.ReplaceAll(key, "-", "")
	key = strings.ReplaceAll(key, "_", "")

	return key
}

// IsSensitiveKey reports whether an attribute key names something that must
// never appear in logs.
func IsSensitiveKey(key string) bool {
	normalized := normalizeKey(key)

	for _, needle := range sensitiveNeedles {
		if strings.Contains(normalized, needle) {
			return true
		}
	}

	return false
}

// redactAttr is the slog.HandlerOptions.ReplaceAttr hook that performs the
// redaction described in the package comment.
func redactAttr(_ []string, a slog.Attr) slog.Attr {
	if IsSensitiveKey(a.Key) {
		return slog.String(a.Key, Placeholder)
	}

	return a
}

// New returns a logger that writes to w at whatever level levelVar
// currently holds. The caller retains the LevelVar so the level can be
// changed after flag parsing (e.g. --verbose).
func New(w io.Writer, levelVar *slog.LevelVar) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{
		Level:       levelVar,
		ReplaceAttr: redactAttr,
	}))
}
