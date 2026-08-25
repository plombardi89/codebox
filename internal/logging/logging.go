// Package logging creates a *slog.Logger whose level can be adjusted at
// runtime via a *slog.LevelVar.
//
// All loggers created here redact attributes whose keys look sensitive. That
// is a defence-in-depth safety net, not a licence to log secrets: callers must
// still avoid passing credentials to the logger in the first place, because
// redaction can only act on the attribute key, never on a value that has
// already been formatted into an opaque string.
package logging

import (
	"io"
	"log/slog"
	"os"
	"strings"
)

// Placeholder replaces the value of any attribute considered sensitive.
const Placeholder = "[REDACTED]"

// sensitiveNeedles are matched against attribute keys after normalisation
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

// normaliseKey lowercases a key and strips separators so that naming style
// does not affect whether a key is recognised as sensitive.
func normaliseKey(key string) string {
	key = strings.ToLower(key)
	key = strings.ReplaceAll(key, "-", "")
	key = strings.ReplaceAll(key, "_", "")

	return key
}

// IsSensitiveKey reports whether an attribute key names something that must
// never appear in logs.
func IsSensitiveKey(key string) bool {
	normalised := normaliseKey(key)

	for _, needle := range sensitiveNeedles {
		if strings.Contains(normalised, needle) {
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

// RedactMap returns a copy of m with the values of sensitive keys replaced by
// Placeholder.
//
// The ReplaceAttr hook can only inspect the attribute key, so logging a map
// under a benign key such as "opts" would otherwise expose every value it
// contains. Always pass option maps through this function before logging them.
func RedactMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}

	out := make(map[string]string, len(m))

	for k, v := range m {
		if IsSensitiveKey(k) {
			out[k] = Placeholder
			continue
		}

		out[k] = v
	}

	return out
}

// New returns a logger that writes to stderr at whatever level levelVar
// currently holds. The caller retains the LevelVar so the level can be
// changed after flag parsing (e.g. --verbose).
func New(levelVar *slog.LevelVar) *slog.Logger {
	return NewWithWriter(os.Stderr, levelVar)
}

// NewWithWriter is New with an explicit destination, for tests and for callers
// that need to capture log output.
func NewWithWriter(w io.Writer, levelVar *slog.LevelVar) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{
		Level:       levelVar,
		ReplaceAttr: redactAttr,
	}))
}
