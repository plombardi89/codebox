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
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"github.com/plombardi89/codebox/internal/terminal"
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
func redactAttr(groups []string, a slog.Attr) slog.Attr {
	if IsSensitiveKey(a.Key) || slices.ContainsFunc(groups, IsSensitiveKey) {
		return slog.String(a.Key, Placeholder)
	}

	return a
}

// New writes concise messages by default. Enabling debug with --verbose
// switches all records to timestamped diagnostics, including their fields.
func New(w io.Writer, levelVar *slog.LevelVar) *slog.Logger {
	out := terminal.New(w)
	diagnostics := slog.NewTextHandler(out, &slog.HandlerOptions{
		Level:       levelVar,
		ReplaceAttr: redactAttr,
	})

	return slog.New(handler{Handler: diagnostics, out: out})
}

type handler struct {
	slog.Handler
	out            *terminal.Output
	subject, cause string
	grouped        bool
}

func (h handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	for _, a := range attrs {
		h.detail(a)
	}

	h.Handler = h.Handler.WithAttrs(attrs)

	return h
}

// Keep the subject and cause of a warning. Resource IDs, diagnostic fields
// and groups belong to the verbose log. Only inspect explicitly named fields.
func (h *handler) detail(a slog.Attr) bool {
	if h.grouped {
		return false
	}

	switch a.Key {
	case "name", "box", "service":
		if v := a.Value.Resolve(); v.Kind() == slog.KindString {
			h.subject = v.String()
		}
	case "error", "problem":
		if v := a.Value.Resolve(); v.Kind() != slog.KindGroup {
			h.cause = v.String()
		}
	}

	return true
}

func (h handler) WithGroup(name string) slog.Handler {
	h.Handler = h.Handler.WithGroup(name)
	h.grouped = h.grouped || name != ""

	return h
}

func (h handler) Handle(ctx context.Context, r slog.Record) error {
	if h.Enabled(ctx, slog.LevelDebug) {
		return h.Handler.Handle(ctx, r)
	}

	msg := r.Message
	if msg != "" && msg[0] >= 'a' && msg[0] <= 'z' {
		msg = strings.ToUpper(msg[:1]) + msg[1:]
	}

	prefix := "  "
	if r.Level >= slog.LevelWarn {
		prefix = h.out.Warning("Warning:") + " "
		if r.Level >= slog.LevelError {
			prefix = h.out.Failure("Error:") + " "
		}

		r.Attrs(h.detail)

		if h.subject != "" {
			msg = h.subject + ": " + msg
		}

		if h.cause != "" {
			msg += ": " + h.cause
		}
	}

	_, err := fmt.Fprintf(h.out, "%s%s\n", prefix, terminal.SafeText([]byte(msg)))

	return err
}
