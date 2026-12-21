package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/plombardi89/codebox/internal/terminal"
)

// An explanation keeps the original error for errors.Is, cancellation and
// verbose diagnostics. Its message is also useful to callers without a TTY.
type explanation struct {
	message string
	cause   error
}

func (e *explanation) Error() string { return e.message }
func (e *explanation) Unwrap() error { return e.cause }

func explain(cause error, summary string, paragraphs ...string) error {
	for _, text := range paragraphs {
		if text != "" {
			summary += "\n\n  " + strings.ReplaceAll(text, "\n", "\n  ")
		}
	}

	return &explanation{message: summary, cause: cause}
}

// withHint adds context to an error that already explains what went wrong.
func withHint(err error, hint string) error {
	return fmt.Errorf("%w\n\n  %s", err, hint)
}

func sentence(err error) string {
	message := err.Error()
	if message != "" && message[0] >= 'a' && message[0] <= 'z' {
		message = strings.ToUpper(message[:1]) + message[1:]
	}

	return message
}

// ReportError prints the complete returned message, including context added
// by callers, even when only one branch of a joined error has an explanation.
func ReportError(out *terminal.Output, log *slog.Logger, err error) {
	if e, ok := errors.AsType[*explanation](err); ok && e.cause != nil {
		log.Debug("command failed", "error", e.cause)
	}

	writeProgress(out, "%s %s\n", out.Failure("Error:"), terminal.SafeText([]byte(sentence(err))))
}
