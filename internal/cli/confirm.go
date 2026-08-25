package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// confirm asks the user to approve a destructive action.
//
// It returns true when --yes was passed, and refuses to proceed when stdin is
// not a terminal, so a script that forgets --yes fails loudly instead of
// blocking forever on a prompt nobody can answer.
func confirm(cmd *cobra.Command, prompt string) (bool, error) {
	yes, err := getBoolFlag(cmd, "yes")
	if err != nil {
		return false, err
	}

	if yes {
		return true, nil
	}

	in := cmd.InOrStdin()

	if !isTerminal(in) {
		return false, fmt.Errorf(
			"%s\n\nThis is a destructive action and stdin is not a terminal; pass --yes to confirm", prompt,
		)
	}

	if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "%s [y/N]: ", prompt); err != nil {
		return false, err
	}

	reader := bufio.NewReader(in)

	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return false, nil
	}

	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

// addConfirmFlag registers the --yes flag used by confirm.
func addConfirmFlag(cmd *cobra.Command) {
	cmd.Flags().BoolP("yes", "y", false, "skip the confirmation prompt")
}

// isTerminal reports whether r is an interactive terminal.
//
// Anything that is not an *os.File (a test buffer, a pipe) is not a terminal,
// and a redirected file is not one either.
func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}

	return term.IsTerminal(int(f.Fd())) //nolint:gosec // G115: a file descriptor is always within int range.
}
