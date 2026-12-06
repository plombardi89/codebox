package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// confirm asks the user to approve a destructive action, and prints
// "Aborted." if they decline.
//
// It returns true when --yes was passed, and refuses to proceed when stdin is
// not a terminal, so a script that forgets --yes fails loudly instead of
// blocking forever on a prompt nobody can answer.
func confirm(cmd *cobra.Command, prompt string) (bool, error) {
	if boolFlag(cmd, "yes") {
		return true, nil
	}

	in := cmd.InOrStdin()

	if !isTerminal(in) {
		return false, fmt.Errorf(
			"%s\n\nThis is a destructive action and stdin is not a terminal; pass --yes to confirm", prompt,
		)
	}

	ok, err := askYesNo(cmd.Context(), in, cmd.ErrOrStderr(), prompt)
	if err != nil || ok {
		return ok, err
	}

	_, err = fmt.Fprintln(cmd.ErrOrStderr(), "Aborted.")

	return false, err
}

// askYesNo prompts on errOut and reads one answer from in.
//
// The read runs in its own goroutine so that an interrupt ends the prompt.
// Read directly, a Ctrl-C at "[y/N]" only printed "interrupted, cleaning up"
// while the read -- restarted by the kernel after the signal -- kept waiting.
func askYesNo(ctx context.Context, in io.Reader, errOut io.Writer, prompt string) (bool, error) {
	if _, err := fmt.Fprintf(errOut, "%s [y/N]: ", prompt); err != nil {
		return false, err
	}

	answer := make(chan string, 1)

	go func() {
		// A read error leaves whatever was typed, possibly nothing, and
		// anything but "y" or "yes" counts as "no".
		line, err := bufio.NewReader(in).ReadString('\n')
		ignoreErr(err)

		answer <- line
	}()

	select {
	case <-ctx.Done():
		_, err := fmt.Fprintln(errOut)

		return false, errors.Join(ctx.Err(), err)

	case line := <-answer:
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return true, nil
		default:
			return false, nil
		}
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
