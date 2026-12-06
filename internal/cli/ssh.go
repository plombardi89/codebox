package cli

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

func newSSHCmd(dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:               "ssh <name>",
		Short:             "SSH into a codebox",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSSH(cmd, args, *dataDir, log)
		},
	}

	cmd.Flags().Bool("manual", false, "print the ssh command instead of executing it")
	addPublicFlag(cmd)

	addWaitFlag(cmd, "")

	return cmd
}

func runSSH(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	name := args[0]

	st, err := loadRunningBox(dataDir, name)
	if err != nil {
		return err
	}

	keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(dataDir, name))
	manual := boolFlag(cmd, "manual")
	public := boolFlag(cmd, "public")

	// --wait: poll until SSH is reachable before connecting.
	timeout, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	var host string

	switch {
	case manual && public:
		host = st.PublicHost()
	case manual:
		// Printing a command must not fail just because the box cannot be
		// looked up right now; the recorded address is the best answer.
		if host, err = boxAddress(cmd.Context(), st, log); err != nil {
			host = st.Host()
		}
	default:
		if host, err = connectAddress(cmd, dataDir, st, timeout, public, log); err != nil {
			return err
		}
	}

	sshArgs := append([]string{"ssh"}, sshBaseArgs(keyPath, st.SSHPort)...)
	sshArgs = append(sshArgs, fmt.Sprintf("%s@%s", state.DefaultUser, host))

	log.Debug("SSH arguments", "args", strings.Join(sshArgs, " "))

	if manual {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), strings.Join(sshArgs, " "))

		return err
	}

	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		return fmt.Errorf("finding ssh binary: %w", err)
	}

	// G204: sshPath comes from exec.LookPath and sshArgs are built from a
	// validated box name; exec replaces this process without a shell.
	return syscall.Exec(sshPath, sshArgs, os.Environ()) //nolint:gosec // See note above.
}

// sshBaseArgs are the ssh options for connecting to a box with its key.
//
// Only the box's key is offered: offering every agent key first can exhaust
// sshd's MaxAuthTries before this one is tried. ssh does not yet check the
// box's host key against the one codebox pins.
func sshBaseArgs(keyPath string, port int) []string {
	return []string{
		"-i", keyPath,
		"-p", strconv.Itoa(port),
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
	}
}
