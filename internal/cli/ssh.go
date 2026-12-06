package cli

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/sshconfig"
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

	manual := boolFlag(cmd, "manual")
	public := boolFlag(cmd, "public")

	// --wait: poll until SSH is reachable before connecting.
	timeout, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	// Built first, so a data directory ssh cannot be pointed into fails
	// before any wait.
	baseArgs, err := sshBaseArgs(dataDir, name, st.SSHPort)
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

	sshArgs := append([]string{"ssh"}, baseArgs...)
	sshArgs = append(sshArgs, fmt.Sprintf("%s@%s", state.DefaultUser, host))

	log.Debug("SSH arguments", "args", strings.Join(sshArgs, " "))

	if manual {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), shellJoin(sshArgs))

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

// sshBaseArgs are the ssh options for connecting to the box name, in
// dataDir, with its key.
//
// Only the box's key is offered: offering every agent key first can exhaust
// sshd's MaxAuthTries before this one is tried.
//
// The box's host key is checked against the one pinned in its own
// known_hosts file, under its alias rather than the address it is reached
// at, which changes -- the same file and alias codebox's own connections
// use. ssh pins the key there if none is pinned yet, and refuses a different
// one.
func sshBaseArgs(dataDir, name string, port int) ([]string, error) {
	sshDir := datadir.SSHDir(dataDir, name)

	// ssh parses the value of -o as it does a line of its config file, so
	// the path is quoted as it is there.
	knownHosts, err := sshconfig.QuotePath(hostkey.Path(sshDir))
	if err != nil {
		return nil, err
	}

	return []string{
		"-i", sshkey.PrivateKeyPath(sshDir),
		"-p", strconv.Itoa(port),
		"-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "HostKeyAlias=" + hostkey.Alias(name),
		"-o", "StrictHostKeyChecking=accept-new",
	}, nil
}

// shellSafe matches an argument a POSIX shell takes as it is.
var shellSafe = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

// shellJoin renders args as a POSIX shell command line, quoting the
// arguments that need it, so that a command printed for the user runs as
// printed.
func shellJoin(args []string) string {
	quoted := make([]string, len(args))

	for i, arg := range args {
		quoted[i] = arg
		if !shellSafe.MatchString(arg) {
			quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
		}
	}

	return strings.Join(quoted, " ")
}
