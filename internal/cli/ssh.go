package cli

import (
	"errors"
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
		if err := pinForManual(cmd, dataDir, st, host, log); err != nil {
			return err
		}

		_, err := fmt.Fprintln(cmd.OutOrStdout(), shellJoin(sshArgs))

		return err
	}

	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		return fmt.Errorf("finding ssh binary: %w", err)
	}

	// G204: sshPath comes from exec.LookPath and sshArgs are built from a
	// validated box name; exec replaces this process without a shell.
	return execSSH(sshPath, sshArgs, os.Environ())
}

// execSSH replaces this process with ssh. A variable for tests.
var execSSH = syscall.Exec

// pinForManual pins the host key of a box with none pinned before --manual
// prints the ssh command for it, which checks the key strictly, as 'codebox
// ssh' does before running it. A box that cannot be reached still has its
// command printed: it will work once the key is pinned, and the box may be
// out of reach only for now. That is said, with how to pin the key.
func pinForManual(cmd *cobra.Command, dataDir string, st *state.Box, host string, log *slog.Logger) error {
	if host == "" {
		return nil
	}

	err := pinFirst(cmd.Context(), dataDir, st, host, log)
	if !errors.Is(err, errNotReachedToPin) {
		return err
	}

	_, err = fmt.Fprintf(cmd.ErrOrStderr(), "%v.\nssh refuses the box until its host key is pinned: once the box "+
		"can be reached, 'codebox ssh %s' or 'codebox up %s' pins it.\n", err, st.Name, st.Name)

	return err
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
// use. The check is strict: ssh refuses a box whose key is not pinned, as
// well as a different key, and records nothing in the file, neither the key
// nor the box's address nor other keys the box offers. codebox pins the key,
// under the box's lock, before running ssh.
//
// Nor may anything else vouch for the key or skip the check, whatever the
// user's or the system's configuration says for every host: there is no
// global known_hosts file, where an entry under the alias would let another
// key in, and no connection sharing, since a session over an existing master
// connection makes no host key check of its own. These are the options the
// box's ssh_config entry sets; see sshconfig.WriteBoxEntry.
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
		"-o", "StrictHostKeyChecking=yes",
		"-o", "CheckHostIP=no",
		"-o", "UpdateHostKeys=no",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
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
