package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/sshconfig"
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

	// First, so a data directory ssh cannot be pointed into fails before
	// any wait.
	configFile, err := sshConfigFile(dataDir)
	if err != nil {
		return err
	}

	var host string

	switch {
	case manual && public:
		if host, err = publicAddress(st); err != nil {
			return err
		}
	case manual:
		// Printing a command must not fail just because the box cannot be
		// looked up right now; the recorded address is the best answer.
		if host, err = boxAddress(cmd.Context(), st, log); err != nil {
			if host = st.Host(); host == "" {
				return err
			}
		}
	default:
		if host, err = connectAddress(cmd, dataDir, st, timeout, public, log); err != nil {
			return err
		}
	}

	if manual {
		if err := pinForManual(cmd, dataDir, st, host, log); err != nil {
			return err
		}
	}

	target, err := boxSSHTarget(cmd.Context(), dataDir, configFile, st, host, public, log)
	if err != nil {
		return err
	}

	sshArgs := append([]string{"ssh"}, target.args()...)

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
	err := pinFirst(cmd.Context(), dataDir, st, host, log)
	if !errors.Is(err, errNotReachedToPin) {
		return err
	}

	_, err = fmt.Fprintf(cmd.ErrOrStderr(), "%v.\nssh refuses the box until its host key is pinned: once the box "+
		"can be reached, 'codebox ssh %s' or 'codebox up %s' pins it.\n", err, st.Name, st.Name)

	return err
}

// sshConfigFile returns the absolute path of codebox's own ssh_config in
// dataDir, for ssh's -F. A data directory whose paths that file cannot hold
// is refused; see sshconfig.QuotePath.
func sshConfigFile(dataDir string) (string, error) {
	path := sshconfig.ConfigPath(dataDir)

	if _, err := sshconfig.QuotePath(path); err != nil {
		return "", err
	}

	return filepath.Abs(path)
}

// sshTarget is how ssh is run to reach a box: the options it is given, and
// the destination that follows them.
type sshTarget struct {
	options     []string
	destination string
}

// args returns ssh's arguments for the target, with extra after its options.
func (t sshTarget) args(extra ...string) []string {
	return slices.Concat(t.options, extra, []string{t.destination})
}

// boxSSHTarget points the box's entry in codebox's ssh_config, configFile,
// at host, where the box was just found, and returns how ssh reaches it
// there: with -F configFile and the box's alias.
//
// ssh then reads that file alone -- neither the user's ~/.ssh/config nor
// the system's ssh_config -- so nothing but the box's entry decides how the
// box is reached, which key it is offered, or which host key it must
// present; see sshconfig.Options. host is passed on the command line as
// well, where it wins over the entry. With public, it is the box's public
// address, which only this command uses: the entry keeps the address the
// box has over the tailnet, which file sync goes on using.
func boxSSHTarget(
	ctx context.Context, dataDir, configFile string, st *state.Box, host string, public bool, log *slog.Logger,
) (sshTarget, error) {
	hostName, err := sshconfig.HostName(host)
	if err != nil {
		return sshTarget{}, err
	}

	entryHost := host
	if public {
		entryHost = st.Host()
	}

	if _, err := pointBoxEntry(ctx, dataDir, st, entryHost, log); err != nil {
		return sshTarget{}, err
	}

	return sshTarget{
		options:     append([]string{"-F", configFile}, sshconfig.Flags(hostName)...),
		destination: sshconfig.HostAlias(st.Name),
	}, nil
}

// pointBoxEntry points the box's entry in codebox's ssh_config, which ssh
// and file sync reach it through, at host, and returns the ID of the box's
// key pair, which the entry's internal alias carries.
//
// The entry is written under the box's lock, waited for a while, and only if
// the box still has the VM st describes: one deleted, stopped or rebuilt
// since st was read is not to be pointed at what was found.
func pointBoxEntry(ctx context.Context, dataDir string, st *state.Box, host string, log *slog.Logger) (string, error) {
	name := st.Name

	_, keyID, err := boxKey(dataDir, name)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	release, err := lockBoxWait(ctx, dataDir, name, log)
	if err != nil {
		return "", err
	}

	defer release()

	now, err := loadRunningBox(dataDir, name)
	if err != nil || !sameVM(now, st) {
		return "", fmt.Errorf("%s was deleted, stopped or rebuilt meanwhile; run the command again", name)
	}

	// The edit waits for the lock on ssh_config with a deadline of its own.
	//nolint:contextcheck // See note above; ctx bounds the wait for the box's lock.
	if err := sshconfig.WriteBoxEntry(dataDir, name, keyID, host, now.SSHPort); err != nil {
		return "", fmt.Errorf("writing the box's SSH config entry: %w", err)
	}

	return keyID, nil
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
