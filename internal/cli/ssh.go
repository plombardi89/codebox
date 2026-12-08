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

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/state"
)

func newSSHCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh <name>",
		Short: "SSH into a codebox",
		Long: "SSH into a codebox.\n\n" +
			"ssh reads codebox's own SSH config file, ssh_config in the data directory, and no\n" +
			"other: neither ~/.ssh/config nor the system's ssh_config applies, and codebox\n" +
			"leaves both alone.\n\n" +
			"--user-ssh-config connects through your own SSH configuration instead. It first\n" +
			"adds an Include of codebox's ssh_config at the top of ~/.ssh/config, if there is\n" +
			"none, backing the file up the first time, so that afterward a plain\n" +
			"'ssh codebox-<name>' works from anywhere. Your settings for every host then apply\n" +
			"to the box, but cannot change where ssh connects, as whom, or which host key the\n" +
			"box must present: the box's own options are passed on the command line, where\n" +
			"they win. If several data directories that each have a box of that name are\n" +
			"included, a plain 'ssh codebox-<name>' reaches the first one's.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSSH(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("manual", false, "print the ssh command instead of executing it")
	cmd.Flags().Bool("user-ssh-config", false,
		"include codebox's ssh_config in ~/.ssh/config, if it is not, and connect through your own SSH "+
			"configuration; 'ssh codebox-<name>' then works too")
	addPublicFlag(cmd)

	addWaitFlag(cmd, "")

	return cmd
}

func runSSH(cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger) error {
	name := args[0]

	st, err := loadRunningBox(dataDir, name)
	if err != nil {
		return err
	}

	manual := boolFlag(cmd, "manual")
	route := sshRoute{public: boolFlag(cmd, "public"), userConfig: boolFlag(cmd, "user-ssh-config")}

	if route.public {
		if err := checkPublicAddress(reg, st); err != nil {
			return err
		}
	}

	// --wait: poll until SSH is reachable before connecting.
	timeout, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	// First, so a data directory ssh cannot be pointed into fails before
	// any wait.
	if _, err := sshConfigFile(dataDir); err != nil {
		return err
	}

	var host string

	switch {
	case manual && route.public:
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
		if host, err = connectAddress(cmd, dataDir, st, timeout, route.public, setUpByCloudInit(reg, st), log); err != nil {
			return err
		}
	}

	if manual {
		if err := pinForManual(cmd, dataDir, st, host, route.public, log); err != nil {
			return err
		}
	}

	target, err := boxSSHTarget(cmd.Context(), dataDir, st, host, route, log)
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

	// ssh replaces this process, which sends nothing of the shared state
	// after: the host key pinned for the box, say, is sent now.
	if flushState(cmd.Context()) {
		if err := checkFlushed(dataDir, st); err != nil {
			return err
		}
	}

	// G204: sshPath comes from exec.LookPath and sshArgs are built from a
	// validated box name; exec replaces this process without a shell.
	return execSSH(sshPath, sshArgs, os.Environ())
}

// execSSH replaces this process with ssh. A variable for tests.
var execSSH = syscall.Exec

// pinForManual pins the host key of a box with none pinned before --manual
// prints the ssh command for it, which checks the key strictly, as 'codebox
// ssh' does before running it, over the route public says. A box that cannot
// be reached still has its command printed: it will work once the key is
// pinned, and the box may be out of reach only for now. That is said, with
// how to pin the key.
func pinForManual(
	cmd *cobra.Command, dataDir string, st *state.Box, host string, public bool, log *slog.Logger,
) error {
	err := pinFirst(cmd.Context(), dataDir, st, host, routeAccess(st, public), log)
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

// sshRoute is how ssh is to reach a box.
type sshRoute struct {
	// public is set when ssh connects to the box's public address, the
	// break-glass path.
	public bool
	// userConfig is set when ssh reads the user's own configuration, made
	// to include codebox's ssh_config, rather than that file alone.
	userConfig bool
}

// boxSSHTarget points the box's entry in codebox's ssh_config at host, where
// the box was just found, and returns how ssh reaches it there, by route.
//
// By default ssh is run with -F and codebox's ssh_config, and reads that file
// and no other -- neither the user's ~/.ssh/config nor the system's
// ssh_config -- so nothing but the box's entry decides how the box is reached,
// which key it is offered, or which host key it must present; see
// sshconfig.Options. host is passed on the command line as well, where it
// wins over the entry. With route.public, it is the box's public address,
// which only this command uses: the entry keeps the address the box has over
// the tailnet, which file sync goes on using. A box reached with Tailscale
// SSH is reached there otherwise than its entry says -- by sshd, with its key
// (see routeAccess) -- and every option for that is on the command line too.
//
// With route.userConfig, ssh reads the user's configuration, which is made
// to include codebox's ssh_config first, and connects to the box's internal
// alias, which no box in another data directory that is included too has.
// Every option of the box's entry, and host, is passed on the command line,
// where it wins over whatever the user's configuration says, wherever it says
// it: only what the entry leaves unset is the user's to set.
func boxSSHTarget(
	ctx context.Context, dataDir string, st *state.Box, host string, route sshRoute, log *slog.Logger,
) (sshTarget, error) {
	configFile, err := sshConfigFile(dataDir)
	if err != nil {
		return sshTarget{}, err
	}

	hostName, err := sshconfig.HostName(host)
	if err != nil {
		return sshTarget{}, err
	}

	entryHost := host
	if route.public {
		entryHost = st.Host()
	}

	keyID, err := pointBoxEntry(ctx, dataDir, st, entryHost, log)
	if err != nil {
		return sshTarget{}, err
	}

	access := routeAccess(st, route.public)

	if !route.userConfig {
		flags := sshconfig.Flags(hostName)

		if access != sshconfig.BoxAccess(st) {
			opts, err := sshconfig.Options(dataDir, st.Name, host, access)
			if err != nil {
				return sshTarget{}, err
			}

			flags = sshconfig.Flags(opts...)
		}

		return sshTarget{
			options:     append([]string{"-F", configFile}, flags...),
			destination: sshconfig.HostAlias(st.Name),
		}, nil
	}

	//nolint:contextcheck // The edit waits for the locks it takes with a deadline of its own.
	if err := sshconfig.EnsureInclude(dataDir); err != nil {
		return sshTarget{}, fmt.Errorf("adding an Include of %s to ~/.ssh/config: %w", configFile, err)
	}

	opts, err := sshconfig.Options(dataDir, st.Name, host, access)
	if err != nil {
		return sshTarget{}, err
	}

	return sshTarget{options: sshconfig.Flags(opts...), destination: sshconfig.InternalAlias(st.Name, keyID)}, nil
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
	if err := sshconfig.WriteBoxEntry(dataDir, name, keyID, host, sshconfig.BoxAccess(now)); err != nil {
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
