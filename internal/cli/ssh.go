package cli

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

func newSSHCmd(dataDir *string, log *slog.Logger) *cobra.Command {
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
			"included, a plain 'ssh codebox-<name>' reaches the first one's.\n\n" +
			"The box is found on the tailnet: its machine is the online one with its\n" +
			"hostname, codebox-<name>, and the box tag, and its host key must be one of those\n" +
			"the tailnet says that machine has.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSSH(cmd, args, *dataDir, log)
		},
	}

	cmd.Flags().Bool("manual", false, "print the ssh command instead of executing it")
	addTailnetFlag(cmd)
	cmd.Flags().Bool("user-ssh-config", false,
		"include codebox's ssh_config in ~/.ssh/config, if it is not, and connect through your own SSH "+
			"configuration; 'ssh codebox-<name>' then works too")

	addWaitFlag(cmd, "")

	return cmd
}

func runSSH(cmd *cobra.Command, args []string, dataDir string, log *slog.Logger) error {
	name := args[0]
	manual := boolFlag(cmd, "manual")
	userConfig := boolFlag(cmd, "user-ssh-config")

	var sshPath string

	if !manual {
		var err error
		if sshPath, err = findSSH(); err != nil {
			return err
		}

		announceSession(cmd, log, "Connecting to", name)
	}

	target, err := prepareSSHTarget(cmd, dataDir, name, userConfig, log)
	if err != nil {
		return err
	}

	// A script on stdin needs no terminal. Otherwise OpenSSH warns before
	// declining to allocate one. Leave RequestTTY to the user's config and
	// let a printed command decide when it is actually run.
	sshArgs := []string{"ssh"}
	if !manual && !userConfig && !isTerminal(cmd.InOrStdin()) {
		sshArgs = append(sshArgs, "-T")
	}

	sshArgs = append(sshArgs, target.args()...)

	log.Debug("SSH arguments", "args", strings.Join(sshArgs, " "))

	if manual {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), shellJoin(sshArgs))

		return err
	}

	// G204: sshPath comes from exec.LookPath and sshArgs are built from a
	// validated box name; exec replaces this process without a shell.
	return execSSH(sshPath, sshArgs, os.Environ())
}

// execSSH replaces this process with ssh. A variable for tests.
var execSSH = syscall.Exec

func findSSH() (string, error) {
	path, err := exec.LookPath("ssh")
	if err != nil {
		return "", explain(err, "Cannot find ssh on this machine.", "Install OpenSSH 8.5 or later and add ssh to PATH.")
	}

	return path, nil
}

func checkSSHDir(dataDir string) error {
	if _, err := sshconfig.QuotePath(sshconfig.ConfigPath(dataDir)); err != nil {
		return err
	}

	info, err := os.Stat(dataDir)
	switch {
	case os.IsNotExist(err): // Writing the config creates the directory.
		return nil
	case err != nil:
		return fmt.Errorf("checking data directory: %w", err)
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory; choose another with --data-dir", dataDir)
	}

	return nil
}

// prepareSSHTarget validates the SSH config path before waiting for the box,
// then pins the command to the machine connectBox found and recorded.
func prepareSSHTarget(cmd *cobra.Command, dataDir, name string, userConfig bool, log *slog.Logger) (sshTarget, error) {
	timeout, err := waitTimeout(cmd)
	if err != nil {
		return sshTarget{}, err
	}

	dir, err := filepath.Abs(dataDir)
	if err != nil {
		return sshTarget{}, err
	}

	if err := checkSSHDir(dir); err != nil {
		return sshTarget{}, err
	}

	peer, err := connectBox(cmd, dir, name, timeout, log)
	if err != nil {
		return sshTarget{}, err
	}

	return boxSSHTarget(dir, name, peer, userConfig)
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

// boxSSHTarget returns how ssh reaches peer once recordMachine has written
// its entry and host keys in the absolute directory dataDir.
//
// ssh connects to the machine's node alias, which no other machine has, and
// is told on its command line where the machine is, and which host keys it
// may present: the box's entry may be rewritten for another of its machines
// meanwhile, by a command run in another terminal, and ssh is kept to this
// one.
//
// By default ssh is run with -F and codebox's ssh_config, and reads that file
// and no other -- neither the user's ~/.ssh/config nor the system's
// ssh_config -- so nothing but the box's entry decides how the box is reached
// or which host key it must present; see sshconfig.Options.
//
// With userConfig, ssh reads the user's configuration, which is made to
// include codebox's ssh_config first. Every option of the box's entry is
// passed on the command line, where it wins over whatever the user's
// configuration says, wherever it says it: only what the entry leaves unset
// is the user's to set.
func boxSSHTarget(dataDir, name string, peer *tailnet.Peer, userConfig bool) (sshTarget, error) {
	configFile := sshconfig.ConfigPath(dataDir)
	destination := sshconfig.NodeAlias(name, peer.ID)

	if !userConfig {
		hostName, err := sshconfig.HostName(peer.Address())
		if err != nil {
			return sshTarget{}, err
		}

		pin, err := sshconfig.PinOptions(dataDir, name, peer.ID)
		if err != nil {
			return sshTarget{}, err
		}

		opts := append([]sshconfig.Option{hostName}, pin...)

		return sshTarget{options: append([]string{"-F", configFile}, sshconfig.Flags(opts...)...), destination: destination},
			nil
	}

	if err := sshconfig.EnsureInclude(dataDir); err != nil {
		return sshTarget{}, fmt.Errorf("adding an Include of %s to ~/.ssh/config: %w", configFile, err)
	}

	opts, err := sshconfig.Options(dataDir, name, peer.Address(), peer.ID)
	if err != nil {
		return sshTarget{}, err
	}

	return sshTarget{options: sshconfig.Flags(opts...), destination: destination}, nil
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
