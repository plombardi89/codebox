// Package sshconfig manages codebox's own SSH config file, which has an entry
// for each box with everything ssh needs to reach it. codebox runs ssh with
// it as its only config file, and mutagen reaches boxes through it for file
// sync.
package sshconfig

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// configPerm is the mode used for every SSH config file codebox writes.
// OpenSSH rejects group- or world-writable configs, and these files reference
// private key paths, so they are kept owner-only.
const configPerm = 0o600

// backupSuffix names the one-time backup taken before codebox first modifies
// a user-owned SSH config.
const backupSuffix = ".codebox-backup"

// HostAlias returns the SSH config host alias for a box name: the one to type,
// as in 'ssh codebox-<name>'.
func HostAlias(name string) string {
	return boxname.HostPrefix + name
}

// InternalAlias returns the box's other SSH config host alias, which carries
// the ID of its key pair, keyID.
//
// Box names are unique only within a data directory, and with 'codebox ssh
// --user-ssh-config' the ssh_config of several data directories may be
// included in ~/.ssh/config, where the first entry for a host wins.
// HostAlias can thus lead to another data directory's box of the same name;
// this alias cannot. File sync connects through it too, so a session that
// outlives its box reaches no box, rather than one created since under the
// same name, with another key pair.
//
// The key ID is joined with a dot, which no box name can contain, so this is
// never another box's HostAlias: with a hyphen, the box named dev-<keyID>
// would have had dev's internal alias as its own.
func InternalAlias(name, keyID string) string {
	return HostAlias(name) + "." + keyID
}

// ConfigPath returns the path to the codebox SSH config file.
func ConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "ssh_config")
}

// lockTimeout bounds how long an edit waits for another codebox process to
// finish editing the SSH configuration.
const lockTimeout = 30 * time.Second

// lock takes the lock on the shared SSH configuration.
func lock(dataDir string) (state.Unlock, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lockTimeout)
	defer cancel()

	return state.LockSSHConfig(ctx, dataDir)
}

// Option is an OpenSSH configuration option: a keyword and its value, quoted
// where it must be, as a line of a config file has them.
type Option struct {
	Keyword string
	Value   string
}

// Flags renders options as ssh command-line options: -o and Keyword=Value
// for each. ssh parses the value of -o as a line of its config file, so the
// values are the same as in one.
func Flags(opts ...Option) []string {
	flags := make([]string, 0, 2*len(opts))

	for _, o := range opts {
		flags = append(flags, "-o", o.Keyword+"="+o.Value)
	}

	return flags
}

// hostNamePattern matches an IP address or a DNS name, as HostName takes
// them. It leaves out whatever ssh would read differently: a space, which
// ends the value, a quote, a newline, which would start another option in a
// config file, or a %, which ssh expands in a HostName.
var hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9._:][A-Za-z0-9._:-]*$`)

// HostName returns the option that has ssh connect to host, an IP address or
// a DNS name. Any other host is refused.
func HostName(host string) (Option, error) {
	if !hostNamePattern.MatchString(host) {
		return Option{}, fmt.Errorf("%q is not an IP address or a DNS name ssh can connect to", host)
	}

	return Option{Keyword: "HostName", Value: host}, nil
}

// Access is how ssh reaches a box.
type Access struct {
	// Port is the port SSH answers on.
	Port int

	// TailscaleSSH is set for a box reached with Tailscale SSH, which logs
	// the connecting tailnet machine in with no key: ssh offers none, and
	// connects over IPv4. Such a box may run Tailscale with an MTU too small
	// for IPv6, and an address ssh tried first and could not connect to
	// would hold every connection up until it timed out.
	TailscaleSSH bool
}

// BoxAccess returns how ssh reaches the box st over its usual route.
func BoxAccess(st *state.Box) Access {
	return Access{Port: st.SSHPort, TailscaleSSH: st.TailscaleSSH}
}

// Options returns the options ssh needs to reach the box name, in dataDir,
// at host, as access says: what its entry in ssh_config says, and what is
// passed on the command line where ssh reads more configuration than that
// file.
//
// IdentitiesOnly matters: without it ssh offers every key in the agent before
// IdentityFile, and with six or more loaded -- common with 1Password or
// Secretive -- sshd's MaxAuthTries ends the connection with "Too many
// authentication failures" before the box's key is tried, and fail2ban on the
// box may then ban the address. A box reached with Tailscale SSH is offered
// no key at all; one reached with its key says so, so that a route given on
// the command line to a box whose entry offers none offers it.
//
// The host key is checked against the box's own known_hosts file, under its
// alias rather than the address, which changes. The check is strict: ssh
// refuses a box whose key is not pinned, as well as a different key, and
// records nothing in the file -- not the key, nor the box's address, nor
// other keys the box offers. codebox pins the key, under the box's lock,
// when it first reaches the box; until then ssh fails.
//
// Nor may anything else vouch for the key or skip the check: there is no
// global known_hosts file, where an entry under the alias would let another
// key in, and no connection sharing, since a session over an existing master
// connection makes no host key check of its own. ssh takes each option from
// the first place that sets it, and these come before anything else that
// might set them for every host.
//
// A KnownHostsCommand, which could also supply a key, is not disabled: it
// can come only from the user's own configuration, and the keyword, which
// OpenSSH 8.5 added, would make an older ssh refuse it.
func Options(dataDir, name, host string, access Access) ([]Option, error) {
	hostName, err := HostName(host)
	if err != nil {
		return nil, err
	}

	sshDir := datadir.SSHDir(dataDir, name)

	_, keyPath, err := configPathArg(sshkey.PrivateKeyPath(sshDir))
	if err != nil {
		return nil, err
	}

	_, knownHosts, err := configPathArg(hostkey.Path(sshDir))
	if err != nil {
		return nil, err
	}

	opts := []Option{
		hostName,
		{Keyword: "Port", Value: strconv.Itoa(access.Port)},
		{Keyword: "User", Value: state.DefaultUser},
	}

	if access.TailscaleSSH {
		opts = append(opts,
			Option{Keyword: "PubkeyAuthentication", Value: "no"},
			Option{Keyword: "AddressFamily", Value: "inet"},
		)
	} else {
		opts = append(opts,
			Option{Keyword: "PubkeyAuthentication", Value: "yes"},
			Option{Keyword: "IdentityFile", Value: keyPath},
		)
	}

	return append(opts,
		Option{Keyword: "IdentitiesOnly", Value: "yes"},
		Option{Keyword: "UserKnownHostsFile", Value: knownHosts},
		Option{Keyword: "HostKeyAlias", Value: hostkey.Alias(name)},
		Option{Keyword: "StrictHostKeyChecking", Value: "yes"},
		Option{Keyword: "CheckHostIP", Value: "no"},
		Option{Keyword: "UpdateHostKeys", Value: "no"},
		Option{Keyword: "GlobalKnownHostsFile", Value: "/dev/null"},
		Option{Keyword: "ControlMaster", Value: "no"},
		Option{Keyword: "ControlPath", Value: "none"},
	), nil
}

// WriteBoxEntry writes or updates a Host entry for the given box in the
// codebox SSH config file at <dataDir>/ssh_config, with the box's Options.
// The entry is for both of the box's aliases; with an empty keyID, only for
// HostAlias.
func WriteBoxEntry(dataDir, name, keyID, host string, access Access) (err error) {
	opts, err := Options(dataDir, name, host, access)
	if err != nil {
		return err
	}

	unlock, err := lock(dataDir)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, unlock()) }()

	configPath := ConfigPath(dataDir)
	alias := HostAlias(name)

	patterns := alias
	if keyID != "" {
		patterns += " " + InternalAlias(name, keyID)
	}

	entry := formatEntry(patterns, opts)

	existing, err := readIfExists(configPath)
	if err != nil {
		return fmt.Errorf("reading SSH config: %w", err)
	}

	updated := replaceOrAppendEntry(string(existing), alias, entry)

	if err := atomicfile.Write(configPath, []byte(updated), configPerm); err != nil {
		return fmt.Errorf("writing SSH config: %w", err)
	}

	return nil
}

// RemoveBoxEntry removes the Host entry for a box from the codebox SSH config
// file. If the file does not exist or the entry is not found, this is a no-op.
func RemoveBoxEntry(dataDir, name string) (err error) {
	unlock, err := lock(dataDir)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, unlock()) }()

	configPath := ConfigPath(dataDir)
	alias := HostAlias(name)

	existing, err := readIfExists(configPath)
	if err != nil {
		return fmt.Errorf("reading SSH config: %w", err)
	}

	if len(existing) == 0 {
		return nil
	}

	updated := removeEntry(string(existing), alias)

	if err := atomicfile.Write(configPath, []byte(updated), configPerm); err != nil {
		return fmt.Errorf("writing SSH config: %w", err)
	}

	return nil
}

// EnsureInclude ensures that ~/.ssh/config contains an Include directive for
// the codebox SSH config file, as 'codebox ssh --user-ssh-config' asks: it
// is the one thing that writes ~/.ssh/config. The Include is prepended at
// the top of the file because OpenSSH requires Include directives before any
// Host blocks. Creates ~/.ssh/ and ~/.ssh/config if they do not exist.
//
// This modifies a file the user owns and that codebox did not create, so the
// previous contents are backed up once before the first modification and the
// rewrite itself is atomic. Every data directory edits it, so it is read,
// backed up and written under a lock that every data directory takes, as well
// as dataDir's own; see lockUserConfig.
func EnsureInclude(dataDir string) (err error) {
	configPath, includeArg, err := configPathArg(ConfigPath(dataDir))
	if err != nil {
		return err
	}

	unlock, err := lock(dataDir)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, unlock()) }()

	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("determining home directory: %w", err)
	}

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return fmt.Errorf("creating %s: %w", sshDir, err)
	}

	sshConfigPath := filepath.Join(sshDir, "config")
	includeLine := "Include " + includeArg

	ctx, cancel := context.WithTimeout(context.Background(), lockTimeout)
	defer cancel()

	unlockUserConfig, err := lockUserConfig(ctx, sshConfigPath)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, unlockUserConfig()) }()

	existing, err := readIfExists(sshConfigPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", sshConfigPath, err)
	}

	if includes(string(existing), configPath) {
		return nil
	}

	content, repaired := repairLegacyInclude(string(existing), configPath, includeLine)
	if !repaired {
		// Prepend the Include directive.
		content = includeLine + "\n"
		if len(existing) > 0 {
			content = includeLine + "\n\n" + string(existing)
		}
	}

	if err := backupOnce(sshConfigPath, existing); err != nil {
		return err
	}

	if err := atomicfile.Write(sshConfigPath, []byte(content), configPerm); err != nil {
		return fmt.Errorf("writing %s: %w", sshConfigPath, err)
	}

	return nil
}

// includes reports whether content already has an Include directive for
// path. OpenSSH keywords are case-insensitive, the separator may be
// whitespace or an "=", and the path may be quoted -- as codebox writes it --
// or not, as earlier versions did, which works for a path without a space. A
// stricter comparison would append a duplicate Include on every run.
func includes(content, path string) bool {
	for line := range strings.Lines(content) {
		if slices.Contains(includeArguments(line), path) {
			return true
		}
	}

	return false
}

// includeArguments returns the arguments of an Include line, unquoted, or
// nil for any other line. An argument runs to the next space unless it is
// quoted, as OpenSSH reads it: an unquoted path with a space is two
// arguments, neither of them the path.
func includeArguments(line string) []string {
	line = strings.TrimSpace(line)

	end := strings.IndexAny(line, " \t=")
	if end < 0 || !strings.EqualFold(line[:end], "include") {
		return nil
	}

	rest := strings.TrimSpace(line[end:])
	rest = strings.TrimPrefix(rest, "=")

	var args []string

	for {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			return args
		}

		if quoted, ok := strings.CutPrefix(rest, `"`); ok {
			arg, after, closed := strings.Cut(quoted, `"`)
			if !closed {
				// OpenSSH refuses the line.
				return nil
			}

			args, rest = append(args, arg), after

			continue
		}

		end := strings.IndexAny(rest, " \t")
		if end < 0 {
			end = len(rest)
		}

		args, rest = append(args, rest[:end]), rest[end:]
	}
}

// repairLegacyInclude replaces each line of content that is the Include of
// path as earlier versions wrote it, unquoted, with include, and reports
// whether there was one. For a path with a space, which OpenSSH reads as two
// files, it is the only Include there is of path, but includes cannot
// recognize it. Only that exact line is replaced: one written another way is
// the user's own.
func repairLegacyInclude(content, path, include string) (string, bool) {
	legacy := "Include " + path

	var (
		b        strings.Builder
		repaired bool
	)

	for line := range strings.Lines(content) {
		if strings.TrimSpace(line) != legacy {
			b.WriteString(line)
			continue
		}

		// Keep the line's ending, if it has one.
		b.WriteString(include + line[len(strings.TrimRight(line, "\r\n")):])

		repaired = true
	}

	return b.String(), repaired
}

// QuotePath renders a path in the data directory as an argument for OpenSSH:
// absolute and quoted, as in a config file, or as the value of an 'ssh -o'
// option, which ssh parses as a line of its config file. A path that cannot
// be carried is refused; see configPathArg.
func QuotePath(path string) (string, error) {
	_, quoted, err := configPathArg(path)

	return quoted, err
}

// configPathArg renders a path in the data directory as an argument in an
// OpenSSH config file: absolute, since OpenSSH resolves a relative Include
// against ~/.ssh, and quoted, since an unquoted space splits it in two. It
// returns the absolute path and its quoted form.
//
// Some characters cannot be carried at all. A control character -- a
// newline, above all -- would end the directive and begin another. OpenSSH
// expands %-tokens, ${VARIABLES} and glob patterns in these paths, and a
// double quote or backslash is parsed differently by different OpenSSH
// versions; a data directory whose path holds any of them is refused rather
// than escaped in a way some ssh would misread.
func configPathArg(path string) (abs, quoted string, err error) {
	abs, err = filepath.Abs(path)
	if err != nil {
		return "", "", fmt.Errorf("resolving %s: %w", path, err)
	}

	if strings.ContainsFunc(abs, unicode.IsControl) {
		return "", "", fmt.Errorf("the path %q contains a control character, which an SSH config file cannot hold; "+
			"choose another data directory with --data-dir or CODEBOX_DATA_DIR", abs)
	}

	for _, bad := range []string{`"`, `\`, "%", "${", "*", "?", "["} {
		if strings.Contains(abs, bad) {
			return "", "", fmt.Errorf("the path %q contains %q, which OpenSSH would interpret in an SSH config file; "+
				"choose another data directory with --data-dir or CODEBOX_DATA_DIR", abs, bad)
		}
	}

	return abs, `"` + abs + `"`, nil
}

// backupOnce copies the original file to <path>.codebox-backup the first time
// codebox modifies it. Later calls do not overwrite the backup, so it always
// reflects the state before codebox first touched the file.
func backupOnce(path string, contents []byte) error {
	if len(contents) == 0 {
		return nil
	}

	backupPath := path + backupSuffix

	if _, err := os.Stat(backupPath); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("checking for %s: %w", backupPath, err)
	}

	if err := atomicfile.Write(backupPath, contents, configPerm); err != nil {
		return fmt.Errorf("backing up %s: %w", path, err)
	}

	return nil
}

// readIfExists reads a file, treating a missing file as empty rather than an
// error.
func readIfExists(path string) ([]byte, error) {
	// The path is derived from the data directory and a validated box name,
	// or from the user's own home directory.
	data, err := os.ReadFile(path) //nolint:gosec // G304: path is caller-controlled by design.
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}

		return nil, err
	}

	return data, nil
}

// formatEntry renders a single Host block for the SSH config: a Host line for
// patterns, and a line for each option.
func formatEntry(patterns string, opts []Option) string {
	var b strings.Builder

	b.WriteString("Host " + patterns + "\n")

	for _, o := range opts {
		b.WriteString("    " + o.Keyword + " " + o.Value + "\n")
	}

	return b.String()
}

// hostBlockPattern matches a "Host <alias>" line.
var hostBlockPattern = regexp.MustCompile(`(?m)^Host\s+`)

// replaceOrAppendEntry replaces an existing Host block for the given alias,
// or appends a new one if not found. A Host block spans from its "Host" line
// to the next "Host" line or end of file.
func replaceOrAppendEntry(content, alias, newEntry string) string {
	start, end, found := findEntryBounds(content, alias)
	if !found {
		// Append with a blank line separator if content doesn't end with one.
		sep := "\n"
		if strings.HasSuffix(content, "\n\n") || content == "" {
			sep = ""
		} else if !strings.HasSuffix(content, "\n") {
			sep = "\n\n"
		}

		return content + sep + newEntry
	}

	return content[:start] + newEntry + content[end:]
}

// removeEntry removes the Host block for the given alias from the content.
func removeEntry(content, alias string) string {
	start, end, found := findEntryBounds(content, alias)
	if !found {
		return content
	}

	result := content[:start] + content[end:]

	// Clean up double blank lines left behind.
	result = strings.ReplaceAll(result, "\n\n\n", "\n\n")

	return result
}

// findEntryBounds locates the start and end byte offsets of the Host block
// whose first pattern is alias within the SSH config content.
func findEntryBounds(content, alias string) (start, end int, found bool) {
	offset := 0

	for line := range strings.Lines(content) {
		trimmed := strings.TrimSpace(line)
		fields := strings.Fields(trimmed)

		switch {
		case !found && len(fields) >= 2 && fields[0] == "Host" && fields[1] == alias:
			start, found = offset, true
		case found && hostBlockPattern.MatchString(trimmed):
			// The next Host block: ours ends where it starts.
			return start, offset, true
		}

		offset += len(line)
	}

	if found {
		// The block extends to the end of the file.
		return start, len(content), true
	}

	return 0, 0, false
}
