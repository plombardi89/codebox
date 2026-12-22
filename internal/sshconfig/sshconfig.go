// Package sshconfig manages codebox's own SSH config file, which has an entry
// for each box with everything ssh needs to reach it, and its known_hosts
// file, which has the host keys of each box's machine on the tailnet. codebox
// runs ssh with that config file as its only one, and mutagen reaches boxes
// through it for file sync.
//
// Both files are written from what the tailnet says of a box's machine,
// whenever codebox connects to it: they are a cache of the tailnet, which is
// what codebox trusts, and hold nothing else.
package sshconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/lock"
)

// User is the account ssh logs in to a box as.
const User = "dev"

// configPerm is the mode used for every file codebox writes here. OpenSSH
// rejects group- or world-writable configs, and expects a user's known_hosts
// to be the user's alone.
const configPerm = 0o600

// backupSuffix names the one-time backup taken before codebox first modifies
// a user-owned SSH config.
const backupSuffix = ".codebox-backup"

// NodeAlias returns the box's other SSH config host alias, which names its
// machine on the tailnet, nodeID: twelve hex digits of a hash of the
// machine's stable node ID.
//
// The box's host keys are recorded under this alias, and ssh checks them
// under it, so that ssh connects to the machine that alias names or to none:
// once the box's VM is rebuilt, its new machine has another ID, and its keys
// go under another alias. File sync connects through it too, so a session
// that outlives the box's machine reaches no box, rather than the machine
// that replaced it.
//
// The hash is joined with a dot, which no box name can contain, so this is
// never another box's hostname.
func NodeAlias(name, nodeID string) string {
	sum := sha256.Sum256([]byte(nodeID))

	return boxname.Hostname(name) + "." + hex.EncodeToString(sum[:])[:12]
}

// ConfigPath returns the path to the codebox SSH config file.
func ConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "ssh_config")
}

// KnownHostsPath returns the path to codebox's known_hosts file, which holds
// the host keys of the boxes' machines, under their node aliases.
func KnownHostsPath(dataDir string) string {
	return filepath.Join(dataDir, "known_hosts")
}

// lockTimeout bounds how long an edit waits for another codebox process to
// finish editing the SSH configuration.
const lockTimeout = 30 * time.Second

// lockConfig takes the lock on the data directory's SSH configuration.
func lockConfig(dataDir string) (lock.Unlock, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lockTimeout)
	defer cancel()

	return lock.SSHConfig(ctx, dataDir)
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

// Options returns the options ssh needs to reach the box name, from dataDir,
// at host, as its machine on the tailnet, nodeID: what its entry in
// ssh_config says, and what is passed on the command line where ssh reads
// more configuration than that file.
//
// A box is reached with Tailscale SSH, which logs the connecting tailnet
// machine in with no key: ssh offers none, and connects over IPv4. A box may
// run Tailscale with an MTU too small for IPv6, and an address ssh tried
// first and could not connect to would hold every connection up until it
// timed out.
//
// The host key is checked against codebox's known_hosts file, under the
// machine's node alias rather than the address, which changes. The check is
// strict: ssh refuses a box whose machine's keys are not recorded, as well
// as a different key, and records nothing in the file. codebox records the
// keys the tailnet says the machine has, when it connects to the box.
//
// Nor may anything else vouch for the key or skip the check: there is no
// global known_hosts file, where an entry under the alias would let another
// key in, no key taken from DNS or a KnownHostsCommand, and no connection
// sharing, since a session over an existing master connection makes no host
// key check of its own. ssh takes each option from the first place that
// sets it, and these come before anything else that might set them for
// every host. KnownHostsCommand needs OpenSSH 8.5 or later.
func Options(dataDir, name, host, nodeID string) ([]Option, error) {
	hostName, err := HostName(host)
	if err != nil {
		return nil, err
	}

	pin, err := PinOptions(dataDir, name, nodeID)
	if err != nil {
		return nil, err
	}

	return slices.Concat([]Option{
		hostName,
		{Keyword: "Port", Value: "22"},
		{Keyword: "User", Value: User},
		{Keyword: "PubkeyAuthentication", Value: "no"},
		{Keyword: "AddressFamily", Value: "inet"},
		{Keyword: "IdentitiesOnly", Value: "yes"},
	}, pin, []Option{
		{Keyword: "VerifyHostKeyDNS", Value: "no"},
		{Keyword: "KnownHostsCommand", Value: "none"},
		{Keyword: "CheckHostIP", Value: "no"},
		{Keyword: "UpdateHostKeys", Value: "no"},
		{Keyword: "ControlMaster", Value: "no"},
		{Keyword: "ControlPath", Value: "none"},
	}), nil
}

// PinOptions returns the options that have ssh check the host key of the
// box name's machine nodeID, as recorded in dataDir's known_hosts, and
// nothing else: the options of Options that decide which key ssh accepts.
//
// Every ssh codebox runs, and file sync's, is given them on its command
// line, as well as the box's entry: the entry may be rewritten for another
// of the box's machines meanwhile, and these keep ssh to the one it was
// pointed at.
func PinOptions(dataDir, name, nodeID string) ([]Option, error) {
	knownHosts, err := QuotePath(KnownHostsPath(dataDir))
	if err != nil {
		return nil, err
	}

	return []Option{
		{Keyword: "UserKnownHostsFile", Value: knownHosts},
		{Keyword: "GlobalKnownHostsFile", Value: "/dev/null"},
		{Keyword: "HostKeyAlias", Value: NodeAlias(name, nodeID)},
		{Keyword: "StrictHostKeyChecking", Value: "yes"},
	}, nil
}

// WriteBox writes or updates the box name's entry in dataDir's ssh_config,
// for both its aliases, with its Options, and records keys, its machine's
// host keys, in dataDir's known_hosts in place of any recorded for the box
// before. Both files are written under the lock on the data directory's SSH
// configuration.
func WriteBox(dataDir, name, host, nodeID string, keys []ssh.PublicKey) error {
	return WriteBoxOn(dataDir, name, host, nodeID, keys, TailnetPin{})
}

// Only up can verify a reused box name against cloud resource metadata.
type TailnetPin struct {
	Domain, ID       string
	ProviderVerified bool
}

// BoxTailnet reads the network of the existing SSH pin without consulting a
// cloud provider. The binding is removed along with the Host block.
func BoxTailnet(dataDir, name string) (string, string, error) {
	data, err := readIfExists(ConfigPath(dataDir))
	if err != nil {
		return "", "", fmt.Errorf("reading SSH config: %w", err)
	}

	return pinnedTailnet(string(data), boxname.Hostname(name))
}

const networkComment = "# codebox-tailnet "

func pinnedTailnet(content, alias string) (string, string, error) {
	start, end, _ := findEntryBounds(content, alias)
	for line := range strings.Lines(content[start:end]) {
		if raw, ok := strings.CutPrefix(strings.TrimSpace(line), networkComment); ok {
			domain, id, _ := strings.Cut(raw, " ")
			if !hostNamePattern.MatchString(domain) || id != "" && !hostNamePattern.MatchString(id) {
				return "", "", errors.New("invalid tailnet in the SSH pin")
			}

			return domain, id, nil
		}
	}

	return "", "", nil
}

// WriteBoxOn binds the SSH entry to the verified local tailnet. Recheck
// under the write lock so two concurrent first connections cannot repin
// the same alias to different networks.
func WriteBoxOn(dataDir, name, host, nodeID string, keys []ssh.PublicKey, pin TailnetPin) (err error) {
	opts, err := Options(dataDir, name, host, nodeID)
	if err != nil {
		return err
	}

	if len(keys) == 0 {
		return fmt.Errorf("box %q: no host keys to record", name)
	}

	unlock, err := lockConfig(dataDir)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, unlock()) }()

	configPath := ConfigPath(dataDir)
	alias := boxname.Hostname(name)
	entry := formatEntry(alias+" "+NodeAlias(name, nodeID), opts)

	existing, err := readIfExists(configPath)
	if err != nil {
		return fmt.Errorf("reading SSH config: %w", err)
	}

	previous, stable, err := pinnedTailnet(string(existing), alias)
	if err != nil {
		return err
	}

	domain, id := pin.Domain, pin.ID
	if previous == domain && id == "" {
		id = stable // A client without StableID must not erase the pin.
	}

	if previous != "" && (previous != domain || stable != "" && stable != id) && (!pin.ProviderVerified || domain == "") {
		return fmt.Errorf("cannot replace the SSH pin for %q without a verified tailnet; check the network in 'codebox ls'", name)
	}

	if domain != "" {
		if !hostNamePattern.MatchString(domain) || id != "" && !hostNamePattern.MatchString(id) {
			return errors.New("invalid tailnet for SSH pin")
		}

		entry += "    " + networkComment + strings.TrimSpace(domain+" "+id) + "\n"
	}

	if err := writeKnownHosts(dataDir, name, NodeAlias(name, nodeID), keys); err != nil {
		return err
	}

	updated := replaceOrAppendEntry(string(existing), alias, entry)

	if err := atomicfile.Write(configPath, []byte(updated), configPerm); err != nil {
		return fmt.Errorf("writing SSH config: %w", err)
	}

	return nil
}

// RemoveBox removes the box name's entry from dataDir's ssh_config, and its
// host keys from its known_hosts. Either may have none.
func RemoveBox(dataDir, name string) (err error) {
	unlock, err := lockConfig(dataDir)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, unlock()) }()

	if err := writeKnownHosts(dataDir, name, "", nil); err != nil {
		return err
	}

	configPath := ConfigPath(dataDir)
	alias := boxname.Hostname(name)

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

// Every data directory edits the same user config. Lock a file beside it:
// each edit replaces the config, so locking the config itself would not work.
func lockUserConfig(ctx context.Context, path string) (lock.Unlock, error) {
	unlock, err := lock.FileWait(ctx, path+".codebox-lock")
	if errors.Is(err, lock.ErrLocked) {
		return nil, fmt.Errorf("waiting for another codebox process to finish editing %s: %w", path, ctx.Err())
	}

	return unlock, err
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

	unlock, err := lockConfig(dataDir)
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
