// Package sshconfig manages an SSH config file for codebox instances so that
// tools like mutagen (which shell out to the system ssh) can reach codeboxes
// using a host alias without needing custom SSH flags.
package sshconfig

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/boxname"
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

// HostAlias returns the SSH config host alias for a box name.
func HostAlias(name string) string {
	return boxname.HostPrefix + name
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

// WriteBoxEntry writes or updates a Host entry for the given box in the
// codebox SSH config file at <dataDir>/ssh_config.
func WriteBoxEntry(dataDir, name, ip string, port int) (err error) {
	unlock, err := lock(dataDir)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, unlock()) }()

	configPath := ConfigPath(dataDir)
	alias := HostAlias(name)

	keyPath := sshkey.PrivateKeyPath(filepath.Join(dataDir, name, "ssh"))

	entry := formatEntry(alias, ip, port, state.DefaultUser, keyPath)

	existing, err := readIfExists(configPath)
	if err != nil {
		return fmt.Errorf("reading SSH config: %w", err)
	}

	var updated string
	if len(existing) > 0 {
		updated = replaceOrAppendEntry(string(existing), alias, entry)
	} else {
		updated = entry
	}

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
// the codebox SSH config file. The Include is prepended at the top of the file
// because OpenSSH requires Include directives before any Host blocks.
// Creates ~/.ssh/ and ~/.ssh/config if they do not exist.
//
// This modifies a file the user owns and that codebox did not create, so the
// previous contents are backed up once before the first modification and the
// rewrite itself is atomic.
func EnsureInclude(dataDir string) (err error) {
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
	configPath := ConfigPath(dataDir)
	includeLine := "Include " + configPath

	existing, err := readIfExists(sshConfigPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", sshConfigPath, err)
	}

	if hasIncludeLine(string(existing), includeLine) {
		return nil
	}

	if err := backupOnce(sshConfigPath, existing); err != nil {
		return err
	}

	// Prepend the Include directive.
	content := includeLine + "\n"
	if len(existing) > 0 {
		content = includeLine + "\n\n" + string(existing)
	}

	if err := atomicfile.Write(sshConfigPath, []byte(content), configPerm); err != nil {
		return fmt.Errorf("writing %s: %w", sshConfigPath, err)
	}

	return nil
}

// hasIncludeLine reports whether content already contains the Include
// directive. OpenSSH keywords are case-insensitive and the separator may be
// any run of whitespace, so matching normalises both before comparing;
// a stricter comparison would append a duplicate Include on every run.
func hasIncludeLine(content, includeLine string) bool {
	want := normaliseDirective(includeLine)

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		if normaliseDirective(scanner.Text()) == want {
			return true
		}
	}

	return false
}

// normaliseDirective lowercases an SSH config keyword and collapses runs of
// whitespace so that "Include  /p", "include /p" and "\tInclude /p" compare
// equal.
func normaliseDirective(line string) string {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return ""
	}

	fields[0] = strings.ToLower(strings.TrimSuffix(fields[0], "="))

	return strings.Join(fields, " ")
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

// formatEntry renders a single Host block for the SSH config.
//
// IdentitiesOnly matters: without it ssh offers every key in the agent before
// IdentityFile, and with six or more loaded -- common with 1Password or
// Secretive -- sshd's MaxAuthTries ends the connection with "Too many
// authentication failures" before the box's key is tried, and fail2ban on the
// box may then ban the address.
func formatEntry(alias, ip string, port int, user, keyPath string) string {
	return fmt.Sprintf("Host %s\n    HostName %s\n    Port %d\n    User %s\n    IdentityFile %s\n"+
		"    IdentitiesOnly yes\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n",
		alias, ip, port, user, keyPath)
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

// findEntryBounds locates the start and end byte offsets of a Host block
// for the given alias within the SSH config content.
func findEntryBounds(content, alias string) (start, end int, found bool) {
	lines := strings.Split(content, "\n")
	hostLine := "Host " + alias

	inBlock := false
	startLine := -1

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)

		if trimmed == hostLine {
			inBlock = true
			startLine = i

			continue
		}

		if inBlock && hostBlockPattern.MatchString(trimmed) {
			// Found the next Host block — our block ends here.
			start = offsetOfLine(lines, startLine)
			end = offsetOfLine(lines, i)

			return start, end, true
		}
	}

	if inBlock {
		// Block extends to end of file.
		start = offsetOfLine(lines, startLine)

		return start, len(content), true
	}

	return 0, 0, false
}

// offsetOfLine returns the byte offset of the given line index in
// a newline-split slice.
func offsetOfLine(lines []string, idx int) int {
	offset := 0
	for i := 0; i < idx; i++ {
		offset += len(lines[i]) + 1 // +1 for the \n
	}

	return offset
}
