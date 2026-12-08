package sshconfig_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/boxname"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/state"
)

// testKeyID is the ID of a box's key pair, which tells its internal alias
// apart from that of a box of the same name in another data directory.
const testKeyID = "0123456789abcdef"

func TestWriteBoxEntry_NewFile(t *testing.T) {
	dataDir := t.TempDir()

	if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "1.2.3.4", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry: %v", err)
	}

	content, err := os.ReadFile(sshconfig.ConfigPath(dataDir))
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}

	s := string(content)

	for _, want := range []string{
		"Host codebox-mybox codebox-mybox.0123456789abcdef\n",
		"HostName 1.2.3.4",
		"Port 2222",
		"User dev",
		`IdentityFile "` + filepath.Join(dataDir, "mybox", "ssh", "id_ed25519") + `"`,
		"IdentitiesOnly yes",
		// The box's pinned key, under its alias rather than the address,
		// which changes; ssh connects to no box whose key is not pinned,
		// and records nothing itself.
		`UserKnownHostsFile "` + filepath.Join(dataDir, "mybox", "ssh", "known_hosts") + `"`,
		"HostKeyAlias codebox-mybox\n",
		"StrictHostKeyChecking yes\n",
		"CheckHostIP no\n",
		"UpdateHostKeys no\n",
		// Nothing else vouches for a key, and no shared connection skips
		// the check.
		"GlobalKnownHostsFile /dev/null\n",
		"ControlMaster no\n",
		"ControlPath none\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("config should contain %q, got:\n%s", want, s)
		}
	}

	// Nor any keyword an ssh in use may not know: ssh refuses a config file
	// that has one, in any Host block, and the file is included from
	// ~/.ssh/config. KnownHostsCommand needs OpenSSH 8.5.
	for _, unwanted := range []string{"StrictHostKeyChecking no", "UserKnownHostsFile /dev/null", "KnownHostsCommand"} {
		if strings.Contains(s, unwanted) {
			t.Errorf("config should not contain %q, got:\n%s", unwanted, s)
		}
	}
}

func TestWriteBoxEntry_UpdateExisting(t *testing.T) {
	dataDir := t.TempDir()

	// Write initial entry.
	if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "1.2.3.4", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry (initial): %v", err)
	}

	// Update with new IP.
	if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "5.6.7.8", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry (update): %v", err)
	}

	content, err := os.ReadFile(sshconfig.ConfigPath(dataDir))
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}

	s := string(content)

	if strings.Contains(s, "1.2.3.4") {
		t.Error("old IP should be replaced")
	}

	if !strings.Contains(s, "5.6.7.8") {
		t.Error("new IP should be present")
	}

	// Should only have one Host block.
	if strings.Count(s, "Host codebox-mybox") != 1 {
		t.Error("should only have one Host block")
	}
}

func TestRemoveBoxEntry(t *testing.T) {
	dataDir := t.TempDir()

	if err := sshconfig.WriteBoxEntry(dataDir, "box1", testKeyID, "1.1.1.1", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry box1: %v", err)
	}

	if err := sshconfig.WriteBoxEntry(dataDir, "box2", testKeyID, "2.2.2.2", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry box2: %v", err)
	}

	if err := sshconfig.RemoveBoxEntry(dataDir, "box1"); err != nil {
		t.Fatalf("RemoveBoxEntry: %v", err)
	}

	content, err := os.ReadFile(sshconfig.ConfigPath(dataDir))
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}

	s := string(content)

	if strings.Contains(s, "Host codebox-box1") {
		t.Error("box1 entry should be removed")
	}

	if !strings.Contains(s, "Host codebox-box2") {
		t.Error("box2 entry should still be present")
	}
}

func TestRemoveBoxEntry_NoFile(t *testing.T) {
	dataDir := t.TempDir()

	// Should not error when the file doesn't exist.
	if err := sshconfig.RemoveBoxEntry(dataDir, "nonexistent"); err != nil {
		t.Fatalf("RemoveBoxEntry on missing file: %v", err)
	}
}

func TestEnsureInclude_Idempotent(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	dataDir := filepath.Join(fakeHome, ".codebox")

	// Call twice.
	if err := sshconfig.EnsureInclude(dataDir); err != nil {
		t.Fatalf("EnsureInclude (1): %v", err)
	}

	if err := sshconfig.EnsureInclude(dataDir); err != nil {
		t.Fatalf("EnsureInclude (2): %v", err)
	}

	sshConfigPath := filepath.Join(fakeHome, ".ssh", "config")

	content, err := os.ReadFile(sshConfigPath)
	if err != nil {
		t.Fatalf("reading ssh config: %v", err)
	}

	expected := `Include "` + sshconfig.ConfigPath(dataDir) + `"`
	count := strings.Count(string(content), expected)

	if count != 1 {
		t.Errorf("Include line should appear exactly once, found %d times in:\n%s", count, string(content))
	}
}

// TestEnsureInclude_ToleratesFormattingVariants covers a duplication bug: the
// Include check compared lines with an exact string match, so a config the
// user had reformatted (extra spaces, lowercase keyword, a tab indent) was not
// recognized and a second Include was appended on every single run.
func TestEnsureInclude_ToleratesFormattingVariants(t *testing.T) {
	dataDir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)

	includePath := sshconfig.ConfigPath(dataDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	configPath := filepath.Join(sshDir, "config")

	variants := []struct {
		name string
		line string
	}{
		{"lowercase keyword", "include " + includePath},
		{"extra spaces", "Include    " + includePath},
		{"tab separator", "Include\t" + includePath},
		{"leading indent", "    Include " + includePath},
		{"quoted", `Include "` + includePath + `"`},
		{"equals sign", "Include=" + includePath},
		{"among other files", `Include ~/.ssh/work "/etc/ssh/other files" ` + includePath},
	}

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			if err := os.WriteFile(configPath, []byte(v.line+"\n\nHost example\n    User me\n"), 0o600); err != nil {
				t.Fatalf("seeding config: %v", err)
			}

			if err := sshconfig.EnsureInclude(dataDir); err != nil {
				t.Fatalf("EnsureInclude: %v", err)
			}

			data, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatalf("reading config: %v", err)
			}

			if n := strings.Count(string(data), includePath); n != 1 {
				t.Errorf("Include path appears %d times, want 1:\n%s", n, data)
			}
		})
	}
}

// TestEnsureInclude_RepairsALegacyUnquotedInclude covers an upgrade from a
// version that wrote the Include bare. With a space in the data directory's
// path, OpenSSH reads that line as two files, neither of them ssh_config, but
// it was taken for the Include and never repaired. It is replaced where it
// is, once, and nothing else in the file changes.
func TestEnsureInclude_RepairsALegacyUnquotedInclude(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	dataDir := filepath.Join(t.TempDir(), "my data")
	path := sshconfig.ConfigPath(dataDir)
	configPath := filepath.Join(home, ".ssh", "config")

	const user = "Host prod\n    HostName prod.example.com\n"

	legacy := "Include " + path + "\n\n" + user

	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(configPath, []byte(legacy), 0o600); err != nil {
		t.Fatalf("seeding config: %v", err)
	}

	for range 2 {
		if err := sshconfig.EnsureInclude(dataDir); err != nil {
			t.Fatalf("EnsureInclude: %v", err)
		}
	}

	if content, _ := os.ReadFile(configPath); string(content) != `Include "`+path+`"`+"\n\n"+user {
		t.Errorf("config = %q, want the Include quoted and the rest as it was", content)
	}

	if backup, _ := os.ReadFile(configPath + ".codebox-backup"); string(backup) != legacy {
		t.Errorf("backup = %q, want the config before the repair", backup)
	}
}

// TestEnsureInclude_LeavesOtherIncludeLinesAlone covers Include lines of the
// path that are not the legacy one. An unquoted one for a path without a
// space works, and is left as it is. One the user wrote another way, or with
// a quote left open, is not the Include to OpenSSH, so another is added, but
// it is not rewritten.
func TestEnsureInclude_LeavesOtherIncludeLinesAlone(t *testing.T) {
	for name, tt := range map[string]struct {
		dataDir string
		line    string
		want    func(path, original string) string
	}{
		"a path without a space": {
			dataDir: "data",
			line:    "Include %s",
			want:    func(_, original string) string { return original },
		},
		"the user's own line": {
			dataDir: "my data",
			line:    "include   %s",
			want:    func(path, original string) string { return `Include "` + path + `"` + "\n\n" + original },
		},
		"an unterminated quote, which OpenSSH refuses": {
			dataDir: "data",
			line:    `Include "%s`,
			want:    func(path, original string) string { return `Include "` + path + `"` + "\n\n" + original },
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)

			dataDir := filepath.Join(t.TempDir(), tt.dataDir)
			path := sshconfig.ConfigPath(dataDir)
			configPath := filepath.Join(home, ".ssh", "config")
			original := fmt.Sprintf(tt.line, path) + "\n\nHost prod\n    HostName prod.example.com\n"

			if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}

			if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
				t.Fatalf("seeding config: %v", err)
			}

			if err := sshconfig.EnsureInclude(dataDir); err != nil {
				t.Fatalf("EnsureInclude: %v", err)
			}

			if content, _ := os.ReadFile(configPath); string(content) != tt.want(path, original) {
				t.Errorf("config = %q, want %q", content, tt.want(path, original))
			}
		})
	}
}

// TestEnsureInclude_BacksUpUserConfig verifies that codebox preserves a copy
// of the user's original ~/.ssh/config before modifying it, and that the
// Include goes at the top of the live config, ahead of the user's own
// directives.
func TestEnsureInclude_BacksUpUserConfig(t *testing.T) {
	dataDir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	configPath := filepath.Join(sshDir, "config")

	const original = "Host prod\n    HostName prod.example.com\n    User admin\n"

	if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
		t.Fatalf("seeding config: %v", err)
	}

	if err := sshconfig.EnsureInclude(dataDir); err != nil {
		t.Fatalf("EnsureInclude: %v", err)
	}

	backup, err := os.ReadFile(configPath + ".codebox-backup")
	if err != nil {
		t.Fatalf("reading backup: %v", err)
	}

	if string(backup) != original {
		t.Errorf("backup = %q, want the original contents %q", backup, original)
	}

	live, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}

	// OpenSSH requires Include before any Host block.
	if include := `Include "` + sshconfig.ConfigPath(dataDir) + `"`; !strings.HasPrefix(string(live), include) {
		t.Errorf("Include should be at the top of the file, got:\n%s", live)
	}

	// The user's original directives must survive in the live config too.
	if !strings.Contains(string(live), original) {
		t.Errorf("user's Host block was lost:\n%s", live)
	}
}

// TestEnsureInclude_BackupNotOverwritten ensures the backup keeps reflecting
// the pre-codebox state rather than being clobbered on later runs.
func TestEnsureInclude_BackupNotOverwritten(t *testing.T) {
	dataDir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	configPath := filepath.Join(sshDir, "config")
	backupPath := configPath + ".codebox-backup"

	if err := os.WriteFile(configPath, []byte("Host original\n"), 0o600); err != nil {
		t.Fatalf("seeding config: %v", err)
	}

	if err := sshconfig.EnsureInclude(dataDir); err != nil {
		t.Fatalf("EnsureInclude (1): %v", err)
	}

	// Simulate a later run against a different data dir.
	if err := sshconfig.EnsureInclude(t.TempDir()); err != nil {
		t.Fatalf("EnsureInclude (2): %v", err)
	}

	backup, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("reading backup: %v", err)
	}

	if string(backup) != "Host original\n" {
		t.Errorf("backup = %q, want the pre-codebox contents", backup)
	}
}

// TestEnsureInclude_ConcurrentDataDirectoriesKeepEveryInclude covers the
// first runs of several data directories at once. Each locked only its own
// ssh_config, so each could read ~/.ssh/config, add its Include, and a later
// rename drop an earlier one's -- or back up a copy holding another's.
func TestEnsureInclude_ConcurrentDataDirectoriesKeepEveryInclude(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	const original = "Host prod\n    HostName prod.example.com\n"

	configPath := filepath.Join(home, ".ssh", "config")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
		t.Fatalf("seeding config: %v", err)
	}

	dataDirs := make([]string, 20)
	for i := range dataDirs {
		dataDirs[i] = t.TempDir()
	}

	var wg sync.WaitGroup

	for _, dataDir := range dataDirs {
		wg.Go(func() {
			if err := sshconfig.EnsureInclude(dataDir); err != nil {
				t.Errorf("EnsureInclude: %v", err)
			}
		})
	}

	wg.Wait()

	content, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}

	for _, dataDir := range dataDirs {
		if include := `Include "` + sshconfig.ConfigPath(dataDir) + `"`; !strings.Contains(string(content), include) {
			t.Errorf("%s was lost to a concurrent write", include)
		}
	}

	if !strings.HasSuffix(string(content), original) {
		t.Errorf("config = %q, want the user's own lines kept at the end", content)
	}

	if backup, err := os.ReadFile(configPath + ".codebox-backup"); err != nil || string(backup) != original {
		t.Errorf("backup = (%q, %v), want the original contents", backup, err)
	}
}

// TestEnsureInclude_WaitsForTheUserConfigLock holds the lock another data
// directory's codebox would, and checks that ~/.ssh/config is left alone
// until it is released.
func TestEnsureInclude_WaitsForTheUserConfigLock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	configPath := filepath.Join(home, ".ssh", "config")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	unlock, err := sshconfig.LockUserConfig(t.Context(), configPath)
	if err != nil {
		t.Fatalf("LockUserConfig: %v", err)
	}

	dataDir := t.TempDir()
	done := make(chan error, 1)

	go func() { done <- sshconfig.EnsureInclude(dataDir) }()

	select {
	case err := <-done:
		t.Fatalf("EnsureInclude returned %v while the lock was held", err)
	case <-time.After(200 * time.Millisecond):
	}

	if _, err := os.Stat(configPath); err == nil {
		t.Error("~/.ssh/config was written while the lock was held")
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	if err := <-done; err != nil {
		t.Fatalf("EnsureInclude: %v", err)
	}

	if content, _ := os.ReadFile(configPath); !strings.Contains(string(content), sshconfig.ConfigPath(dataDir)) {
		t.Errorf("config = %q, want the Include once the lock was released", content)
	}
}

// TestLockUserConfig covers a lock held past the wait, a release, which can
// be repeated, and a config in a directory that does not exist.
func TestLockUserConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config")

	unlock, err := sshconfig.LockUserConfig(t.Context(), configPath)
	if err != nil {
		t.Fatalf("LockUserConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	if _, err := sshconfig.LockUserConfig(ctx, configPath); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("second LockUserConfig = %v, want it to give up when its wait ends", err)
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	if err := unlock(); err != nil {
		t.Errorf("second unlock: %v", err)
	}

	relock, err := sshconfig.LockUserConfig(t.Context(), configPath)
	if err != nil {
		t.Fatalf("LockUserConfig after unlock: %v", err)
	}

	if err := relock(); err != nil {
		t.Errorf("unlock: %v", err)
	}

	if _, err := sshconfig.LockUserConfig(t.Context(), filepath.Join(t.TempDir(), "missing", "config")); err == nil {
		t.Error("LockUserConfig succeeded in a directory that does not exist")
	}
}

// TestWriteBoxEntry_Permissions checks that the generated config is owner-only.
// It was previously written 0644, exposing private key paths to other users.
func TestWriteBoxEntry_Permissions(t *testing.T) {
	dataDir := t.TempDir()

	if err := sshconfig.WriteBoxEntry(dataDir, "box1", testKeyID, "1.2.3.4", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry: %v", err)
	}

	info, err := os.Stat(sshconfig.ConfigPath(dataDir))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("ssh_config perm = %04o, want 0600", perm)
	}
}

// TestWriteBoxEntry_ConcurrentWritersKeepEveryEntry covers the shared file
// that per-box locks did not protect: two commands on different boxes could
// each read it, add their entry, and the later write drop the earlier one's.
func TestWriteBoxEntry_ConcurrentWritersKeepEveryEntry(t *testing.T) {
	dataDir := t.TempDir()

	const boxes = 20

	var wg sync.WaitGroup

	for i := range boxes {
		wg.Go(func() {
			if err := sshconfig.WriteBoxEntry(dataDir, fmt.Sprintf("box%02d", i), testKeyID, "192.0.2.1", sshconfig.Access{Port: 2222}); err != nil {
				t.Errorf("WriteBoxEntry: %v", err)
			}
		})
	}

	wg.Wait()

	content, err := os.ReadFile(sshconfig.ConfigPath(dataDir))
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}

	for i := range boxes {
		if alias := fmt.Sprintf("Host codebox-box%02d ", i); !strings.Contains(string(content), alias) {
			t.Errorf("entry %q was lost to a concurrent write", alias)
		}
	}
}

// TestPathsAreQuotedAndAbsolute covers data directories whose paths OpenSSH
// would misread: one with a space, unquoted, is split into two arguments, and
// a relative one is taken relative to ~/.ssh.
func TestPathsAreQuotedAndAbsolute(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	base := t.TempDir()
	t.Chdir(base)

	for name, dataDir := range map[string]string{
		"a space":         filepath.Join(base, "my data"),
		"a relative path": "rel",
	} {
		t.Run(name, func(t *testing.T) {
			abs := filepath.Join(base, filepath.Base(dataDir))

			if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "192.0.2.1", sshconfig.Access{Port: 2222}); err != nil {
				t.Fatalf("WriteBoxEntry: %v", err)
			}

			if err := sshconfig.EnsureInclude(dataDir); err != nil {
				t.Fatalf("EnsureInclude: %v", err)
			}

			entry, err := os.ReadFile(sshconfig.ConfigPath(abs))
			if err != nil {
				t.Fatalf("reading ssh_config: %v", err)
			}

			if want := `IdentityFile "` + filepath.Join(abs, "mybox", "ssh", "id_ed25519") + `"`; !strings.Contains(string(entry), want) {
				t.Errorf("ssh_config = %q, want it to contain %q", entry, want)
			}

			if want := `UserKnownHostsFile "` + filepath.Join(abs, "mybox", "ssh", "known_hosts") + `"`; !strings.Contains(string(entry), want) {
				t.Errorf("ssh_config = %q, want it to contain %q", entry, want)
			}

			user, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
			if err != nil {
				t.Fatalf("reading ~/.ssh/config: %v", err)
			}

			if want := `Include "` + filepath.Join(abs, "ssh_config") + `"`; !strings.Contains(string(user), want) {
				t.Errorf("~/.ssh/config = %q, want it to contain %q", user, want)
			}
		})
	}
}

// TestPathsOpenSSHWouldReinterpretAreRefused covers what quoting cannot
// carry: a newline would end the directive and start another, and OpenSSH
// expands %-tokens, ${VARIABLES} and globs in these paths. Nothing is written.
func TestPathsOpenSSHWouldReinterpretAreRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	for _, bad := range []string{"bad\ndir", "tab\tdir", `quote"dir`, `back\\slash`, "pct%d", "env${HOME}", "glob*", "glob?", "glob["} {
		t.Run(bad, func(t *testing.T) {
			dataDir := filepath.Join(t.TempDir(), bad)

			if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "192.0.2.1", sshconfig.Access{Port: 2222}); err == nil {
				t.Error("WriteBoxEntry accepted the path")
			}

			if err := sshconfig.EnsureInclude(dataDir); err == nil {
				t.Error("EnsureInclude accepted the path")
			}

			if _, err := os.Stat(filepath.Join(home, ".ssh", "config")); err == nil {
				t.Error("~/.ssh/config was written")
			}
		})
	}
}

func TestInternalAlias(t *testing.T) {
	if got := sshconfig.InternalAlias("mybox", testKeyID); got != "codebox-mybox.0123456789abcdef" {
		t.Errorf("InternalAlias = %q", got)
	}
}

// TestInternalAlias_IsNoBoxsAlias covers a box named after another box and
// its key ID: the box dev-<keyid> has the alias codebox-dev-<keyid>, which
// was also dev's internal alias.
func TestInternalAlias_IsNoBoxsAlias(t *testing.T) {
	for _, name := range []string{"dev", "a", "my-box-2", strings.Repeat("x", boxname.MaxLen)} {
		internal := sshconfig.InternalAlias(name, testKeyID)

		if other, ok := strings.CutPrefix(internal, boxname.HostPrefix); ok && boxname.Validate(other) == nil {
			t.Errorf("InternalAlias(%q) = %q, which is the alias of the box %q", name, internal, other)
		}
	}
}

// TestInternalAlias_ReachesItsOwnBox runs ssh -G where the box
// dev-<keyid>'s entry comes before dev's, as it would from a data directory
// included first: ssh, and so file sync, must still reach dev through its
// internal alias, and dev-<keyid> through its own alias.
func TestInternalAlias_ReachesItsOwnBox(t *testing.T) {
	dataDir := t.TempDir()

	if err := sshconfig.WriteBoxEntry(dataDir, "dev-"+testKeyID, "fedcba9876543210", "192.0.2.2", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry dev-%s: %v", testKeyID, err)
	}

	if err := sshconfig.WriteBoxEntry(dataDir, "dev", testKeyID, "192.0.2.1", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry dev: %v", err)
	}

	if got := sshG(t, "-F", sshconfig.ConfigPath(dataDir), sshconfig.InternalAlias("dev", testKeyID))["hostname"]; got != "192.0.2.1" {
		t.Errorf("dev's internal alias leads to %s, want dev's address 192.0.2.1", got)
	}

	if got := sshG(t, "-F", sshconfig.ConfigPath(dataDir), sshconfig.HostAlias("dev-"+testKeyID))["hostname"]; got != "192.0.2.2" {
		t.Errorf("dev-%s's alias leads to %s, want its address 192.0.2.2", testKeyID, got)
	}
}

// TestWriteBoxEntry_OnlyThePinVouchesForTheBox runs ssh -G with the box's
// entry followed by settings of the user's or the system's own that would
// otherwise apply to every host: a global known_hosts file, which could hold
// another key under the box's alias, connection sharing, where a session
// over an existing connection makes no host key check of its own, and host
// key checking that accepts or records keys of ssh's own accord. None of
// them may apply to the box.
func TestWriteBoxEntry_OnlyThePinVouchesForTheBox(t *testing.T) {
	dataDir := t.TempDir()

	if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "192.0.2.1", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry: %v", err)
	}

	entry, err := os.ReadFile(sshconfig.ConfigPath(dataDir))
	if err != nil {
		t.Fatalf("reading ssh_config: %v", err)
	}

	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, append(entry, "\n"+ambientConfig...), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	for _, alias := range []string{sshconfig.HostAlias("mybox"), sshconfig.InternalAlias("mybox", testKeyID)} {
		config := sshG(t, "-F", path, alias)

		for keyword, want := range onlyThePin("192.0.2.1") {
			if got := config[keyword]; got != want {
				t.Errorf("ssh -G %s: %s = %q, want %q", alias, keyword, got, want)
			}
		}
	}
}

// ambientConfig is what a user's or the system's configuration may set for
// every host that would let something other than a box's pin vouch for it,
// skip the check, or have ssh record keys itself.
const ambientConfig = "Host *\n    GlobalKnownHostsFile /etc/ssh/ssh_known_hosts\n" +
	"    ControlMaster auto\n    ControlPath ~/.ssh/cm-%r@%h:%p\n    ControlPersist 10m\n" +
	"    StrictHostKeyChecking accept-new\n    CheckHostIP yes\n    UpdateHostKeys yes\n" +
	"    HostName 203.0.113.66\n"

// onlyThePin is the configuration, as 'ssh -G' prints it, that leaves only
// a box's pin to vouch for it, with ssh connecting to host.
func onlyThePin(host string) map[string]string {
	return map[string]string{
		"hostname":              host,
		"hostkeyalias":          "codebox-mybox",
		"globalknownhostsfile":  "/dev/null",
		"controlmaster":         "false",
		"controlpath":           "",
		"stricthostkeychecking": "true",
		"checkhostip":           "no",
		"updatehostkeys":        "false",
	}
}

// TestFlags_OnlyThePinVouchesForTheBox runs ssh -G with a box's Options on
// the command line, where ssh reads a config file that sets for every host
// what would let something else vouch for the box. The options come first,
// and win. The data directory has a space in it, which the values carry.
func TestFlags_OnlyThePinVouchesForTheBox(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "it's my data")

	opts, err := sshconfig.Options(dataDir, "mybox", "192.0.2.1", sshconfig.Access{Port: 2222})
	if err != nil {
		t.Fatalf("Options: %v", err)
	}

	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(ambientConfig), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	config := sshG(t, slices.Concat([]string{"-F", path}, sshconfig.Flags(opts...), []string{"codebox-mybox"})...)

	want := onlyThePin("192.0.2.1")
	want["port"] = "2222"
	want["user"] = "dev"
	want["identitiesonly"] = "yes"
	want["pubkeyauthentication"] = "true"
	want["identityfile"] = filepath.Join(dataDir, "mybox", "ssh", "id_ed25519")
	want["userknownhostsfile"] = filepath.Join(dataDir, "mybox", "ssh", "known_hosts")

	for keyword, want := range want {
		if got := config[keyword]; got != want {
			t.Errorf("ssh -G: %s = %q, want %q", keyword, got, want)
		}
	}
}

// TestFlags_KeyAuthOverAnEntryThatOffersNoKey: a box reached with Tailscale
// SSH has an entry that offers no key, on port 22, over IPv4; its public
// address is reached with its key, on sshd, with that route's options on the
// command line, as 'codebox ssh --public' passes them. They win over the
// entry: ssh offers the box's key, on the route's port.
func TestFlags_KeyAuthOverAnEntryThatOffersNoKey(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "it's my data")

	if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "codebox-mybox.tail.ts.net",
		sshconfig.Access{Port: 22, TailscaleSSH: true}); err != nil {
		t.Fatalf("WriteBoxEntry: %v", err)
	}

	opts, err := sshconfig.Options(dataDir, "mybox", "192.0.2.1", sshconfig.Access{Port: 2222})
	if err != nil {
		t.Fatalf("Options: %v", err)
	}

	config := sshG(t, slices.Concat([]string{"-F", sshconfig.ConfigPath(dataDir)}, sshconfig.Flags(opts...),
		[]string{"codebox-mybox"})...)

	want := onlyThePin("192.0.2.1")
	want["port"] = "2222"
	want["pubkeyauthentication"] = "true"
	want["identityfile"] = filepath.Join(dataDir, "mybox", "ssh", "id_ed25519")

	for keyword, want := range want {
		if got := config[keyword]; got != want {
			t.Errorf("ssh -G: %s = %q, want %q", keyword, got, want)
		}
	}
}

// TestFlags_TailscaleSSHOffersNoKey: a box reached with Tailscale SSH is
// offered no key, even where a config file has ssh offer one to every host,
// and is connected to over IPv4 alone. Only the pin vouches for it still.
func TestFlags_TailscaleSSHOffersNoKey(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "it's my data")

	opts, err := sshconfig.Options(dataDir, "mybox", "codebox-mybox.tail.ts.net",
		sshconfig.Access{Port: 22, TailscaleSSH: true})
	if err != nil {
		t.Fatalf("Options: %v", err)
	}

	for _, o := range opts {
		if o.Keyword == "IdentityFile" {
			t.Errorf("Options = %v, offer a key", opts)
		}
	}

	path := filepath.Join(t.TempDir(), "config")

	ambient := ambientConfig + "    PubkeyAuthentication yes\n    AddressFamily any\n    IdentityFile ~/.ssh/work\n"
	if err := os.WriteFile(path, []byte(ambient), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	config := sshG(t, slices.Concat([]string{"-F", path}, sshconfig.Flags(opts...), []string{"codebox-mybox"})...)

	want := onlyThePin("codebox-mybox.tail.ts.net")
	want["port"] = "22"
	want["user"] = "dev"
	want["pubkeyauthentication"] = "false"
	want["addressfamily"] = "inet"
	want["identitiesonly"] = "yes"
	want["userknownhostsfile"] = filepath.Join(dataDir, "mybox", "ssh", "known_hosts")

	for keyword, want := range want {
		if got := config[keyword]; got != want {
			t.Errorf("ssh -G: %s = %q, want %q", keyword, got, want)
		}
	}
}

// TestBoxAccess: a box is reached as its state records.
func TestBoxAccess(t *testing.T) {
	for _, want := range []sshconfig.Access{{Port: 2222}, {Port: 22, TailscaleSSH: true}} {
		if got := sshconfig.BoxAccess(&state.Box{SSHPort: want.Port, TailscaleSSH: want.TailscaleSSH}); got != want {
			t.Errorf("BoxAccess = %+v, want %+v", got, want)
		}
	}
}

// TestOptions_AreWhatTheEntrySays: the box's entry in ssh_config and the
// options passed on the command line are one list, rendered two ways.
func TestOptions_AreWhatTheEntrySays(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "my data")

	if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "192.0.2.1", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry: %v", err)
	}

	entry, err := os.ReadFile(sshconfig.ConfigPath(dataDir))
	if err != nil {
		t.Fatalf("reading ssh_config: %v", err)
	}

	opts, err := sshconfig.Options(dataDir, "mybox", "192.0.2.1", sshconfig.Access{Port: 2222})
	if err != nil {
		t.Fatalf("Options: %v", err)
	}

	want := "Host codebox-mybox codebox-mybox." + testKeyID + "\n"
	for _, o := range opts {
		want += "    " + o.Keyword + " " + o.Value + "\n"
	}

	if string(entry) != want {
		t.Errorf("ssh_config = %q, want %q", entry, want)
	}

	flags := sshconfig.Flags(opts...)
	if len(flags) != 2*len(opts) {
		t.Fatalf("Flags = %q, want -o and an option for each of %d", flags, len(opts))
	}

	for i, o := range opts {
		if flags[2*i] != "-o" || flags[2*i+1] != o.Keyword+"="+o.Value {
			t.Errorf("Flags[%d:%d] = %q, want -o %s=%s", 2*i, 2*i+2, flags[2*i:2*i+2], o.Keyword, o.Value)
		}
	}
}

// TestHostName takes an IP address or a DNS name, and refuses what ssh would
// read as something else: a newline would start another option in a config
// file, a space ends the value, and a % is expanded.
func TestHostName(t *testing.T) {
	for _, host := range []string{
		"192.0.2.1", "2001:db8::1", "codebox-mybox", "codebox-mybox-1.tail1234.ts.net", "a_b.example",
	} {
		if o, err := sshconfig.HostName(host); err != nil || o != (sshconfig.Option{Keyword: "HostName", Value: host}) {
			t.Errorf("HostName(%q) = (%+v, %v), want it taken", host, o, err)
		}
	}

	for _, host := range []string{
		"", "a b", "evil\n    ProxyCommand touch /tmp/x", `"quoted"`, "%h", "-oProxyCommand=x", "host#comment", "fe80::1%eth0",
	} {
		if o, err := sshconfig.HostName(host); err == nil {
			t.Errorf("HostName(%q) = %+v, want it refused", host, o)
		}
	}
}

// TestWriteBoxEntry_RefusesAHostSSHWouldMisread: an address with a newline
// would add options of its own to the box's entry. Nothing is written.
func TestWriteBoxEntry_RefusesAHostSSHWouldMisread(t *testing.T) {
	dataDir := t.TempDir()

	if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "192.0.2.1\n    ProxyCommand touch /tmp/x", sshconfig.Access{Port: 2222}); err == nil {
		t.Error("WriteBoxEntry accepted the address")
	}

	if _, err := os.Stat(sshconfig.ConfigPath(dataDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ssh_config was written (stat error %v)", err)
	}
}

// sshG returns the configuration ssh applies with args, as 'ssh -G' prints
// it: lowercase keywords and their values. It skips the test where ssh is
// not installed.
func sshG(t *testing.T, args ...string) map[string]string {
	t.Helper()

	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}

	cmd := exec.CommandContext(t.Context(), sshPath, append([]string{"-G"}, args...)...)
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir())

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ssh -G %q: %v", args, err)
	}

	config := map[string]string{}

	for line := range strings.Lines(string(out)) {
		if keyword, value, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			config[keyword] = value
		}
	}

	return config
}

// TestQuotePath renders a path as ssh's config parser, which also parses
// 'ssh -o', reads it: absolute and quoted, or refused.
func TestQuotePath(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)

	if got, err := sshconfig.QuotePath("my data/known_hosts"); err != nil ||
		got != `"`+filepath.Join(base, "my data", "known_hosts")+`"` {
		t.Errorf("QuotePath = (%s, %v), want the absolute path, quoted", got, err)
	}

	if got, err := sshconfig.QuotePath("pct%d/known_hosts"); err == nil {
		t.Errorf("QuotePath = %s, want a path with %% refused", got)
	}
}

// TestWriteBoxEntry_ReplacesAnEntryWithoutTheInternalAlias covers an entry
// written before boxes had one: it is replaced, not duplicated.
func TestWriteBoxEntry_ReplacesAnEntryWithoutTheInternalAlias(t *testing.T) {
	dataDir := t.TempDir()

	const old = "Host codebox-mybox\n    HostName 1.2.3.4\n\nHost codebox-other\n    HostName 5.6.7.8\n"

	if err := os.WriteFile(sshconfig.ConfigPath(dataDir), []byte(old), 0o600); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	if err := sshconfig.WriteBoxEntry(dataDir, "mybox", testKeyID, "192.0.2.1", sshconfig.Access{Port: 2222}); err != nil {
		t.Fatalf("WriteBoxEntry: %v", err)
	}

	content, err := os.ReadFile(sshconfig.ConfigPath(dataDir))
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}

	s := string(content)

	if strings.Count(s, "Host codebox-mybox") != 1 || strings.Contains(s, "1.2.3.4") || !strings.Contains(s, "Host codebox-other") {
		t.Errorf("config = %q, want the old entry replaced and the other kept", s)
	}

	if err := sshconfig.RemoveBoxEntry(dataDir, "mybox"); err != nil {
		t.Fatalf("RemoveBoxEntry: %v", err)
	}

	if content, _ := os.ReadFile(sshconfig.ConfigPath(dataDir)); strings.Contains(string(content), "codebox-mybox") {
		t.Errorf("config = %q, want the entry removed", content)
	}
}
