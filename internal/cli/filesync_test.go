package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
)

// fakeMutagen puts a mutagen stand-in on PATH that accepts every command and
// prints its arguments.
func fakeMutagen(t *testing.T) {
	t.Helper()

	bin := t.TempDir()
	script := "#!/bin/sh\necho \"mutagen $*\"\n"

	if err := os.WriteFile(filepath.Join(bin, "mutagen"), []byte(script), 0o700); err != nil {
		t.Fatalf("writing fake mutagen: %v", err)
	}

	t.Setenv("PATH", bin)
}

// keyIDOf returns the ID of a box's key pair.
func keyIDOf(t *testing.T, env *testEnv, name string) string {
	t.Helper()

	pub, err := sshkey.ReadPublicKey(datadir.SSHDir(env.dataDir, name))
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	id, err := provider.KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	return id
}

// TestFileSync_ConfirmationsEndInANewline: each session command confirms
// what it did on a line of its own.
func TestFileSync_ConfirmationsEndInANewline(t *testing.T) {
	for sub, want := range map[string]string{
		"stop":   "Stopped sync sessions for mybox\n",
		"pause":  "Paused sync sessions for mybox\n",
		"resume": "Resumed sync sessions for mybox\n",
	} {
		t.Run(sub, func(t *testing.T) {
			env := newTestEnv(t)
			writeExistingBox(t, env, tailnetBox(state.StatusUp))
			fakeMutagen(t)

			if err := env.run("filesync", sub, "mybox"); err != nil {
				t.Fatalf("filesync %s: %v", sub, err)
			}

			if got := env.out.String(); !strings.HasSuffix(got, want) {
				t.Errorf("output = %q, want it to end with %q", got, want)
			}
		})
	}
}

// TestFileSyncStatus_IsAnAliasOfLs: both list the box's sessions, with
// mutagen's own output.
func TestFileSyncStatus_IsAnAliasOfLs(t *testing.T) {
	for _, sub := range []string{"ls", "status"} {
		env := newTestEnv(t)
		writeExistingBox(t, env, tailnetBox(state.StatusUp))
		fakeMutagen(t)

		if err := env.run("filesync", sub, "mybox"); err != nil {
			t.Fatalf("filesync %s: %v", sub, err)
		}

		want := "mutagen sync list --label-selector codebox-box=mybox,codebox-key=" + keyIDOf(t, env, "mybox") + "\n"
		if got := env.out.String(); got != want {
			t.Errorf("filesync %s output = %q, want %q", sub, got, want)
		}
	}
}

// TestFileSync_SessionsAreTheBoxsOwn covers two data directories, each with
// a box called mybox: each one's commands select only its own sessions, by
// the key that tells the boxes apart, so 'stop' in one does not end the
// other's sync.
func TestFileSync_SessionsAreTheBoxsOwn(t *testing.T) {
	envs := []*testEnv{newTestEnv(t), newTestEnv(t)}
	ids := make([]string, len(envs))

	for i, env := range envs {
		writeExistingBox(t, env, tailnetBox(state.StatusUp))
		ids[i] = keyIDOf(t, env, "mybox")
	}

	fakeMutagen(t)

	for i, env := range envs {
		for _, sub := range []string{"stop", "pause", "resume", "ls"} {
			if err := env.run("filesync", sub, "mybox"); err != nil {
				t.Fatalf("filesync %s: %v", sub, err)
			}

			out := env.out.String()

			if !strings.Contains(out, "codebox-key="+ids[i]) || strings.Contains(out, ids[1-i]) {
				t.Errorf("filesync %s in data directory %d ran %q, want only its own box's key %s", sub, i, out, ids[i])
			}
		}
	}
}

// TestFileSyncLs_WithoutANameListsThisDataDirectorysBoxes: the sessions of
// every box here, and no other data directory's.
func TestFileSyncLs_WithoutANameListsThisDataDirectorysBoxes(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	other := tailnetBox(state.StatusUp)
	other.Name = "other"
	writeExistingBox(t, env, other)

	fakeMutagen(t)

	if err := env.run("filesync", "ls"); err != nil {
		t.Fatalf("filesync ls: %v", err)
	}

	want := "codebox=true,codebox-key in (" + keyIDOf(t, env, "mybox") + "," + keyIDOf(t, env, "other") + ")"
	if !strings.Contains(env.out.String(), want) {
		t.Errorf("output = %q, want the selector %q", env.out, want)
	}
}

// TestFileSyncLs_WithNoBoxes runs no mutagen command: there is nothing of
// this data directory's to list.
func TestFileSyncLs_WithNoBoxes(t *testing.T) {
	env := newTestEnv(t)
	fakeMutagen(t)

	if err := env.run("filesync", "ls"); err != nil {
		t.Fatalf("filesync ls: %v", err)
	}

	if env.out.Len() != 0 || !strings.Contains(env.errOut.String(), "No codeboxes") {
		t.Errorf("stdout = %q, stderr = %q; want only a note that there are no boxes", env.out, env.errOut)
	}
}

// TestFileSyncStart_ConnectsThroughTheBoxsOwnAlias: sessions reach the box
// through an alias carrying its key, which no box of the same name in
// another data directory shares, pointed at where the box can be reached now
// -- a tailnet box may have been renamed since its address was recorded.
func TestFileSyncStart_ConnectsThroughTheBoxsOwnAlias(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	pin(t, env, newHostKey(t).PublicKey())
	fakeMutagen(t)

	stubTailnet(t, func(context.Context, string) (string, error) { return "codebox-mybox-1.tail.ts.net", nil })

	id := keyIDOf(t, env, "mybox")
	local := t.TempDir()

	if err := env.run("filesync", "start", "mybox", local+":/home/dev/project"); err != nil {
		t.Fatalf("filesync start: %v", err)
	}

	for _, want := range []string{"--label codebox-key=" + id, "codebox-mybox." + id + ":/home/dev/project"} {
		if !strings.Contains(env.out.String(), want) {
			t.Errorf("output = %q, want %q", env.out, want)
		}
	}

	config, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
	if err != nil {
		t.Fatalf("reading ssh_config: %v", err)
	}

	for _, want := range []string{"Host codebox-mybox codebox-mybox." + id + "\n", "HostName codebox-mybox-1.tail.ts.net"} {
		if !strings.Contains(string(config), want) {
			t.Errorf("ssh_config = %q, want %q", config, want)
		}
	}
}

// TestFileSyncStart_LeavesABoxRebuiltMeanwhile: the box is looked up, and its
// host key pinned, without its lock, which is taken only to write its SSH
// config entry. A box rebuilt in between is not pointed at what was found.
func TestFileSyncStart_LeavesABoxRebuiltMeanwhile(t *testing.T) {
	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))
	pin(t, env, newHostKey(t).PublicKey())
	fakeMutagen(t)

	stubTailnet(t, func(context.Context, string) (string, error) {
		st := loadState(t, env, "mybox")
		st.VMID = "vm-2"
		env.writeBox(t, st)

		return "codebox-mybox-1.tail.ts.net", nil
	})

	err := env.run("filesync", "start", "mybox", t.TempDir()+":/home/dev/project")
	if err == nil || !strings.Contains(err.Error(), "rebuilt") {
		t.Fatalf("filesync start: error = %v, want the rebuilt box refused", err)
	}

	if config, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); strings.Contains(string(config), "Host ") {
		t.Errorf("ssh_config = %q, written for a box rebuilt meanwhile", config)
	}

	if strings.Contains(env.out.String(), "mutagen sync create") {
		t.Errorf("output = %q, want no session created", env.out)
	}
}
