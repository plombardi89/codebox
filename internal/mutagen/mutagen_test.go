package mutagen_test

import (
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/mutagen"
)

func TestSessionName_Deterministic(t *testing.T) {
	a := mutagen.SessionName("mybox", "./src", "~/src")
	b := mutagen.SessionName("mybox", "./src", "~/src")

	if a != b {
		t.Errorf("same inputs should produce same name: %q != %q", a, b)
	}
}

func TestSessionName_DifferentInputs(t *testing.T) {
	a := mutagen.SessionName("mybox", "./src", "~/src")
	b := mutagen.SessionName("mybox", "./config", "~/config")

	if a == b {
		t.Errorf("different inputs should produce different names: both %q", a)
	}
}

func TestSessionName_DifferentBoxes(t *testing.T) {
	a := mutagen.SessionName("box1", "./src", "~/src")
	b := mutagen.SessionName("box2", "./src", "~/src")

	if a == b {
		t.Errorf("different box names should produce different names: both %q", a)
	}
}

func TestSessionName_Format(t *testing.T) {
	name := mutagen.SessionName("mybox", "./src", "~/src")

	if len(name) == 0 {
		t.Fatal("session name should not be empty")
	}

	// Should start with codebox-<boxname>-
	prefix := "codebox-mybox-"
	if name[:len(prefix)] != prefix {
		t.Errorf("session name should start with %q, got %q", prefix, name)
	}

	// Hash suffix should be 8 hex chars.
	suffix := name[len(prefix):]
	if len(suffix) != 8 {
		t.Errorf("hash suffix should be 8 chars, got %d: %q", len(suffix), suffix)
	}
}

func TestBoxLabelSelector(t *testing.T) {
	got := mutagen.BoxLabelSelector("mybox")
	want := "codebox-box=mybox"

	if got != want {
		t.Errorf("BoxLabelSelector() = %q, want %q", got, want)
	}
}

func TestParsePathPair_Valid(t *testing.T) {
	tests := []struct {
		input      string
		wantLocal  string
		wantRemote string
	}{
		{"./src:~/src", "./src", "~/src"},
		{"/abs/local:/abs/remote", "/abs/local", "/abs/remote"},
		{"./a:b", "./a", "b"},
	}

	for _, tt := range tests {
		local, remote, err := mutagen.ParsePathPair(tt.input)
		if err != nil {
			t.Errorf("ParsePathPair(%q): unexpected error: %v", tt.input, err)
			continue
		}

		if local != tt.wantLocal {
			t.Errorf("ParsePathPair(%q) local = %q, want %q", tt.input, local, tt.wantLocal)
		}

		if remote != tt.wantRemote {
			t.Errorf("ParsePathPair(%q) remote = %q, want %q", tt.input, remote, tt.wantRemote)
		}
	}
}

func TestParsePathPair_NoColon(t *testing.T) {
	_, _, err := mutagen.ParsePathPair("nocolon")
	if err == nil {
		t.Fatal("expected error for input without colon")
	}
}

func TestParsePathPair_EmptyLocal(t *testing.T) {
	_, _, err := mutagen.ParsePathPair(":~/remote")
	if err == nil {
		t.Fatal("expected error for empty local path")
	}
}

func TestParsePathPair_EmptyRemote(t *testing.T) {
	_, _, err := mutagen.ParsePathPair("./local:")
	if err == nil {
		t.Fatal("expected error for empty remote path")
	}
}

func TestRemoteEndpoint(t *testing.T) {
	got := mutagen.RemoteEndpoint("codebox-mybox", "~/project")
	want := "codebox-mybox:~/project"

	if got != want {
		t.Errorf("RemoteEndpoint() = %q, want %q", got, want)
	}
}

func TestValidateSyncMode(t *testing.T) {
	t.Parallel()

	for _, mode := range mutagen.SyncModes {
		if err := mutagen.ValidateSyncMode(mode); err != nil {
			t.Errorf("ValidateSyncMode(%q) = %v, want nil", mode, err)
		}
	}

	// An invalid mode previously reached mutagen only after codebox had
	// already rewritten the user's SSH config files.
	for _, mode := range []string{"", "two-way", "twoway-safe", "TWO-WAY-SAFE", "bogus"} {
		if err := mutagen.ValidateSyncMode(mode); err == nil {
			t.Errorf("ValidateSyncMode(%q) = nil, want an error", mode)
		}
	}
}

func TestValidateSyncMode_ErrorListsValidModes(t *testing.T) {
	t.Parallel()

	err := mutagen.ValidateSyncMode("bogus")
	if err == nil {
		t.Fatal("expected an error")
	}

	for _, mode := range mutagen.SyncModes {
		if !strings.Contains(err.Error(), mode) {
			t.Errorf("error %q does not list the valid mode %q", err, mode)
		}
	}
}

func TestDefaultSyncModeIsValid(t *testing.T) {
	t.Parallel()

	if err := mutagen.ValidateSyncMode(mutagen.DefaultSyncMode); err != nil {
		t.Errorf("the default sync mode is not itself valid: %v", err)
	}
}

func TestCreateArgs(t *testing.T) {
	t.Parallel()

	args := mutagen.CreateArgsForTest(mutagen.CreateOpts{
		BoxName:    "mybox",
		LocalPath:  "/home/me/project",
		RemotePath: "/home/dev/project",
		HostAlias:  "codebox-mybox",
		SyncMode:   "two-way-safe",
	})

	joined := strings.Join(args, " ")

	// Both labels must be present: codebox finds its own sessions by them,
	// and a missing one makes stop/pause/resume silently match nothing.
	if !strings.Contains(joined, mutagen.LabelManaged) {
		t.Errorf("args missing the managed label: %v", args)
	}

	if !strings.Contains(joined, mutagen.LabelBoxKey+"=mybox") {
		t.Errorf("args missing the box label: %v", args)
	}

	if !strings.Contains(joined, "--sync-mode two-way-safe") {
		t.Errorf("args missing the sync mode: %v", args)
	}

	// The remote endpoint must go through the SSH host alias so mutagen picks
	// up the identity file and port from the generated config.
	if !strings.Contains(joined, "codebox-mybox:/home/dev/project") {
		t.Errorf("args missing the aliased remote endpoint: %v", args)
	}

	if !strings.Contains(joined, "/home/me/project") {
		t.Errorf("args missing the local path: %v", args)
	}
}

// TestCreateArgs_DefaultsSyncMode covers the empty-mode path.
func TestCreateArgs_DefaultsSyncMode(t *testing.T) {
	t.Parallel()

	args := mutagen.CreateArgsForTest(mutagen.CreateOpts{
		BoxName: "mybox", LocalPath: "/l", RemotePath: "/r", HostAlias: "h",
	})

	if !strings.Contains(strings.Join(args, " "), mutagen.DefaultSyncMode) {
		t.Errorf("args did not fall back to the default sync mode: %v", args)
	}
}

// TestCreateArgs_SessionNameIsStable lets a repeated filesync start be
// recognised as the same session rather than a duplicate.
func TestCreateArgs_SessionNameIsStable(t *testing.T) {
	t.Parallel()

	opts := mutagen.CreateOpts{BoxName: "mybox", LocalPath: "/l", RemotePath: "/r", HostAlias: "h"}

	first := strings.Join(mutagen.CreateArgsForTest(opts), " ")
	second := strings.Join(mutagen.CreateArgsForTest(opts), " ")

	if first != second {
		t.Error("createArgs is not deterministic for identical inputs")
	}

	// Different paths must not collide.
	other := opts
	other.RemotePath = "/different"

	if strings.Join(mutagen.CreateArgsForTest(other), " ") == first {
		t.Error("different path pairs produced identical session arguments")
	}
}
