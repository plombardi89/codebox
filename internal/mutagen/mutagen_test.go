package mutagen_test

import (
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/mutagen"
)

var (
	mybox      = mutagen.Box{Name: "mybox", KeyID: "0123456789abcdef"}
	otherMybox = mutagen.Box{Name: "mybox", KeyID: "fedcba9876543210"}
)

func TestSessionName(t *testing.T) {
	t.Parallel()

	name := mutagen.SessionName(mybox, "./src", "~/src")

	if again := mutagen.SessionName(mybox, "./src", "~/src"); again != name {
		t.Errorf("same inputs gave %q and %q, want one name", name, again)
	}

	if other := mutagen.SessionName(mybox, "./config", "~/config"); other == name {
		t.Errorf("different paths both gave %q", name)
	}

	if other := mutagen.SessionName(mutagen.Box{Name: "box2", KeyID: mybox.KeyID}, "./src", "~/src"); other == name {
		t.Errorf("different boxes both gave %q", name)
	}

	// A box of the same name in another data directory is another box.
	if other := mutagen.SessionName(otherMybox, "./src", "~/src"); other == name {
		t.Errorf("boxes with different keys both gave %q", name)
	}

	suffix, ok := strings.CutPrefix(name, "codebox-mybox-")
	if !ok || len(suffix) != 8 {
		t.Errorf("name = %q, want codebox-mybox- and an 8-character hash", name)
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

func TestParsePathPair_RejectsAnIncompletePair(t *testing.T) {
	t.Parallel()

	for _, arg := range []string{"nocolon", ":~/remote", "./local:"} {
		if _, _, err := mutagen.ParsePathPair(arg); err == nil {
			t.Errorf("ParsePathPair(%q) accepted an incomplete pair", arg)
		}
	}
}

func TestCreateArgs(t *testing.T) {
	t.Parallel()

	args := mutagen.CreateArgsForTest(mutagen.CreateOpts{
		Box:        mybox,
		LocalPath:  "/home/me/project",
		RemotePath: "/home/dev/project",
		HostAlias:  "codebox-mybox-0123456789abcdef",
		SyncMode:   "two-way-safe",
	})

	joined := strings.Join(args, " ")

	// Every label must be present: codebox finds its own sessions by them,
	// and a missing one makes stop/pause/resume silently match nothing.
	for _, label := range []string{
		mutagen.LabelManaged, mutagen.LabelBoxKey + "=mybox", mutagen.LabelKeyKey + "=0123456789abcdef",
	} {
		if !strings.Contains(joined, "--label "+label) {
			t.Errorf("args missing the label %s: %v", label, args)
		}
	}

	if !strings.Contains(joined, "--sync-mode two-way-safe") {
		t.Errorf("args missing the sync mode: %v", args)
	}

	// The remote endpoint must go through the SSH host alias so mutagen picks
	// up the identity file and port from the generated config.
	if !strings.Contains(joined, "codebox-mybox-0123456789abcdef:/home/dev/project") {
		t.Errorf("args missing the aliased remote endpoint: %v", args)
	}

	if !strings.Contains(joined, "/home/me/project") {
		t.Errorf("args missing the local path: %v", args)
	}
}

// TestSelector matches a box's sessions by its name and its key, so a box of
// the same name in another data directory -- another key -- is never
// matched; and several boxes' sessions by their keys.
func TestSelector(t *testing.T) {
	t.Parallel()

	if got, want := mutagen.Selector(mybox), "codebox-box=mybox,codebox-key=0123456789abcdef"; got != want {
		t.Errorf("Selector(mybox) = %q, want %q", got, want)
	}

	box2 := mutagen.Box{Name: "box2", KeyID: "1111111111111111"}

	if got, want := mutagen.Selector(mybox, box2),
		"codebox=true,codebox-key in (0123456789abcdef,1111111111111111)"; got != want {
		t.Errorf("Selector(mybox, box2) = %q, want %q", got, want)
	}
}
