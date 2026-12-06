package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/plombardi89/codebox/internal/state"
)

// fakeMutagen puts a mutagen stand-in on PATH that reports a supported
// version and accepts every other command.
func fakeMutagen(t *testing.T) {
	t.Helper()

	bin := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1\" = version ]; then echo 0.18.1; fi\nexit 0\n"

	if err := os.WriteFile(filepath.Join(bin, "mutagen"), []byte(script), 0o700); err != nil {
		t.Fatalf("writing fake mutagen: %v", err)
	}

	t.Setenv("PATH", bin)
}

// TestFileSync_ConfirmationsEndInANewline covers a regression: the messages
// were written with an escaped "\\n", printing a literal backslash-n and no
// line break.
func TestFileSync_ConfirmationsEndInANewline(t *testing.T) {
	for sub, want := range map[string]string{
		"stop":   "Stopped sync sessions for mybox\n",
		"pause":  "Paused sync sessions for mybox\n",
		"resume": "Resumed sync sessions for mybox\n",
	} {
		t.Run(sub, func(t *testing.T) {
			env := newTestEnv(t)
			env.writeBox(t, &state.Box{Name: "mybox", Provider: "hetzner", Status: state.StatusUp})
			fakeMutagen(t)

			if err := env.run("filesync", sub, "mybox"); err != nil {
				t.Fatalf("filesync %s: %v", sub, err)
			}

			if got := env.out.String(); got != want {
				t.Errorf("output = %q, want %q", got, want)
			}
		})
	}
}
