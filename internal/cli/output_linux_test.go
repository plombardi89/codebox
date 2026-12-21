package cli

import (
	"errors"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

// Run with only stdout on a terminal. The slave translates LF to CRLF.
func terminalResult(t *testing.T, env *testEnv, args ...string) string {
	t.Helper()

	master, slave := openPTY(t)
	root := NewRootCommand(env.reg, discardLog(), new(slog.LevelVar))
	root.SetOut(slave)
	root.SetErr(env.errOut)
	root.SetArgs(append(args, "--data-dir", env.dataDir))

	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}

	if err := slave.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := io.ReadAll(master)
	if err != nil && !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}

	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func TestSSH_InteractiveInputKeepsTerminal(t *testing.T) {
	env := newTestEnv(t)
	env.onTailnet()
	_, env.in = openPTY(t)

	var ran []string

	stubExecSSH(t, func(args []string) { ran = args })

	if err := env.run("ssh", "mybox"); err != nil {
		t.Fatal(err)
	}

	if len(ran) == 0 || slices.Contains(ran, "-T") {
		t.Errorf("expected interactive SSH, got %q", ran)
	}
}

func TestTerminalListingAndMachineOutput(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")

	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusUp)
	env.provider.addBox("short", provider.StatusDown)
	env.provider.addBox("unfinished", provider.StatusIncomplete)
	env.provider.addBox("duplicate", provider.StatusConflict)
	env.onTailnet()

	if err := env.run("ls"); err != nil {
		t.Fatal(err)
	}

	plain := env.out.String()
	styled := terminalResult(t, env, "ls")

	for _, field := range []string{
		"\x1b[1mNAME", "\x1b[32mup", "\x1b[32monline", "\x1b[2mdown", "\x1b[33mincomplete", "\x1b[31mconflict",
	} {
		if !strings.Contains(styled, field) {
			t.Errorf("missing %q in %q", field, styled)
		}
	}

	if got := regexp.MustCompile(`\x1b\[[0-9;]+m`).ReplaceAllString(styled, ""); got != plain {
		t.Errorf("color changed the table layout:\n%s\nwant:\n%s", got, plain)
	}

	for _, args := range [][]string{{"ls", "--json"}, {"ssh", "mybox", "--manual"}} {
		if err := env.run(args...); err != nil {
			t.Fatal(err)
		}

		if got := terminalResult(t, env, args...); got != env.out.String() || strings.ContainsAny(got, "\r\x1b") {
			t.Errorf("%v changed on a terminal: %q", args, got)
		}
	}

	t.Setenv("NO_COLOR", "1")

	if got := terminalResult(t, env, "ls"); got != plain {
		t.Errorf("NO_COLOR did not restore plain output: %q", got)
	}
}
