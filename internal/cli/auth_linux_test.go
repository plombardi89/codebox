package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair: what is written to master is typed
// at slave.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}

	t.Cleanup(func() { _ = master.Close() })

	fd := int(master.Fd()) //nolint:gosec // G115: a file descriptor is always within int range.

	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlocking the pseudo-terminal: %v", err)
	}

	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("numbering the pseudo-terminal: %v", err)
	}

	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("opening the pseudo-terminal: %v", err)
	}

	t.Cleanup(func() { _ = slave.Close() })

	return master, slave
}

// echoing reports whether the terminal tty echoes what is typed.
func echoing(t *testing.T, tty *os.File) bool {
	t.Helper()

	termios, err := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS) //nolint:gosec // G115: as above.
	if err != nil {
		t.Fatalf("reading the terminal's settings: %v", err)
	}

	return termios.Lflag&unix.ECHO != 0
}

// promptWatcher calls onPrompt when the prompt is written.
type promptWatcher func()

func (w promptWatcher) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "Token: ") {
		w()
	}

	return len(p), nil
}

// TestPromptSecret_EchoIsOffFromThePromptOn: by the time the prompt is shown,
// the terminal no longer echoes, so nothing typed in answer appears; the
// line typed is returned, and the terminal echoes again afterward.
func TestPromptSecret_EchoIsOffFromThePromptOn(t *testing.T) {
	master, slave := openPTY(t)

	if !echoing(t, slave) {
		t.Fatal("a new terminal does not echo")
	}

	var echoAtPrompt []bool

	answer := promptWatcher(func() {
		echoAtPrompt = append(echoAtPrompt, echoing(t, slave))

		if _, err := master.Write([]byte("s3cret\n")); err != nil {
			t.Errorf("typing the answer: %v", err)
		}
	})

	got, err := promptSecret(context.Background(), slave, answer, "Token: ")
	if err != nil {
		t.Fatalf("promptSecret: %v", err)
	}

	if strings.TrimSpace(got) != "s3cret" {
		t.Errorf("read %q, want the line typed", got)
	}

	if len(echoAtPrompt) != 1 || echoAtPrompt[0] {
		t.Errorf("echo at the prompt: %v, want it off when the prompt is shown", echoAtPrompt)
	}

	if !echoing(t, slave) {
		t.Error("the terminal does not echo after the prompt")
	}
}

// TestPromptSecret_AnInterruptRestoresEcho: an interrupt ends the prompt, and
// the terminal echoes again, although the read it abandons is still waiting.
func TestPromptSecret_AnInterruptRestoresEcho(t *testing.T) {
	_, slave := openPTY(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, err := promptSecret(ctx, slave, promptWatcher(cancel), "Token: ")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want the interrupt", err)
	}

	if !echoing(t, slave) {
		t.Error("the terminal does not echo after an interrupted prompt")
	}
}

// TestPromptSecret_RefusesWhatIsNotATerminal: echo can only be turned off on
// a terminal.
func TestPromptSecret_RefusesWhatIsNotATerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})

	if _, err := promptSecret(context.Background(), r, promptWatcher(func() {}), "Token: "); err == nil {
		t.Error("promptSecret prompted on a pipe")
	}

	if _, err := promptSecret(context.Background(), strings.NewReader(""), promptWatcher(func() {}), "Token: "); err == nil {
		t.Error("promptSecret prompted on something that is not a file")
	}
}
