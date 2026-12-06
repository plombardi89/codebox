//go:build unix

package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// TestCatchSIGPIPE covers 'codebox firewall allow --ttl 1h | head -1': once
// the reader exits, the next write to stdout must fail with EPIPE, which the
// command handles by revoking the grant, rather than kill codebox outright.
//
// The write happens in a child process, since by default it would kill the
// process that makes it.
func TestCatchSIGPIPE(t *testing.T) {
	if os.Getenv("CODEBOX_TEST_SIGPIPE_CHILD") == "1" {
		catchSIGPIPE()

		if _, err := os.Stdout.Write([]byte("x\n")); errors.Is(err, syscall.EPIPE) {
			os.Exit(0)
		}

		os.Exit(3)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}

	// No reader: the child's first write goes to a broken pipe.
	if err := r.Close(); err != nil {
		t.Fatalf("closing the read end: %v", err)
	}

	//nolint:gosec // G204: re-running this test binary.
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCatchSIGPIPE$")

	child.Env = append(os.Environ(), "CODEBOX_TEST_SIGPIPE_CHILD=1")
	child.Stdout = w

	runErr := child.Run()

	if err := w.Close(); err != nil {
		t.Fatalf("closing the write end: %v", err)
	}

	if runErr != nil {
		t.Errorf("writing to a closed stdout: %v; want the write to fail with EPIPE", runErr)
	}
}
