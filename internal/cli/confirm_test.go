package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestAskYesNo(t *testing.T) {
	for input, want := range map[string]bool{
		"y\n":    true,
		"YES\n":  true,
		"n\n":    false,
		"\n":     false,
		"":       false,
		"maybe ": false,
	} {
		got, err := askYesNo(context.Background(), strings.NewReader(input), io.Discard, "Proceed?")
		if err != nil {
			t.Fatalf("askYesNo(%q): %v", input, err)
		}

		if got != want {
			t.Errorf("askYesNo(%q) = %v, want %v", input, got, want)
		}
	}
}

// TestAskYesNo_InterruptEndsThePrompt covers Ctrl-C at a confirmation: the
// read kept blocking after the interrupt, so the prompt could not be left.
func TestAskYesNo_InterruptEndsThePrompt(t *testing.T) {
	never, _ := io.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()

	ok, err := askYesNo(ctx, never, io.Discard, "Proceed?")
	if !errors.Is(err, context.DeadlineExceeded) || ok {
		t.Errorf("askYesNo = (%v, %v), want (false, the context's error)", ok, err)
	}

	if time.Since(start) > 2*time.Second {
		t.Error("the prompt did not end when the context did")
	}
}
