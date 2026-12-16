package terminal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestPlainProgress(t *testing.T) {
	for _, width := range []int{0, 40} {
		var buf bytes.Buffer

		out := New(&buf)
		out.width = width
		finish := out.Start("Waiting for SSH")
		finish(nil)
		fmt.Fprintln(out, out.Bold("box"), out.Success("up"))

		if got := buf.String(); got != "Waiting for SSH...\nbox up\n" {
			t.Errorf("width %d: unexpected output %q", width, got)
		}
	}
}

func TestLiveProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buf bytes.Buffer

		out := &Output{w: &buf, width: 80}
		finish := New(out).Start("Waiting for OpenCode")

		synctest.Wait()
		time.Sleep(700 * time.Millisecond)
		fmt.Fprintln(out, "Warning: retrying")
		time.Sleep(time.Second)
		finish(nil)

		final := buf.String()

		for _, dots := range []string{".", "..", "..."} {
			if !strings.Contains(final, " "+dots+"         0s") {
				t.Errorf("missing frame %q in %q", dots, final)
			}
		}

		if !strings.Contains(final, "\r"+strings.Repeat(" ", rowWidth)+"\rWarning: retrying\n") {
			t.Fatalf("warning did not clear progress: %q", final)
		}

		time.Sleep(time.Second)

		if strings.Contains(final, "\x1b") || !strings.HasSuffix(final, "done         1s\n") || buf.String() != final {
			t.Errorf("expected one final, uncolored result and no more updates: %q", buf.String())
		}
	})
}

func TestProgressResults(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want string
	}{
		{nil, "\x1b[32m    done\x1b[0m"},
		{errors.New("unavailable"), "\x1b[31m  failed\x1b[0m"},
		{fmt.Errorf("interrupted: %w", context.Canceled), "\x1b[33mcanceled\x1b[0m"},
	} {
		var buf bytes.Buffer

		out := &Output{w: &buf, width: 80, color: true}
		finish := out.Start("Waiting for SSH")
		finish(tt.err)

		if !strings.Contains(buf.String(), tt.want) || !strings.HasSuffix(buf.String(), "\x1b[0m\n") {
			t.Errorf("got %q, want %q and a reset", buf.String(), tt.want)
		}
	}
}

func TestDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		999 * time.Millisecond: "0s", 59 * time.Second: "59s", time.Minute: "1m 00s", 74 * time.Second: "1m 14s",
	} {
		if got := Duration(d); got != want {
			t.Errorf("Duration(%s) = %q, want %q", d, got, want)
		}
	}
}
