// Package terminal formats codebox's human-readable output. Each stream
// decides independently whether it can use color and redraw a line.
package terminal

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/term"
)

// Output serializes diagnostics and progress on the same stream.
type Output struct {
	w     io.Writer
	color bool
	width int

	mu    sync.Mutex
	drawn bool
}

// New reuses an existing Output so a warning can clear a progress line
// before writing, even when it comes from another goroutine.
func New(w io.Writer) *Output {
	if out, ok := w.(*Output); ok {
		return out
	}

	out := &Output{w: w}

	f, ok := w.(*os.File)
	if !ok || os.Getenv("TERM") == "dumb" || os.Getenv("CI") != "" {
		return out
	}

	fd := int(f.Fd()) //nolint:gosec // G115: a file descriptor fits in an int.
	if term.IsTerminal(fd) {
		out.color = os.Getenv("NO_COLOR") == ""
		if width, _, err := term.GetSize(fd); err == nil {
			out.width = width
		}
	}

	return out
}

// Interactive reports whether this stream supports terminal layout, even
// when NO_COLOR disables styling.
func (o *Output) Interactive() bool { return o.width > 0 }

func (o *Output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.clear()

	return o.w.Write(p)
}

func (o *Output) style(code, text string) string {
	if !o.color {
		return text
	}

	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (o *Output) Bold(text string) string    { return o.style("1", text) }
func (o *Output) Dim(text string) string     { return o.style("2", text) }
func (o *Output) Success(text string) string { return o.style("32", text) }
func (o *Output) Warning(text string) string { return o.style("33", text) }
func (o *Output) Failure(text string) string { return o.style("31", text) }

// Line keeps untrusted values in one table cell or progress line, preserving
// spaces in paths and showing tabs and line breaks as escapes.
func Line(value string) string {
	safe := string(SafeText([]byte(value)))

	return strings.ReplaceAll(strings.ReplaceAll(safe, "\t", `\t`), "\n", `\n`)
}

// SafeText escapes terminal controls and invalid UTF-8 in external text,
// preserving line breaks and tabs. Apply styles only after this conversion.
func SafeText(text []byte) []byte {
	out := make([]byte, 0, len(text))

	for len(text) > 0 {
		r, size := utf8.DecodeRune(text)

		switch {
		case r == utf8.RuneError && size == 1:
			out = fmt.Appendf(out, `\x%02x`, text[0])
		case r == '\n' || r == '\t':
			out = append(out, text[:size]...)
		case r < 0x20 || r == 0x7f:
			out = fmt.Appendf(out, `\x%02x`, r)
		case r >= 0x80 && r < 0xa0:
			out = fmt.Appendf(out, `\u%04x`, r)
		default:
			out = append(out, text[:size]...)
		}

		text = text[size:]
	}

	return out
}
