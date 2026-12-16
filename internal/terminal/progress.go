package terminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Leave a column free to avoid wrapping a live row. Step labels are short,
// single-line ASCII strings supplied by codebox.
const rowWidth = 58

// Start shows one operation. Call the returned function once, with the
// operation's result, before starting another. A log or a narrow terminal
// gets one complete line instead of a stream of animation frames.
func (o *Output) Start(label string) func(error) {
	if o.width <= rowWidth || len(label) > 36 {
		_, _ = fmt.Fprintln(o, label+"...") //nolint:errcheck // Progress is best effort.

		return func(error) {}
	}

	start := time.Now()
	stop, done := make(chan struct{}), make(chan struct{})

	o.draw(label, ".", 0)

	go func() {
		defer close(done)

		tick := time.NewTicker(300 * time.Millisecond)
		defer tick.Stop()

		for i := 1; ; i++ {
			select {
			case <-stop:
				return
			case now := <-tick.C:
				o.draw(label, strings.Repeat(".", 1+i%3), now.Sub(start))
			}
		}
	}()

	return func(err error) {
		close(stop)
		<-done

		status := "done"

		switch {
		case errors.Is(err, context.Canceled):
			status = "canceled"
		case err != nil:
			status = "failed"
		}

		_, _ = fmt.Fprintln(o, o.row(label, status, time.Since(start))) //nolint:errcheck // Progress is best effort.
	}
}

func (o *Output) row(label, status string, elapsed time.Duration) string {
	field := fmt.Sprintf("%8s", status)
	switch status {
	case "done":
		field = o.Success(field)
	case "failed":
		field = o.Failure(field)
	case "canceled":
		field = o.Warning(field)
	default:
		field = o.style("36", field)
	}

	return fmt.Sprintf("  %-36s %s %s", label, field, o.Dim(fmt.Sprintf("%10s", Duration(elapsed))))
}

// Duration shows whole seconds, with minutes for longer operations.
func Duration(elapsed time.Duration) string {
	seconds := int(elapsed / time.Second)
	if seconds < 60 {
		return fmt.Sprintf("%ds", seconds)
	}

	return fmt.Sprintf("%dm %02ds", seconds/60, seconds%60)
}

func (o *Output) draw(label, dots string, elapsed time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()

	_, _ = fmt.Fprint(o.w, "\r", o.row(label, dots, elapsed)) //nolint:errcheck // Progress is best effort.
	o.drawn = true
}

// clear erases the live row before a diagnostic or the final status. The
// caller holds o.mu. Carriage returns work without ANSI escapes or color.
func (o *Output) clear() {
	if o.drawn {
		_, _ = io.WriteString(o.w, "\r"+strings.Repeat(" ", rowWidth)+"\r") //nolint:errcheck // Progress is best effort.
		o.drawn = false
	}
}
