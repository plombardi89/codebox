package azure

import "log/slog"

// discardLogger returns a logger that writes nowhere, for tests that only
// care about return values.
func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}
