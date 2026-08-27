// Package version exposes build metadata for the codebox binary.
//
// Values are injected at release build time via -ldflags. When they are not
// injected (for example `go build` during development or `go install` from a
// module proxy), they are recovered from the build info that the Go toolchain
// embeds in every binary, so a build is always identifiable.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Injected via -ldflags "-X github.com/plombardi89/codebox/internal/version.version=..."
//
//nolint:gochecknoglobals // Build-time injection requires package-level vars.
var (
	version = ""
	commit  = ""
	date    = ""
)

// Unknown is reported for any field that could not be determined.
const Unknown = "unknown"

// Info describes the running build.
type Info struct {
	Version   string
	Commit    string
	Date      string
	Modified  bool
	GoVersion string
	Platform  string
}

// Get returns build metadata, preferring ldflags-injected values and falling
// back to the toolchain-embedded build info.
func Get() Info {
	info := Info{
		Version:   version,
		Commit:    commit,
		Date:      date,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}

	if bi, ok := debug.ReadBuildInfo(); ok {
		if info.Version == "" && bi.Main.Version != "" {
			info.Version = bi.Main.Version
		}

		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if info.Commit == "" {
					info.Commit = s.Value
				}
			case "vcs.time":
				if info.Date == "" {
					info.Date = s.Value
				}
			case "vcs.modified":
				info.Modified = s.Value == "true"
			}
		}
	}

	if info.Version == "" {
		info.Version = Unknown
	}

	if info.Commit == "" {
		info.Commit = Unknown
	}

	if info.Date == "" {
		info.Date = Unknown
	}

	return info
}

// String renders the metadata as a multi-line, human-readable block.
func (i Info) String() string {
	commitText := i.Commit
	if i.Modified && commitText != Unknown {
		commitText += " (dirty)"
	}

	var b strings.Builder

	fmt.Fprintf(&b, "codebox %s\n", i.Version)
	fmt.Fprintf(&b, "  commit:   %s\n", commitText)
	fmt.Fprintf(&b, "  built:    %s\n", i.Date)
	fmt.Fprintf(&b, "  go:       %s\n", i.GoVersion)
	fmt.Fprintf(&b, "  platform: %s\n", i.Platform)

	return b.String()
}
