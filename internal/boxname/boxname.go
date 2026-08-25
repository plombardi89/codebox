// Package boxname validates codebox names.
//
// A box name is not merely a local identifier. It is interpolated, unescaped,
// into a number of security-sensitive contexts:
//
//   - a filesystem path under the data directory, which os.RemoveAll acts on
//   - a shell command inside the cloud-init runcmd block, which runs as root
//   - an OpenSSH "Host" alias in a config file included by ~/.ssh/config
//   - cloud resource names (Hetzner server, Azure resource group)
//   - a DNS label, via the Tailscale MagicDNS hostname "codebox-<name>"
//
// Rather than escaping the name differently for each of those, every name is
// constrained up front to a conservative character set that is safe in all of
// them. Validate must be called on any name that originates from user input.
package boxname

import (
	"fmt"
	"regexp"
	"strings"
)

// MaxLen is the longest permitted box name.
//
// The binding constraint is the Tailscale MagicDNS hostname "codebox-<name>",
// which must be a valid DNS label of at most 63 characters. The "codebox-"
// prefix consumes 8, leaving 55.
const MaxLen = 55

// HostPrefix is prepended to a box name to form host aliases and cloud
// resource names.
const HostPrefix = "codebox-"

// pattern permits lowercase alphanumerics and interior hyphens only. Requiring
// the first and last characters to be alphanumeric keeps the name a valid DNS
// label and prevents names such as "-rf" being read as a command-line flag.
//
//nolint:gochecknoglobals // Compiled once; a package-level var is the point.
var pattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// Reserved lists directory names inside the data directory that are not boxes.
//
// It is the single source of truth for two rules that must agree: a box may
// not be given one of these names, and enumeration must skip them. Keeping
// separate lists let them drift, which is how `codebox ls` came to warn about
// the profiles directory on every run.
//
//nolint:gochecknoglobals // Effectively a constant; Go has no const sets.
var Reserved = map[string]bool{
	// profile.Dir() stores box profiles at <dataDir>/profiles.
	"profiles": true,
	// state.LockBox stores advisory locks at <dataDir>/.locks.
	".locks": true,
	// Reserved so the data directory can grow a shared ssh/ directory later
	// without colliding with a user's box.
	"ssh": true,
}

// Validate reports whether name is usable as a codebox name, returning an
// error that explains the violation if it is not.
func Validate(name string) error {
	if name == "" {
		return fmt.Errorf("box name must not be empty")
	}

	if len(name) > MaxLen {
		return fmt.Errorf("box name %q is %d characters; the maximum is %d", name, len(name), MaxLen)
	}

	if Reserved[name] {
		return fmt.Errorf("box name %q is reserved for internal use", name)
	}

	if !pattern.MatchString(name) {
		return fmt.Errorf(
			"box name %q is invalid: use lowercase letters, digits and hyphens, "+
				"starting and ending with a letter or digit (for example %q)",
			name, suggest(name),
		)
	}

	return nil
}

// IsValid reports whether name is a usable codebox name.
func IsValid(name string) bool {
	return Validate(name) == nil
}

// suggest derives a valid name from an invalid one, for use in error messages.
// It returns "mybox" when nothing usable can be salvaged.
func suggest(name string) string {
	const fallback = "mybox"

	var b strings.Builder

	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ' || r == '.' || r == '/':
			b.WriteRune('-')
		}
	}

	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}

	if len(out) > MaxLen {
		out = strings.Trim(out[:MaxLen], "-")
	}

	if out == "" || Reserved[out] {
		return fallback
	}

	return out
}
