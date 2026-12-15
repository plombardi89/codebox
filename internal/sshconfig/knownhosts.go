package sshconfig

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/boxname"
)

// nodeAliasPattern matches a node alias (see NodeAlias), as the host of a
// line of known_hosts: one host, with no marker, wildcard or hash.
var nodeAliasPattern = regexp.MustCompile(`^` + regexp.QuoteMeta(boxname.HostPrefix) + `([a-z0-9-]+)\.[0-9a-f]{12}$`)

// writeKnownHosts replaces the host keys recorded for the box name in
// dataDir's known_hosts with keys, under alias, its machine's node alias:
// the keys of the box's earlier machines are forgotten, so that ssh connects
// to none of them. With no keys, the box's are removed. Other boxes' lines,
// comments and blank lines are kept.
//
// The file is codebox's alone: its keys are the ones the tailnet lists for
// boxes' machines, and nothing else. A line codebox did not write -- a
// wildcard, a hashed host, a certificate authority, which ssh could match
// to a node alias -- refuses keys being added, rather than being trusted or
// thrown away. Removing a box's keys keeps it: the box's lines go all the
// same. The caller holds the lock on the data directory's SSH
// configuration.
func writeKnownHosts(dataDir, name, alias string, keys []ssh.PublicKey) error {
	path := KnownHostsPath(dataDir)

	existing, err := readIfExists(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	var out bytes.Buffer

	for i, line := range slices.Collect(strings.Lines(string(existing))) {
		fields := strings.Fields(line)

		switch {
		case len(fields) == 0 || strings.HasPrefix(fields[0], "#"):
		case !nodeAliasPattern.MatchString(fields[0]) ||
			boxname.Validate(nodeAliasPattern.FindStringSubmatch(fields[0])[1]) != nil:
			if len(keys) > 0 {
				return fmt.Errorf("line %d of %s is not one codebox wrote, which it holds alone: remove it", i+1,
					path)
			}
		case strings.HasPrefix(fields[0], boxname.Hostname(name)+"."):
			continue
		}

		out.WriteString(line)

		if !strings.HasSuffix(line, "\n") {
			out.WriteByte('\n')
		}
	}

	for _, key := range keys {
		out.WriteString(knownhosts.Line([]string{alias}, key) + "\n")
	}

	if len(existing) == 0 && out.Len() == 0 {
		return nil
	}

	if err := atomicfile.Write(path, out.Bytes(), configPerm); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}

	return nil
}
