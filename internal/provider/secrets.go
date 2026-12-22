package provider

import (
	"errors"
	"os"
	"regexp"
	"strings"
)

var envReference = regexp.MustCompile(`^env://[a-zA-Z_][a-zA-Z0-9_]*$`)

// EnvName validates a reference without reading the environment. Never echo
// invalid inputs: a user may have pasted the credential itself.
func EnvName(ref string) (string, error) {
	if !envReference.MatchString(ref) {
		return "", errors.New("expected an environment reference such as env://MY_TOKEN")
	}

	return strings.TrimPrefix(ref, "env://"), nil
}

// Secrets snapshots each requested variable once for a single command. An
// unset variable stays unset; the caller supplies the purpose-specific error.
type Secrets map[string]Secret

func (s Secrets) Lookup(name string) Secret {
	if value, ok := s[name]; ok {
		return value
	}

	value := NewSecret(os.Getenv(name))
	if s != nil {
		s[name] = value
	}

	return value
}
