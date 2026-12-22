package provider

import (
	"regexp"
	"strings"
)

// Settings are the non-secret defaults for one named provider in config.yaml.
// They are not explicit CLI overrides of a box's recorded settings.
type Settings map[string]string

// Instance binds a local name to a backend and its per-command configuration.
type Instance struct {
	Name    string
	Backend Provider
	Config  Config
}

// AccountKey distinguishes independent accounts of a backend during discovery.
// It is only for equality checks, never for display or persistence.
type AccountKey struct {
	Kind, ID string
	Token    Secret
}

// Instances of a backend with no account selector share one local engine.
func (i Instance) AccountKey() AccountKey {
	if cfg, ok := i.Config.(interface{ AccountKey() AccountKey }); ok {
		return cfg.AccountKey()
	}

	return AccountKey{Kind: i.Backend.Name()}
}

var instanceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidInstanceName restricts names to one CLI path component and label value.
func ValidInstanceName(name string) bool { return instanceName.MatchString(name) }

// ValidDomain accepts DNS suffixes that fit all backends' label values.
func ValidDomain(domain string) bool {
	if len(domain) > 63 || !strings.Contains(domain, ".") {
		return false
	}

	for _, label := range strings.Split(domain, ".") {
		if !ValidInstanceName(label) {
			return false
		}
	}

	return true
}
