// Package config manages the optional, per-data-directory provider file.
// It contains defaults and credential references, never box state.
package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/plombardi89/codebox/internal/atomicfile"
	"github.com/plombardi89/codebox/internal/lock"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/provider/azure"
)

type File struct {
	Default        string                       `yaml:"default-provider,omitempty"`
	DefaultTailnet string                       `yaml:"default-tailnet,omitempty"`
	Tailnets       map[string]provider.Settings `yaml:"tailnets,omitempty"`
	Providers      map[string]provider.Settings `yaml:"providers"`
}

const DefaultAuthKey = "env://TAILSCALE_AUTHKEY"

func Path(dir string) string { return filepath.Join(dir, "config.yaml") }

func (f *File) Names() []string { return slices.Sorted(maps.Keys(f.Providers)) }

func (f *File) TailnetNames() []string { return slices.Sorted(maps.Keys(f.Tailnets)) }

func (f *File) TailnetDefault() string {
	if len(f.Tailnets) == 1 {
		return f.TailnetNames()[0]
	}

	return f.DefaultTailnet
}

func (f *File) TailnetForDomain(domain string) string {
	for name, settings := range f.Tailnets {
		if settings["domain"] == domain {
			return name
		}
	}

	return ""
}

func (f *File) DefaultName() string {
	if f.Default == "" && len(f.Providers) == 1 {
		return f.Names()[0]
	}

	return f.Default
}

// Load returns nil only when the file is absent. An empty provider map is
// authoritative too: removing the last instance must not enable other accounts.
func Load(dir string) (*File, error) {
	return load(dir, false)
}

// LoadTailnets lets connection-only commands ignore broken provider settings.
func LoadTailnets(dir string) (*File, error) {
	f, err := load(dir, true)
	if f == nil && err == nil {
		f = &File{}
	}

	return f, err
}

func load(dir string, networksOnly bool) (*File, error) {
	path := Path(dir)

	data, err := os.ReadFile(path) //nolint:gosec // G304: fixed filename under the selected data directory.
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var doc yaml.Node

	dec := yaml.NewDecoder(bytes.NewReader(data))

	if err := dec.Decode(&doc); err != nil || len(doc.Content) != 1 {
		// Decoder diagnostics can include values pasted into the file.
		return nil, fmt.Errorf("invalid %s: expected a YAML mapping", path)
	}

	if !errors.Is(dec.Decode(new(yaml.Node)), io.EOF) {
		return nil, fmt.Errorf("invalid %s: expected a single YAML document", path)
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("invalid %s: expected a YAML mapping", path)
	}

	if networksOnly {
		// Keep only the connection settings. Credentials and even the schema
		// of the other sections are irrelevant to a Tailscale connection.
		var fields []*yaml.Node

		for i := 0; i < len(root.Content); i += 2 {
			if k := root.Content[i].Value; k != "providers" && k != "default-provider" {
				fields = append(fields, root.Content[i:i+2]...)
			}
		}

		root.Content = fields
	}

	if err := checkMapping(root); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", path, err)
	}

	var f File
	if err := root.Decode(&f); err != nil {
		return nil, fmt.Errorf("invalid %s: expected unique keys and provider settings grouped by name", path)
	}

	if err := f.validate(); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", path, err)
	}

	return &f, nil
}

// Check the node types before decoding into strings: YAML null must never
// silently turn an explicit subscription into an environment fallback.
func checkMapping(root *yaml.Node) error {
	for i := 0; i < len(root.Content); i += 2 {
		key, value := root.Content[i], root.Content[i+1]
		switch key.Value {
		case "default-provider", "default-tailnet":
		case "providers", "tailnets":
			if value.Kind != yaml.MappingNode {
				return fmt.Errorf("%s must be a mapping", key.Value)
			}
		default:
			return fmt.Errorf("unknown setting %q", key.Value)
		}
	}

	return checkStrings(root)
}

func checkStrings(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" && n.Value != "" {
		return nil
	}

	if n.Kind != yaml.MappingNode || n.Tag != "!!map" {
		return fmt.Errorf("line %d: expected a non-empty string or mapping", n.Line)
	}

	for _, child := range n.Content {
		if err := checkStrings(child); err != nil {
			return err
		}
	}

	return nil
}

var (
	tagPattern     = regexp.MustCompile(`^tag:[a-zA-Z][a-zA-Z0-9-]*$`)
	settingPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
)

func (f *File) validate() error {
	if f.Default != "" && f.Providers[f.Default] == nil {
		return fmt.Errorf("default-provider %q does not name a configured provider", f.Default)
	}

	if f.DefaultTailnet != "" && f.Tailnets[f.DefaultTailnet] == nil {
		return errors.New("default-tailnet must name a configured tailnet")
	}

	domains := make(map[string]string)
	keys := make(map[string]string)

	for _, name := range f.TailnetNames() {
		if !provider.ValidInstanceName(name) {
			return fmt.Errorf("invalid tailnet name %q", name)
		}

		n := f.Tailnets[name]
		for key := range n {
			switch key {
			case "domain", "tag", "auth-key":
			default:
				return fmt.Errorf("unknown tailnet setting %q", key)
			}
		}

		domain := n["domain"]
		if !provider.ValidDomain(domain) {
			return fmt.Errorf("tailnets.%s.domain must be a lower-case MagicDNS suffix such as example.ts.net", name)
		}

		if other := domains[domain]; other != "" {
			return fmt.Errorf("tailnets %q and %q have the same domain", other, name)
		}

		domains[domain] = name
		if tag, ok := n["tag"]; ok && !tagPattern.MatchString(tag) {
			return fmt.Errorf("tailnets.%s.tag must be a tag such as tag:codebox", name)
		}

		ref, ok := n["auth-key"]
		if !ok {
			ref = DefaultAuthKey
		}

		if _, err := provider.EnvName(ref); err != nil {
			return fmt.Errorf("tailnets.%s.auth-key: %w", name, err)
		}

		if other := keys[ref]; other != "" {
			return fmt.Errorf("tailnets %q and %q share an auth key reference; use a distinct --auth-key env://VARIABLE for each tailnet", other, name)
		}

		keys[ref] = name
	}

	for _, name := range f.Names() {
		if !provider.ValidInstanceName(name) {
			return fmt.Errorf("invalid provider name %q: use up to 63 lowercase letters, digits and internal hyphens", name)
		}

		if err := validateProvider(f.Providers[name]); err != nil {
			return fmt.Errorf("providers.%s.%w", name, err)
		}

		if network, ok := f.Providers[name]["tailnet"]; ok && f.Tailnets[network] == nil {
			return fmt.Errorf("providers.%s.tailnet must name a configured tailnet", name)
		}
	}

	return nil
}

func validateProvider(p provider.Settings) error {
	kind := p["type"]
	if kind != "azure" && kind != "hetzner" && kind != "podman" {
		return errors.New("type must be azure, hetzner or podman")
	}

	for _, key := range slices.Sorted(maps.Keys(p)) {
		value := p[key]
		switch {
		case key == "type", key == "tailnet":
		case kind == "azure" && key == "subscription-id":
			if value != azure.ActiveSubscription && !azure.ValidSubscriptionID(value) {
				return errors.New("subscription-id must be an Azure subscription UUID or 'active'")
			}
		case kind == "hetzner" && key == "token":
			if _, err := provider.EnvName(value); err != nil {
				return fmt.Errorf("token: %w", err)
			}
		case kind == "azure" && key == "vm-size", kind == "hetzner" && key == "server-type",
			kind != "podman" && (key == "location" || key == "image"):
			if !settingPattern.MatchString(value) {
				return fmt.Errorf("%s must be a non-empty provider setting", key)
			}
		default:
			return fmt.Errorf("%s is not a supported %s setting", key, kind)
		}
	}

	return nil
}

// Update holds the lock over the entire read-modify-write, including validation.
func Update(ctx context.Context, dir string, change func(*File) error) (err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	unlock, err := lock.FileWait(ctx, Path(dir)+".lock")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()

	f, err := Load(dir)
	if err != nil {
		return err
	}

	if f == nil {
		f = &File{}
	}

	if f.Providers == nil {
		f.Providers = make(map[string]provider.Settings)
	}

	if f.Tailnets == nil {
		f.Tailnets = make(map[string]provider.Settings)
	}

	if err := change(f); err != nil {
		return err
	}

	if err := f.validate(); err != nil {
		return err
	}

	data, err := yaml.Marshal(f)
	if err != nil {
		return err
	}

	return atomicfile.Write(Path(dir), data, 0o600)
}

// Get returns only stored values, never a resolved credential.
func (f *File) Get(key string) (string, error) {
	var value string

	switch key {
	case "default-provider":
		value = f.Default
	case "default-tailnet":
		value = f.DefaultTailnet
	default:
		p, field, err := f.field(key)
		if err != nil {
			return "", err
		}

		value = p[field]
	}

	if value == "" {
		return "", fmt.Errorf("setting %q is not set", key)
	}

	return value, nil
}

func (f *File) field(key string) (provider.Settings, string, error) {
	parts := strings.Split(key, ".")
	if len(parts) == 3 {
		switch {
		case parts[0] == "providers" && f.Providers[parts[1]] != nil:
			return f.Providers[parts[1]], parts[2], nil
		case parts[0] == "tailnets" && f.Tailnets[parts[1]] != nil:
			return f.Tailnets[parts[1]], parts[2], nil
		}
	}

	return nil, "", fmt.Errorf("unknown setting %q", key)
}

// Set changes a setting inside Update. An empty value unsets it.
func (f *File) Set(key, value string) error {
	if value == "" {
		if _, err := f.Get(key); err != nil {
			return err
		}
	}

	switch key {
	case "default-provider":
		f.Default = value
	case "default-tailnet":
		f.DefaultTailnet = value
	default:
		p, field, err := f.field(key)
		if err != nil {
			return err
		}

		if field == "type" {
			return errors.New("provider type cannot be changed; add a new instance instead")
		}

		if value == "" {
			delete(p, field)
		} else {
			p[field] = value
		}
	}

	return nil
}
