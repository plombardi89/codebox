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
	Default   string `yaml:"default-provider,omitempty"`
	Tailscale struct {
		Tag string `yaml:"tag,omitempty"`
	} `yaml:"tailscale,omitempty"`
	Providers map[string]provider.Settings `yaml:"providers"`
}

func Path(dir string) string { return filepath.Join(dir, "config.yaml") }

func (f *File) Names() []string { return slices.Sorted(maps.Keys(f.Providers)) }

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

// ReadTag lets connection-only commands ignore broken provider settings.
// Never guess a tag if the Tailscale section itself cannot be read.
func ReadTag(dir string) (string, error) {
	f, err := load(dir, true)
	if f == nil {
		return "", err
	}

	return f.Tailscale.Tag, nil
}

func load(dir string, tagOnly bool) (*File, error) {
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

	if tagOnly {
		// Keep only the connection settings. Credentials and even the schema
		// of the other sections are irrelevant to a Tailscale connection.
		var fields []*yaml.Node

		for i := 0; i < len(root.Content); i += 2 {
			if root.Content[i].Value == "tailscale" {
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
		case "default-provider":
		case "providers", "tailscale":
			if value.Kind != yaml.MappingNode {
				return fmt.Errorf("%s must be a mapping", key.Value)
			}

			if key.Value == "tailscale" && (len(value.Content) > 2 || len(value.Content) == 2 && value.Content[0].Value != "tag") {
				return errors.New("expected tailscale.tag")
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
	envPattern     = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	settingPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
)

func (f *File) validate() error {
	if f.Default != "" && f.Providers[f.Default] == nil {
		return fmt.Errorf("default-provider %q does not name a configured provider", f.Default)
	}

	if tag := f.Tailscale.Tag; tag != "" && !tagPattern.MatchString(tag) {
		return errors.New("tailscale.tag must be a tag such as tag:codebox")
	}

	for _, name := range f.Names() {
		if !provider.ValidInstanceName(name) {
			return fmt.Errorf("invalid provider name %q: use up to 63 lowercase letters, digits and internal hyphens", name)
		}

		if err := validateProvider(f.Providers[name]); err != nil {
			return fmt.Errorf("providers.%s.%w", name, err)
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
		case key == "type":
		case kind == "azure" && key == "subscription-id":
			if value != azure.ActiveSubscription && !azure.ValidSubscriptionID(value) {
				return errors.New("subscription-id must be an Azure subscription UUID or 'active'")
			}
		case kind == "hetzner" && key == "token-env":
			if !envPattern.MatchString(value) {
				return errors.New("token-env must name an environment variable")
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
	case "tailscale.tag":
		value = f.Tailscale.Tag
	default:
		p, field, err := f.providerField(key)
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

func (f *File) providerField(key string) (provider.Settings, string, error) {
	parts := strings.Split(key, ".")
	if len(parts) != 3 || parts[0] != "providers" || f.Providers[parts[1]] == nil {
		return nil, "", fmt.Errorf("unknown setting %q", key)
	}

	return f.Providers[parts[1]], parts[2], nil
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
	case "tailscale.tag":
		f.Tailscale.Tag = value
	default:
		p, field, err := f.providerField(key)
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
