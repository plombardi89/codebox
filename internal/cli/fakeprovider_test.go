package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

// errFakeProvider is returned by fakeProvider when it is configured to fail.
var errFakeProvider = errors.New("fake provider failure")

// fakeProvider is a provider.Provider over an in-memory cloud: Find and List
// read its boxes, and the lifecycle methods change them, recording every
// request, so command wiring can be exercised end to end.
type fakeProvider struct {
	name string

	mu    sync.Mutex
	boxes map[string]*provider.Box
	vms   int

	// notConfigured makes Find and List report the provider not configured
	// here, and findErr, if set, is what they return instead of answering.
	notConfigured bool
	findErr       error

	// err, when set, is returned by every lifecycle method.
	err error

	// needsJoin makes Up behave as if the VM is not on the tailnet: it
	// returns provider.ErrNeedsJoin unless the request has an auth key.
	needsJoin bool

	// loseVM makes the box's VM vanish once Find has found it, as one
	// deleted from the console meanwhile does.
	loseVM bool

	// createErr, when set, is returned by Up for a request that creates
	// the VM; onCreate, when set, is called by it as it starts creating
	// it, and an error it returns is Up's.
	createErr error
	onCreate  func(req provider.Request) error

	// destroyErr is returned by DestroyVM, and rebuildErr by CheckRebuild.
	destroyErr error
	rebuildErr error

	// The requests each method was given.
	findCalls       []string
	upRequests      []provider.Request
	downRequests    []provider.Request
	deleteRequests  []provider.Request
	destroyRequests []provider.Request
	rebuildRequests []provider.Request

	// deleteWarning is what DeleteWarning reports, after the box's group.
	deleteWarning string
	asyncDelete   bool
}

// newFakeProvider returns a fake provider called name, with no boxes.
func newFakeProvider(name string) *fakeProvider {
	return &fakeProvider{name: name, boxes: map[string]*provider.Box{}}
}

// fakeConfig is this provider's opaque configuration value.
type fakeConfig struct{ size string }

// clone returns a copy of b, as Find would return it.
func clone(b *provider.Box) *provider.Box {
	c := *b
	c.Resources = maps.Clone(b.Resources)

	return &c
}

// addBox puts a box called name in the cloud, with status, and with a VM
// unless status is provider.StatusIncomplete, and returns it.
func (f *fakeProvider) addBox(name, status string) *provider.Box {
	f.mu.Lock()
	defer f.mu.Unlock()

	b := &provider.Box{Name: name, Provider: f.name, Status: status, Resources: map[string]string{"group": name}}

	if status != provider.StatusIncomplete {
		f.vms++
		b.VMID = fmt.Sprintf("vm-%d", f.vms)
		b.Resources["vm"] = b.VMID
	}

	f.boxes[name] = b

	return clone(b)
}

// box returns the box called name, as the cloud has it, or nil.
func (f *fakeProvider) box(name string) *provider.Box {
	f.mu.Lock()
	defer f.mu.Unlock()

	if b, ok := f.boxes[name]; ok {
		return clone(b)
	}

	return nil
}

func (f *fakeProvider) Name() string { return f.name }

func (f *fakeProvider) DeleteWarning(box *provider.Box) string {
	if f.deleteWarning == "" {
		return ""
	}

	return box.Resources["group"] + " " + f.deleteWarning
}

func (f *fakeProvider) RegisterFlags(fs *pflag.FlagSet) {
	fs.String(f.name+"-size", "small", "fake size")
}

func (f *fakeProvider) ParseConfig(fs *pflag.FlagSet, _ provider.Settings, _ provider.Secrets) (provider.Config, error) {
	size, err := fs.GetString(f.name + "-size")
	if err != nil {
		// A command that does not register the provider's flags.
		return &fakeConfig{size: "small"}, nil //nolint:nilerr // See note above.
	}

	return &fakeConfig{size: size}, nil
}

func (f *fakeProvider) Find(_ context.Context, _ provider.Config, name string) (*provider.Box, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.findCalls = append(f.findCalls, name)

	switch {
	case f.notConfigured:
		return nil, fmt.Errorf("%s: %w", f.name, provider.ErrNotConfigured)
	case f.findErr != nil:
		return nil, f.findErr
	}

	b, ok := f.boxes[name]
	if !ok {
		return nil, nil
	}

	switch b.Status {
	case "legacy", provider.StatusConflict:
		return nil, fmt.Errorf("box %q: %w", name, provider.ErrConflict)
	}

	found := clone(b)

	if f.loseVM {
		b.VMID, b.Status = "", provider.StatusIncomplete
		delete(b.Resources, "vm")
	}

	return found, nil
}

func (f *fakeProvider) List(context.Context, provider.Config) ([]*provider.Box, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case f.notConfigured:
		return nil, fmt.Errorf("%s: %w", f.name, provider.ErrNotConfigured)
	case f.findErr != nil:
		return nil, f.findErr
	}

	out := make([]*provider.Box, 0, len(f.boxes))
	for _, name := range slices.Sorted(maps.Keys(f.boxes)) {
		out = append(out, clone(f.boxes[name]))
	}

	return out, nil
}

// owned returns the cloud's box of req's, or ErrNotOwned if the box req was
// found as no longer has the resources it was found with.
func (f *fakeProvider) owned(req provider.Request) (*provider.Box, error) {
	b, ok := f.boxes[req.Box.Name]
	if !ok {
		return nil, nil
	}

	if b.Resources["group"] != "" && req.Box.Resources["group"] != "" && b.Resources["group"] != req.Box.Resources["group"] {
		return nil, fmt.Errorf("group %s: %w", req.Box.Resources["group"], provider.ErrNotOwned)
	}

	return b, nil
}

func (f *fakeProvider) Up(_ context.Context, req provider.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.upRequests = append(f.upRequests, req)

	if f.err != nil {
		return f.err
	}

	b, err := f.owned(req)
	if err != nil {
		return err
	}

	if b != nil && b.VMID == req.Box.VMID && b.VMID != "" {
		if f.needsJoin && req.RejoinKey.IsZero() && req.Create == nil {
			return fmt.Errorf("box %q: %w", req.Box.Name, provider.ErrNeedsJoin)
		}

		b.Status = provider.StatusUp
		req.Box.Status = provider.StatusUp

		return nil
	}

	if req.Create == nil {
		return provider.ErrNeedsCreate
	}

	if f.onCreate != nil {
		if err := f.onCreate(req); err != nil {
			return err
		}
	}

	if f.createErr != nil {
		return f.createErr
	}

	if b == nil {
		b = &provider.Box{Name: req.Box.Name, Provider: f.name, Instance: req.Box.Instance, Network: req.Box.Network, Resources: map[string]string{"group": req.Box.Name}}
		f.boxes[b.Name] = b
	}

	f.vms++
	b.VMID, b.Status, b.Profile = fmt.Sprintf("vm-%d", f.vms), provider.StatusUp, req.Box.Profile
	b.Resources["vm"] = b.VMID

	req.Box.VMID, req.Box.Status = b.VMID, b.Status
	req.Box.Resources = maps.Clone(b.Resources)

	return nil
}

func (f *fakeProvider) Down(_ context.Context, req provider.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.downRequests = append(f.downRequests, req)

	if f.err != nil {
		return f.err
	}

	b, err := f.owned(req)
	if err != nil {
		return err
	}

	if b != nil && b.VMID != "" {
		b.Status = provider.StatusDown
	}

	return nil
}

func (f *fakeProvider) Delete(_ context.Context, req provider.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.deleteRequests = append(f.deleteRequests, req)

	if f.err != nil {
		return f.err
	}

	if _, err := f.owned(req); err != nil {
		return err
	}

	if f.asyncDelete && req.BackgroundDelete {
		req.Box.Status = provider.StatusDeleting
		f.boxes[req.Box.Name].Status = provider.StatusDeleting

		return nil
	}

	delete(f.boxes, req.Box.Name)
	req.Box.Status = ""

	return nil
}

func (f *fakeProvider) DestroyVM(_ context.Context, req provider.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.destroyRequests = append(f.destroyRequests, req)

	switch {
	case f.err != nil:
		return f.err
	case f.destroyErr != nil:
		return f.destroyErr
	}

	b, err := f.owned(req)
	if err != nil || b == nil {
		return err
	}

	// What survives of the box says what the rebuild creates it with.
	b.VMID, b.Status, b.Profile = "", provider.StatusIncomplete, req.Box.Profile
	delete(b.Resources, "vm")

	req.Box.VMID, req.Box.Status = "", provider.StatusIncomplete
	delete(req.Box.Resources, "vm")

	return nil
}

func (f *fakeProvider) CheckRebuild(_ context.Context, req provider.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.rebuildRequests = append(f.rebuildRequests, req)

	if f.err != nil {
		return f.err
	}

	return f.rebuildErr
}

// calls returns how many times each lifecycle method was called, for
// messages.
func (f *fakeProvider) calls() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return strings.Join([]string{
		fmt.Sprintf("up=%d", len(f.upRequests)), fmt.Sprintf("down=%d", len(f.downRequests)),
		fmt.Sprintf("delete=%d", len(f.deleteRequests)), fmt.Sprintf("destroy=%d", len(f.destroyRequests)),
	}, " ")
}
