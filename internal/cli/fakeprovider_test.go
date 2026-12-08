package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

// errFakeProvider is returned by fakeProvider when it is configured to fail.
var errFakeProvider = errors.New("fake provider failure")

// fakeProvider is a provider.Provider that records calls instead of talking to
// a cloud, so command wiring can be exercised end to end.
type fakeProvider struct {
	name string

	// fakeFirewall is the box's cloud firewall.
	fakeFirewall

	upCalls        int
	downCalls      int
	deleteCalls    int
	destroyVMCalls int
	statusCalls    int

	// err, when set, is returned by every lifecycle method.
	err error

	// idsBeforeFailure are written into Request.Box before err is returned,
	// mimicking a provider that has already created cloud resources when a
	// later step fails or the context is canceled.
	idsBeforeFailure map[string]string

	// vmMissing makes Up behave as if the box's VM is gone: it returns
	// provider.ErrNeedsCreate unless the request can create one. needsJoin
	// makes it behave as if the VM is not on the tailnet: it returns
	// provider.ErrNeedsJoin unless the request has an auth key.
	vmMissing bool
	needsJoin bool

	// createErr, when set, is returned by Up for a request that creates
	// the VM.
	createErr error

	// onCreate, when set, is called by Up for a request that creates the
	// VM, as the provider starts creating it; an error it returns is Up's.
	onCreate func(req provider.Request) error

	// upRequests records every request passed to Up, and the others every
	// request passed to the method they are named for.
	upRequests      []provider.Request
	downRequests    []provider.Request
	deleteRequests  []provider.Request
	destroyRequests []provider.Request
	statusRequests  []provider.Request

	// liveStatus, when set, is the status Status reports.
	liveStatus string

	// deleteClears names ProviderData keys Delete removes before returning
	// deleteErr or err, as a provider does for each resource it manages to
	// delete.
	deleteClears []string
	deleteErr    error

	// destroyErr, when set, is returned by DestroyVM after it removes the
	// ProviderData keys named in destroyClears, as a provider does for each
	// resource it manages to delete before failing.
	destroyErr    error
	destroyClears []string

	// rebuildErr is returned by CheckRebuild, and rebuildRequests records
	// every request it was given.
	rebuildErr      error
	rebuildRequests []provider.Request

	// tailscaleSSH is what UsesTailscaleSSH reports, and selfProvisions
	// what ProvisionsBoxes does.
	tailscaleSSH   bool
	selfProvisions bool
}

// fakeConfig is this provider's opaque configuration value.
type fakeConfig struct{ size string }

func (f *fakeProvider) Name() string { return f.name }

func (f *fakeProvider) UsesTailscaleSSH() bool { return f.tailscaleSSH }

func (f *fakeProvider) ProvisionsBoxes() bool { return f.selfProvisions }

func (f *fakeProvider) RegisterFlags(fs *pflag.FlagSet) {
	fs.String(f.name+"-size", "small", "fake size")
}

func (f *fakeProvider) ParseConfig(fs *pflag.FlagSet) (provider.Config, error) {
	size, err := fs.GetString(f.name + "-size")
	if err != nil {
		return nil, err
	}

	return &fakeConfig{size: size}, nil
}

// checkKeyID refuses a request without the box's key ID, as every provider
// does.
func checkKeyID(req provider.Request) error {
	_, err := provider.RequireKeyID(req)

	return err
}

func (f *fakeProvider) Up(_ context.Context, req provider.Request) error {
	f.upCalls++
	f.upRequests = append(f.upRequests, req)

	if err := checkKeyID(req); err != nil {
		return err
	}

	if f.vmMissing && req.UserData.IsZero() {
		return provider.ErrNeedsCreate
	}

	if f.needsJoin && req.TailscaleAuthKey.IsZero() {
		return provider.ErrNeedsJoin
	}

	if f.onCreate != nil && !req.UserData.IsZero() {
		if err := f.onCreate(req); err != nil {
			return err
		}
	}

	// Record identifiers before failing, as the provider contract requires:
	// each one is written as soon as the resource it names exists. The real
	// providers are held to this by their own tests.
	if len(f.idsBeforeFailure) > 0 {
		req.Box.EnsureProviderData()

		for k, v := range f.idsBeforeFailure {
			req.Box.ProviderData[k] = v
		}
	}

	if f.err != nil {
		return f.err
	}

	if f.createErr != nil && !req.UserData.IsZero() {
		return f.createErr
	}

	// A create makes a new VM, with an identity of its own.
	if !req.UserData.IsZero() || req.Box.VMID == "" {
		req.Box.VMID = fmt.Sprintf("fake-vm-%d", f.upCalls)
	}

	req.Box.SetUp("192.0.2.10")

	return nil
}

func (f *fakeProvider) Down(_ context.Context, req provider.Request) error {
	f.downCalls++
	f.downRequests = append(f.downRequests, req)

	if err := checkKeyID(req); err != nil {
		return err
	}

	if f.err != nil {
		return f.err
	}

	req.Box.SetDown()

	return nil
}

func (f *fakeProvider) Delete(_ context.Context, req provider.Request) error {
	f.deleteCalls++
	f.deleteRequests = append(f.deleteRequests, req)

	if err := checkKeyID(req); err != nil {
		return err
	}

	for _, k := range f.deleteClears {
		delete(req.Box.ProviderData, k)
	}

	if f.deleteErr != nil {
		return f.deleteErr
	}

	return f.err
}

func (f *fakeProvider) DestroyVM(_ context.Context, req provider.Request) error {
	f.destroyVMCalls++
	f.destroyRequests = append(f.destroyRequests, req)

	if err := checkKeyID(req); err != nil {
		return err
	}

	for _, k := range f.destroyClears {
		delete(req.Box.ProviderData, k)
	}

	if f.destroyErr != nil {
		return f.destroyErr
	}

	return f.err
}

func (f *fakeProvider) Status(_ context.Context, req provider.Request) error {
	f.statusCalls++
	f.statusRequests = append(f.statusRequests, req)

	if err := checkKeyID(req); err != nil {
		return err
	}

	if f.liveStatus != "" {
		req.Box.Status = f.liveStatus
	}

	// As the providers do, whether or not anything changed.
	req.Box.UpdatedAt = time.Now()

	return f.err
}

func (f *fakeProvider) CheckRebuild(_ context.Context, req provider.Request) error {
	f.rebuildRequests = append(f.rebuildRequests, req)

	return f.rebuildErr
}

// fakeFirewall is a fakeProvider's in-memory cloud firewall, whose rule set
// is recorded so command behavior can be asserted without a cloud.
//
// Guarded by a mutex: the --ttl path changes the rules from the command
// goroutine while a test observes them from another.
type fakeFirewall struct {
	mu    sync.Mutex
	rules []string

	// detached, missing and shared set what the firewall is attached to;
	// by default, the box's VM and nothing else. openWhenUnprotected is
	// whether the VM accepts all traffic while it is not attached.
	detached, missing, shared bool
	openWhenUnprotected       bool

	// openErr fails OpenFirewall, as when the firewall cannot be read.
	openErr error

	// writeErr fails a change to the rules, which changes nothing;
	// writeAppliesThenFails makes it change them and then fail, as when
	// the reply to a request that was carried out is lost.
	writeErr, writeAppliesThenFails error

	// attachErr fails attaching the firewall.
	attachErr error

	// recordOnWrite is written into the box's ProviderData by a change to
	// the rules, as a provider does when it has to create a firewall.
	recordOnWrite map[string]string

	// requests records every request passed to OpenFirewall.
	requests []provider.Request
}

// Requests returns a copy of the requests passed to OpenFirewall.
func (f *fakeFirewall) Requests() []provider.Request {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.requests)
}

// Rules returns a copy of the current rule set.
func (f *fakeFirewall) Rules() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.rules)
}

// SetRules replaces the rule set.
func (f *fakeFirewall) SetRules(rules ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.rules = rules
}

// SetOpenErr changes the error OpenFirewall returns, safely while a command
// runs.
func (f *fakeFirewall) SetOpenErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.openErr = err
}

func (f *fakeProvider) OpenFirewall(_ context.Context, req provider.Request) (provider.BoxFirewall, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, req)

	if err := checkKeyID(req); err != nil {
		return nil, err
	}

	if f.err != nil {
		return nil, f.err
	}

	if f.openErr != nil {
		return nil, f.openErr
	}

	st := provider.FirewallState{
		Name: "fake firewall", Sources: slices.Clone(f.rules),
		Attachment: provider.FirewallAttached, OpenWhenUnprotected: f.openWhenUnprotected,
	}

	switch {
	case f.missing:
		st.Attachment, st.Sources = provider.FirewallMissing, nil
	case f.shared:
		st.Attachment = provider.FirewallShared
	case f.detached:
		st.Attachment = provider.FirewallDetached
	}

	return &fakeBoxFirewall{f: f, req: req, state: st}, nil
}

// fakeBoxFirewall is a fakeFirewall as OpenFirewall read it.
type fakeBoxFirewall struct {
	f     *fakeProvider
	req   provider.Request
	state provider.FirewallState
}

func (b *fakeBoxFirewall) State() provider.FirewallState { return b.state }

func (b *fakeBoxFirewall) WriteSources(_ context.Context, sources []string) error {
	f := b.f

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.writeErr != nil {
		return f.writeErr
	}

	f.rules = slices.Clone(sources)

	if f.missing {
		f.missing, f.detached = false, true
	}

	for k, v := range f.recordOnWrite {
		b.req.Box.EnsureProviderData()
		b.req.Box.ProviderData[k] = v
	}

	return f.writeAppliesThenFails
}

func (b *fakeBoxFirewall) Attach(context.Context) error {
	f := b.f

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.attachErr != nil {
		return f.attachErr
	}

	f.detached = false

	return nil
}
