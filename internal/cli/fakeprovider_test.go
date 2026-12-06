package cli

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

// errFakeProvider is returned by fakeProvider when it is configured to fail.
var errFakeProvider = errors.New("fake provider failure")

// fakeProvider is a provider.Provider that records calls instead of talking to
// a cloud, so command wiring can be exercised end to end.
type fakeProvider struct {
	name string

	upCalls        int
	downCalls      int
	deleteCalls    int
	destroyVMCalls int
	statusCalls    int

	// err, when set, is returned by every lifecycle method.
	err error

	// idsBeforeFailure are written into Request.Box before err is returned,
	// mimicking a provider that has already created cloud resources when a
	// later step fails or the context is cancelled.
	idsBeforeFailure map[string]string

	// vmMissing makes Up behave as if the box's VM is gone: it returns
	// provider.ErrNeedsCreate unless the request can create one.
	vmMissing bool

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
	// err, as a provider does for each resource it manages to delete.
	deleteClears []string

	// destroyErr, when set, is returned by DestroyVM after it removes the
	// ProviderData keys named in destroyClears, as a provider does for each
	// resource it manages to delete before failing.
	destroyErr    error
	destroyClears []string

	// rebuildErr is returned by CheckRebuild, and rebuildRequests records
	// every request it was given.
	rebuildErr      error
	rebuildRequests []provider.Request
}

// fakeConfig is this provider's opaque configuration value.
type fakeConfig struct{ size string }

func (f *fakeProvider) Name() string { return f.name }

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

	return f.err
}

func (f *fakeProvider) CheckRebuild(_ context.Context, req provider.Request) error {
	f.rebuildRequests = append(f.rebuildRequests, req)

	return f.rebuildErr
}

// fakeFirewaller adds provider.Firewaller to fakeProvider, recording the rule
// set so command behaviour can be asserted without a cloud.
//
// Guarded by a mutex: the --ttl path mutates rules from the command goroutine
// while a test observes them from another.
type fakeFirewaller struct {
	*fakeProvider

	mu    sync.Mutex
	rules []string

	// allowFailsAfterApplying makes AllowSSH add the rule if it is missing
	// and then report this error, as a provider does when a later step --
	// attaching the firewall, say -- fails. It reports whether it wrote the
	// rule, as the Firewaller contract requires.
	allowFailsAfterApplying error

	// allowOutcomeUnknown makes AllowSSH add the rule and then report this
	// error without saying it did, as when a request is cut off and the
	// provider cannot tell whether it landed.
	allowOutcomeUnknown error

	// listErr, when set, is returned by ListSSHRules.
	listErr error

	// allowErr, when set, makes AllowSSH fail without changing anything.
	allowErr error

	// recordOnAllow is written into the box's ProviderData by AllowSSH, as a
	// provider does when it has to create a firewall.
	recordOnAllow map[string]string

	// requests records every request passed to a Firewaller method.
	requests []provider.Request
}

// record notes a request passed to a Firewaller method, and refuses one
// without the box's key ID.
func (f *fakeFirewaller) record(req provider.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, req)

	return checkKeyID(req)
}

// Requests returns a copy of the requests passed to Firewaller methods.
func (f *fakeFirewaller) Requests() []provider.Request {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.requests)
}

// Rules returns a copy of the current rule set.
func (f *fakeFirewaller) Rules() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.rules)
}

// SetRules replaces the rule set.
func (f *fakeFirewaller) SetRules(rules ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.rules = rules
}

func (f *fakeFirewaller) AllowSSH(_ context.Context, req provider.Request, cidr string) (bool, error) {
	if err := f.record(req); err != nil {
		return false, err
	}

	if f.err != nil {
		return false, f.err
	}

	if f.allowErr != nil {
		return false, f.allowErr
	}

	for k, v := range f.recordOnAllow {
		req.Box.EnsureProviderData()
		req.Box.ProviderData[k] = v
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	added := !slices.Contains(f.rules, cidr)
	if added {
		f.rules = append(f.rules, cidr)
	}

	switch {
	case f.allowFailsAfterApplying != nil:
		return added, f.allowFailsAfterApplying
	case f.allowOutcomeUnknown != nil:
		return false, f.allowOutcomeUnknown
	}

	return added, nil
}

func (f *fakeFirewaller) RevokeSSH(_ context.Context, req provider.Request, cidr string) (bool, error) {
	if err := f.record(req); err != nil {
		return false, err
	}

	if f.err != nil {
		return false, f.err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	before := len(f.rules)
	f.rules = slices.DeleteFunc(f.rules, func(r string) bool { return r == cidr })

	return len(f.rules) != before, nil
}

func (f *fakeFirewaller) RevokeAllSSH(_ context.Context, req provider.Request) ([]string, error) {
	if err := f.record(req); err != nil {
		return nil, err
	}

	if f.err != nil {
		return nil, f.err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	removed := f.rules
	f.rules = nil

	return removed, nil
}

func (f *fakeFirewaller) ListSSHRules(_ context.Context, req provider.Request) ([]string, error) {
	if err := f.record(req); err != nil {
		return nil, err
	}

	if f.err != nil {
		return nil, f.err
	}

	f.mu.Lock()
	listErr := f.listErr
	f.mu.Unlock()

	if listErr != nil {
		return nil, listErr
	}

	return f.Rules(), nil
}

// SetListErr changes the error ListSSHRules returns, safely while a command
// runs.
func (f *fakeFirewaller) SetListErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.listErr = err
}
