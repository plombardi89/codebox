package cli

import (
	"context"
	"errors"
	"fmt"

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

	// selfProvisions is what ProvisionsBoxes reports.
	selfProvisions bool
}

// fakeConfig is this provider's opaque configuration value.
type fakeConfig struct{ size string }

func (f *fakeProvider) Name() string { return f.name }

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

	return f.err
}

func (f *fakeProvider) CheckRebuild(_ context.Context, req provider.Request) error {
	f.rebuildRequests = append(f.rebuildRequests, req)

	return f.rebuildErr
}
