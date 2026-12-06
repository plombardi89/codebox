package azure

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
)

// groupOp is an operation that acts on what is in a box's recorded resource
// group.
type groupOp struct {
	// destructive operations delete or expose something, so they must know
	// the group is the box's, and refuse without the box's key to tell.
	destructive bool

	run func(p *azureProvider, req provider.Request) error
}

// sshRange is the range the box under test allows SSH from.
const sshRange = "203.0.113.7/32"

// groupOps returns every operation that acts on a box's recorded group, each
// called as the CLI calls it.
func groupOps() map[string]groupOp {
	ctx := context.Background()

	return map[string]groupOp{
		"DestroyVM": {true, func(p *azureProvider, req provider.Request) error {
			return p.DestroyVM(ctx, req)
		}},
		"AllowSSH": {true, func(p *azureProvider, req provider.Request) error {
			_, err := p.AllowSSH(ctx, req, "192.0.2.1")
			return err
		}},
		"RevokeSSH": {true, func(p *azureProvider, req provider.Request) error {
			_, err := p.RevokeSSH(ctx, req, sshRange)
			return err
		}},
		"RevokeAllSSH": {true, func(p *azureProvider, req provider.Request) error {
			_, err := p.RevokeAllSSH(ctx, req)
			return err
		}},
		"ListSSHRules": {false, func(p *azureProvider, req provider.Request) error {
			_, err := p.ListSSHRules(ctx, req)
			return err
		}},
		// Without a create request, as 'up' resumes a box.
		"Up": {false, func(p *azureProvider, req provider.Request) error {
			return p.Up(ctx, provider.Request{Box: req.Box, Config: req.Config, SSHPublicKey: req.SSHPublicKey})
		}},
		"Down": {false, func(p *azureProvider, req provider.Request) error {
			return p.Down(ctx, req)
		}},
		"Status": {false, func(p *azureProvider, req provider.Request) error {
			return p.Status(ctx, req)
		}},
	}
}

// stoppedBox creates the box "mybox", allows SSH to it from sshRange and
// stops it, so that every operation in groupOps has something to act on.
func stoppedBox(t *testing.T, p *azureProvider, f *fakeAzure) (req provider.Request, rg string) {
	t.Helper()

	req = upBox(t, p)
	rg = req.Box.ProviderData[KeyResourceGroup]

	setNSGSources(t, f, rg, sshRange)
	f.setPowerState(rg, "deallocated")

	return req, rg
}

// assertOnlyReadTheGroup checks that the only Azure call made since the
// first calls was the read of the box's resource group.
func assertOnlyReadTheGroup(t *testing.T, f *fakeAzure, calls int) {
	t.Helper()

	if got := f.callsSince(calls); !slices.Equal(got, []string{"ResourceGroupsClient.Get"}) {
		t.Errorf("Azure calls = %v, want only the read of the resource group", got)
	}
}

// TestRecordedGroup_RefusedOnceAnotherBoxs covers a box whose recorded group
// was deleted out of band, and its name then taken by a box of the same name
// on another machine. Acting on what is in the group would act on that box:
// a rebuild would delete its VM and disk, a firewall change open or close its
// SSH, 'up' or 'down' start or stop it, and a status check record its address
// as this box's. Every operation must refuse, having read only the group.
func TestRecordedGroup_RefusedOnceAnotherBoxs(t *testing.T) {
	t.Parallel()

	for name, op := range groupOps() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, f := newTestProvider(t)
			req, rg := stoppedBox(t, p, f)

			f.addResourceGroup(rg, groupTags(t, otherPublicKey))

			before := *req.Box
			calls := f.callCount()

			err := op.run(p, req)
			if err == nil || !strings.Contains(err.Error(), rg) || !strings.Contains(err.Error(), "another box") ||
				!strings.Contains(err.Error(), "codebox rm --forget") {
				t.Fatalf("error = %v, want a refusal saying %s is another box's, pointing at 'codebox rm --forget'",
					err, rg)
			}

			assertOnlyReadTheGroup(t, f, calls)

			if req.Box.Status != before.Status || req.Box.IP != before.IP {
				t.Errorf("box status %q, IP %q recorded; want %q and %q unchanged",
					req.Box.Status, req.Box.IP, before.Status, before.IP)
			}
		})
	}
}

// TestRecordedGroup_WhoseOwnerCannotBeTold covers a recorded group whose
// owner cannot be told: the group carries no key, or the box's own public key
// is missing. Every operation refuses the former. Only those that delete or
// expose something refuse the latter: the rest go ahead as they would without
// the check, with a warning, because the CLI does not yet pass the key to
// every request.
func TestRecordedGroup_WhoseOwnerCannotBeTold(t *testing.T) {
	t.Parallel()

	for name, op := range groupOps() {
		for _, tc := range []struct {
			name     string
			unmarked bool
			wantErr  bool
		}{
			{name: "unmarked group", unmarked: true, wantErr: true},
			{name: "no public key", wantErr: op.destructive},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				p, f := newTestProvider(t)
				req, rg := stoppedBox(t, p, f)

				if tc.unmarked {
					tags := groupTags(t, testPublicKey)
					delete(tags, tagKey)
					f.addResourceGroup(rg, tags)
				} else {
					req.SSHPublicKey = ""
				}

				calls := f.callCount()

				err := op.run(p, req)
				if (err != nil) != tc.wantErr {
					t.Fatalf("error = %v, want error %v", err, tc.wantErr)
				}

				if tc.wantErr {
					assertOnlyReadTheGroup(t, f, calls)
				}
			})
		}
	}
}

// TestRecordedGroup_Gone covers a recorded group deleted out of band, its
// name not taken since. There is no owner to tell, so no key is needed, and
// each operation does what it does for a box whose resources are gone.
func TestRecordedGroup_Gone(t *testing.T) {
	t.Parallel()

	errSome := errors.New("any error")

	want := map[string]error{
		"DestroyVM":    nil,
		"AllowSSH":     provider.ErrNoFirewall,
		"RevokeSSH":    provider.ErrNoFirewall,
		"RevokeAllSSH": provider.ErrNoFirewall,
		"ListSSHRules": nil,
		"Up":           provider.ErrNeedsCreate,
		"Down":         nil,
		"Status":       errSome,
	}

	for name, op := range groupOps() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wantErr, ok := want[name]
			if !ok {
				t.Fatalf("no expectation for %s", name)
			}

			p, f := newTestProvider(t)
			req, rg := stoppedBox(t, p, f)

			f.deleteResourceGroup(rg)

			req.SSHPublicKey = ""

			switch err := op.run(p, req); {
			case wantErr == nil && err != nil:
				t.Errorf("error = %v, want none", err)
			case errors.Is(wantErr, errSome) && err == nil:
				t.Error("no error, want one")
			case wantErr != nil && !errors.Is(wantErr, errSome) && !errors.Is(err, wantErr):
				t.Errorf("error = %v, want %v", err, wantErr)
			}
		})
	}
}
