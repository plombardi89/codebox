package provider_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/state"
)

// memoryStore is an in-memory provider.FirewallStore.
type memoryStore struct {
	state provider.FirewallState

	// writeErr and attachErr fail writes and attaches; a write applies
	// before it fails.
	writeErr, attachErr error

	writes, attaches int
}

func (m *memoryStore) OpenFirewall(context.Context, provider.Request) (provider.BoxFirewall, error) {
	return memoryFirewall{m}, nil
}

type memoryFirewall struct{ m *memoryStore }

func (f memoryFirewall) State() provider.FirewallState {
	st := f.m.state
	st.Sources = slices.Clone(st.Sources)

	return st
}

func (f memoryFirewall) WriteSources(_ context.Context, sources []string) error {
	f.m.writes++
	f.m.state.Sources = slices.Clone(sources)

	if f.m.state.Attachment == provider.FirewallMissing {
		f.m.state.Attachment = provider.FirewallDetached
	}

	return f.m.writeErr
}

func (f memoryFirewall) Attach(context.Context) error {
	f.m.attaches++

	if f.m.attachErr != nil {
		return f.m.attachErr
	}

	f.m.state.Attachment = provider.FirewallAttached

	return nil
}

var (
	bg      = context.Background()
	boxReq  = provider.Request{Box: &state.Box{Name: "mybox"}}
	errFake = errors.New("injected failure")
)

func attached(sources ...string) *memoryStore {
	return &memoryStore{state: provider.FirewallState{Attachment: provider.FirewallAttached, Sources: sources}}
}

// TestAllowSSH_ComparesRangesNotStrings covers sources written by hand in a
// form codebox would not write: they are the ranges they denote.
func TestAllowSSH_ComparesRangesNotStrings(t *testing.T) {
	t.Parallel()

	m := attached("203.0.113.7", "*")

	if added, err := provider.AllowSSH(bg, m, boxReq, "203.0.113.7/32"); err != nil || added || m.writes != 0 {
		t.Errorf("AllowSSH of a range held in another form = (%v, %v) after %d writes, want nothing added",
			added, err, m.writes)
	}

	if added, err := provider.AllowSSH(bg, m, boxReq, "::ffff:198.51.100.0/120"); err != nil || !added {
		t.Fatalf("AllowSSH = (%v, %v), want added", added, err)
	}

	if want := []string{"203.0.113.7", "*", "198.51.100.0/24"}; !slices.Equal(m.state.Sources, want) {
		t.Errorf("sources = %v, want %v: the others kept as they were, the new range normalized", m.state.Sources, want)
	}

	if _, err := provider.AllowSSH(bg, m, boxReq, "not a range"); err == nil {
		t.Error("AllowSSH accepted something that is not a range")
	}
}

func TestRevokeSSH_ComparesRangesNotStrings(t *testing.T) {
	t.Parallel()

	m := attached("203.0.113.7", "*")

	if removed, err := provider.RevokeSSH(bg, m, boxReq, "203.0.113.7/32"); err != nil || !removed {
		t.Fatalf("RevokeSSH = (%v, %v), want the range held in another form removed", removed, err)
	}

	if !slices.Equal(m.state.Sources, []string{"*"}) {
		t.Errorf("sources = %v, want only the source that is not a range", m.state.Sources)
	}

	if removed, err := provider.RevokeSSH(bg, m, boxReq, "192.0.2.1"); err != nil || removed || m.writes != 1 {
		t.Errorf("RevokeSSH of an absent range = (%v, %v) after %d writes, want nothing removed or written",
			removed, err, m.writes)
	}

	if removed, err := provider.RevokeAllSSH(bg, m, boxReq); err != nil || !slices.Equal(removed, []string{"*"}) {
		t.Errorf("RevokeAllSSH = (%v, %v), want the source that is not a range removed too", removed, err)
	}
}

// TestFirewall_MissingFirewall covers a box whose firewall is gone: there is
// nothing to revoke, and an allow creates one and attaches it.
func TestFirewall_MissingFirewall(t *testing.T) {
	t.Parallel()

	m := &memoryStore{}

	if removed, err := provider.RevokeAllSSH(bg, m, boxReq); err != nil || len(removed) != 0 || m.writes != 0 {
		t.Errorf("RevokeAllSSH = (%v, %v) after %d writes, want nothing removed", removed, err, m.writes)
	}

	if added, err := provider.AllowSSH(bg, m, boxReq, "203.0.113.7"); err != nil || !added {
		t.Fatalf("AllowSSH = (%v, %v), want added", added, err)
	}

	if m.state.Attachment != provider.FirewallAttached {
		t.Errorf("attachment = %v, want the new firewall attached", m.state.Attachment)
	}
}

// TestFirewall_RefusesASharedFirewall: a firewall attached to something else
// is that something's too, and is neither changed nor attached.
func TestFirewall_RefusesASharedFirewall(t *testing.T) {
	t.Parallel()

	m := attached("203.0.113.7/32")
	m.state.Attachment = provider.FirewallShared

	ops := map[string]func() error{
		"AllowSSH": func() error {
			_, err := provider.AllowSSH(bg, m, boxReq, "198.51.100.1")
			return err
		},
		"RevokeSSH": func() error {
			_, err := provider.RevokeSSH(bg, m, boxReq, "203.0.113.7")
			return err
		},
		"RevokeAllSSH": func() error {
			_, err := provider.RevokeAllSSH(bg, m, boxReq)
			return err
		},
	}

	for name, op := range ops {
		if err := op(); !errors.Is(err, provider.ErrSharedFirewall) {
			t.Errorf("%s = %v, want ErrSharedFirewall", name, err)
		}
	}

	if m.writes+m.attaches != 0 {
		t.Error("a shared firewall was changed")
	}

	if st, err := provider.ListSSHRules(bg, m, boxReq); err != nil || st.Attachment != provider.FirewallShared {
		t.Errorf("ListSSHRules = (%+v, %v), want the firewall reported shared", st, err)
	}
}

// TestFirewall_ReportsAChangeThatFailed: a change that was sent may have
// taken effect even if it, or a later step, failed. It is reported, so a
// caller that grants access for a while can roll it back. A change that was
// not needed is not, however the call fails, so that caller does not revoke
// what someone else allowed.
func TestFirewall_ReportsAChangeThatFailed(t *testing.T) {
	t.Parallel()

	m := attached("203.0.113.7/32")
	m.writeErr = errFake

	if added, err := provider.AllowSSH(bg, m, boxReq, "198.51.100.1"); !errors.Is(err, errFake) || !added {
		t.Errorf("AllowSSH with a failed write = (%v, %v), want added and the failure", added, err)
	}

	if removed, err := provider.RevokeSSH(bg, m, boxReq, "203.0.113.7"); !errors.Is(err, errFake) || !removed {
		t.Errorf("RevokeSSH with a failed write = (%v, %v), want removed and the failure", removed, err)
	}

	m = attached("203.0.113.7/32")
	m.state.Attachment = provider.FirewallDetached
	m.attachErr = errFake

	if added, err := provider.AllowSSH(bg, m, boxReq, "198.51.100.1"); !errors.Is(err, errFake) || !added {
		t.Errorf("AllowSSH with a failed attach = (%v, %v), want added and the failure", added, err)
	}

	if added, err := provider.AllowSSH(bg, m, boxReq, "203.0.113.7"); !errors.Is(err, errFake) || added {
		t.Errorf("AllowSSH of a range already allowed, with a failed attach = (%v, %v), want nothing added",
			added, err)
	}
}

// TestRevoke_AttachesOnlyToClose: a revoke on a detached firewall changes its
// rules, and attaches it only where an unprotected VM accepts all traffic,
// for the removal to take effect. Where an unprotected VM accepts none,
// attaching would admit what the remaining rules allow.
func TestRevoke_AttachesOnlyToClose(t *testing.T) {
	t.Parallel()

	for _, open := range []bool{true, false} {
		m := attached("203.0.113.7/32", "198.51.100.0/24")
		m.state.Attachment = provider.FirewallDetached
		m.state.OpenWhenUnprotected = open

		if removed, err := provider.RevokeSSH(bg, m, boxReq, "203.0.113.7"); err != nil || !removed {
			t.Fatalf("RevokeSSH = (%v, %v), want removed", removed, err)
		}

		if attachedNow := m.state.Attachment == provider.FirewallAttached; attachedNow != open {
			t.Errorf("open when unprotected = %v: attached after the revoke = %v, want %v", open, attachedNow, open)
		}
	}

	// With nothing to remove, a firewall that protects nothing is attached
	// all the same where the VM is open without it, and left alone where it
	// is closed.
	for _, open := range []bool{true, false} {
		m := attached()
		m.state.Attachment = provider.FirewallDetached
		m.state.OpenWhenUnprotected = open

		removed, err := provider.RevokeAllSSH(bg, m, boxReq)
		if err != nil || len(removed) != 0 || m.writes != 0 {
			t.Errorf("RevokeAllSSH = (%v, %v) after %d writes, want nothing removed or written", removed, err, m.writes)
		}

		if attachedNow := m.state.Attachment == provider.FirewallAttached; attachedNow != open {
			t.Errorf("open when unprotected = %v: attached after a revoke with nothing to remove = %v, want %v",
				open, attachedNow, open)
		}
	}
}

// TestRevoke_RetriedAfterAFailedAttach covers a revoke that removed the range
// from a detached firewall but failed to attach it, where the VM accepts all
// traffic while it is detached. A retry finds nothing to remove, but the box
// is still open to everything: it attaches the firewall, and fails while it
// cannot, rather than report success.
func TestRevoke_RetriedAfterAFailedAttach(t *testing.T) {
	t.Parallel()

	revokes := map[string]func(*memoryStore) error{
		"RevokeSSH": func(m *memoryStore) error {
			_, err := provider.RevokeSSH(bg, m, boxReq, "203.0.113.7")
			return err
		},
		"RevokeAllSSH": func(m *memoryStore) error {
			_, err := provider.RevokeAllSSH(bg, m, boxReq)
			return err
		},
	}

	for name, revoke := range revokes {
		m := attached("203.0.113.7/32")
		m.state.Attachment = provider.FirewallDetached
		m.state.OpenWhenUnprotected = true
		m.attachErr = errFake

		if err := revoke(m); !errors.Is(err, errFake) {
			t.Fatalf("%s with a failed attach = %v, want the failure", name, err)
		}

		if len(m.state.Sources) != 0 {
			t.Fatalf("%s: sources = %v, want the range removed", name, m.state.Sources)
		}

		if err := revoke(m); !errors.Is(err, errFake) {
			t.Errorf("%s retried while the attach still fails = %v, want the failure", name, err)
		}

		m.attachErr = nil

		if err := revoke(m); err != nil {
			t.Errorf("%s retried = %v", name, err)
		}

		if m.state.Attachment != provider.FirewallAttached {
			t.Errorf("%s retried: attachment = %v, want the firewall attached", name, m.state.Attachment)
		}
	}
}
