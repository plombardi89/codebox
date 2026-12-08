package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/publicip"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/statesync"
)

func newFirewallCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "firewall",
		Short: "Inspect and adjust public SSH access to a codebox",
		Long: "Codeboxes are reached over Tailscale, so the cloud firewall denies inbound\n" +
			"SSH from the public internet by default.\n\n" +
			"These commands are a break-glass path for when the tailnet is unavailable\n" +
			"and a box must be reached over its public address. Grants are not automatic:\n" +
			"revoke them when you are done, or use --ttl to have codebox do it for you.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	cmd.AddCommand(
		newFirewallLsCmd(reg, dataDir, log),
		newFirewallAllowCmd(reg, dataDir, log),
		newFirewallRevokeCmd(reg, dataDir, log),
	)

	return cmd
}

// errNoFirewall is returned for a firewall change, or a box created with
// --no-tailscale, on a provider whose boxes have no cloud firewall: they are
// reachable only over the tailnet, with no public address to open.
var errNoFirewall = errors.New("the box's provider has no cloud firewall")

// firewallOf returns p's firewall, or an error wrapping errNoFirewall naming
// what to do instead of what was asked of it.
func firewallOf(p provider.Provider, name string) (provider.FirewallStore, error) {
	fw, ok := p.(provider.FirewallStore)
	if !ok {
		return nil, fmt.Errorf("codebox %q runs on %s, which gives a box no public address and so no firewall to "+
			"change: %w; the box is reached only over the tailnet", name, p.Name(), errNoFirewall)
	}

	return fw, nil
}

// firewallBox resolves the box and its firewall for a firewall command.
func firewallBox(cmd *cobra.Command, reg *provider.Registry, dataDir, name string) (
	provider.FirewallStore, provider.Request, error,
) {
	st, err := loadBoxByName(dataDir, name)
	if err != nil {
		return nil, provider.Request{}, err
	}

	if st.Status == state.StatusDeleted {
		return nil, provider.Request{}, errDeletedBox(name)
	}

	p, cfg, err := boxProvider(cmd, reg, st)
	if err != nil {
		return nil, provider.Request{}, err
	}

	fw, err := firewallOf(p, name)
	if err != nil {
		return nil, provider.Request{}, err
	}

	req, err := existingBoxRequest(dataDir, st, cfg)
	if err != nil {
		return nil, provider.Request{}, err
	}

	return fw, req, nil
}

// saveFirewallState persists what a firewall change recorded in the box --
// such as the ID of a firewall the provider had to create, or the --ttl
// grants open on it -- whether or not the change succeeded, so later commands
// can list, revoke and close a --ttl grant on that firewall.
func saveFirewallState(dataDir string, st *state.Box, log *slog.Logger) error {
	if err := state.Save(state.Path(datadir.BoxDir(dataDir, st.Name)), st, log); err != nil {
		return fmt.Errorf("saving the state of %s after a firewall change: %w", st.Name, err)
	}

	return nil
}

// nameAndCIDR is the number of arguments to 'firewall allow' or 'revoke'
// when a CIDR is given.
const nameAndCIDR = 2

func newFirewallLsCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ls <name>",
		Short: "List the public SSH allowances codebox manages for a codebox",
		Long: "List the source ranges codebox's own firewall rules allow to reach SSH on the\n" +
			"box's public address, and say if the firewall codebox made for the box is not\n" +
			"attached to it, is gone, or is shared with something else.\n\n" +
			"Only codebox's rules are listed: rules made outside codebox, and anything else\n" +
			"between the box and the internet, are not checked, so an empty list does not\n" +
			"prove the box is unreachable.",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, req, err := firewallBox(cmd, reg, *dataDir, args[0])
			if err != nil {
				return err
			}

			fw, err := provider.ListSSHRules(cmd.Context(), p, req)
			if err != nil {
				return fmt.Errorf("listing firewall rules: %w", explainRefusal(args[0], err))
			}

			return reportFirewall(cmd.OutOrStdout(), cmd.ErrOrStderr(), req.Box, fw, time.Now())
		},
	}

	registerProviderFlags(cmd, reg)

	return cmd
}

// reportFirewall says what codebox's rule in a box's firewall allows, and
// what the firewall is attached to, without which the rule says nothing
// about who can reach the box.
//
// That is all it says. Rules made outside codebox, and anything else between
// the box and the internet, are not checked, so it is no verdict on how the
// box can actually be reached.
func reportFirewall(out, errOut io.Writer, st *state.Box, fw provider.FirewallState, now time.Time) error {
	name := st.Name

	var header string

	switch fw.Attachment {
	case provider.FirewallAttached:
		if len(fw.Sources) == 0 {
			_, err := fmt.Fprintf(errOut, "codebox allows no public SSH to %s.\n", name)

			return err
		}

		header = fmt.Sprintf("codebox allows public SSH to %s from:\n", name)

	case provider.FirewallShared:
		if _, err := fmt.Fprintf(errOut, "codebox's firewall for %s, %s, is attached to something besides the box, "+
			"or the box goes through another firewall in its place, so codebox will not change it.\n",
			name, fw.Name); err != nil {
			return err
		}

		header = "Its rule for codebox allows SSH from:\n"

	default:
		if err := reportUnprotected(errOut, name, fw); err != nil {
			return err
		}

		header = "Its rule for codebox, which applies to nothing, allows SSH from:\n"
	}

	if len(fw.Sources) == 0 {
		return nil
	}

	if _, err := io.WriteString(errOut, header); err != nil {
		return err
	}

	for _, cidr := range fw.Sources {
		if _, err := fmt.Fprintln(out, describeRule(st, cidr, now)); err != nil {
			return err
		}
	}

	return nil
}

// reportUnprotected says that a box's firewall is not attached to it, or
// gone, and what that means on its provider.
func reportUnprotected(errOut io.Writer, name string, fw provider.FirewallState) error {
	what, fix := "is not attached to it", "attaches it again"
	if fw.Attachment == provider.FirewallMissing {
		what, fix = "no longer exists", "creates one and attaches it"
	}

	if fw.OpenWhenUnprotected {
		_, err := fmt.Fprintf(errOut, "codebox's firewall for %s %s, so codebox's rules protect nothing, and on this "+
			"provider a VM with no firewall attached accepts inbound traffic on every port. codebox did not check "+
			"what can actually reach %s.\nRun 'codebox firewall allow %s' to attach one that permits SSH only from "+
			"this machine.\n", name, what, name, name)

		return err
	}

	_, err := fmt.Fprintf(errOut, "codebox's firewall for %s %s, so codebox's rules apply to nothing, and on this "+
		"provider a VM with no firewall attached admits no inbound traffic unless something else allows it. codebox "+
		"did not check what can actually reach %s.\n'codebox firewall allow %s' %s.\n", name, what, name, name, fix)

	return err
}

// describeRule renders a listed range, with the expiry of a --ttl grant that
// holds it. A grant past its expiry belongs to a command that stopped without
// revoking it -- killed, or on a machine that went to sleep -- so it is
// flagged with what to do.
func describeRule(st *state.Box, cidr string, now time.Time) string {
	normalized, err := provider.NormalizeCIDR(cidr)
	if err != nil {
		normalized = cidr
	}

	grant, ok := st.TTLGrantFor(normalized)

	switch {
	case !ok:
		return cidr
	case grant.Expires.After(now):
		return fmt.Sprintf("%s  (--ttl grant, until %s)", cidr, grant.Expires.Local().Format(grantTimeLayout))
	default:
		return fmt.Sprintf("%s  (--ttl grant expired %s but was not revoked; the command holding it may have "+
			"stopped: revoke it with 'codebox firewall revoke %s %s')",
			cidr, grant.Expires.Local().Format(grantTimeLayout), st.Name, normalized)
	}
}

// grantTimeLayout shows when a --ttl grant ends.
const grantTimeLayout = "2006-01-02 15:04 MST"

func newFirewallAllowCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "allow <name> [cidr]",
		Short: "Temporarily permit public SSH to a codebox",
		Long: "Permit inbound SSH from a source range.\n\n" +
			"With no CIDR the address of this machine is detected and a single-host\n" +
			"rule is added. Opening a box to the whole internet requires --allow-any\n" +
			"and is never the default.",
		Args:              withBoxName(cobra.RangeArgs(1, 2)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFirewallAllow(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("allow-any", false,
		"allow SSH from the entire internet (0.0.0.0/0) instead of a specific range")
	cmd.Flags().Duration("ttl", 0,
		"revoke the allowance automatically after this duration; codebox stays running until then "+
			"(0, the default, means no time limit)")

	addConfirmFlag(cmd)
	registerProviderFlags(cmd, reg)

	return cmd
}

func runFirewallAllow(
	cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger,
) error {
	name := args[0]
	ttl := mustFlag(cmd.Flags().GetDuration("ttl"))

	// Zero means no time limit; a negative TTL would be read the same way and
	// make a grant meant to be temporary permanent.
	if ttl < 0 {
		return fmt.Errorf("invalid --ttl %s: it must not be negative (0 means no time limit)", ttl)
	}

	release, err := lockBoxToChange(dataDir, name, log)
	if err != nil {
		return err
	}

	// The lock is released early on the --ttl path.
	defer release()

	p, req, err := firewallBox(cmd, reg, dataDir, name)
	if err != nil {
		return err
	}

	cidr, err := resolveAllowCIDR(cmd, args)
	if err != nil {
		return err
	}

	// Opening a box to the entire internet is as consequential as deleting
	// one, so it gets the same confirmation.
	if provider.CoversEverything(cidr) {
		ok, err := confirm(cmd, fmt.Sprintf(
			"Allow SSH to %q from the entire internet (%s)?", name, cidr))
		if err != nil || !ok {
			return err
		}
	}

	log.Info("permitting public SSH", "box", name, "cidr", cidr)

	added, allowErr := provider.AllowSSH(cmd.Context(), p, req, cidr)

	// Round(0) strips the monotonic reading, so comparisons against the
	// deadline use wall-clock time: monotonic time stops while a laptop
	// sleeps, and a one-hour grant could otherwise stay open overnight.
	deadline := time.Now().Round(0).Add(ttl)

	var (
		grantID   string
		takenOver []state.TTLGrant
	)

	// Recorded under the box lock, with whatever else the allow changed: a
	// --ttl command revokes only a grant it still has on record, and a
	// permanent grant of a range one is holding takes it over.
	switch {
	case allowErr != nil:
	case ttl > 0 && added:
		grantID = req.Box.AddTTLGrant(cidr, deadline)
	case ttl == 0:
		takenOver = req.Box.RemoveTTLGrantsFor(cidr)
	}

	saveErr := saveFirewallState(dataDir, req.Box, log)

	out := cmd.OutOrStdout()

	if ttl == 0 {
		if allowErr != nil {
			return errors.Join(fmt.Errorf("allowing SSH from %s: %w", cidr, explainRefusal(name, allowErr)), saveErr)
		}

		return errors.Join(reportPermanent(out, name, cidr, req.Box.Network, added, takenOver, saveErr), saveErr)
	}

	// With --ttl, codebox owns the revoke -- but only of an allowance this
	// command created. One that already existed belongs to whoever made it,
	// such as the rule a --no-tailscale box is created with, which may be the
	// only way into that box.
	if allowErr == nil && !added {
		_, err := fmt.Fprintf(out,
			"Public SSH to %s was already allowed from %s; leaving that allowance in place, "+
				"so --ttl will not revoke it.\n", name, cidr)

		return errors.Join(err, saveErr)
	}

	// Unrecorded, the grant would not be this command's to revoke at the
	// end, and would stay open: it is rolled back now instead.
	if allowErr == nil && saveErr != nil {
		req.Box.RemoveTTLGrant(grantID)

		allowErr = fmt.Errorf("recording the --ttl grant: %w", saveErr)
	}

	// A failed or interrupted allow may still have taken effect: the rule
	// can be written before a later step fails, or before the call is cut
	// off. The allow reports whether it sent the rule, and only then is it
	// this command's to revoke: otherwise the range, if it is allowed at all,
	// was allowed by someone else, perhaps as the only way into a
	// --no-tailscale box.
	if allowErr != nil {
		allowErr = fmt.Errorf("allowing SSH from %s: %w", cidr, explainRefusal(name, allowErr))

		if !added {
			return errors.Join(allowErr, saveErr)
		}

		// Detached: an interrupt may be what failed the allow.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 2*time.Minute)
		defer cancel()

		_, revokeErr := revokeGrant(ctx, p, req, name, cidr, out)

		return errors.Join(allowErr, revokeErr, saveFirewallState(dataDir, req.Box, log))
	}

	// Holding the lock for the whole TTL would lock the user out of every
	// other command on the box, including the 'firewall revoke' this command
	// suggests.
	release()

	// The grant is sent now, not when it is revoked: another machine that
	// takes the range over -- revokes it, makes it permanent -- must find
	// it.
	flushState(cmd.Context())

	return holdGrant(cmd, p, req, dataDir, name, cidr, grantID, deadline, log)
}

// reportPermanent reports a permanent grant of cidr. takenOver are the --ttl
// grants of the range it took over, which now leave it in place -- unless
// recording that failed with saveErr.
func reportPermanent(
	out io.Writer, name, cidr, network string, added bool, takenOver []state.TTLGrant, saveErr error,
) error {
	if len(takenOver) > 0 {
		if saveErr != nil {
			_, err := fmt.Fprintf(out, "Public SSH to %s is allowed from %s, but a --ttl grant holding it may "+
				"still revoke it at %s.\n", name, cidr, takenOver[0].Expires.Local().Format(grantTimeLayout))

			return err
		}

		_, err := fmt.Fprintf(out, "Public SSH to %s from %s was held open by a --ttl grant until %s; it is now "+
			"permanent, and that grant will leave it in place.\n",
			name, cidr, takenOver[0].Expires.Local().Format(grantTimeLayout))

		return err
	}

	if !added {
		_, err := fmt.Fprintf(out, "Public SSH to %s was already allowed from %s.\n", name, cidr)

		return err
	}

	if err := reportAllowed(out, name, cidr, network); err != nil {
		return err
	}

	_, err := fmt.Fprintf(out, "Revoke it with 'codebox firewall revoke %s %s' when you are done.\n", name, cidr)

	return err
}

// reportAllowed says that cidr may now reach a box, and how to connect to a
// tailnet box over its public address.
func reportAllowed(out io.Writer, name, cidr, network string) error {
	if _, err := fmt.Fprintf(out, "Public SSH to %s is now allowed from %s.\n", name, cidr); err != nil {
		return err
	}

	if network != state.NetworkTailscale {
		return nil
	}

	_, err := fmt.Fprintf(out, "Connect with 'codebox ssh %s --public'.\n", name)

	return err
}

// ttlTick bounds how long a --ttl grant can outlive its deadline after the
// machine wakes from sleep, and is how often its command checks that it still
// holds the grant. A variable for tests.
var ttlTick = 15 * time.Second

// grantRecorded reads a box's state, without its lock -- state is written
// atomically -- and reports whether the --ttl grant grantID is recorded in
// it, and with ok whether the state could be read at all. A variable for
// tests.
var grantRecorded = func(dataDir, name, grantID string) (recorded, ok bool) {
	st, err := state.LoadBox(dataDir, name)
	if err != nil {
		return false, false
	}

	return st.HasTTLGrant(grantID), true
}

// holdGrant holds an allowance this command added, and recorded as grantID,
// open until deadline, and then removes it.
//
// The revoke is deferred before anything is printed, so it runs however the
// command ends: at the deadline, on an interrupt, or when a write to stdout
// fails because its reader has gone away. A failed write ends the wait early,
// closing the grant rather than leaving it open with nothing set to close it.
//
// An interrupted wait returns the context's error even when the revoke
// succeeds, so Ctrl-C exits with 130, as it does for any other command, and
// a script can tell it from a grant that ran its course.
//
// While it waits, the command checks on every tick whether the grant is
// still recorded with the box, and remembers the answer: if the box's state
// is gone by the end -- forgotten with 'rm --forget' -- that is all there is
// to tell whether the grant is still the command's to revoke.
func holdGrant(
	cmd *cobra.Command, p provider.FirewallStore, req provider.Request,
	dataDir, name, cidr, grantID string, deadline time.Time, log *slog.Logger,
) (err error) {
	// The grant was recorded just now.
	recorded := true

	checkGrant := func() {
		if r, ok := grantRecorded(dataDir, name, grantID); ok {
			recorded = r
		}
	}

	defer func() {
		if revokeErr := revokeHeldGrant(cmd, p, req, dataDir, name, cidr, grantID, recorded, log); revokeErr != nil {
			err = errors.Join(err, revokeErr)
		}
	}()

	if err := announceGrant(cmd.OutOrStdout(), name, cidr, req.Box.Network, deadline); err != nil {
		log.Warn("could not write the output; revoking the allowance now", "box", name, "cidr", cidr, "error", err)

		return err
	}

	if waitUntil(cmd.Context(), deadline, ttlTick, checkGrant) {
		log.Info("time limit reached; revoking the allowance", "box", name, "cidr", cidr)

		return nil
	}

	log.Warn("interrupted; revoking the allowance", "box", name, "cidr", cidr)

	return cmd.Context().Err()
}

// announceGrant says that a --ttl grant is open, and until when.
func announceGrant(out io.Writer, name, cidr, network string, deadline time.Time) error {
	if err := reportAllowed(out, name, cidr, network); err != nil {
		return err
	}

	_, err := fmt.Fprintf(out, "Holding the allowance open until %s. Press Ctrl-C to revoke immediately.\n",
		deadline.Format(time.Kitchen))

	return err
}

// revokeHeldGrant removes the allowance holdGrant held open, under the box
// lock, from the box as it is now -- if the grant, grantID, is still on
// record. held is the request the grant was made with, used if the box's
// local state has since been removed, and recorded whether the grant was on
// record when the state was last read.
func revokeHeldGrant(
	cmd *cobra.Command, p provider.FirewallStore, held provider.Request,
	dataDir, name, cidr, grantID string, recorded bool, log *slog.Logger,
) error {
	out := cmd.OutOrStdout()

	// The command context may already be canceled, so the revoke gets a
	// fresh bounded context of its own; otherwise the box would stay exposed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 2*time.Minute)
	defer cancel()

	// Whether the grant is still this command's to revoke may have been
	// decided on another machine: a 'firewall revoke' there, say. Before the
	// box's lock is taken, which bringing the state up to date takes too.
	pullState(cmd.Context())

	release, err := lockBoxWait(ctx, dataDir, name, log)
	if err != nil {
		return stillExposed(name, cidr, err)
	}

	defer release()

	// A box blocked meanwhile is not known to have the grant, or not: the
	// grant this command made is revoked, as it was made, which leaves the
	// range closed whichever version is chosen.
	blocked, err := statesync.Blocked(dataDir, name)
	if err != nil {
		return stillExposed(name, cidr, err)
	}

	if blocked {
		if _, err := fmt.Fprintf(out, "%s was changed differently on two machines meanwhile; revoking the "+
			"allowance from %s this command made.\n", name, cidr); err != nil {
			return err
		}

		_, err := revokeGrant(ctx, p, held, name, cidr, out)

		return err
	}

	// Reload: another command may have changed or removed the box meanwhile.
	st, err := loadBoxByName(dataDir, name)

	switch {
	// Taken over before the box was forgotten: whatever allows the range
	// now is someone else's, as below.
	case errors.Is(err, errNoSuchBox) && !recorded:
		_, err := fmt.Fprintf(out, "codebox no longer tracks %s, and the allowance from %s had been taken over "+
			"before that -- revoked, made permanent, or reset by a rebuild -- so it is left as it is.\n", name, cidr)

		return err
	case errors.Is(err, errNoSuchBox):
		return revokeForgottenGrant(ctx, p, held, name, cidr, out)
	case err != nil:
		return stillExposed(name, cidr, err)
	}

	if st.Status == state.StatusDeleted {
		_, err := fmt.Fprintf(out, "The cloud resources of %s were deleted while the allowance was open; "+
			"nothing to revoke.\n", name)

		return err
	}

	// Someone took the range over during the wait: revoked it, granted it
	// permanently, or rebuilt the VM. Whatever allows it now is theirs.
	if !st.HasTTLGrant(grantID) {
		_, err := fmt.Fprintf(out, "The allowance from %s was taken over while it was open -- revoked, made "+
			"permanent, or reset by a rebuild -- so it is left as it is.\n", cidr)

		return err
	}

	// The box as it is now, identified by the key pair the grant was made
	// on: a box created afresh under the name has no record of the grant.
	req := held
	req.Box = st

	removed, err := revokeGrant(ctx, p, req, name, cidr, out)

	switch {
	// Someone closed it already: 'firewall revoke' during the wait, say.
	case err == nil && !removed:
		_, err = fmt.Fprintf(out, "The allowance from %s had already been removed.\n", cidr)

	// Without a VM nothing is exposed, and a VM created for the box gets a
	// firewall that admits only what it is created with.
	case errors.Is(err, provider.ErrNeedsCreate):
		_, err = fmt.Fprintf(out, "%s has no VM, so the allowance from %s exposes nothing; a VM created for it "+
			"starts with its firewall reset.\n", name, cidr)
	}

	// A grant that may still be open stays on record, for 'firewall ls' to
	// flag.
	if removed || err == nil {
		st.RemoveTTLGrant(grantID)
	}

	return errors.Join(err, saveFirewallState(dataDir, st, log))
}

// revokeForgottenGrant revokes a --ttl grant on a box whose local state was
// removed while the grant was open, using the record the grant was made with.
//
// 'rm' deleted the box's cloud resources, and the grant with them, so the
// revoke finds none of them. 'rm --forget' left them running, grant
// included, and nothing but this command knows to close it.
func revokeForgottenGrant(
	ctx context.Context, p provider.FirewallStore, held provider.Request, name, cidr string, out io.Writer,
) error {
	removed, err := provider.RevokeSSH(ctx, p, held, cidr)

	switch {
	case err != nil && !errors.Is(err, provider.ErrNothingFound) && !errors.Is(err, provider.ErrNeedsCreate):
		return fmt.Errorf("the local state of %s was removed while the allowance from %s was open, and revoking "+
			"it failed; if the box's cloud resources still exist ('rm --forget' leaves them), remove the rule "+
			"in the provider's console: %w", name, cidr, err)

	case removed:
		_, err := fmt.Fprintf(out, "Revoked public SSH from %s, although codebox no longer tracks %s.\n", cidr, name)

		return err

	default:
		_, err := fmt.Fprintf(out, "%s was deleted while the allowance was open; nothing was left to revoke.\n", name)

		return err
	}
}

// revokeGrant removes an allowance this command created, reporting whether it
// was there. ctx must not be the command's own context, which is canceled by
// the very interrupt that should trigger the revoke.
func revokeGrant(
	ctx context.Context, p provider.FirewallStore, req provider.Request, name, cidr string, out io.Writer,
) (bool, error) {
	removed, err := provider.RevokeSSH(ctx, p, req, cidr)
	if err != nil {
		return false, stillExposed(name, cidr, err)
	}

	if !removed {
		return false, nil
	}

	_, err = fmt.Fprintf(out, "Revoked public SSH from %s.\n", cidr)

	return true, err
}

// stillExposed explains that a temporary grant could not be revoked.
func stillExposed(name, cidr string, err error) error {
	return fmt.Errorf("could not revoke SSH access from %s; the box may still be exposed, "+
		"revoke it manually with 'codebox firewall revoke %s %s': %w", cidr, name, cidr, err)
}

// waitUntil blocks until the wall-clock deadline passes, reporting true, or
// until ctx is done, reporting false. deadline should carry no monotonic
// reading (see time.Time.Round), and the clock is re-read at least every tick,
// when onTick is called too.
func waitUntil(ctx context.Context, deadline time.Time, tick time.Duration, onTick func()) bool {
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return true
		}

		timer := time.NewTimer(min(remaining, tick))

		select {
		case <-ctx.Done():
			timer.Stop()

			return false
		case <-timer.C:
			onTick()
		}
	}
}

// resolveAllowCIDR determines which source range to permit.
func resolveAllowCIDR(cmd *cobra.Command, args []string) (string, error) {
	if boolFlag(cmd, "allow-any") {
		if len(args) == nameAndCIDR {
			return "", fmt.Errorf("--allow-any cannot be combined with an explicit CIDR")
		}

		return provider.AllowAnyCIDR, nil
	}

	if len(args) == nameAndCIDR {
		return provider.NormalizeCIDR(args[1])
	}

	addr, err := publicip.Detect(cmd.Context())
	if err != nil {
		return "", err
	}

	return provider.NormalizeCIDR(addr.String())
}

func newFirewallRevokeCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "revoke <name> [cidr]",
		Short: "Remove public SSH access to a codebox",
		Long: "Remove a source range from the box's inbound SSH rules.\n\n" +
			"With --all, every public allowance is removed. A tailnet box stays\n" +
			"reachable over Tailscale; a box created with --no-tailscale has no other\n" +
			"way in, so revoking its access asks for confirmation.",
		Args:              withBoxName(cobra.RangeArgs(1, 2)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFirewallRevoke(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().Bool("all", false, "remove every public SSH allowance")

	addConfirmFlag(cmd)
	registerProviderFlags(cmd, reg)

	return cmd
}

func runFirewallRevoke(
	cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger,
) (err error) {
	name := args[0]

	release, err := lockBoxToChange(dataDir, name, log)
	if err != nil {
		return err
	}

	defer release()

	p, req, err := firewallBox(cmd, reg, dataDir, name)
	if err != nil {
		return err
	}

	all := boolFlag(cmd, "all")

	out := cmd.OutOrStdout()

	var cidr string

	switch {
	case all && len(args) == nameAndCIDR:
		return fmt.Errorf("--all cannot be combined with an explicit CIDR")

	case all:

	case len(args) == nameAndCIDR:
		if cidr, err = provider.NormalizeCIDR(args[1]); err != nil {
			return err
		}

	default:
		return fmt.Errorf("specify a CIDR to revoke, or pass --all to remove every allowance")
	}

	// A box without Tailscale is reached only through these allowances, so
	// removing them can lock the user out.
	if req.Box.Network == state.NetworkPublic {
		ok, err := confirm(cmd, fmt.Sprintf(
			"%s was created without Tailscale, so public SSH is the only way to reach it. Revoke anyway?", name))
		if err != nil || !ok {
			return err
		}
	}

	defer func() { err = errors.Join(err, saveFirewallState(dataDir, req.Box, log)) }()

	// A revoked range is no longer a --ttl command's to revoke: if it is
	// granted again, that grant is someone else's.
	if all {
		log.Info("revoking all public SSH", "box", name)

		removed, err := provider.RevokeAllSSH(cmd.Context(), p, req)
		if err != nil {
			return fmt.Errorf("revoking public SSH: %w", explainRefusal(name, err))
		}

		req.Box.TTLGrants = nil

		if len(removed) == 0 {
			_, err := fmt.Fprintf(cmd.ErrOrStderr(), "No public SSH allowances to revoke for %s.\n", name)

			return err
		}

		for _, cidr := range removed {
			if _, err := fmt.Fprintf(out, "Revoked public SSH from %s.\n", cidr); err != nil {
				return err
			}
		}

		return nil
	}

	log.Info("revoking public SSH", "box", name, "cidr", cidr)

	removed, err := provider.RevokeSSH(cmd.Context(), p, req, cidr)
	if err != nil {
		return fmt.Errorf("revoking SSH from %s: %w", cidr, explainRefusal(name, err))
	}

	req.Box.RemoveTTLGrantsFor(cidr)

	// Saying "revoked" for a range that was never allowed would hide a typo
	// while the intended range stays open.
	if !removed {
		_, err := fmt.Fprintf(cmd.ErrOrStderr(),
			"%s was not allowed to reach %s; nothing to revoke. See 'codebox firewall ls %s'.\n",
			cidr, name, name)

		return err
	}

	_, err = fmt.Fprintf(out, "Revoked public SSH from %s.\n", cidr)

	return err
}
