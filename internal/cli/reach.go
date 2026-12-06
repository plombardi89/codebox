package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// resolveTailnet finds a machine on the tailnet. It is a variable so tests can
// stand in for the local Tailscale client.
//
//nolint:gochecknoglobals // Test seam.
var resolveTailnet = func(ctx context.Context, hostname string) (tailnet.Peer, error) {
	return tailnet.NewResolver().Resolve(ctx, hostname)
}

// boxAddress returns the address to reach a box at right now.
//
// A tailnet box is looked up through the local Tailscale client by the
// hostname it asked for, which finds it even when the tailnet renamed it --
// as happens to a recreated box while its predecessor still holds the name.
// Without the Tailscale CLI the recorded name is used instead.
func boxAddress(ctx context.Context, st *state.Box, log *slog.Logger) (string, error) {
	if st.Network != state.NetworkTailscale {
		if st.IP == "" {
			return "", fmt.Errorf("box %q has no public address recorded; run 'codebox ls --refresh'", st.Name)
		}

		return st.IP, nil
	}

	peer, err := resolveTailnet(ctx, cloudinit.TailscaleHostname(st.Name))

	switch {
	case err == nil:
		return peer.Address, nil

	case errors.Is(err, tailnet.ErrCLINotFound):
		log.Debug("tailscale command not found; using the recorded tailnet name", "host", st.Host())

		return st.Host(), nil

	default:
		return "", err
	}
}

// explainUnreachable adds what to do next to an error about reaching a box.
func explainUnreachable(st *state.Box, err error) error {
	var hint string

	switch {
	case errors.Is(err, tailnet.ErrNotRunning):
		hint = "connect this machine to the tailnet the box joins"
	case errors.Is(err, tailnet.ErrPeerNotOnline):
		hint = "the box is not on the tailnet: it may still be booting, or its Tailscale auth key may " +
			"have been invalid, expired or awaiting approval in the admin console"
	case errors.Is(err, tailnet.ErrAmbiguousPeer):
		hint = "another machine on the tailnet uses the same hostname; remove the stale one in the " +
			"Tailscale admin console"
	}

	if st.Network != state.NetworkTailscale {
		if hint == "" {
			return err
		}

		return fmt.Errorf("%w; %s", err, hint)
	}

	breakGlass := fmt.Sprintf("if the tailnet is unavailable, open public SSH with 'codebox firewall allow %s' "+
		"and connect with 'codebox ssh %s --public'", st.Name, st.Name)

	if hint == "" {
		return fmt.Errorf("%w; %s", err, breakGlass)
	}

	return fmt.Errorf("%w; %s, and %s", err, hint, breakGlass)
}

// connectAddress returns the address to connect to a box at. With wait > 0 it
// first waits for SSH to accept a connection. With public, the box's public
// IP is used whatever its network mode: the break-glass path for a tailnet box
// whose firewall has been opened with 'codebox firewall allow'.
func connectAddress(
	cmd *cobra.Command, st *state.Box, keyPath string, wait time.Duration, public bool, log *slog.Logger,
) (string, error) {
	address := func(ctx context.Context) (string, error) { return boxAddress(ctx, st, log) }

	if public {
		if st.PublicHost() == "" {
			return "", fmt.Errorf("box %q has no public address recorded; run 'codebox ls --refresh'", st.Name)
		}

		address = func(context.Context) (string, error) { return st.PublicHost(), nil }
	}

	if wait > 0 {
		host, err := waitForSSH(cmd.Context(), cmd.ErrOrStderr(), keyPath, st.SSHPort, wait, log, address)
		if err != nil {
			if public {
				return "", fmt.Errorf("%w; check that the firewall allows this machine with 'codebox firewall ls %s'",
					err, st.Name)
			}

			return "", explainUnreachable(st, err)
		}

		return host, nil
	}

	host, err := address(cmd.Context())
	if err != nil {
		return "", explainUnreachable(st, err)
	}

	return host, nil
}

// addPublicFlag registers --public on a command that connects to a box.
func addPublicFlag(cmd *cobra.Command) {
	cmd.Flags().Bool("public", false,
		"connect to the box's public IP instead of over the tailnet; open the firewall first "+
			"with 'codebox firewall allow'")
}
