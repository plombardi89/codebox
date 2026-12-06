package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// resolveTailnet finds a machine on the tailnet. It is a variable so tests can
// stand in for the local Tailscale client.
var resolveTailnet = tailnet.Resolve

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

	addr, err := resolveTailnet(ctx, cloudinit.TailscaleHostname(st.Name))

	switch {
	case err == nil:
		return addr, nil

	case errors.Is(err, tailnet.ErrCLINotFound):
		log.Debug("tailscale command not found; using the recorded tailnet name", "host", st.Host())

		return st.Host(), nil

	default:
		return "", err
	}
}

// explainUnreachable adds what to do next to an error about reaching a box.
func explainUnreachable(st *state.Box, err error) error {
	// A box that presents another host key was reached, and the advice
	// about reaching it does not apply: the error explains itself.
	if errors.Is(err, hostkey.ErrMismatch) {
		return err
	}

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
// first waits for SSH to accept a connection, checking the box's host key,
// and pins the key if none was pinned; it takes the box's lock to do so, so a
// command holding the lock must not wait. With public, the box's public IP is
// used whatever its network mode: the break-glass path for a tailnet box
// whose firewall has been opened with 'codebox firewall allow'.
func connectAddress(
	cmd *cobra.Command, dataDir string, st *state.Box, wait time.Duration, public bool, log *slog.Logger,
) (string, error) {
	address := func(ctx context.Context) (string, error) { return boxAddress(ctx, st, log) }

	if public {
		if st.PublicHost() == "" {
			return "", fmt.Errorf("box %q has no public address recorded; run 'codebox ls --refresh'", st.Name)
		}

		address = func(context.Context) (string, error) { return st.PublicHost(), nil }
	}

	if wait > 0 {
		sshDir := datadir.SSHDir(dataDir, st.Name)
		hostKeys := hostkey.NewVerifier(sshDir, st.Name)

		host, err := waitForSSH(cmd.Context(), cmd.ErrOrStderr(), sshkey.PrivateKeyPath(sshDir), hostKeys,
			st.SSHPort, wait, log, address)
		if err != nil {
			if public && !errors.Is(err, hostkey.ErrMismatch) {
				return "", fmt.Errorf("%w; check that the firewall allows this machine with 'codebox firewall ls %s'",
					err, st.Name)
			}

			return "", explainUnreachable(st, err)
		}

		if err := checkProbedVM(dataDir, st, hostKeys.Unpinned(), log); err != nil {
			return "", err
		}

		return host, nil
	}

	host, err := address(cmd.Context())
	if err != nil {
		return "", explainUnreachable(st, err)
	}

	return host, nil
}

// checkProbedVM checks, once a box has been reached, that it still has the
// VM probed describes, and pins key, the host key the box presented if none
// was pinned, or nil.
//
// The check is made under the box's lock, which is waited for a while. A box
// deleted, stopped or rebuilt during the wait is an error: what answered is
// a VM the box no longer has, whose key may be its predecessor's, and whose
// address is not to be connected to. The lock not being had in time is not:
// the box is taken as it was, and a key left unpinned is pinned by the next
// connection, by codebox or ssh. A different key pinned meanwhile is an
// error.
func checkProbedVM(dataDir string, probed *state.Box, key ssh.PublicKey, log *slog.Logger) error {
	name := probed.Name

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	release, err := lockBoxWait(ctx, dataDir, name, log)
	if err != nil {
		log.Warn("could not check the box is unchanged, nor pin its host key; the next connection pins it",
			"name", name, "error", err)

		return nil
	}

	defer release()

	st, err := state.LoadBox(dataDir, name)
	if err != nil || !sameVM(st, probed) {
		return fmt.Errorf("%s: %w, so the VM that answered is not the box's; run the command again",
			name, errVMChanged)
	}

	if key == nil {
		return nil
	}

	return pinHostKey(dataDir, name, key, log)
}

// errVMChanged reports that a box was deleted, stopped or rebuilt while
// codebox waited for SSH on it. What answered is then a VM the box no longer
// has: its host key is not pinned, and the address it answered at is used
// for nothing.
var errVMChanged = errors.New("the box was deleted, stopped or rebuilt while waiting for SSH")

// pinHostKey pins key as a box's host key, if none is pinned. The caller
// holds the box's lock. A key that cannot be written is only reported, as the
// next connection pins it; a different key already pinned is returned.
func pinHostKey(dataDir, name string, key ssh.PublicKey, log *slog.Logger) error {
	err := hostkey.Pin(datadir.SSHDir(dataDir, name), name, key)

	switch {
	case err == nil:
		log.Debug("pinned the box's host key", "name", name, "fingerprint", ssh.FingerprintSHA256(key))

		return nil

	case errors.Is(err, hostkey.ErrMismatch):
		return err

	default:
		log.Warn("could not pin the box's host key; the next connection pins it", "name", name, "error", err)

		return nil
	}
}

// sameVM reports whether the box st still has the VM was describes, as it
// was: the same VM, by the identity its provider gives it, in the same
// status. A box whose VM is not known is not taken for any.
func sameVM(st, was *state.Box) bool {
	return was.VMID != "" && st.VMID == was.VMID && st.Status == was.Status
}

// addPublicFlag registers --public on a command that connects to a box.
func addPublicFlag(cmd *cobra.Command) {
	cmd.Flags().Bool("public", false,
		"connect to the box's public IP instead of over the tailnet; open the firewall first "+
			"with 'codebox firewall allow'")
}

// tailnetAdminURL is where stale machines are removed from a tailnet.
const tailnetAdminURL = "https://login.tailscale.com/admin/machines"

// logoutTailnet logs a box out of the tailnet before its VM is destroyed,
// connecting with the key pair in the box's ssh directory. It is a variable
// so tests can observe it without a box to log out of.
var logoutTailnet = logoutTailnetOverSSH

// leaveTailnet logs a running tailnet box out of the tailnet, best effort,
// before its VM is destroyed. sshDir is the box's ssh directory.
//
// A destroyed VM otherwise stays on the tailnet as an offline machine -- for
// up to an hour if its key was ephemeral, indefinitely if not -- holding its
// name, so its replacement joins as codebox-<name>-1. Logging out removes an
// ephemeral machine at once; a regular one stays listed, logged out, until it
// is removed in the admin console. Either way codebox finds the replacement
// by lookup, so a failure here is reported but never blocks the deletion.
//
// The provider is asked for the box's status first. If it cannot be reached,
// the deletion that follows will fail too, and logging out first would leave
// a running box that nothing can reach.
func leaveTailnet(cmd *cobra.Command, p provider.Provider, req provider.Request, sshDir string, log *slog.Logger) {
	st := req.Box
	if st.Network != state.NetworkTailscale || st.Status != state.StatusUp {
		return
	}

	if !runningPerProvider(cmd.Context(), p, req, log) {
		return
	}

	// A budget of its own, so a slow status check cannot run the clock out
	// on the logout's confirmation.
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()

	if err := logoutTailnet(ctx, st, sshDir, log); err != nil {
		log.Warn("could not log the box out of the tailnet; remove it in the Tailscale admin console",
			"name", st.Name, "admin_console", tailnetAdminURL, "error", err)

		return
	}

	log.Info("logged the box out of the tailnet; if its key was not ephemeral, "+
		"remove the machine in the Tailscale admin console to free its name",
		"name", st.Name, "admin_console", tailnetAdminURL)
}

// runningPerProvider reports whether the provider can be reached and says the
// box is running.
func runningPerProvider(ctx context.Context, p provider.Provider, req provider.Request, log *slog.Logger) bool {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	status, err := liveStatus(ctx, p, req)
	if err != nil {
		log.Warn("not logging the box out of the tailnet: its provider could not be reached",
			"name", req.Box.Name, "error", err)

		return false
	}

	return status == state.StatusUp
}

// liveStatus asks the provider for a box's status. It checks a copy of the
// box, leaving its record alone, with the rest of req as given.
func liveStatus(ctx context.Context, p provider.Provider, req provider.Request) (string, error) {
	live := *req.Box
	live.ProviderData = maps.Clone(req.Box.ProviderData)

	req.Box = &live

	err := p.Status(ctx, req)

	return live.Status, err
}

// Timing of a tailnet logout. Variables for tests.
var (
	// logoutReplyWait bounds the wait for 'tailscale logout' to report
	// back. The reply usually never arrives: the session runs over the
	// tailnet address that logging out removes.
	logoutReplyWait = 5 * time.Second

	// logoutConfirmWait bounds how long the box is watched for leaving the
	// tailnet, and logoutConfirmPoll is how often it is checked.
	logoutConfirmWait = 15 * time.Second
	logoutConfirmPoll = time.Second
)

// logoutTailnetOverSSH runs 'tailscale logout' on the box and confirms the
// box has left the tailnet.
//
// Waiting for the command's exit status alone does not work: logging out
// tears down the tailnet interface the SSH session runs over, so the reply
// usually has no route back. An exit status is used when it does arrive;
// otherwise the local Tailscale client is asked whether the box is still
// online.
//
// The box's host key is checked against the pinned one, but a key seen for
// the first time is not pinned: the VM is about to be destroyed.
func logoutTailnetOverSSH(ctx context.Context, st *state.Box, sshDir string, log *slog.Logger) error {
	host, err := boxAddress(ctx, st, log)
	if err != nil {
		return err
	}

	signer, err := loadSigner(sshkey.PrivateKeyPath(sshDir))
	if err != nil {
		return err
	}

	cfg := sshClientConfig(signer, hostkey.NewVerifier(sshDir, st.Name))

	client, stop, err := dialSSH(ctx, net.JoinHostPort(host, strconv.Itoa(st.SSHPort)), cfg)
	if err != nil {
		return err
	}

	defer stop()
	defer func() { ignoreErr(client.Close()) }()

	session, err := client.NewSession()
	if err != nil {
		return err
	}

	if err := session.Start("sudo tailscale logout"); err != nil {
		return err
	}

	done := make(chan error, 1)

	go func() { done <- session.Wait() }()

	select {
	case err := <-done:
		var exitErr *ssh.ExitError

		switch {
		case err == nil:
			return nil
		case errors.As(err, &exitErr):
			return fmt.Errorf("'tailscale logout' failed: %w", err)
		}

		// The connection dropped, as expected once the box has logged out.

	case <-time.After(logoutReplyWait):

	case <-ctx.Done():
		return ctx.Err()
	}

	return confirmLeftTailnet(ctx, st)
}

// confirmLeftTailnet waits for a box to stop being an online machine on the
// tailnet.
func confirmLeftTailnet(ctx context.Context, st *state.Box) error {
	hostname := cloudinit.TailscaleHostname(st.Name)
	deadline := time.Now().Add(logoutConfirmWait)

	for {
		_, err := resolveTailnet(ctx, hostname)

		switch {
		case errors.Is(err, tailnet.ErrPeerNotOnline):
			return nil
		case errors.Is(err, tailnet.ErrCLINotFound):
			return errors.New("the logout was sent but cannot be confirmed without the tailscale command")
		case err != nil:
			return fmt.Errorf("confirming the logout: %w", err)
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("the box was still online on the tailnet %s after the logout was sent", logoutConfirmWait)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(logoutConfirmPoll):
		}
	}
}

// sshPollInterval is how often waitForSSH retries. A variable for tests.
var sshPollInterval = 5 * time.Second

// waitForSSH polls until an SSH connection with key auth succeeds, for up to
// timeout, and returns the address that worked.
//
// The address is looked up again on every attempt: a box that has just been
// created joins the tailnet some time into its boot, and only then can it be
// found. The box's host key is checked with hostKeys on every attempt, and a
// box that presents another key than the one pinned ends the wait at once:
// it will go on doing so.
func waitForSSH(
	ctx context.Context, progress io.Writer, keyPath string, hostKeys *hostkey.Verifier, port int,
	timeout time.Duration, log *slog.Logger, address func(context.Context) (string, error),
) (string, error) {
	signer, err := loadSigner(keyPath)
	if err != nil {
		return "", err
	}

	deadline := time.Now().Add(timeout)

	var lastErr error

	writeProgress(progress, "Waiting for SSH to become ready...")
	defer writeProgress(progress, "\n")

	for attempt := 1; ; attempt++ {
		host, err := address(ctx)
		if err == nil {
			addr := net.JoinHostPort(host, strconv.Itoa(port))
			log.Debug("waitForSSH attempt", "attempt", attempt, "addr", addr)

			// The configuration is built afresh too: ssh, run meanwhile,
			// may have pinned a key, which decides the key asked for.
			if err = probeSSH(ctx, addr, sshClientConfig(signer, hostKeys)); err == nil {
				writeProgress(progress, " ready")

				return host, nil
			}

			if mismatch, ok := errors.AsType[*hostkey.MismatchError](err); ok {
				return "", mismatch
			}
		}

		lastErr = err

		if ctx.Err() != nil {
			return "", ctx.Err()
		}

		if time.Now().After(deadline) {
			return "", fmt.Errorf("SSH not ready after %s: %w", timeout, lastErr)
		}

		writeProgress(progress, ".")

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(min(sshPollInterval, time.Until(deadline)+time.Millisecond)):
		}
	}
}

// sshClientConfig returns the client configuration for codebox's own SSH
// connections to a box: authenticating with signer, the box's key, and
// checking its host key with hostKeys.
func sshClientConfig(signer ssh.Signer, hostKeys *hostkey.Verifier) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:              state.DefaultUser,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   hostKeys.Check,
		HostKeyAlgorithms: hostKeys.HostKeyAlgorithms(),
		Timeout:           5 * time.Second,
	}
}

// loadSigner reads the private key at keyPath.
func loadSigner(keyPath string) (ssh.Signer, error) {
	keyData, err := os.ReadFile(keyPath) //nolint:gosec // G304: path is built from the data dir and a validated box name.
	if err != nil {
		return nil, fmt.Errorf("reading private key: %w", err)
	}

	signer, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		return nil, fmt.Errorf("parsing private key: %w", err)
	}

	return signer, nil
}

// ignoreErr discards an error that cannot affect the outcome, explicitly.
func ignoreErr(error) {}

// dialSSH opens an SSH client connection. Unlike ssh.Dial it honours ctx, so
// an interrupt does not wait out the dial or the handshake.
func dialSSH(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, func(), error) {
	dialer := net.Dialer{Timeout: cfg.Timeout}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}

	// Closing the connection is how an interrupt aborts it; its own error is
	// irrelevant, since the caller reports ctx.Err().
	stop := context.AfterFunc(ctx, func() { ignoreErr(conn.Close()) })

	if err := conn.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		stop()

		return nil, nil, errors.Join(err, conn.Close())
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		stop()

		return nil, nil, errors.Join(err, conn.Close())
	}

	// The handshake deadline must not cut off a command that follows it.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		stop()

		return nil, nil, errors.Join(err, conn.Close())
	}

	return ssh.NewClient(c, chans, reqs), func() { stop() }, nil
}

// probeSSH completes one SSH handshake with key authentication.
func probeSSH(ctx context.Context, addr string, cfg *ssh.ClientConfig) error {
	client, stop, err := dialSSH(ctx, addr, cfg)
	if err != nil {
		return err
	}

	defer stop()

	return client.Close()
}
