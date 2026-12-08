package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/cloudinit"
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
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
// For a tailnet box with a public address, that includes the break-glass
// path; a box with none, such as a local container, has none.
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

	if st.Network != state.NetworkTailscale || st.PublicHost() == "" {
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

// breakGlassPort is the port sshd answers on, with the box's key, on a box
// whose tailnet address is reached with Tailscale SSH: its public address,
// through its cloud firewall, is the break-glass path, should the tailnet be
// unavailable. A variable for tests.
var breakGlassPort = state.DefaultSSHPort

// routeAccess returns how the box st is reached over the route public says:
// its usual one, or, with public, its public address. A box reached with
// Tailscale SSH over the tailnet is reached there by sshd, with its key,
// which only the machine that created it has.
func routeAccess(st *state.Box, public bool) sshconfig.Access {
	if public && st.TailscaleSSH {
		return sshconfig.Access{Port: breakGlassPort}
	}

	return sshconfig.BoxAccess(st)
}

// connectAddress returns the address to connect to a box at, for ssh to
// connect to, and makes sure the box's host key is pinned first: ssh checks
// it strictly, and pins none itself.
//
// With wait > 0 it first waits for SSH to accept a connection, checking the
// box's host key, and pins the key if none was pinned. Without, a box with no
// key pinned is reached once to pin it. The box's lock is taken to pin the
// key, so a command holding the lock must not call this. With public, the
// box's public IP is used whatever its network mode: the break-glass path for
// a tailnet box whose firewall has been opened with 'codebox firewall allow',
// reached as routeAccess says.
func connectAddress(
	cmd *cobra.Command, dataDir string, st *state.Box, wait time.Duration, public bool, log *slog.Logger,
) (string, error) {
	address := func(ctx context.Context) (string, error) { return boxAddress(ctx, st, log) }
	access := routeAccess(st, public)

	if public {
		host, err := publicAddress(st)
		if err != nil {
			return "", err
		}

		address = func(context.Context) (string, error) { return host, nil }
	}

	unreachable := func(err error) error {
		if public && !errors.Is(err, hostkey.ErrMismatch) {
			return fmt.Errorf("%w; check that the firewall allows this machine with 'codebox firewall ls %s'",
				err, st.Name)
		}

		return explainUnreachable(st, err)
	}

	if wait > 0 {
		sshDir := datadir.SSHDir(dataDir, st.Name)
		hostKeys := hostkey.NewVerifier(sshDir, st.Name)

		host, err := waitForSSH(cmd.Context(), cmd.ErrOrStderr(), sshkey.PrivateKeyPath(sshDir), hostKeys,
			access, wait, log, address)
		if err != nil {
			return "", unreachable(err)
		}

		if err := checkProbedVM(cmd.Context(), dataDir, st, hostKeys.Unpinned(), log); err != nil {
			return "", err
		}

		return host, nil
	}

	host, err := address(cmd.Context())
	if err != nil {
		return "", explainUnreachable(st, err)
	}

	if err := pinFirst(cmd.Context(), dataDir, st, host, access, log); err != nil {
		if errors.Is(err, errNotReachedToPin) {
			return "", unreachable(err)
		}

		return "", err
	}

	return host, nil
}

// publicAddress returns the box's public address, for the break-glass path.
func publicAddress(st *state.Box) (string, error) {
	if st.PublicHost() == "" {
		return "", fmt.Errorf("box %q has no public address recorded; run 'codebox ls --refresh'", st.Name)
	}

	return st.PublicHost(), nil
}

// checkPublicAddress refuses --public for a box whose provider gives it no
// public address, and so no firewall to open one: a box reached only over
// the tailnet. A provider not registered here is left for the address
// lookup that follows to explain.
func checkPublicAddress(reg *provider.Registry, st *state.Box) error {
	p, err := reg.Get(st.Provider)
	if err != nil {
		return nil //nolint:nilerr // The lookup of the box's address reports it.
	}

	if _, ok := p.(provider.FirewallStore); !ok {
		return fmt.Errorf("codebox %q runs on %s, which gives a box no public address for --public to "+
			"connect to: %w; the box is reached only over the tailnet", st.Name, p.Name(), errNoFirewall)
	}

	return nil
}

// errNotReachedToPin reports that a box with no host key pinned could not be
// reached to pin one. ssh, which checks the key strictly and pins none
// itself, refuses the box until one is.
var errNotReachedToPin = errors.New("its host key is not pinned yet, and it could not be reached to pin it")

// pinFirst pins the host key of a box with none pinned, before ssh connects
// to it at host, as access says. The box is reached once, without its lock,
// and the key it presents is pinned under the lock, if the box still has the
// VM st describes. A box that cannot be reached is an errNotReachedToPin.
func pinFirst(
	ctx context.Context, dataDir string, st *state.Box, host string, access sshconfig.Access, log *slog.Logger,
) error {
	sshDir := datadir.SSHDir(dataDir, st.Name)

	pinned, err := hostkey.Pinned(sshDir, st.Name)
	if err != nil || pinned {
		return err
	}

	auth, err := sshAuth(sshkey.PrivateKeyPath(sshDir), access)
	if err != nil {
		return err
	}

	hostKeys := hostkey.NewVerifier(sshDir, st.Name)
	addr := net.JoinHostPort(host, strconv.Itoa(access.Port))

	log.Debug("reaching the box to pin its host key", "name", st.Name, "addr", addr)

	if err := probeSSH(ctx, sshNetwork(access), addr, sshClientConfig(auth, hostKeys)); err != nil {
		// Another command may have pinned another key meanwhile.
		if mismatch, ok := errors.AsType[*hostkey.MismatchError](err); ok {
			return mismatch
		}

		return fmt.Errorf("%s: %w: %w", st.Name, errNotReachedToPin, err)
	}

	return checkProbedVM(ctx, dataDir, st, hostKeys.Unpinned(), log)
}

// checkProbedVM checks, once a box has been reached, that it still has the
// VM probed describes, and pins key, the host key the box presented if none
// was pinned, or nil.
//
// The check is made under the box's lock, which is waited for a while. A box
// deleted, stopped or rebuilt during the wait is an error: what answered is
// a VM the box no longer has, whose key may be its predecessor's, and whose
// address is not to be connected to. With no key to pin, the lock not being
// had in time is not: the box is taken as it was. A key that cannot be
// pinned, for want of the lock or otherwise, is an error, as is a different
// key pinned meanwhile.
func checkProbedVM(ctx context.Context, dataDir string, probed *state.Box, key ssh.PublicKey, log *slog.Logger) error {
	name := probed.Name

	// The box was reached, so its key is worth pinning even if the command
	// is interrupted now: the wait for the lock has a deadline of its own.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	release, err := lockBoxWait(ctx, dataDir, name, log)

	switch {
	case err != nil && key != nil:
		return notPinnedError(dataDir, name, err)

	case err != nil:
		log.Warn("could not check the box is unchanged", "name", name, "error", err)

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

// errNotPinned reports that the host key a box presented, the first time it
// was reached, could not be pinned. ssh checks the key strictly and pins none
// itself, so it would refuse the box: this fails the command, rather than
// leave the key to be pinned later.
var errNotPinned = errors.New("ssh connects to a box only once its host key is pinned")

// notPinnedError explains err, which kept the host key of the box name from
// being pinned, as an errNotPinned.
func notPinnedError(dataDir, name string, err error) error {
	return fmt.Errorf("pinning the host key of %s in %s: %w; %w",
		name, hostkey.Path(datadir.SSHDir(dataDir, name)), err, errNotPinned)
}

// pinHostKey pins key as a box's host key, if none is pinned. The caller
// holds the box's lock. A different key already pinned is a MismatchError,
// and a key that cannot be written an errNotPinned.
func pinHostKey(dataDir, name string, key ssh.PublicKey, log *slog.Logger) error {
	err := hostkey.Pin(datadir.SSHDir(dataDir, name), name, key)

	switch {
	case err == nil:
		log.Debug("pinned the box's host key", "name", name, "fingerprint", ssh.FingerprintSHA256(key))

		return nil

	case errors.Is(err, hostkey.ErrMismatch):
		return err

	default:
		return fmt.Errorf("%w; %w", err, errNotPinned)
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

// sshPollInterval is how often waitForSSH retries. A variable for tests.
var sshPollInterval = 5 * time.Second

// waitForSSH polls until the box is ready, for up to timeout, and returns the
// address that worked. A box is ready once an SSH connection to it, made as
// access says, succeeds; on a box reached with Tailscale SSH, which answers as
// soon as the box joins the tailnet, once the box has finished booting, too.
// Such a box's services are then waited for as well, while the wait lasts.
//
// The address is looked up again on every attempt: a box that has just been
// created joins the tailnet some time into its boot, and only then can it be
// found. The box's host key is checked with hostKeys on every attempt, and a
// box that presents another key than the one pinned ends the wait at once:
// it will go on doing so.
func waitForSSH(
	ctx context.Context, progress io.Writer, keyPath string, hostKeys *hostkey.Verifier, access sshconfig.Access,
	timeout time.Duration, log *slog.Logger, address func(context.Context) (string, error),
) (string, error) {
	auth, err := sshAuth(keyPath, access)
	if err != nil {
		return "", err
	}

	deadline := time.Now().Add(timeout)

	// A key exchange that stalled is reported even if a later attempt
	// failed otherwise: it says what is wrong, where a refused or timed out
	// connection does not.
	var lastErr, stalled error

	writeProgress(progress, "Waiting for SSH to become ready...")
	defer writeProgress(progress, "\n")

	for attempt := 1; ; attempt++ {
		host, err := readyAttempt(ctx, attempt, attemptDeadline(deadline, timeout), auth, hostKeys, access, log, address)

		// A box reached as the command was interrupted is not ready: the
		// wait for its services, which may run to its end, is not required.
		if err == nil && ctx.Err() == nil {
			writeProgress(progress, " ready")

			return host, nil
		}

		if mismatch, ok := errors.AsType[*hostkey.MismatchError](err); ok {
			return "", mismatch
		}

		lastErr = err

		if errors.Is(err, errKeyExchangeStalled) {
			stalled = err
		}

		if ctx.Err() != nil {
			return "", ctx.Err()
		}

		if time.Now().After(deadline) {
			if stalled != nil && !errors.Is(lastErr, errKeyExchangeStalled) {
				lastErr = fmt.Errorf("%w; before that, %w", lastErr, stalled)
			}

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

// bootGrace is how long an attempt to reach a box that starts as the wait
// for it ends is given, at the most: the box may answer in that time, as
// its connection did. A variable for tests.
var bootGrace = 5 * time.Second

// attemptDeadline returns when an attempt to reach a box that starts now
// must end: as the wait does, at deadline, or, for an attempt that starts
// as the wait ends, a moment after -- no more than bootGrace, nor than the
// whole wait, timeout, after deadline, however late it starts.
func attemptDeadline(deadline time.Time, timeout time.Duration) time.Time {
	grace := min(bootGrace, timeout)
	end := time.Now().Add(grace)

	switch latest := deadline.Add(grace); {
	case end.After(latest):
		return latest
	case end.After(deadline):
		return end
	default:
		return deadline
	}
}

// readyAttempt makes one attempt to reach the box, as access says, at the
// address address looks up, by deadline, and returns that address if the
// box is ready.
func readyAttempt(
	ctx context.Context, attempt int, deadline time.Time, auth []ssh.AuthMethod, hostKeys *hostkey.Verifier,
	access sshconfig.Access, log *slog.Logger, address func(context.Context) (string, error),
) (string, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	host, err := address(ctx)
	if err != nil {
		return "", err
	}

	addr := net.JoinHostPort(host, strconv.Itoa(access.Port))
	log.Debug("waitForSSH attempt", "attempt", attempt, "addr", addr)

	// The configuration is built afresh too: ssh, run meanwhile, may have
	// pinned a key, which decides the key asked for.
	if err := probeReady(ctx, addr, sshClientConfig(auth, hostKeys), access, log); err != nil {
		return "", err
	}

	return host, nil
}

// probeReady makes one SSH connection to the box at addr, as access says,
// and, on a box reached with Tailscale SSH, waits until ctx is done for the
// box to finish booting, and then for its services.
func probeReady(ctx context.Context, addr string, cfg *ssh.ClientConfig, access sshconfig.Access, log *slog.Logger) error {
	client, stop, err := dialSSH(ctx, sshNetwork(access), addr, cfg)
	if err != nil {
		return err
	}

	defer stop()

	if access.TailscaleSSH {
		if err := awaitBoot(ctx, client, log); err != nil {
			ignoreErr(client.Close())

			return err
		}

		// The box is up: its services are waited for, but not required,
		// and the connection's end, whenever the wait closed it, is not.
		awaitServices(ctx, client, log)
		ignoreErr(client.Close())

		return nil
	}

	return client.Close()
}

// serviceCheck returns the command that waits until url answers.
func serviceCheck(url string) string {
	return "until curl -fsS -o /dev/null " + url + "; do sleep 1; done"
}

// awaitServices waits, over client, until each service every box runs
// answers on its health endpoint, or ctx is done, which closes client. A
// service that has not answered by the end of the wait is only warned of:
// the box is up, and the service may still be starting, as Paseo is for
// some seconds after a box boots. Each is asked at once, so that one that
// never answers costs another none of the wait.
func awaitServices(ctx context.Context, client *ssh.Client, log *slog.Logger) {
	stop := context.AfterFunc(ctx, func() { ignoreErr(client.Close()) })
	defer stop()

	services := boxsetup.Services()
	answered := make([]bool, len(services))

	var wg sync.WaitGroup

	for i, svc := range services {
		wg.Go(func() { answered[i] = runOnBox(client, serviceCheck(svc.Health)) == nil })
	}

	wg.Wait()

	// An interrupted wait says nothing of the services.
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}

	for i, svc := range services {
		if !answered[i] {
			log.Warn("a service on the box is not answering yet; it may still be starting",
				"service", svc.Unit, "health", svc.Health)
		}
	}
}

// runOnBox runs command over client, in a session of its own.
func runOnBox(client *ssh.Client, command string) error {
	session, err := client.NewSession()
	if err != nil {
		return err
	}

	defer func() { ignoreErr(session.Close()) }()

	return session.Run(command)
}

// bootCheck is the command that waits for a box to finish booting, and then
// reports how it went.
const bootCheck = "systemctl is-system-running --wait"

// errStillBooting reports a box that answered over Tailscale SSH, but had not
// finished booting when the wait for it ended.
var errStillBooting = errors.New("the box answered over Tailscale SSH, but had not finished booting")

// awaitBoot waits, over client, until the box has finished booting, or ctx
// is done, which closes client. A box with a service that failed to start
// has booted, and is ready: a warning says which command lists them.
func awaitBoot(ctx context.Context, client *ssh.Client, log *slog.Logger) error {
	stop := context.AfterFunc(ctx, func() { ignoreErr(client.Close()) })
	defer stop()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("opening a session to check the box has booted: %w", err)
	}

	defer func() { ignoreErr(session.Close()) }()

	out, err := session.Output(bootCheck)

	switch system := strings.TrimSpace(string(out)); {
	case system == "running":
		return nil

	case system == "degraded":
		log.Warn("the box has booted, but some of its services failed to start; " +
			"'systemctl --failed' on the box lists them")

		return nil

	case ctx.Err() != nil:
		return errStillBooting

	case system != "":
		return fmt.Errorf("the box reports its system as %q rather than running", system)

	default:
		return fmt.Errorf("checking the box has booted with %q: %w", bootCheck, err)
	}
}

// sshAuth returns how codebox's own SSH connections log in to a box reached
// as access says: with the box's key, at keyPath, or, with Tailscale SSH,
// which logs this tailnet machine in, with none.
func sshAuth(keyPath string, access sshconfig.Access) ([]ssh.AuthMethod, error) {
	if access.TailscaleSSH {
		return nil, nil
	}

	signer, err := loadSigner(keyPath)
	if err != nil {
		return nil, err
	}

	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
}

// sshNetwork returns the network codebox's own SSH connections to a box
// reached as access says are made on: for a box reached with Tailscale SSH,
// IPv4 alone, as ssh's are; see sshconfig.Access.
func sshNetwork(access sshconfig.Access) string {
	if access.TailscaleSSH {
		return "tcp4"
	}

	return "tcp"
}

// sshClientConfig returns the client configuration for codebox's own SSH
// connections to a box: logging in with auth, and checking its host key with
// hostKeys.
func sshClientConfig(auth []ssh.AuthMethod, hostKeys *hostkey.Verifier) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:              state.DefaultUser,
		Auth:              auth,
		HostKeyCallback:   hostKeys.Check,
		HostKeyAlgorithms: hostKeys.HostKeyAlgorithms(),
		Timeout:           sshHandshakeTimeout,
	}
}

// sshHandshakeTimeout is how long codebox's own SSH connections are given to
// connect, and to complete their handshake. A variable for tests.
var sshHandshakeTimeout = 5 * time.Second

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

// errKeyExchangeStalled reports a box that answered an SSH connection, but
// whose key exchange then stalled. The key exchange sends the connection's
// first large packets, and a link on the way that carries only smaller ones
// loses them, so this is almost always an MTU problem.
var errKeyExchangeStalled = errors.New("the box answered, but the SSH key exchange stalled; this is " +
	"usually an MTU problem: a link between here and the box carries smaller packets than are sent " +
	"over it, and the larger ones are lost")

// heardConn is a connection that records whether anything has been read from
// it.
type heardConn struct {
	net.Conn

	heard atomic.Bool
}

func (c *heardConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.heard.Store(true)
	}

	return n, err
}

// dialSSH opens an SSH client connection on network, "tcp" or "tcp4". Unlike
// ssh.Dial it honors ctx, so an interrupt does not wait out the dial or the
// handshake. A handshake that times out after the box has answered, but
// before it has presented its host key, is an errKeyExchangeStalled, whether
// its own timeout ended it or ctx's deadline did.
func dialSSH(ctx context.Context, network, addr string, cfg *ssh.ClientConfig) (*ssh.Client, func(), error) {
	dialer := net.Dialer{Timeout: cfg.Timeout}

	raw, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, nil, err
	}

	conn := &heardConn{Conn: raw}

	// Closing the connection is how an interrupt aborts it; its own error is
	// irrelevant, since the caller reports ctx.Err().
	stop := context.AfterFunc(ctx, func() { ignoreErr(conn.Close()) })

	if err := conn.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		stop()

		return nil, nil, errors.Join(err, conn.Close())
	}

	// The host key is checked once the key exchange is done.
	var exchanged atomic.Bool

	keyed := *cfg
	keyed.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		exchanged.Store(true)

		return cfg.HostKeyCallback(hostname, remote, key)
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &keyed)
	if err != nil {
		stop()

		if conn.heard.Load() && !exchanged.Load() {
			switch {
			case errors.Is(err, os.ErrDeadlineExceeded):
				err = fmt.Errorf("%w (%w)", errKeyExchangeStalled, err)

			// ctx's deadline closed the connection, which is all err says.
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				err = fmt.Errorf("%w (%w)", errKeyExchangeStalled, ctx.Err())
			}
		}

		return nil, nil, errors.Join(err, conn.Close())
	}

	// The handshake deadline must not cut off a command that follows it.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		stop()

		return nil, nil, errors.Join(err, conn.Close())
	}

	return ssh.NewClient(c, chans, reqs), func() { stop() }, nil
}

// probeSSH completes one SSH handshake, on network.
func probeSSH(ctx context.Context, network, addr string, cfg *ssh.ClientConfig) error {
	client, stop, err := dialSSH(ctx, network, addr, cfg)
	if err != nil {
		return err
	}

	defer stop()

	return client.Close()
}
