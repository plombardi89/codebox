package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// readTailnet reads this machine's view of the tailnet. It is a variable so
// tests can stand in for the local Tailscale client.
var readTailnet = tailnet.Read

// boxSSHPort is the port Tailscale SSH answers on, on a box's tailnet
// address. A variable for tests, whose servers listen where they can.
var boxSSHPort = 22

// findMachine returns the box name's machine on the tailnet as it is now:
// the one online machine with the box's hostname and tag, but for those
// exclude names (see tailnet.Status.Box).
func findMachine(ctx context.Context, name string, exclude []string) (*tailnet.Peer, error) {
	st, err := readTailnet(ctx)
	if err != nil {
		return nil, err
	}

	return st.Box(name, tailnet.Tag(), exclude)
}

// explainUnreachable adds what to do next to an error about reaching the box
// name.
func explainUnreachable(name string, err error) error {
	var hint string

	switch {
	case errors.Is(err, tailnet.ErrCLINotFound), errors.Is(err, tailnet.ErrNotRunning):
		hint = "a box is reached over the tailnet alone: install Tailscale on this machine, and connect it to " +
			"the tailnet the box joins"
	case errors.Is(err, tailnet.ErrPeerNotOnline):
		hint = fmt.Sprintf("the box is not on the tailnet: it may be stopped ('codebox up %s' starts it), "+
			"still booting, or its Tailscale auth key may have been invalid, expired or awaiting approval in "+
			"the admin console", name)
	case errors.Is(err, tailnet.ErrAmbiguousPeer):
		hint = "remove the stale machine in the Tailscale admin console"
	case errors.Is(err, tailnet.ErrUntagged):
		hint = fmt.Sprintf("if your boxes' auth key gives them another tag, set %s to it", tailnet.TagEnv)
	}

	if hint == "" {
		return err
	}

	return fmt.Errorf("%w; %s", err, hint)
}

// connectBox finds the box name's machine on the tailnet, for ssh to connect
// to, and records it, as recordMachine does. With wait > 0 it first waits
// for the box to be ready, as waitForSSH does; a box whose setup failed is
// connected to all the same: it is up, and connecting to it is how to find
// out why.
func connectBox(
	cmd *cobra.Command, dataDir, name string, wait time.Duration, log *slog.Logger,
) (*tailnet.Peer, error) {
	find := func(ctx context.Context) (*tailnet.Peer, error) { return findMachine(ctx, name, nil) }

	var (
		peer *tailnet.Peer
		err  error
	)

	if wait > 0 {
		peer, err = waitForSSH(cmd.Context(), cmd.ErrOrStderr(), wait, log, find)

		if errors.Is(err, errSetupFailed) {
			log.Warn("connecting all the same", "name", name, "error", err)

			err = nil
		}
	} else {
		peer, err = find(cmd.Context())
	}

	if err != nil {
		return nil, explainUnreachable(name, err)
	}

	if err := recordMachine(dataDir, name, peer); err != nil {
		return nil, err
	}

	return peer, nil
}

// recordMachine points the box name's entry in codebox's ssh_config at its
// machine, peer, and records the host keys the tailnet says peer has in
// codebox's known_hosts, in place of any its earlier machines had: ssh
// checks the key the box presents against them, and connects to nothing
// else.
func recordMachine(dataDir, name string, peer *tailnet.Peer) error {
	keys, err := peer.PublicKeys()
	if err != nil {
		return err
	}

	if err := sshconfig.WriteBox(dataDir, name, peer.Address(), peer.ID, keys); err != nil {
		return fmt.Errorf("writing the box's SSH config entry: %w", err)
	}

	return nil
}

// sshPollInterval is how often waitForSSH retries. A variable for tests.
var sshPollInterval = 5 * time.Second

// waitForSSH polls until the box is ready, for up to timeout, and returns
// its machine on the tailnet, as find finds it. A box is ready once it
// answers over Tailscale SSH, which it does as soon as it joins the tailnet,
// and has finished booting; its services are then waited for as well, while
// the wait lasts.
//
// The machine is looked up again on every attempt: a box that has just been
// created joins the tailnet some time into its boot, and only then can it be
// found. The host key the box presents is checked against those the tailnet
// says its machine has, and one that is not among them ends the wait at
// once. On a box cloud-init set up, the wait asks cloud-init how the setup
// went, too: one that failed ends the wait at once, as an errSetupFailed,
// with the box's machine.
func waitForSSH(
	ctx context.Context, progress io.Writer, timeout time.Duration, log *slog.Logger,
	find func(context.Context) (*tailnet.Peer, error),
) (*tailnet.Peer, error) {
	deadline := time.Now().Add(timeout)

	// A key exchange that stalled, or a login the box refused, is reported
	// even if a later attempt failed otherwise: it says what is wrong, where
	// a refused or timed out connection does not.
	var lastErr, stalled, refused error

	writeProgress(progress, "Waiting for SSH to become ready...")
	defer writeProgress(progress, "\n")

	for attempt := 1; ; attempt++ {
		peer, err := readyAttempt(ctx, attempt, attemptDeadline(deadline, timeout), log, find)

		// A box reached as the command was interrupted is not ready: the
		// wait for its services, which may run to its end, is not required.
		if err == nil && ctx.Err() == nil {
			writeProgress(progress, " ready")

			return peer, nil
		}

		if errors.Is(err, errHostKeyNotListed) {
			return nil, err
		}

		if errors.Is(err, errSetupFailed) && ctx.Err() == nil {
			writeProgress(progress, " up, but its setup failed")

			return peer, err
		}

		lastErr = err

		if errors.Is(err, errKeyExchangeStalled) {
			stalled = err
		}

		if errors.Is(err, errLoginRefused) {
			refused = err
		}

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if time.Now().After(deadline) {
			for _, earlier := range []struct{ err, kind error }{{refused, errLoginRefused}, {stalled, errKeyExchangeStalled}} {
				if earlier.err != nil && !errors.Is(lastErr, earlier.kind) {
					lastErr = fmt.Errorf("%w; before that, %w", lastErr, earlier.err)
				}
			}

			return nil, fmt.Errorf("SSH not ready after %s: %w", timeout, lastErr)
		}

		writeProgress(progress, ".")

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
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

// readyAttempt makes one attempt to reach the box's machine, as find finds
// it, by deadline, and returns the machine if the box is ready, or if it is
// up but its setup failed.
func readyAttempt(
	ctx context.Context, attempt int, deadline time.Time, log *slog.Logger,
	find func(context.Context) (*tailnet.Peer, error),
) (*tailnet.Peer, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	peer, err := find(ctx)
	if err != nil {
		return nil, err
	}

	// A box that has just joined may not advertise its keys yet.
	keys, err := peer.PublicKeys()
	if err != nil {
		return nil, err
	}

	addr := net.JoinHostPort(peer.Address(), strconv.Itoa(boxSSHPort))
	log.Debug("waitForSSH attempt", "attempt", attempt, "addr", addr, "node", peer.ID)

	if err := probeReady(ctx, addr, sshClientConfig(peer, keys), log); err != nil {
		if errors.Is(err, errSetupFailed) {
			return peer, err
		}

		return nil, err
	}

	return peer, nil
}

// probeReady makes one SSH connection to the box at addr, and waits until
// ctx is done for the box to finish booting, checks how its setup went, if
// cloud-init set it up, and waits for its services.
func probeReady(ctx context.Context, addr string, cfg *ssh.ClientConfig, log *slog.Logger) error {
	client, stop, err := dialSSH(ctx, "tcp4", addr, cfg)
	if err != nil {
		return err
	}

	defer stop()

	if err := awaitBoot(ctx, client, log); err != nil {
		ignoreErr(client.Close())

		return err
	}

	cloudInit, err := setUpByCloudInit(ctx, client)
	if err == nil && cloudInit {
		err = checkSetup(ctx, client)
	}

	if err != nil {
		ignoreErr(client.Close())

		return err
	}

	// The box is up: its services are waited for, but not required, and the
	// connection's end, whenever the wait closed it, is not.
	awaitServices(ctx, client, log)
	ignoreErr(client.Close())

	return nil
}

// setUpByCloudInit asks the box, over client, whether cloud-init set it up:
// whether it is not a podman box. It is decided on the box, so that a box
// only the tailnet knows of is waited for as any other.
func setUpByCloudInit(ctx context.Context, client *ssh.Client) (bool, error) {
	stop := context.AfterFunc(ctx, func() { ignoreErr(client.Close()) })
	defer stop()

	err := runOnBox(client, "test -e "+boxsetup.PodmanMarker)

	exit, exited := errors.AsType[*ssh.ExitError](err)

	switch {
	case err == nil:
		return false, nil
	case exited && exit.ExitStatus() == 1:
		return true, nil
	default:
		return false, fmt.Errorf("asking the box how it was set up: %w", err)
	}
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

// setupCheck is the command that reports how cloud-init set a box up, as
// JSON, once it is done. It is run as root: cloud-init reads files of its
// own to report anything, and, run as dev, fails without a word on its
// standard output.
const setupCheck = "sudo -n cloud-init status --wait --format json"

// setupFailures is the command that says which of a VM's required setup
// steps failed, as its cloud-init document reports them.
const setupFailures = "sudo -n grep -h 'codebox setup failed' /var/log/cloud-init-output.log | tail -n 1"

// errSetupFailed reports a box that has booted, and answers, but whose
// setup failed: some of what every box has, or of the way in should the
// tailnet be unavailable, may be missing.
var errSetupFailed = errors.New("the box is up, but its setup failed")

// checkSetup asks the box, over client, how cloud-init set it up, once it has
// booted, waiting for cloud-init to be done, and reports a setup that failed
// as an errSetupFailed, with the steps that failed, where the box says. Any
// other answer than one that it is done -- none, one that cannot be read,
// another status, or one its exit status contradicts -- is an error, and the
// box is asked again: it is not taken for set up.
func checkSetup(ctx context.Context, client *ssh.Client) error {
	stop := context.AfterFunc(ctx, func() { ignoreErr(client.Close()) })
	defer stop()

	out, err := outputOnBox(client, setupCheck)

	// cloud-init's exit status says what its report does, which is read: an
	// error without one is the session's.
	exit, exited := errors.AsType[*ssh.ExitError](err)
	if err != nil && !exited {
		return fmt.Errorf("asking the box how its setup went: %w", err)
	}

	code := 0
	if exited {
		code = exit.ExitStatus()
	}

	var status struct {
		Status string   `json:"status"`
		Errors []string `json:"errors"`
	}

	if jsonErr := json.Unmarshal(out, &status); jsonErr != nil {
		return fmt.Errorf("reading cloud-init's status, %q: %w", fromBox(out), jsonErr)
	}

	// cloud-init exits 0 for a setup that is done, 2 for one done with
	// errors it recovered from, and 1 for one that failed.
	switch {
	case status.Status == "done" && (code == 0 || code == 2):
		return nil
	case status.Status == "error":
	default:
		return fmt.Errorf("cloud-init reports the box's setup as %q, and exits with %d", fromBox([]byte(status.Status)), code)
	}

	detail := strings.Join(status.Errors, "; ")
	if failures, err := outputOnBox(client, setupFailures); err == nil && len(bytes.TrimSpace(failures)) > 0 {
		detail = string(failures)
	}

	return fmt.Errorf("%w: %s; /var/log/cloud-init-output.log on the box says why", errSetupFailed,
		cmp.Or(fromBox([]byte(detail)), "cloud-init reports an error"))
}

// fromBoxLimit is how much of what a box says codebox repeats.
const fromBoxLimit = 300

// fromBox returns text the box sent, to be shown here, on one line: its
// control characters as escapes, so that it cannot act on the terminal, and
// no more than fromBoxLimit bytes of it.
func fromBox(text []byte) string {
	text = bytes.TrimSpace(text)
	if len(text) > fromBoxLimit {
		text = append(bytes.Clone(text[:fromBoxLimit]), "..."...)
	}

	return strings.Join(strings.Fields(string(neutralize(text))), " ")
}

// outputLimit is how much of a command's output on a box codebox keeps.
const outputLimit = 64 << 10

// outputOnBox runs command over client, in a session of its own, and returns
// its standard output, no more than outputLimit bytes of it.
func outputOnBox(client *ssh.Client, command string) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}

	defer func() { ignoreErr(session.Close()) }()

	var out limitedBuffer

	session.Stdout = &out
	err = session.Run(command)

	return out.Bytes(), err
}

// limitedBuffer keeps the first outputLimit bytes written to it, and takes
// the rest without keeping them, so that what writes them is not held up.
type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := outputLimit - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(room, len(p))])
	}

	return len(p), nil
}

// errHostKeyNotListed reports a box that presented a host key its machine
// does not advertise on the tailnet: whatever answered at the machine's
// address is not to be trusted, and codebox connects to it no further.
var errHostKeyNotListed = errors.New("the box presented an SSH host key its machine does not advertise on the tailnet")

// sshClientConfig returns the client configuration for codebox's own SSH
// connections to the box's machine, peer, whose host keys are keys: logging
// in with no key, as Tailscale SSH lets this machine in, and checking the
// host key the box presents is one of keys.
func sshClientConfig(peer *tailnet.Peer, keys []ssh.PublicKey) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: sshconfig.User,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			for _, k := range keys {
				if bytes.Equal(k.Marshal(), key.Marshal()) {
					return nil
				}
			}

			return fmt.Errorf("%s (%s) presented %s: %w; it is not connected to", peer.Name(), peer.ID,
				ssh.FingerprintSHA256(key), errHostKeyNotListed)
		},
		HostKeyAlgorithms: hostKeyAlgorithms(keys),
		Timeout:           sshHandshakeTimeout,
	}
}

// preferredAlgorithms is the order host key algorithms are asked for in:
// OpenSSH's. SHA-1 RSA is left out, as OpenSSH leaves it out.
var preferredAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
}

// hostKeyAlgorithms returns the host key algorithms to ask a box whose
// machine has keys for, in order of preference: those of keys alone, so that
// it presents one of them rather than another of its keys, which could not
// be checked.
func hostKeyAlgorithms(keys []ssh.PublicKey) []string {
	var algos []string

	for _, algo := range preferredAlgorithms {
		if slices.ContainsFunc(keys, func(k ssh.PublicKey) bool {
			return k.Type() == algo || (k.Type() == ssh.KeyAlgoRSA && strings.HasPrefix(algo, "rsa-sha2-"))
		}) {
			algos = append(algos, algo)
		}
	}

	return algos
}

// sshHandshakeTimeout is how long codebox's own SSH connections are given to
// connect, and to complete their handshake. A variable for tests.
var sshHandshakeTimeout = 5 * time.Second

// ignoreErr discards an error that cannot affect the outcome, explicitly.
func ignoreErr(error) {}

// errLoginRefused reports a box whose Tailscale SSH refused to log this
// machine in: its tailnet policy decides who may, and as whom.
// Tailscale says why in an auth banner, and then closes the connection.
var errLoginRefused = errors.New("the box's Tailscale SSH refused to log this machine in: the tailnet " +
	"policy's ssh rules must let it in as " + sshconfig.User)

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
// its own timeout ended it or ctx's deadline did. A login with no key, to a
// box reached with Tailscale SSH, that the box refuses, saying why in an auth
// banner, is an errLoginRefused.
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
	var (
		exchanged atomic.Bool
		banner    atomic.Pointer[string]
	)

	keyed := *cfg
	keyed.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		exchanged.Store(true)

		return cfg.HostKeyCallback(hostname, remote, key)
	}
	keyed.BannerCallback = func(message string) error {
		banner.Store(&message)

		return nil
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &keyed)
	if err != nil {
		stop()

		// Tailscale says why it refuses a login, and closes the
		// connection; a banner followed by a timeout -- one asking to
		// authenticate again, say -- is only reported.
		switch said := banner.Load(); {
		case said == nil:
		case errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			err = fmt.Errorf("%w; the box said %q", err, fromBox([]byte(*said)))
		default:
			err = fmt.Errorf("%w: the box says %q (%w)", errLoginRefused, fromBox([]byte(*said)), err)
		}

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
