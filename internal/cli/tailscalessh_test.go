package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// TestWaitForSSH_TailscaleSSHWaitsForTheBoxToBoot: Tailscale SSH answers as
// soon as the box is on the tailnet, so a box is ready only once it has
// finished booting; one with a failed service has. No key is offered.
func TestWaitForSSH_TailscaleSSHWaitsForTheBoxToBoot(t *testing.T) {
	for name, answer := range map[string]struct {
		out    string
		status uint32
	}{
		"running":  {"running\n", 0},
		"degraded": {"degraded\n", 1},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			bootDone := make(chan struct{})

			time.AfterFunc(100*time.Millisecond, func() { close(bootDone) })

			srv := startTailscaleSSHServer(t, newHostKey(t), func() (string, uint32) {
				<-bootDone

				return answer.out, answer.status
			})

			peer, err := waitForSSH(t.Context(), io.Discard, 5*time.Second, discardLog(), machineAt(t, srv))
			if err != nil {
				t.Fatalf("waitForSSH: %v", err)
			}

			if peer.Address() != "127.0.0.1" || time.Since(start) < 100*time.Millisecond {
				t.Errorf("ready at %q after %s, want 127.0.0.1 once the box has booted", peer.Address(),
					time.Since(start))
			}

			if got := srv.Commands(); !asReady(got) {
				t.Errorf("the box was asked %q, want the boot check, then each service's", got)
			}
		})
	}
}

// TestWaitForSSH_TailscaleSSHBoxNotBooted: a box that has not booted by the
// end of the wait is not ready, and the error says why; so is one that
// reports anything but running.
func TestWaitForSSH_TailscaleSSHBoxNotBooted(t *testing.T) {
	fastPolling(t)

	grace := bootGrace
	bootGrace = 50 * time.Millisecond

	t.Cleanup(func() { bootGrace = grace })

	for name, tt := range map[string]struct {
		boot    func(stop <-chan struct{}) (string, uint32)
		wantErr func(error) bool
	}{
		"still booting": {
			boot: func(stop <-chan struct{}) (string, uint32) {
				<-stop

				return "", 0
			},
			wantErr: func(err error) bool { return errors.Is(err, errStillBooting) },
		},
		"in maintenance": {
			boot:    func(<-chan struct{}) (string, uint32) { return "maintenance\n", 1 },
			wantErr: func(err error) bool { return strings.Contains(err.Error(), `"maintenance"`) },
		},
		"no answer": {
			boot:    func(<-chan struct{}) (string, uint32) { return "", 1 },
			wantErr: func(err error) bool { return strings.Contains(err.Error(), bootCheck) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			stop := make(chan struct{})

			t.Cleanup(func() { close(stop) })

			srv := startTailscaleSSHServer(t, newHostKey(t), func() (string, uint32) { return tt.boot(stop) })

			_, err := waitForSSH(t.Context(), io.Discard, 300*time.Millisecond, discardLog(), machineAt(t, srv))
			if err == nil || !strings.Contains(err.Error(), "SSH not ready after") || !tt.wantErr(err) {
				t.Errorf("error = %v, want the box reported not ready, and why", err)
			}
		})
	}
}

// startBootedServer runs a Tailscale SSH server whose box has booted, and
// whose health checks for the services blocked never answer, until the test
// ends. Each such check, as it starts, is sent on the channel it returns.
func startBootedServer(t *testing.T, blocked ...boxsetup.Service) (*testSSHServer, <-chan string) {
	t.Helper()

	stop := make(chan struct{})
	started := make(chan string, len(blocked))

	t.Cleanup(func() { close(stop) })

	return serveTestSSH(t, &ssh.ServerConfig{NoClientAuth: true}, newHostKey(t), func(command string) (string, uint32) {
		switch command {
		case bootCheck:
			return "running\n", 0
		case markerCheck:
			return "", 1
		case setupCheck:
			return setUp()
		}

		for _, svc := range blocked {
			if command == serviceCheck(svc.Health) {
				started <- svc.Unit

				<-stop
			}
		}

		return "", 0
	}), started
}

// TestWaitForSSH_ServicesNotAnsweringAreOnlyWarnedOf: a box that has booted
// is ready, whether or not its services answer by the end of the wait: one
// that does not may still be starting. It is warned of, and only it: one
// that never answers costs the others none of the wait.
func TestWaitForSSH_ServicesNotAnsweringAreOnlyWarnedOf(t *testing.T) {
	grace := bootGrace
	bootGrace = 50 * time.Millisecond

	t.Cleanup(func() { bootGrace = grace })

	srv, _ := startBootedServer(t, boxsetup.OpenCode)

	var logged bytes.Buffer

	log := slog.New(slog.NewTextHandler(&logged, nil))

	if _, err := waitForSSH(t.Context(), io.Discard, 300*time.Millisecond, log, machineAt(t, srv)); err != nil {
		t.Fatalf("waitForSSH = %v; want the box ready", err)
	}

	if !strings.Contains(logged.String(), "not answering yet") || !strings.Contains(logged.String(), "opencode-serve.service") ||
		strings.Contains(logged.String(), "paseo.service") {
		t.Errorf("logged %q, want a warning about OpenCode alone", logged.String())
	}
}

// TestWaitForSSH_InterruptedWhileWaitingForServices: an interrupt during the
// wait for the box's services, which is not required, still ends the wait as
// an interrupt does, at once, and the box is not reported ready.
func TestWaitForSSH_InterruptedWhileWaitingForServices(t *testing.T) {
	srv, started := startBootedServer(t, boxsetup.OpenCode, boxsetup.Paseo)

	ctx, cancel := context.WithCancel(t.Context())

	var interrupted time.Time

	// Once both services are being waited for.
	go func() {
		<-started
		<-started

		interrupted = time.Now()

		cancel()
	}()

	var logged bytes.Buffer

	_, err := waitForSSH(ctx, io.Discard, time.Minute, slog.New(slog.NewTextHandler(&logged, nil)), machineAt(t, srv))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("waitForSSH = %v, want the interrupt", err)
	}

	if interrupted.IsZero() || time.Since(interrupted) > 2*time.Second {
		t.Errorf("waitForSSH ended %s after the interrupt, want at once, while waiting for the services",
			time.Since(interrupted))
	}

	if strings.Contains(logged.String(), "not answering") {
		t.Errorf("logged %q for an interrupted wait", logged.String())
	}
}

// TestAttemptDeadline: an attempt ends as the wait does, unless it starts as
// the wait ends: it is then given a moment more, but never more than
// bootGrace, nor than the wait itself, after the wait's end, however late it
// starts.
func TestAttemptDeadline(t *testing.T) {
	now := time.Now()

	for name, tt := range map[string]struct {
		deadline         time.Time
		timeout          time.Duration
		earliest, latest time.Time
	}{
		"well before the end": {
			deadline: now.Add(time.Minute), timeout: time.Minute,
			earliest: now.Add(time.Minute), latest: now.Add(time.Minute),
		},
		"as the wait ends": {
			deadline: now.Add(time.Second), timeout: time.Minute,
			earliest: now.Add(bootGrace), latest: now.Add(time.Second + bootGrace),
		},
		"long after the end": {
			deadline: now.Add(-time.Hour), timeout: time.Minute,
			earliest: now.Add(-time.Hour + bootGrace), latest: now.Add(-time.Hour + bootGrace),
		},
		"a wait shorter than the grace": {
			deadline: now.Add(-time.Hour), timeout: time.Second,
			earliest: now.Add(-time.Hour + time.Second), latest: now.Add(-time.Hour + time.Second),
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := attemptDeadline(tt.deadline, tt.timeout)
			if got.Before(tt.earliest) || got.After(tt.latest.Add(time.Second)) {
				t.Errorf("attemptDeadline = now%+v, want between now%+v and now%+v",
					got.Sub(now), tt.earliest.Sub(now), tt.latest.Sub(now))
			}
		})
	}
}

// TestWaitForSSH_AStalledKeyExchangeIsReported: a box whose key exchange
// stalled, which says what is wrong, is reported so even if a later attempt
// failed otherwise, by the end of the wait.
func TestWaitForSSH_AStalledKeyExchangeIsReported(t *testing.T) {
	fastPolling(t)

	timeout := sshHandshakeTimeout
	sshHandshakeTimeout = 100 * time.Millisecond

	t.Cleanup(func() { sshHandshakeTimeout = timeout })

	stop := make(chan struct{})

	t.Cleanup(func() { close(stop) })

	var connections atomic.Int32

	addr := listenRaw(t, func(conn net.Conn) {
		// The first answers, and then sends nothing; the others are
		// closed at once.
		if connections.Add(1) == 1 {
			_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")

			<-stop
		}

		_ = conn.Close()
	})

	_, err := waitForSSH(t.Context(), io.Discard, 500*time.Millisecond, discardLog(),
		machineAtAddr(t, addr, newHostKey(t).PublicKey()))
	if !errors.Is(err, errKeyExchangeStalled) || connections.Load() < 2 {
		t.Errorf("waitForSSH = %v after %d connections, want the stall reported after the later failures",
			err, connections.Load())
	}
}

// TestWaitForSSH_AShortWaitIsShort: an attempt that starts as the wait ends
// is given a moment more, but never more than the wait itself.
func TestWaitForSSH_AShortWaitIsShort(t *testing.T) {
	stop := make(chan struct{})

	t.Cleanup(func() { close(stop) })

	srv := startTailscaleSSHServer(t, newHostKey(t), func() (string, uint32) { <-stop; return "", 0 })
	start := time.Now()

	_, err := waitForSSH(t.Context(), io.Discard, 100*time.Millisecond, discardLog(), machineAt(t, srv))
	if !errors.Is(err, errStillBooting) || time.Since(start) > 2*time.Second {
		t.Errorf("waitForSSH = %v after %s, want the box still booting, at once", err, time.Since(start))
	}
}

// listenRaw runs a TCP server on 127.0.0.1 that hands every connection to
// handle, and returns its address.
func listenRaw(t *testing.T, handle func(net.Conn)) string {
	t.Helper()

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go handle(conn)
		}
	}()

	return ln.Addr().String()
}

// TestDialSSH_ReportsAStalledKeyExchange: a box that answers, but whose key
// exchange then stalls, has lost the exchange's large packets on the way;
// the error says so. A box that does not answer at all, or that is slow only
// to log codebox in, is not reported as one.
func TestDialSSH_ReportsAStalledKeyExchange(t *testing.T) {
	stop := make(chan struct{})

	t.Cleanup(func() { close(stop) })

	hold := func(conn net.Conn) {
		<-stop

		_ = conn.Close()
	}

	slowLogin := &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			<-stop

			return nil, nil
		},
	}
	slowLogin.AddHostKey(newHostKey(t))

	stalls := listenRaw(t, func(conn net.Conn) {
		_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")
		hold(conn)
	})

	for name, tt := range map[string]struct {
		addr string

		// ctxTimeout, if set, is shorter than the handshake's own.
		ctxTimeout time.Duration
		wantStall  bool
		wantErr    error
	}{
		"banner, then nothing": {addr: stalls, wantStall: true, wantErr: os.ErrDeadlineExceeded},
		"banner, then nothing, until the attempt's end": {
			addr: stalls, ctxTimeout: 100 * time.Millisecond, wantStall: true, wantErr: context.DeadlineExceeded,
		},
		"nothing": {addr: listenRaw(t, hold), wantErr: os.ErrDeadlineExceeded},
		"a slow login": {
			addr: listenRaw(t, func(conn net.Conn) {
				_, _, _, _ = ssh.NewServerConn(conn, slowLogin)
			}),
			wantErr: os.ErrDeadlineExceeded,
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &ssh.ClientConfig{
				User:            sshconfig.User,
				HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // G106: a test server's key.
				Timeout:         time.Second,
			}

			ctx := t.Context()

			if tt.ctxTimeout != 0 {
				var cancel context.CancelFunc

				ctx, cancel = context.WithTimeout(ctx, tt.ctxTimeout)
				defer cancel()
			} else {
				cfg.Timeout = 300 * time.Millisecond
			}

			_, _, err := dialSSH(ctx, "tcp", tt.addr, cfg)
			if err == nil {
				t.Fatal("dialSSH succeeded")
			}

			if got := errors.Is(err, errKeyExchangeStalled); got != tt.wantStall {
				t.Errorf("error = %v; reported as a stalled key exchange: %v, want %v", err, got, tt.wantStall)
			}

			if !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v kept", err, tt.wantErr)
			}
		})
	}
}

// TestSSH_ReachesTheBoxsMachine: 'codebox ssh' reaches the box's machine on
// the tailnet, with no key, waiting for the box to boot with --wait: it
// records the machine's host keys, as the tailnet lists them, and points the
// box's entry in ssh_config at it, offering no key and connecting over IPv4,
// before it runs ssh, which connects to the machine's node alias.
func TestSSH_ReachesTheBoxsMachine(t *testing.T) {
	for name, args := range map[string][]string{
		"without --wait": {"ssh", "mybox"},
		"--wait":         {"ssh", "mybox", "--wait", "5s"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			srv := env.readyBox(t, "mybox", "n1")

			var ran []string

			stubExecSSH(t, func(args []string) { ran = args })

			if err := env.run(args...); err != nil {
				t.Fatalf("%v: %v", args, err)
			}

			if len(ran) == 0 || ran[len(ran)-1] != sshconfig.NodeAlias("mybox", "n1") {
				t.Fatalf("ssh ran with %q, want the machine's node alias", ran)
			}

			hosts, err := os.ReadFile(sshconfig.KnownHostsPath(env.dataDir))
			if want := sshconfig.NodeAlias("mybox", "n1") + " " + authorizedKey(srv.hostKey) + "\n"; err != nil ||
				string(hosts) != want {
				t.Errorf("known_hosts = %q (%v), want the machine's key: %q", hosts, err, want)
			}

			got := srv.Commands()
			if slices.Contains(args, "--wait") != (len(got) > 0) || (len(got) > 0 && !asReady(got)) {
				t.Errorf("the box was asked %q, want the ready checks with --wait alone", got)
			}

			entry, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
			if err != nil {
				t.Fatalf("reading ssh_config: %v", err)
			}

			for _, want := range []string{
				"Port 22\n", "PubkeyAuthentication no\n", "AddressFamily inet\n", "IdentitiesOnly yes\n",
			} {
				if !strings.Contains(string(entry), want) {
					t.Errorf("ssh_config = %q, want %q", entry, want)
				}
			}

			if strings.Contains(string(entry), "IdentityFile") {
				t.Errorf("ssh_config = %q, offers a key", entry)
			}
		})
	}
}

// TestExplainUnreachable_SaysWhyTheBoxIsNotOnTheTailnet: a box is reached
// over the tailnet alone, so that is what an unreachable one's error is
// about.
func TestExplainUnreachable_SaysWhyTheBoxIsNotOnTheTailnet(t *testing.T) {
	err := explainUnreachable("mybox", tailnet.ErrPeerNotOnline)

	if !strings.Contains(err.Error(), "not on the tailnet") || !strings.Contains(err.Error(), "codebox up mybox") {
		t.Errorf("error = %q, want the hint about the tailnet, and how to start the box", err)
	}

	if err := explainUnreachable("mybox", tailnet.ErrUntagged); !strings.Contains(err.Error(), tailnet.TagEnv) {
		t.Errorf("error = %q, want the box tag's variable named", err)
	}
}

// TestUp_EveryBoxIsReachedWithTailscaleSSH: a box's cloud-init enables
// Tailscale SSH, whether the box is new or rebuilt.
func TestUp_EveryBoxIsReachedWithTailscaleSSH(t *testing.T) {
	for name, tt := range map[string]struct {
		existing bool
		args     []string
	}{
		"new":     {args: []string{"up", "mybox"}},
		"rebuilt": {existing: true, args: []string{"up", "mybox", "--recreate", "--yes"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			env := newTestEnv(t)

			if tt.existing {
				env.provider.addBox("mybox", provider.StatusUp)
			}

			if err := env.run(append(tt.args, "--wait", "0")...); err != nil {
				t.Fatalf("%v: %v", tt.args, err)
			}

			reqs := env.provider.upRequests
			if userData := reqs[len(reqs)-1].UserData.Reveal(); !strings.Contains(userData, " --ssh ") {
				t.Error("cloud-init does not enable Tailscale SSH")
			}
		})
	}
}

// TestOpenSSH_ReachesATailscaleSSHBox: OpenSSH takes the options of a box's
// entry, and logs in offering no key, of which the data directory has none.
// It checks the host key strictly, against the box's machine's, as
// known_hosts records them.
func TestOpenSSH_ReachesATailscaleSSHBox(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}

	dataDir := filepath.Join(shortTempDir(t), "it's my data")

	boxKey := newHostKey(t)
	box := startTailscaleSSHServer(t, boxKey, booted)
	impostor := startTailscaleSSHServer(t, newHostKey(t), booted)

	run := func(srv *testSSHServer) (string, error) {
		t.Helper()

		if err := sshconfig.WriteBox(dataDir, "mybox", "127.0.0.1", "n1", []ssh.PublicKey{boxKey.PublicKey()}); err != nil {
			t.Fatalf("WriteBox: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()

		// The test's server is not on port 22.
		cmd := exec.CommandContext(ctx, sshPath, "-F", sshconfig.ConfigPath(dataDir), "-o", "BatchMode=yes",
			"-o", "IdentityAgent=none", "-o", "ConnectTimeout=10", "-p", strconv.Itoa(srv.port),
			sshconfig.NodeAlias("mybox", "n1"), "true")
		cmd.Env = []string{"HOME=" + t.TempDir()}

		out, err := cmd.CombinedOutput()

		return string(out), err
	}

	if out, err := run(box); err != nil {
		t.Errorf("ssh did not reach the box: %v: %s", err, out)
	}

	if got := box.Commands(); !slices.Equal(got, []string{"true"}) {
		t.Errorf("the box was asked %q, want true", got)
	}

	if out, err := run(impostor); err == nil || !strings.Contains(out, "Host key verification failed") {
		t.Errorf("ssh to a server with another host key = %v: %s", err, out)
	}
}

// TestUp_ABoxNotOnTheTailnetJoinsAgain: a box whose VM exists but is not on
// the tailnet is joined again with TAILSCALE_AUTHKEY, the provider asked
// once more with the key and nothing else: the VM is kept, and the box is
// not taken for one being created. Without a key, 'up' says how to give
// one.
func TestUp_ABoxNotOnTheTailnetJoinsAgain(t *testing.T) {
	for _, withKey := range []bool{true, false} {
		t.Run(fmt.Sprintf("key %v", withKey), func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.needsJoin = true

			if withKey {
				t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)
			} else {
				t.Setenv("TAILSCALE_AUTHKEY", "")
			}

			found := env.provider.addBox("mybox", provider.StatusUp)
			err := env.run("up", "mybox", "--wait", "0")

			if !withKey {
				if !errors.Is(err, provider.ErrNeedsJoin) || !strings.Contains(err.Error(), "TAILSCALE_AUTHKEY") {
					t.Errorf("up = %v, want ErrNeedsJoin, saying how to give a key", err)
				}
			} else if err != nil {
				t.Fatalf("up: %v", err)
			}

			reqs := env.provider.upRequests
			if withKey && (len(reqs) != 2 || reqs[1].TailscaleAuthKey.Reveal() != testAuthKey || !reqs[1].UserData.IsZero()) {
				t.Errorf("the provider was asked %d times, the second with key %v and a create %v; want the key alone",
					len(reqs), reqs[len(reqs)-1].TailscaleAuthKey.Reveal() == testAuthKey, !reqs[len(reqs)-1].UserData.IsZero())
			}

			if got := env.provider.box("mybox"); got.VMID != found.VMID {
				t.Errorf("box = %+v, want its VM kept", got)
			}
		})
	}
}

// startSetUpServer runs a Tailscale SSH server whose box has booted, and
// whose cloud-init reports status, exiting with exit, as cloud-init does --
// 0 when it is done, 1 for an error, 2 for a setup that is done but degraded
// -- and, asked which steps failed, says failures.
func startSetUpServer(t *testing.T, hostKey ssh.Signer, status string, exit uint32, failures string) *testSSHServer {
	t.Helper()

	return serveTestSSH(t, &ssh.ServerConfig{NoClientAuth: true}, hostKey, func(command string) (string, uint32) {
		switch command {
		case bootCheck:
			return "running\n", 0
		case markerCheck:
			return "", 1
		case setupCheck:
			return status, exit
		case setupFailures:
			return failures, 0
		}

		return "", 0
	})
}

// failedSetup is cloud-init's report of a setup a runcmd step failed.
const failedSetup = `{"status": "error", "extended_status": "error - done", ` +
	`"errors": ["('scripts_user', RuntimeError('Runparts: 1 failures (runcmd) in 1 attempted commands'))"]}`

// TestWaitForSSH_ASetupThatFailedEndsTheWait: a box that booted, but whose
// cloud-init reports its setup failed, is up: the wait ends at once, with
// the box's address, and says which of its steps failed -- or, if the box
// does not say, what cloud-init does -- with whatever control characters the
// box sent as escapes. A setup that is done, degraded or not, is ready.
func TestWaitForSSH_ASetupThatFailedEndsTheWait(t *testing.T) {
	for name, tt := range map[string]struct {
		status   string
		exit     uint32
		failures string
		want     string
	}{
		"steps that failed": {
			status: failedSetup, exit: 1,
			failures: "codebox setup failed: tailscale-join firewalld\x1b[2J; see /var/log/cloud-init-output.log\n",
			want:     `codebox setup failed: tailscale-join firewalld\x1b[2J`,
		},
		"only cloud-init's errors": {status: failedSetup, exit: 1, want: "Runparts: 1 failures"},
		"done":                     {status: `{"status": "done", "extended_status": "done", "errors": []}`},
		"done, degraded": {
			status: `{"status": "done", "extended_status": "degraded done", "errors": [], ` +
				`"recoverable_errors": {"WARNING": ["deprecated key"]}}`,
			exit: 2,
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := startSetUpServer(t, newHostKey(t), tt.status, tt.exit, tt.failures)
			start := time.Now()

			peer, err := waitForSSH(t.Context(), io.Discard, time.Minute, discardLog(), machineAt(t, srv))

			if tt.want == "" {
				if err != nil || peer == nil {
					t.Errorf("waitForSSH = %v, %v; want the box ready", peer, err)
				}

				return
			}

			if !errors.Is(err, errSetupFailed) || !strings.Contains(err.Error(), tt.want) ||
				strings.ContainsRune(err.Error(), 0x1b) || peer == nil || time.Since(start) > 10*time.Second {
				t.Errorf("waitForSSH = %v, %v after %s; want the box's machine, and its setup reported failed "+
					"with %q, at once", peer, err, time.Since(start), tt.want)
			}
		})
	}
}

// TestWaitForSSH_ASetupNotKnownToBeDoneIsNotReady: a box whose cloud-init
// cannot be heard -- its session ends without an exit status, or it says
// what cannot be read, or nothing -- or that reports neither done nor an
// error, or done while failing, is not taken for set up: it is asked again,
// until the wait ends, which says why.
func TestWaitForSSH_ASetupNotKnownToBeDoneIsNotReady(t *testing.T) {
	fastPolling(t)

	grace := bootGrace
	bootGrace = 50 * time.Millisecond

	t.Cleanup(func() { bootGrace = grace })

	for name, tt := range map[string]struct {
		status string
		exit   uint32
		want   string
	}{
		"a dropped session":   {status: "", exit: noExitStatus, want: "asking the box how its setup went"},
		"what cannot be read": {status: "Traceback (most recent call last):", exit: 1, want: "reading cloud-init's status"},
		"nothing, failing":    {status: "", exit: 1, want: "reading cloud-init's status"},
		"nothing":             {status: "", exit: 0, want: "reading cloud-init's status"},
		"disabled":            {status: `{"status": "disabled"}`, exit: 0, want: `"disabled"`},
		"done, failing":       {status: `{"status": "done"}`, exit: 1, want: `"done", and exits with 1`},
	} {
		t.Run(name, func(t *testing.T) {
			srv := startSetUpServer(t, newHostKey(t), tt.status, tt.exit, "")

			_, err := waitForSSH(t.Context(), io.Discard, 300*time.Millisecond, discardLog(), machineAt(t, srv))
			if err == nil || errors.Is(err, errSetupFailed) || !strings.Contains(err.Error(), "SSH not ready after") ||
				!strings.Contains(err.Error(), tt.want) {
				t.Errorf("waitForSSH = %v, want the box not ready, because of %q", err, tt.want)
			}
		})
	}
}

// TestUp_ReportsAFailedSetup: 'up' of a box whose setup failed records its
// machine, so that it can be looked into, and then fails, saying how to.
func TestUp_ReportsAFailedSetup(t *testing.T) {
	env := newTestEnv(t)
	env.provider.addBox("mybox", provider.StatusDown)

	srv := startSetUpServer(t, newHostKey(t), failedSetup, 1, "codebox setup failed: tailscale-join\n")
	sshPortOf(t, srv)

	peer := boxPeer("mybox", "n1")
	peer.MagicDNS, peer.IPs = false, []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	peer.HostKeys = []string{authorizedKey(srv.hostKey)}
	env.tailnet.add(peer)

	err := env.run("up", "mybox", "--wait", "1m")
	if !errors.Is(err, errSetupFailed) || !strings.Contains(err.Error(), "tailscale-join") ||
		!strings.Contains(err.Error(), "add --recreate to the command") {
		t.Errorf("up = %v, want the failed setup reported, with what to do", err)
	}

	if hosts, err := os.ReadFile(sshconfig.KnownHostsPath(env.dataDir)); err != nil || len(hosts) == 0 {
		t.Errorf("known_hosts = %q (%v), want the box's machine recorded", hosts, err)
	}
}

// TestSSH_ConnectsToABoxWhoseSetupFailed: 'codebox ssh --wait' connects to
// a box whose setup failed all the same: it is up, and connecting to it is
// how to find out why.
func TestSSH_ConnectsToABoxWhoseSetupFailed(t *testing.T) {
	env := newTestEnv(t)

	srv := startSetUpServer(t, newHostKey(t), failedSetup, 1, "")
	sshPortOf(t, srv)

	peer := boxPeer("mybox", "n1")
	peer.MagicDNS, peer.IPs = false, []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	peer.HostKeys = []string{authorizedKey(srv.hostKey)}
	env.tailnet.add(peer)

	var ran []string

	stubExecSSH(t, func(args []string) { ran = args })

	if err := env.run("ssh", "mybox", "--wait", "1m"); err != nil || ran == nil {
		t.Errorf("ssh --wait = %v, ran %q; want ssh run", err, ran)
	}
}

// TestWaitForSSH_ALoginTheTailnetRefuses: a box whose Tailscale SSH refuses
// to log this machine in, as Tailscale does -- saying why in an auth banner,
// and closing the connection -- is said to have, with its reason, at the
// end of the wait, whatever the last attempt met.
func TestWaitForSSH_ALoginTheTailnetRefuses(t *testing.T) {
	fastPolling(t)

	const denied = "tailscale: tailnet policy does not permit you to SSH to this node\n"

	var connections atomic.Int32

	cfg := &ssh.ServerConfig{
		NoClientAuth: true,
		PreAuthConnCallback: func(conn ssh.ServerPreAuthConn) {
			// The first connection is refused; the others hang until the
			// wait ends, as a box gone quiet would.
			if connections.Add(1) == 1 {
				_ = conn.SendAuthBanner(denied)
			}
		},
		NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			if connections.Load() == 1 {
				return nil, &ssh.PartialSuccessError{}
			}

			<-t.Context().Done()

			return nil, &ssh.PartialSuccessError{}
		},
	}
	srv := serveTestSSH(t, cfg, newHostKey(t), nil)

	_, err := waitForSSH(t.Context(), io.Discard, 500*time.Millisecond, discardLog(), machineAt(t, srv))
	if !errors.Is(err, errLoginRefused) || !strings.Contains(err.Error(), "does not permit you to SSH") ||
		connections.Load() < 2 {
		t.Errorf("waitForSSH = %v after %d connections; want errLoginRefused, with the box's reason, after a "+
			"later attempt failed otherwise", err, connections.Load())
	}
}

// TestWaitForSSH_ABoxCloudInitDidNotSetUpIsNotAsked: a podman box, set up
// as its image is built rather than by cloud-init, as the marker its image
// has says, is ready once booted, whatever a cloud-init on it says: a
// profile may install one, which set nothing up. Asking whether the box is
// one that fails is no answer.
func TestWaitForSSH_ABoxCloudInitDidNotSetUpIsNotAsked(t *testing.T) {
	fastPolling(t)

	for name, tt := range map[string]struct {
		marker  uint32
		wantErr bool
	}{
		"a podman box":       {marker: 0},
		"no answer about it": {marker: noExitStatus, wantErr: true},
		"an error asking it": {marker: 255, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := serveTestSSH(t, &ssh.ServerConfig{NoClientAuth: true}, newHostKey(t),
				func(command string) (string, uint32) {
					switch command {
					case bootCheck:
						return "running\n", 0
					case markerCheck:
						return "", tt.marker
					case setupCheck:
						return `{"status": "disabled"}`, 0
					}

					return "", 0
				})

			_, err := waitForSSH(t.Context(), io.Discard, 300*time.Millisecond, discardLog(), machineAt(t, srv))

			if slices.Contains(srv.Commands(), setupCheck) {
				t.Errorf("cloud-init was asked: %q", srv.Commands())
			}

			if (err != nil) != tt.wantErr || (tt.wantErr && !strings.Contains(err.Error(), "how it was set up")) {
				t.Errorf("waitForSSH = %v, want an error: %v", err, tt.wantErr)
			}
		})
	}
}

// TestDialSSH_ABannerThenATimeoutIsNoRefusal: a box reached with Tailscale
// SSH that says something in an auth banner and then holds the connection --
// Tailscale asking to authenticate again, say -- has not refused the login:
// what it said is reported, escaped, with the timeout.
func TestDialSSH_ABannerThenATimeoutIsNoRefusal(t *testing.T) {
	cfg := &ssh.ServerConfig{
		NoClientAuth: true,
		PreAuthConnCallback: func(conn ssh.ServerPreAuthConn) {
			_ = conn.SendAuthBanner("To authenticate, visit: https://login.tailscale.com/a/xyz\x1b[2J\n")
		},
		NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			<-t.Context().Done()

			return nil, &ssh.PartialSuccessError{}
		},
	}
	srv := serveTestSSH(t, cfg, newHostKey(t), nil)

	_, _, err := dialSSH(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.port)), &ssh.ClientConfig{
		User:            sshconfig.User,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // G106: a test server's key.
		Timeout:         300 * time.Millisecond,
	})
	if err == nil || errors.Is(err, errLoginRefused) || !strings.Contains(err.Error(), "To authenticate, visit") ||
		strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("dialSSH = %v; want the timeout, with what the box said, escaped, and no refusal", err)
	}
}

// TestWaitForSSH_ARefusalAndAStallAreBothReported: a box that refused the
// login, and then stalled in the key exchange, is reported to have done
// both: neither hides the other.
func TestWaitForSSH_ARefusalAndAStallAreBothReported(t *testing.T) {
	fastPolling(t)

	timeout := sshHandshakeTimeout
	sshHandshakeTimeout = 100 * time.Millisecond

	t.Cleanup(func() { sshHandshakeTimeout = timeout })

	refusing := &ssh.ServerConfig{
		NoClientAuth: true,
		PreAuthConnCallback: func(conn ssh.ServerPreAuthConn) {
			_ = conn.SendAuthBanner("tailscale: tailnet policy does not permit you to SSH to this node\n")
		},
		NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			return nil, &ssh.PartialSuccessError{}
		},
	}
	refusingKey := newHostKey(t)
	refusing.AddHostKey(refusingKey)

	stop := make(chan struct{})

	t.Cleanup(func() { close(stop) })

	var connections atomic.Int32

	addr := listenRaw(t, func(conn net.Conn) {
		// The first connection is refused; the others stall.
		if connections.Add(1) == 1 {
			_, _, _, _ = ssh.NewServerConn(conn, refusing)

			return
		}

		_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")

		<-stop

		_ = conn.Close()
	})

	_, err := waitForSSH(t.Context(), io.Discard, 500*time.Millisecond, discardLog(),
		machineAtAddr(t, addr, refusingKey.PublicKey()))
	if !errors.Is(err, errLoginRefused) || !errors.Is(err, errKeyExchangeStalled) {
		t.Errorf("waitForSSH = %v, want both the refusal and the stall reported", err)
	}
}

// TestLimitedBuffer: what a box sends is kept up to outputLimit bytes, and
// the rest taken without being kept.
func TestLimitedBuffer(t *testing.T) {
	var b limitedBuffer

	for range 3 {
		if n, err := b.Write(make([]byte, outputLimit/2+1)); err != nil || n != outputLimit/2+1 {
			t.Fatalf("Write = %d, %v; want all of it taken", n, err)
		}
	}

	if b.Len() != outputLimit {
		t.Errorf("kept %d bytes, want %d", b.Len(), outputLimit)
	}
}

// TestSetupCheck_RunsAsRoot: cloud-init on a Fedora 45 VM, run as dev, reads
// a file only root can, and fails without a word on its standard output, as
// a trial on a real VM found: the wait would never hear that the box was set
// up. The setup check runs it as root, which dev may become without a
// password.
func TestSetupCheck_RunsAsRoot(t *testing.T) {
	if !strings.HasPrefix(setupCheck, "sudo -n ") {
		t.Errorf("setup check %q, want it run as root, without a prompt", setupCheck)
	}
}
