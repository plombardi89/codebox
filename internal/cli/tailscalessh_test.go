package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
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
	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/provider"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// startTailscaleSSHServer runs an SSH server that, as Tailscale SSH does, logs
// anyone in with no key, and presents hostKey. It answers the boot check with
// what boot returns, which may block while the box is booting.
func startTailscaleSSHServer(t *testing.T, hostKey ssh.Signer, boot func() (string, uint32)) *testSSHServer {
	t.Helper()

	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostKey)

	return serveTestSSH(t, cfg, func(command string) (string, uint32) {
		switch command {
		case bootCheck:
			return boot()
		case setupCheck:
			return setUp()
		}

		return "", 0
	})
}

// setUp is cloud-init's answer on a box it has set up.
func setUp() (string, uint32) {
	return `{"status": "done", "extended_status": "done", "errors": []}`, 0
}

// booted is a boot check's answer on a box that has finished booting.
func booted() (string, uint32) { return "running\n", 0 }

// asReady reports whether got are the commands a box is asked as it becomes
// ready: the boot check, the setup check, then each of its services'
// health, all at once.
func asReady(got []string) bool {
	want := readyChecks()

	return len(got) == len(want) && slices.Equal(got[:2], want[:2]) &&
		slices.Equal(slices.Sorted(slices.Values(got[2:])), slices.Sorted(slices.Values(want[2:])))
}

// readyChecks are the commands a ready box is asked: the boot check, the
// setup check, then each of its services' health.
func readyChecks() []string {
	checks := []string{bootCheck, setupCheck}

	for _, svc := range boxsetup.Services() {
		checks = append(checks, serviceCheck(svc.Health))
	}

	return checks
}

// tailscaleSSHAccess is how a box reached with Tailscale SSH, from a test
// server on port, is reached.
func tailscaleSSHAccess(port int) sshconfig.Access {
	return sshconfig.Access{Port: port, TailscaleSSH: true}
}

// noKey is the path of a key that does not exist.
func noKey(t *testing.T) string {
	t.Helper()

	return filepath.Join(t.TempDir(), "id_ed25519")
}

// at127 is a box address lookup that finds the box on 127.0.0.1.
func at127(context.Context) (string, error) { return "127.0.0.1", nil }

// TestWaitForSSH_TailscaleSSHWaitsForTheBoxToBoot: Tailscale SSH answers as
// soon as the box is on the tailnet, so a box reached with it is ready only
// once it has finished booting; one with a failed service has. No key is
// read, or offered.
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

			hostKeys := hostkey.NewVerifier(t.TempDir(), "mybox")

			host, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostKeys, tailscaleSSHAccess(srv.port),
				true, 5*time.Second, discardLog(), at127)
			if err != nil {
				t.Fatalf("waitForSSH: %v", err)
			}

			if host != "127.0.0.1" || time.Since(start) < 100*time.Millisecond {
				t.Errorf("ready at %q after %s, want 127.0.0.1 once the box has booted", host, time.Since(start))
			}

			if got := srv.Commands(); !asReady(got) {
				t.Errorf("the box was asked %q, want the boot check, then each service's", got)
			}

			if hostKeys.Unpinned() == nil {
				t.Error("the host key the box presented was not checked")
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

			_, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
				tailscaleSSHAccess(srv.port), true, 300*time.Millisecond, discardLog(), at127)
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

	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(newHostKey(t))

	return serveTestSSH(t, cfg, func(command string) (string, uint32) {
		switch command {
		case bootCheck:
			return "running\n", 0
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

	host, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(srv.port), true, 300*time.Millisecond, log, at127)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("waitForSSH = %q, %v; want the box ready", host, err)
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

	_, err := waitForSSH(ctx, io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(srv.port), true, time.Minute, slog.New(slog.NewTextHandler(&logged, nil)), at127)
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

	host, port, _ := net.SplitHostPort(addr)
	portNum, _ := strconv.Atoi(port)

	_, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(portNum), true, 500*time.Millisecond, discardLog(),
		func(context.Context) (string, error) { return host, nil })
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

	_, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(srv.port), true, 100*time.Millisecond, discardLog(), at127)
	if !errors.Is(err, errStillBooting) || time.Since(start) > 2*time.Second {
		t.Errorf("waitForSSH = %v after %s, want the box still booting, at once", err, time.Since(start))
	}
}

// TestWaitForSSH_KeyAuthChecksNoBoot: a box reached with its key, on sshd,
// is ready once SSH logs in: codebox's sshd starts last.
func TestWaitForSSH_KeyAuthChecksNoBoot(t *testing.T) {
	env := newTestEnvWithBox(t)
	sshDir := datadir.SSHDir(env.dataDir, "mybox")
	srv := startSSHServer(t, sshDir)

	if _, err := waitForSSH(t.Context(), io.Discard, sshkey.PrivateKeyPath(sshDir), hostkey.NewVerifier(sshDir, "mybox"),
		sshconfig.Access{Port: srv.port}, true, 5*time.Second, discardLog(), at127); err != nil {
		t.Fatalf("waitForSSH: %v", err)
	}

	if got := srv.Commands(); len(got) != 0 {
		t.Errorf("the box was asked %q, want nothing", got)
	}
}

func TestSSHAuth(t *testing.T) {
	if auth, err := sshAuth(noKey(t), tailscaleSSHAccess(22)); auth != nil || err != nil {
		t.Errorf("Tailscale SSH: auth = %v, err = %v; want no key, and none read", auth, err)
	}

	if _, err := sshAuth(noKey(t), sshconfig.Access{Port: 2222}); err == nil {
		t.Error("key auth with no key: want an error")
	}
}

func TestSSHNetwork(t *testing.T) {
	if got := sshNetwork(tailscaleSSHAccess(22)); got != "tcp4" {
		t.Errorf("Tailscale SSH network = %q, want tcp4", got)
	}

	if got := sshNetwork(sshconfig.Access{Port: 2222}); got != "tcp" {
		t.Errorf("key auth network = %q, want tcp", got)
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
				User:            state.DefaultUser,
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

// tailscaleSSHBox is a running box reached with Tailscale SSH, on a test
// server on port, with no public address, as a local container has.
func tailscaleSSHBox(port int) *state.Box {
	box := tailnetBox(state.StatusUp)
	box.IP = ""
	box.TailscaleSSH = true
	box.SSHPort = port

	return box
}

// TestSSH_TailscaleSSHBox: 'codebox ssh' reaches a box with Tailscale SSH
// with no key, which need not exist: it pins the box's host key, waiting for
// the box to boot with --wait, and points the box's entry in ssh_config at
// it, offering no key and connecting over IPv4.
func TestSSH_TailscaleSSHBox(t *testing.T) {
	fastPolling(t)

	for name, args := range map[string][]string{
		"without --wait": {"ssh", "mybox"},
		"--wait":         {"ssh", "mybox", "--wait", "5s"},
	} {
		t.Run(name, func(t *testing.T) {
			reachAt127(t)

			env := newTestEnv(t)
			hostKey := newHostKey(t)
			srv := startTailscaleSSHServer(t, hostKey, booted)

			writeExistingBox(t, env, tailscaleSSHBox(srv.port))

			if err := os.Remove(sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, "mybox"))); err != nil {
				t.Fatalf("removing the box's private key: %v", err)
			}

			var ran []string

			stubExecSSH(t, func(args []string) { ran = args })

			if err := env.run(args...); err != nil {
				t.Fatalf("%v: %v", args, err)
			}

			if ran == nil {
				t.Fatal("ssh was not run")
			}

			if got, want := readKnownHosts(t, env), pinnedLine(hostKey.PublicKey()); got != want {
				t.Errorf("known_hosts = %q, want the box's key pinned: %q", got, want)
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
				"Port " + strconv.Itoa(srv.port) + "\n", "PubkeyAuthentication no\n", "AddressFamily inet\n",
				"IdentitiesOnly yes\n",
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

// TestExplainUnreachable_NoBreakGlassWithoutAPublicAddress: the break-glass
// path opens public SSH to the box's public address, so it is not suggested
// for a box that has none.
func TestExplainUnreachable_NoBreakGlassWithoutAPublicAddress(t *testing.T) {
	err := explainUnreachable(tailscaleSSHBox(22), tailnet.ErrPeerNotOnline)

	if !strings.Contains(err.Error(), "not on the tailnet") || strings.Contains(err.Error(), "firewall allow") {
		t.Errorf("error = %q, want the hint about the tailnet and no break-glass path", err)
	}

	if err := explainUnreachable(tailnetBox(state.StatusUp), tailnet.ErrPeerNotOnline); !strings.Contains(
		err.Error(), "codebox firewall allow mybox") {
		t.Errorf("error = %q for a box with a public address, want the break-glass path", err)
	}
}

// TestUp_TailscaleSSHIsChosenWithTheVM: a tailnet box of a provider that runs
// Tailscale SSH is reached with it, on port 22; a box it makes reachable
// over its public address, with its key, on sshd. A rebuild chooses afresh.
func TestUp_TailscaleSSHIsChosenWithTheVM(t *testing.T) {
	const cidr = "203.0.113.0/24"

	for name, tt := range map[string]struct {
		existing *state.Box
		args     []string
		wantTS   bool
		wantPort int
	}{
		"new tailnet box": {
			args: []string{"up", "mybox"}, wantTS: true, wantPort: state.TailscaleSSHPort,
		},
		"new public box": {
			args: []string{"up", "mybox", "--no-tailscale", "--ssh-allow-cidr", cidr}, wantPort: state.DefaultSSHPort,
		},
		"rebuilt on the tailnet": {
			existing: tailscaleSSHBox(state.TailscaleSSHPort),
			args:     []string{"up", "mybox", "--recreate", "--yes"}, wantTS: true, wantPort: state.TailscaleSSHPort,
		},
		"rebuilt public": {
			existing: tailscaleSSHBox(state.TailscaleSSHPort),
			args:     []string{"up", "mybox", "--recreate", "--yes", "--no-tailscale", "--ssh-allow-cidr", cidr},
			wantPort: state.DefaultSSHPort,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			env := newTestEnv(t)
			env.provider.tailscaleSSH = true

			if tt.existing != nil {
				writeExistingBox(t, env, tt.existing)
			}

			if err := env.run(append(tt.args, "--wait", "0")...); err != nil {
				t.Fatalf("%v: %v", tt.args, err)
			}

			st := loadState(t, env, "mybox")
			if st.TailscaleSSH != tt.wantTS || st.SSHPort != tt.wantPort {
				t.Errorf("TailscaleSSH = %v on port %d, want %v on %d", st.TailscaleSSH, st.SSHPort, tt.wantTS, tt.wantPort)
			}

			// The VM's cloud-init enables Tailscale SSH as the box is reached.
			reqs := env.provider.upRequests
			if userData := reqs[len(reqs)-1].UserData.Reveal(); strings.Contains(userData, "--ssh=true") != tt.wantTS {
				t.Errorf("cloud-init enables Tailscale SSH: %v, want %v", !tt.wantTS, tt.wantTS)
			}

			if !tt.wantTS {
				return
			}

			entry, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
			if err != nil {
				t.Fatalf("reading ssh_config: %v", err)
			}

			if !strings.Contains(string(entry), "Port 22\n") || !strings.Contains(string(entry), "PubkeyAuthentication no\n") {
				t.Errorf("ssh_config = %q, want the box reached with Tailscale SSH", entry)
			}
		})
	}
}

// TestUp_KeyAuthProviderKeepsSSHD: a provider that does not run Tailscale SSH
// has its tailnet boxes reached with their key, on sshd.
func TestUp_KeyAuthProviderKeepsSSHD(t *testing.T) {
	t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

	env := newTestEnv(t)

	if err := env.run("up", "mybox", "--wait", "0"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if st := loadState(t, env, "mybox"); st.TailscaleSSH || st.SSHPort != state.DefaultSSHPort {
		t.Errorf("TailscaleSSH = %v on port %d, want sshd on %d", st.TailscaleSSH, st.SSHPort, state.DefaultSSHPort)
	}

	if userData := env.provider.upRequests[0].UserData.Reveal(); !strings.Contains(userData, "--ssh=false") {
		t.Error("cloud-init enables Tailscale SSH on a box reached with its key")
	}
}

// TestOpenSSH_ReachesATailscaleSSHBox: OpenSSH takes the options of a box
// reached with Tailscale SSH, and logs in offering no key, of which the data
// directory has none. It still checks the host key strictly.
func TestOpenSSH_ReachesATailscaleSSHBox(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}

	dataDir := filepath.Join(shortTempDir(t), "it's my data")
	sshDir := datadir.SSHDir(dataDir, "mybox")

	if err := sshkey.Generate(sshDir, discardLog()); err != nil {
		t.Fatalf("generating keys: %v", err)
	}

	if err := os.Remove(sshkey.PrivateKeyPath(sshDir)); err != nil {
		t.Fatalf("removing the private key: %v", err)
	}

	boxKey := newHostKey(t)
	box := startTailscaleSSHServer(t, boxKey, booted)
	impostor := startTailscaleSSHServer(t, newHostKey(t), booted)

	if err := hostkey.Pin(sshDir, "mybox", boxKey.PublicKey()); err != nil {
		t.Fatalf("Pin: %v", err)
	}

	run := func(srv *testSSHServer) (string, error) {
		t.Helper()

		if err := sshconfig.WriteBoxEntry(dataDir, "mybox", "", "127.0.0.1", tailscaleSSHAccess(srv.port)); err != nil {
			t.Fatalf("WriteBoxEntry: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, sshPath, "-F", sshconfig.ConfigPath(dataDir), "-o", "BatchMode=yes",
			"-o", "IdentityAgent=none", "-o", "ConnectTimeout=10", sshconfig.HostAlias("mybox"), "true")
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
// once more with the key and nothing else: the VM is kept, the box is not
// taken for one being created, and its pinned host key is kept. Without a
// key, 'up' says how to give one.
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

			writeExistingBox(t, env, tailscaleSSHBox(state.TailscaleSSHPort))
			pin(t, env, newHostKey(t).PublicKey())

			pinned := readKnownHosts(t, env)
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

			if got := readKnownHosts(t, env); got != pinned {
				t.Errorf("known_hosts = %q, want the pin kept: %q", got, pinned)
			}

			if st := loadState(t, env, "mybox"); withKey && st.Status != state.StatusUp {
				t.Errorf("box recorded as %q, want up", st.Status)
			}
		})
	}
}

// breakGlassAt has the break-glass path to a box reached with Tailscale SSH
// lead to port, where a test sshd listens, for the duration of a test.
func breakGlassAt(t *testing.T, port int) {
	t.Helper()

	orig := breakGlassPort
	breakGlassPort = port

	t.Cleanup(func() { breakGlassPort = orig })
}

// publicTailscaleSSHBox is a running box reached with Tailscale SSH over the
// tailnet that has a public address, 127.0.0.1, as a cloud box has.
func publicTailscaleSSHBox() *state.Box {
	box := tailscaleSSHBox(state.TailscaleSSHPort)
	box.IP = "127.0.0.1"

	return box
}

// TestPublic_ReachesATailscaleSSHBoxOnSSHD: --public reaches a box reached
// with Tailscale SSH over the tailnet at its public address, by sshd, with
// its key, on the break-glass port -- with --wait and without, with
// --manual and with --user-ssh-config -- pinning the key sshd presents if
// none is pinned, and gives ssh that route on the command line. The box's
// entry keeps its tailnet route: port 22, and no key.
func TestPublic_ReachesATailscaleSSHBoxOnSSHD(t *testing.T) {
	fastPolling(t)

	for name, extra := range map[string][]string{
		"no wait":           nil,
		"--wait":            {"--wait", "5s"},
		"--manual":          {"--manual"},
		"--user-ssh-config": {"--user-ssh-config"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			writeExistingBox(t, env, publicTailscaleSSHBox())

			hostKey := newHostKey(t)
			srv := startSSHServerWithHostKey(t, datadir.SSHDir(env.dataDir, "mybox"), hostKey)
			breakGlassAt(t, srv.port)
			stubTailnet(t, func(context.Context, string) (string, error) {
				t.Error("--public looked the box up on the tailnet")

				return "", tailnet.ErrNotRunning
			})

			var ran []string

			stubExecSSH(t, func(args []string) { ran = args })

			if err := env.run(append([]string{"ssh", "mybox", "--public"}, extra...)...); err != nil {
				t.Fatalf("ssh --public %v: %v", extra, err)
			}

			if got, want := readKnownHosts(t, env), pinnedLine(hostKey.PublicKey()); got != want {
				t.Errorf("known_hosts = %q, want sshd's key pinned: %q", got, want)
			}

			command := strings.Join(ran, " ")
			if slices.Contains(extra, "--manual") {
				command = env.out.String()
			}

			for _, want := range []string{
				"HostName=127.0.0.1", "Port=" + strconv.Itoa(srv.port), "PubkeyAuthentication=yes", "IdentityFile=",
			} {
				if !strings.Contains(command, want) {
					t.Errorf("ssh command %q, want %q", command, want)
				}
			}

			entry, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
			if err != nil {
				t.Fatalf("reading ssh_config: %v", err)
			}

			if !strings.Contains(string(entry), "Port 22\n") || !strings.Contains(string(entry), "PubkeyAuthentication no\n") ||
				strings.Contains(string(entry), "IdentityFile") {
				t.Errorf("ssh_config = %q, want the box's tailnet route kept", entry)
			}
		})
	}
}

// TestPublic_ATailscaleSSHBoxsSSHDMustPresentThePinnedKey: the key sshd
// presents on the break-glass path is checked against the box's pin, as
// Tailscale SSH's is: another is refused, and ssh is not run.
func TestPublic_ATailscaleSSHBoxsSSHDMustPresentThePinnedKey(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)
	writeExistingBox(t, env, publicTailscaleSSHBox())
	pin(t, env, newHostKey(t).PublicKey())

	srv := startSSHServerWithHostKey(t, datadir.SSHDir(env.dataDir, "mybox"), newHostKey(t))
	breakGlassAt(t, srv.port)

	var ran []string

	stubExecSSH(t, func(args []string) { ran = args })

	if err := env.run("ssh", "mybox", "--public", "--wait", "5s"); !errors.Is(err, hostkey.ErrMismatch) || ran != nil {
		t.Errorf("ssh --public = %v, ran %q; want the key refused, and ssh not run", err, ran)
	}
}

// TestRouteAccess: a box is reached as its state records, but for the public
// address of one reached with Tailscale SSH, which sshd answers, with the
// box's key.
func TestRouteAccess(t *testing.T) {
	ts, key := tailscaleSSHBox(state.TailscaleSSHPort), tailnetBox(state.StatusUp)

	for _, tt := range []struct {
		box    *state.Box
		public bool
		want   sshconfig.Access
	}{
		{ts, false, sshconfig.Access{Port: 22, TailscaleSSH: true}},
		{ts, true, sshconfig.Access{Port: breakGlassPort}},
		{key, false, sshconfig.Access{Port: 2222}},
		{key, true, sshconfig.Access{Port: 2222}},
	} {
		if got := routeAccess(tt.box, tt.public); got != tt.want {
			t.Errorf("routeAccess(TailscaleSSH %v, public %v) = %+v, want %+v",
				tt.box.TailscaleSSH, tt.public, got, tt.want)
		}
	}
}

// tailscaleSSHOnly is a provider whose tailnet boxes are reached with
// Tailscale SSH, and that gives them no public address.
type tailscaleSSHOnly struct{ provider.Provider }

func (tailscaleSSHOnly) UsesTailscaleSSH() bool { return true }

// TestBuildCreateRequest_ATailscaleSSHBoxWithoutItsPrivateKey: a VM reached
// with Tailscale SSH is created without the box's private key, which only
// its break-glass path, at its public address, takes. Where it has one, the
// user is told that path will not work from here.
func TestBuildCreateRequest_ATailscaleSSHBoxWithoutItsPrivateKey(t *testing.T) {
	for name, tt := range map[string]struct {
		provider    func(f *fakeProvider) provider.Provider
		wantWarning bool
	}{
		"with a public address":    {provider: func(f *fakeProvider) provider.Provider { return f }, wantWarning: true},
		"without a public address": {provider: func(f *fakeProvider) provider.Provider { return tailscaleSSHOnly{tailnetOnly{f}} }},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.provider.tailscaleSSH = true

			writeExistingBox(t, env, tailscaleSSHBox(state.TailscaleSSHPort))

			if err := os.Remove(sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, "mybox"))); err != nil {
				t.Fatal(err)
			}

			up, _, err := env.root.Find([]string{"up"})
			if err != nil {
				t.Fatal(err)
			}

			var logged bytes.Buffer

			req, err := buildCreateRequest(up, tt.provider(env.provider), loadState(t, env, "mybox"), env.dataDir,
				createInputs{network: state.NetworkTailscale, authKey: testAuthKey},
				slog.New(slog.NewTextHandler(&logged, nil)))
			if err != nil || !req.Box.TailscaleSSH {
				t.Fatalf("buildCreateRequest = %v, Tailscale SSH %v; want a VM reached with it", err, req.Box != nil && req.Box.TailscaleSSH)
			}

			if warned := strings.Contains(logged.String(), "not on its public address"); warned != tt.wantWarning {
				t.Errorf("logged %q; want a warning about the break-glass path: %v", logged.String(), tt.wantWarning)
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

	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostKey)

	return serveTestSSH(t, cfg, func(command string) (string, uint32) {
		switch command {
		case bootCheck:
			return "running\n", 0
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

			host, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
				tailscaleSSHAccess(srv.port), true, time.Minute, discardLog(), at127)

			if tt.want == "" {
				if err != nil || host != "127.0.0.1" {
					t.Errorf("waitForSSH = %q, %v; want the box ready", host, err)
				}

				return
			}

			if !errors.Is(err, errSetupFailed) || !strings.Contains(err.Error(), tt.want) ||
				strings.ContainsRune(err.Error(), 0x1b) || host != "127.0.0.1" || time.Since(start) > 10*time.Second {
				t.Errorf("waitForSSH = %q, %v after %s; want the box's address, and its setup reported failed "+
					"with %q, at once", host, err, time.Since(start), tt.want)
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

			_, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
				tailscaleSSHAccess(srv.port), true, 300*time.Millisecond, discardLog(), at127)
			if err == nil || errors.Is(err, errSetupFailed) || !strings.Contains(err.Error(), "SSH not ready after") ||
				!strings.Contains(err.Error(), tt.want) {
				t.Errorf("waitForSSH = %v, want the box not ready, because of %q", err, tt.want)
			}
		})
	}
}

// TestUp_ReportsAFailedSetup: 'up' of a box whose setup failed records it
// as up, where it was reached, and its host key, so that it can be looked
// into, and then fails, saying how to.
func TestUp_ReportsAFailedSetup(t *testing.T) {
	reachAt127(t)

	env := newTestEnv(t)
	hostKey := newHostKey(t)
	srv := startSetUpServer(t, hostKey, failedSetup, 1, "codebox setup failed: firewalld\n")

	box := tailscaleSSHBox(srv.port)
	box.Status = state.StatusDown
	writeExistingBox(t, env, box)

	err := env.run("up", "mybox", "--wait", "1m")
	if !errors.Is(err, errSetupFailed) || !strings.Contains(err.Error(), "firewalld") ||
		!strings.Contains(err.Error(), "codebox up mybox --recreate") {
		t.Errorf("up = %v, want the failed setup reported, with what to do", err)
	}

	if got, want := readKnownHosts(t, env), pinnedLine(hostKey.PublicKey()); got != want {
		t.Errorf("known_hosts = %q, want the box's key pinned: %q", got, want)
	}

	if st := loadState(t, env, "mybox"); st.Status != state.StatusUp || st.TailscaleHost != "127.0.0.1" {
		t.Errorf("box recorded as %q, reached at %q; want up, at 127.0.0.1", st.Status, st.TailscaleHost)
	}
}

// TestSSH_ConnectsToABoxWhoseSetupFailed: 'codebox ssh --wait' connects to
// a box whose setup failed all the same: it is up, and connecting to it is
// how to find out why.
func TestSSH_ConnectsToABoxWhoseSetupFailed(t *testing.T) {
	reachAt127(t)

	env := newTestEnv(t)
	srv := startSetUpServer(t, newHostKey(t), failedSetup, 1, "")
	writeExistingBox(t, env, tailscaleSSHBox(srv.port))

	var ran []string

	stubExecSSH(t, func(args []string) { ran = args })

	if err := env.run("ssh", "mybox", "--wait", "1m"); err != nil || ran == nil {
		t.Errorf("ssh --wait = %v, ran %q; want ssh run", err, ran)
	}
}

// TestWaitForSSH_ALoginTheTailnetRefuses: a box reached with Tailscale SSH
// that refuses to log this machine in, as Tailscale does -- saying why in an
// auth banner, and closing the connection -- is said to have, with its
// reason, at the end of the wait, whatever the last attempt met. A box
// reached with its key that refuses it is not taken for one.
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
	cfg.AddHostKey(newHostKey(t))

	srv := serveTestSSH(t, cfg, nil)

	_, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(srv.port), true, 500*time.Millisecond, discardLog(), at127)
	if !errors.Is(err, errLoginRefused) || !strings.Contains(err.Error(), "does not permit you to SSH") ||
		connections.Load() < 2 {
		t.Errorf("waitForSSH with no key = %v after %d connections; want errLoginRefused, with the box's "+
			"reason, after a later attempt failed otherwise", err, connections.Load())
	}

	env := newTestEnvWithBox(t)
	keyed := startSSHServer(t, datadir.SSHDir(env.dataDir, "mybox"))

	other := t.TempDir()
	if err := sshkey.Generate(other, discardLog()); err != nil {
		t.Fatal(err)
	}

	_, err = waitForSSH(t.Context(), io.Discard, sshkey.PrivateKeyPath(other), hostkey.NewVerifier(t.TempDir(), "mybox"),
		sshconfig.Access{Port: keyed.port}, true, 300*time.Millisecond, discardLog(), at127)
	if err == nil || errors.Is(err, errLoginRefused) {
		t.Errorf("waitForSSH with another key = %v, want it refused, but not as by a tailnet policy", err)
	}
}

// TestWaitForSSH_ABoxCloudInitDidNotSetUpIsNotAsked: a box set up by its
// provider rather than by cloud-init -- a podman box -- is ready once
// booted, whatever a cloud-init on it says: a profile may install one, which
// set nothing up.
func TestWaitForSSH_ABoxCloudInitDidNotSetUpIsNotAsked(t *testing.T) {
	srv := startSetUpServer(t, newHostKey(t), `{"status": "disabled"}`, 0, "")

	host, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(srv.port), false, time.Minute, discardLog(), at127)
	if err != nil || host != "127.0.0.1" || slices.Contains(srv.Commands(), setupCheck) {
		t.Errorf("waitForSSH = %q, %v, asking %q; want the box ready, and cloud-init not asked", host, err, srv.Commands())
	}
}

// TestSetUpByCloudInit: a box is set up by cloud-init unless its provider
// sets boxes up itself; a box of a provider not registered is taken for
// one, so that the wait asks cloud-init rather than take it for ready.
func TestSetUpByCloudInit(t *testing.T) {
	fake := &fakeProvider{name: "hetzner"}
	reg := provider.NewRegistry()
	reg.MustRegister(fake)

	box := tailscaleSSHBox(state.TailscaleSSHPort)
	if !setUpByCloudInit(reg, box) {
		t.Error("a box of a provider that sends cloud-init is not taken for set up by it")
	}

	fake.selfProvisions = true

	if setUpByCloudInit(reg, box) {
		t.Error("a box of a provider that sets boxes up itself is taken for set up by cloud-init")
	}

	box.Provider = "gone"
	if !setUpByCloudInit(reg, box) {
		t.Error("a box of a provider not registered is not taken for set up by cloud-init")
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
	cfg.AddHostKey(newHostKey(t))

	srv := serveTestSSH(t, cfg, nil)

	_, _, err := dialSSH(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.port)), &ssh.ClientConfig{
		User:            state.DefaultUser,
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
	refusing.AddHostKey(newHostKey(t))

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

	host, port, _ := net.SplitHostPort(addr)
	portNum, _ := strconv.Atoi(port)

	_, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(portNum), true, 500*time.Millisecond, discardLog(),
		func(context.Context) (string, error) { return host, nil })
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
