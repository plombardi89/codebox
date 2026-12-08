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
		if command == bootCheck {
			return boot()
		}

		return "", 0
	})
}

// booted is a boot check's answer on a box that has finished booting.
func booted() (string, uint32) { return "running\n", 0 }

// asReady reports whether got are the commands a box is asked as it becomes
// ready: the boot check, then each of its services' health, all at once.
func asReady(got []string) bool {
	want := readyChecks()

	return len(got) == len(want) && got[0] == want[0] &&
		slices.Equal(slices.Sorted(slices.Values(got[1:])), slices.Sorted(slices.Values(want[1:])))
}

// readyChecks are the commands a ready box is asked: the boot check, then
// each of its services' health.
func readyChecks() []string {
	checks := []string{bootCheck}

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
				5*time.Second, discardLog(), at127)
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
				tailscaleSSHAccess(srv.port), 300*time.Millisecond, discardLog(), at127)
			if err == nil || !strings.Contains(err.Error(), "SSH not ready after") || !tt.wantErr(err) {
				t.Errorf("error = %v, want the box reported not ready, and why", err)
			}
		})
	}
}

// startBootedServer runs a Tailscale SSH server whose box has booted, and
// whose health checks for the services blocked never answer, until the test
// ends.
func startBootedServer(t *testing.T, blocked ...boxsetup.Service) *testSSHServer {
	t.Helper()

	stop := make(chan struct{})

	t.Cleanup(func() { close(stop) })

	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(newHostKey(t))

	return serveTestSSH(t, cfg, func(command string) (string, uint32) {
		if command == bootCheck {
			return "running\n", 0
		}

		for _, svc := range blocked {
			if command == serviceCheck(svc.Health) {
				<-stop
			}
		}

		return "", 0
	})
}

// TestWaitForSSH_ServicesNotAnsweringAreOnlyWarnedOf: a box that has booted
// is ready, whether or not its services answer by the end of the wait: one
// that does not may still be starting. It is warned of, and only it: one
// that never answers costs the others none of the wait.
func TestWaitForSSH_ServicesNotAnsweringAreOnlyWarnedOf(t *testing.T) {
	grace := bootGrace
	bootGrace = 50 * time.Millisecond

	t.Cleanup(func() { bootGrace = grace })

	srv := startBootedServer(t, boxsetup.OpenCode)

	var logged bytes.Buffer

	log := slog.New(slog.NewTextHandler(&logged, nil))

	host, err := waitForSSH(t.Context(), io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(srv.port), 300*time.Millisecond, log, at127)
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
// an interrupt does, and the box is not reported ready.
func TestWaitForSSH_InterruptedWhileWaitingForServices(t *testing.T) {
	srv := startBootedServer(t, boxsetup.OpenCode, boxsetup.Paseo)

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)

	var logged bytes.Buffer

	_, err := waitForSSH(ctx, io.Discard, noKey(t), hostkey.NewVerifier(t.TempDir(), "mybox"),
		tailscaleSSHAccess(srv.port), time.Minute, slog.New(slog.NewTextHandler(&logged, nil)), at127)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("waitForSSH = %v, want the interrupt", err)
	}

	if strings.Contains(logged.String(), "not answering") {
		t.Errorf("logged %q for an interrupted wait", logged.String())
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
		tailscaleSSHAccess(srv.port), 100*time.Millisecond, discardLog(), at127)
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
		sshconfig.Access{Port: srv.port}, 5*time.Second, discardLog(), at127); err != nil {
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

	for name, tt := range map[string]struct {
		addr      string
		wantStall bool
	}{
		"banner, then nothing": {
			addr: listenRaw(t, func(conn net.Conn) {
				_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")
				hold(conn)
			}),
			wantStall: true,
		},
		"nothing": {addr: listenRaw(t, hold)},
		"a slow login": {
			addr: listenRaw(t, func(conn net.Conn) {
				_, _, _, _ = ssh.NewServerConn(conn, slowLogin)
			}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &ssh.ClientConfig{
				User:            state.DefaultUser,
				HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // G106: a test server's key.
				Timeout:         300 * time.Millisecond,
			}

			_, _, err := dialSSH(t.Context(), "tcp", tt.addr, cfg)
			if err == nil {
				t.Fatal("dialSSH succeeded")
			}

			if got := errors.Is(err, errKeyExchangeStalled); got != tt.wantStall {
				t.Errorf("error = %v; reported as a stalled key exchange: %v, want %v", err, got, tt.wantStall)
			}

			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("error = %v, want the timeout kept", err)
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
