package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/plombardi89/codebox/internal/datadir"
	"github.com/plombardi89/codebox/internal/hostkey"
	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/sshkey"
	"github.com/plombardi89/codebox/internal/state"
	"github.com/plombardi89/codebox/internal/tailnet"
)

// testSSHServer is an SSH server on 127.0.0.1 that records the commands it is
// asked to run, and the subsystems, as "subsystem <name>".
type testSSHServer struct {
	port int

	// answer, if set, gives a command's output and exit status.
	answer func(command string) (string, uint32)

	mu       sync.Mutex
	commands []string
}

func (s *testSSHServer) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.commands)
}

// newHostKey generates a host key for a test SSH server.
func newHostKey(t *testing.T) ssh.Signer {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating host key: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	return signer
}

// startSSHServer runs an SSH server that accepts the key pair in sshDir and
// presents a host key of its own.
func startSSHServer(t *testing.T, sshDir string) *testSSHServer {
	t.Helper()

	return startSSHServerWithHostKey(t, sshDir, newHostKey(t))
}

// startSSHServerWithHostKey runs an SSH server that accepts the key pair in
// sshDir and presents hostKey: another VM with the same key, as after a
// rebuild, or something else answering in the box's place.
func startSSHServerWithHostKey(t *testing.T, sshDir string, hostKey ssh.Signer) *testSSHServer {
	t.Helper()

	pubBytes, err := os.ReadFile(sshkey.PublicKeyPath(sshDir))
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}

	authorized, _, _, _, err := ssh.ParseAuthorizedKey(pubBytes)
	if err != nil {
		t.Fatalf("parsing public key: %v", err)
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), authorized.Marshal()) {
				return &ssh.Permissions{}, nil
			}

			return nil, errors.New("unauthorized")
		},
	}
	cfg.AddHostKey(hostKey)

	return serveTestSSH(t, cfg, nil)
}

// serveTestSSH runs an SSH server configured with cfg on 127.0.0.1. A command
// it is asked to run gets what answer returns for it, its output and exit
// status, and with no answer, nothing and 0.
func serveTestSSH(t *testing.T, cfg *ssh.ServerConfig, answer func(command string) (string, uint32)) *testSSHServer {
	t.Helper()

	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address %v", ln.Addr())
	}

	srv := &testSSHServer{port: tcpAddr.Port, answer: answer}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go srv.serve(conn, cfg)
		}
	}()

	return srv
}

// noExitStatus, as a command's answer's status, ends the command's session
// without an exit status, as a connection that drops does.
const noExitStatus = ^uint32(0)

// serve handles one connection: sessions may run one command, or start one
// subsystem, which always succeeds at once.
func (s *testSSHServer) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return
	}

	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}

		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}

		go func() {
			for req := range requests {
				var command string

				switch req.Type {
				case "exec":
					var payload struct{ Command string }

					_ = ssh.Unmarshal(req.Payload, &payload)
					command = payload.Command

				case "subsystem":
					var payload struct{ Name string }

					_ = ssh.Unmarshal(req.Payload, &payload)
					command = "subsystem " + payload.Name

				default:
					_ = req.Reply(false, nil)
					continue
				}

				s.mu.Lock()
				s.commands = append(s.commands, command)
				s.mu.Unlock()

				_ = req.Reply(true, nil)

				var (
					out    string
					status uint32
				)

				if s.answer != nil {
					out, status = s.answer(command)
				}

				_, _ = io.WriteString(ch, out)

				if status != noExitStatus {
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				}

				_ = ch.Close()
			}
		}()
	}
}

// stubTailnet replaces the Tailscale lookup for the duration of a test.
func stubTailnet(t *testing.T, fn func(ctx context.Context, hostname string) (string, error)) {
	t.Helper()

	orig := resolveTailnet
	resolveTailnet = fn

	t.Cleanup(func() { resolveTailnet = orig })
}

// fastPolling makes waitForSSH retry quickly for the duration of a test.
func fastPolling(t *testing.T) {
	t.Helper()

	orig := sshPollInterval
	sshPollInterval = 10 * time.Millisecond

	t.Cleanup(func() { sshPollInterval = orig })
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// newProbeBox seeds a running tailnet box with a key pair and an SSH server
// that accepts it.
func newProbeBox(t *testing.T, env *testEnv) *state.Box {
	t.Helper()

	return newProbeBoxWithHostKey(t, env, newHostKey(t))
}

// newProbeBoxWithHostKey is newProbeBox with an SSH server that presents
// hostKey.
func newProbeBoxWithHostKey(t *testing.T, env *testEnv, hostKey ssh.Signer) *state.Box {
	t.Helper()

	box := tailnetBox(state.StatusUp)
	writeExistingBox(t, env, box)

	box.SSHPort = startSSHServerWithHostKey(t, datadir.SSHDir(env.dataDir, box.Name), hostKey).port
	env.writeBox(t, box)

	return box
}

func TestWaitForSSH_RetriesUntilTheBoxIsFound(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)
	box := newProbeBox(t, env)

	var calls atomic.Int32

	address := func(context.Context) (string, error) {
		if calls.Add(1) < 3 {
			return "", tailnet.ErrPeerNotOnline
		}

		return "127.0.0.1", nil
	}

	keyPath := sshkey.PrivateKeyPath(datadir.SSHDir(env.dataDir, box.Name))
	hostKeys := hostkey.NewVerifier(datadir.SSHDir(env.dataDir, box.Name), box.Name)

	host, err := waitForSSH(context.Background(), io.Discard, keyPath, hostKeys, sshconfig.BoxAccess(box), true, 5*time.Second,
		discardLog(), address)
	if err != nil {
		t.Fatalf("waitForSSH: %v", err)
	}

	if host != "127.0.0.1" || calls.Load() < 3 {
		t.Errorf("host = %q after %d lookups, want 127.0.0.1 after retrying", host, calls.Load())
	}
}

func TestWaitForSSH_StopsOnCancellation(t *testing.T) {
	sshDir := datadir.SSHDir(newTestEnvWithBox(t).dataDir, "mybox")

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err := waitForSSH(ctx, io.Discard, sshkey.PrivateKeyPath(sshDir), hostkey.NewVerifier(sshDir, "mybox"),
		sshconfig.Access{Port: 2222}, true, time.Hour, discardLog(),
		func(context.Context) (string, error) { return "", tailnet.ErrPeerNotOnline })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the context's", err)
	}

	if time.Since(start) > 2*time.Second {
		t.Error("waitForSSH did not stop promptly when its context ended")
	}
}

// newTestEnvWithBox returns an environment with a box that has a key pair.
func newTestEnvWithBox(t *testing.T) *testEnv {
	t.Helper()

	env := newTestEnv(t)
	writeExistingBox(t, env, tailnetBox(state.StatusUp))

	return env
}

// TestUp_RecordsWhereTheBoxWasReached covers a recreated box that joined as
// codebox-<name>-1: the resolved address is what later commands must use.
// The wait also runs without the box lock, so break-glass commands work while
// it is in progress.
func TestUp_RecordsWhereTheBoxWasReached(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)
	newProbeBox(t, env)

	var lockFree atomic.Bool

	stubTailnet(t, func(context.Context, string) (string, error) {
		if unlock, err := state.LockBox(env.dataDir, "mybox"); err == nil {
			lockFree.Store(true)

			_ = unlock()
		}

		return "127.0.0.1", nil
	})

	if err := env.run("up", "mybox", "--wait", "5s"); err != nil {
		t.Fatalf("up: %v", err)
	}

	if st := loadState(t, env, "mybox"); st.TailscaleHost != "127.0.0.1" {
		t.Errorf("TailscaleHost = %q, want the resolved address recorded", st.TailscaleHost)
	}

	if !lockFree.Load() {
		t.Error("the box lock was held while waiting for SSH")
	}

	// Nothing is written in ~/.ssh -- the test's own.
	if _, err := os.Stat(filepath.Join(env.home, ".ssh")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("~/.ssh was created (stat error %v)", err)
	}

	if config, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); !strings.Contains(string(config), "HostName 127.0.0.1") {
		t.Errorf("ssh_config = %q, want the alias pointed at where the box was reached", config)
	}
}

// TestUp_ReadinessDoesNotUndoAConcurrentChange covers another command
// changing the box while 'up' waits for SSH without its lock: 'rm' deleting
// it, or 'up --recreate' replacing its VM. Once the wait ends, what this 'up'
// learned is about a VM that is gone; recording it would put back an alias
// for a deleted box, or the old VM's tailnet name on the new one.
func TestUp_ReadinessDoesNotUndoAConcurrentChange(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, env *testEnv){
		"rm": func(t *testing.T, env *testEnv) {
			t.Helper()

			if err := os.RemoveAll(filepath.Join(env.dataDir, "mybox")); err != nil {
				t.Fatalf("removing the box: %v", err)
			}
		},
		"up --recreate": func(t *testing.T, env *testEnv) {
			t.Helper()

			st := loadState(t, env, "mybox")
			st.VMID = "vm-2"
			st.TailscaleHost = ""
			env.writeBox(t, st)
		},
		"down": func(t *testing.T, env *testEnv) {
			t.Helper()

			st := loadState(t, env, "mybox")
			st.SetDown()
			env.writeBox(t, st)
		},
	} {
		t.Run(name, func(t *testing.T) {
			fastPolling(t)

			env := newTestEnv(t)
			newProbeBox(t, env)

			var once sync.Once

			stubTailnet(t, func(context.Context, string) (string, error) {
				once.Do(func() { change(t, env) })

				return "127.0.0.1", nil
			})

			if err := env.run("up", "mybox", "--wait", "5s"); err != nil {
				t.Fatalf("up: %v", err)
			}

			if st, err := state.LoadBox(env.dataDir, "mybox"); err == nil && st.TailscaleHost != "" {
				t.Errorf("TailscaleHost = %q, recorded on a box that changed during the wait", st.TailscaleHost)
			}

			// Nor is it reported as where the box is.
			if strings.Contains(env.out.String(), "127.0.0.1") || !strings.Contains(env.errOut.String(), "not recorded") {
				t.Errorf("stdout = %q, stderr = %q; want the address the old VM answered at not reported",
					env.out, env.errOut)
			}

			if config, _ := os.ReadFile(sshconfig.ConfigPath(env.dataDir)); strings.Contains(string(config), "Host ") {
				t.Errorf("ssh_config = %q, written for a box that changed during the wait", config)
			}

			// The key seen may be the old VM's; a rebuilt box has had its
			// pin reset, and its own key must not be refused.
			if _, err := os.Stat(hostkey.Path(datadir.SSHDir(env.dataDir, "mybox"))); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a host key was pinned for a box that changed during the wait (stat error %v)", err)
			}
		})
	}
}

// TestUp_InterruptedWaitKeepsTheTailnetName: Ctrl-C during the wait leaves
// the recorded tailnet name alone. Without it every later command would fall
// back to the public IP, which the firewall denies.
func TestUp_InterruptedWaitKeepsTheTailnetName(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)

	box := tailnetBox(state.StatusUp)
	box.TailscaleHost = "codebox-mybox-1.tail.ts.net"
	writeExistingBox(t, env, box)

	looked := make(chan struct{}, 1)

	stubTailnet(t, func(context.Context, string) (string, error) {
		select {
		case looked <- struct{}{}:
		default:
		}

		return "", tailnet.ErrPeerNotOnline
	})

	cancel, done := env.runInBackground("up", "mybox", "--wait", "1h")

	<-looked
	cancel()

	if err := <-done; err == nil {
		t.Fatal("up succeeded although the wait was interrupted")
	}

	if st := loadState(t, env, "mybox"); st.TailscaleHost != "codebox-mybox-1.tail.ts.net" {
		t.Errorf("TailscaleHost = %q after an interrupted wait, want it kept", st.TailscaleHost)
	}
}

func TestUp_WaitFailureExplainsWhatToDo(t *testing.T) {
	fastPolling(t)

	env := newTestEnvWithBox(t)

	stubTailnet(t, func(context.Context, string) (string, error) {
		return "", tailnet.ErrNotRunning
	})

	err := env.run("up", "mybox", "--wait", "50ms")
	if err == nil {
		t.Fatal("up succeeded although the box could not be reached")
	}

	for _, want := range []string{"connect this machine to the tailnet", "codebox firewall allow mybox"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to mention %q", err, want)
		}
	}
}

// TestSSH_Manual prints the ssh command for the address codebox would
// connect to, through the box's entry in codebox's ssh_config, which offers
// only the box's key: offering every agent key first can exhaust sshd's
// MaxAuthTries. --public is the break-glass path, for when the tailnet is
// unavailable and the firewall has been opened.
func TestSSH_Manual(t *testing.T) {
	for name, tt := range map[string]struct {
		public    bool
		addr      string
		lookupErr error
		want      string
	}{
		"resolved on the tailnet":      {addr: "codebox-mybox-1.tail.ts.net", want: "codebox-mybox-1.tail.ts.net"},
		"recorded when lookup fails":   {lookupErr: tailnet.ErrNotRunning, want: "codebox-mybox"},
		"public address with --public": {public: true, want: "192.0.2.1"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnvWithBox(t)

			// The key is pinned already: there is no box to pin it from.
			pin(t, env, newHostKey(t).PublicKey())

			stubTailnet(t, func(context.Context, string) (string, error) {
				if tt.public {
					t.Error("--public looked the box up on the tailnet")
				}

				return tt.addr, tt.lookupErr
			})

			args := []string{"ssh", "mybox", "--manual"}
			if tt.public {
				args = append(args, "--public")
			}

			if err := env.run(args...); err != nil {
				t.Fatalf("%v: %v", args, err)
			}

			if want := "-F " + sshconfig.ConfigPath(env.dataDir) + " -o HostName=" + tt.want + " codebox-mybox\n"; !strings.HasSuffix(env.out.String(), want) {
				t.Errorf("output = %q, want it to end with %q", env.out, want)
			}

			entry, err := os.ReadFile(sshconfig.ConfigPath(env.dataDir))
			if err != nil {
				t.Fatalf("reading ssh_config: %v", err)
			}

			knownHosts := hostkey.Path(datadir.SSHDir(env.dataDir, "mybox"))

			for _, want := range []string{
				"IdentitiesOnly yes",
				// The box's own pinned key, under its alias, whatever the
				// address.
				`UserKnownHostsFile "` + knownHosts + `"`,
				"HostKeyAlias codebox-mybox", "StrictHostKeyChecking yes",
			} {
				if !strings.Contains(string(entry), want) {
					t.Errorf("ssh_config = %q, want %q", entry, want)
				}
			}
		})
	}
}

func TestSSH_PublicWaitsOnTheIP(t *testing.T) {
	fastPolling(t)

	env := newTestEnv(t)
	box := newProbeBox(t, env)
	box.IP = "127.0.0.1"
	env.writeBox(t, box)

	cmd := env.root
	cmd.SetContext(context.Background())

	host, err := connectAddress(cmd, env.dataDir, box, 5*time.Second, true, true, discardLog())
	if err != nil {
		t.Fatalf("connectAddress: %v", err)
	}

	if host != "127.0.0.1" {
		t.Errorf("host = %q, want the public IP", host)
	}
}

// TestDestroyingABox_RunsNothingOnIt: 'rm' and 'up --recreate' leave a
// running tailnet box on the tailnet until its VM is destroyed. Logged out
// first, a box whose destroy then failed -- a credential that may read but
// not delete, a resource lock -- would be left running with no way in: off
// the tailnet, behind a firewall that denies public SSH.
func TestDestroyingABox_RunsNothingOnIt(t *testing.T) {
	for name, tt := range map[string]struct {
		args  []string
		setup func(f *fakeProvider)
	}{
		"rm": {
			args:  []string{"rm", "mybox", "--yes"},
			setup: func(f *fakeProvider) { f.deleteErr = errFakeProvider },
		},
		"up --recreate": {
			args:  []string{"up", "mybox", "--recreate", "--yes", "--wait", "0"},
			setup: func(f *fakeProvider) { f.destroyErr = errFakeProvider },
		},
	} {
		t.Run(name, func(t *testing.T) {
			reachAt127(t)
			t.Setenv("TAILSCALE_AUTHKEY", testAuthKey)

			env := newTestEnv(t)
			box := tailnetBox(state.StatusUp)
			writeExistingBox(t, env, box)

			srv := startSSHServer(t, datadir.SSHDir(env.dataDir, box.Name))
			box.SSHPort = srv.port
			env.writeBox(t, box)

			tt.setup(env.provider)

			if err := env.run(tt.args...); !errors.Is(err, errFakeProvider) {
				t.Fatalf("%v: error = %v, want the failed destroy", tt.args, err)
			}

			if got := srv.Commands(); len(got) != 0 {
				t.Errorf("%v ran %q on the box", tt.args, got)
			}
		})
	}
}
