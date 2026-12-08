package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/plombardi89/codebox/internal/boxsetup"
	"github.com/plombardi89/codebox/internal/provider"
)

func newOpenCodeCmd(reg *provider.Registry, dataDir *string, log *slog.Logger) *cobra.Command {
	cmd := &cobra.Command{
		Use:               "opencode <name>",
		Short:             "Attach to the OpenCode server running on a codebox",
		Args:              withBoxName(cobra.ExactArgs(1)),
		ValidArgsFunction: completeBoxNames(dataDir, log),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runOpenCode(cmd, args, reg, *dataDir, log)
		},
	}

	cmd.Flags().Int("port", 0, "local port to forward to the remote OpenCode server (default: a free port)")
	cmd.Flags().String("dir", "", "working directory for the OpenCode TUI on the remote box")
	cmd.Flags().StringP("session", "s", "", "session ID to continue")
	addPublicFlag(cmd)

	addWaitFlag(cmd, "")

	return cmd
}

func runOpenCode(
	cmd *cobra.Command, args []string, reg *provider.Registry, dataDir string, log *slog.Logger,
) error {
	name := args[0]

	st, err := loadRunningBox(dataDir, name)
	if err != nil {
		return err
	}

	localPort := mustFlag(cmd.Flags().GetInt("port"))

	// A fixed default port could be held by another 'codebox opencode' or a
	// local 'opencode serve', and the TUI would attach to that instead. A
	// port chosen with --port is checked for the same reason: ssh fails to
	// bind a busy port only once it has connected, and the health check can
	// reach whatever holds it before then.
	if localPort == 0 {
		if localPort, err = freeLocalPort(cmd.Context()); err != nil {
			return err
		}
	} else if err := checkLocalPortFree(cmd.Context(), localPort); err != nil {
		return err
	}

	// --wait: poll until SSH is reachable before proceeding.
	timeout, err := waitTimeout(cmd)
	if err != nil {
		return err
	}

	// First, so a data directory ssh cannot be pointed into fails before
	// any wait.
	if _, err := sshConfigFile(dataDir); err != nil {
		return err
	}

	public := boolFlag(cmd, "public")
	if public {
		if err := checkPublicAddress(reg, st); err != nil {
			return err
		}
	}

	host, err := connectAddress(cmd, dataDir, st, timeout, public, setUpByCloudInit(reg, st), log)
	if err != nil {
		return err
	}

	target, err := boxSSHTarget(cmd.Context(), dataDir, st, host, sshRoute{public: public}, log)
	if err != nil {
		return err
	}

	// The session can last hours: what was learned of the box, its pinned
	// host key say, is sent now.
	if flushState(cmd.Context()) {
		if err := checkFlushed(dataDir, st); err != nil {
			return err
		}
	}

	sshArgs := tunnelArgs(target, localPort)

	log.Debug("SSH tunnel arguments", "args", strings.Join(append([]string{"ssh"}, sshArgs...), " "))

	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		return fmt.Errorf("finding ssh binary: %w", err)
	}

	// G204: sshPath comes from exec.LookPath and sshArgs are constructed
	// from a validated box name and typed flags, never a shell string.
	tunnelCmd := exec.CommandContext(cmd.Context(), sshPath, sshArgs...) //nolint:gosec // See note above.
	tunnelCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// The tunnel runs in the background, so its errors -- a refused key, an
	// unreachable host -- would otherwise be lost. Keep the last of them.
	tunnelStderr := &tailBuffer{limit: 4096}
	tunnelCmd.Stderr = tunnelStderr

	if err := tunnelCmd.Start(); err != nil {
		return fmt.Errorf("starting SSH tunnel: %w", err)
	}

	// exec.Cmd.Wait is not safe for concurrent use, so exactly one goroutine
	// owns it. tunnelDone closes when the tunnel exits for any reason, which
	// lets waitForHealth abort early instead of polling until timeout.
	tunnelDone := make(chan struct{})

	go func() {
		defer close(tunnelDone)

		if err := tunnelCmd.Wait(); err != nil {
			log.Debug("SSH tunnel exited", "error", err)
		}
	}()

	// Ensure the tunnel process is cleaned up and reaped on exit.
	defer func() {
		log.Debug("killing SSH tunnel process")

		if err := tunnelCmd.Process.Kill(); err != nil {
			log.Debug("killing SSH tunnel process", "error", err)
		}

		<-tunnelDone
	}()

	// Wait for the remote opencode server to become reachable through the tunnel.
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/global/health", localPort)
	if err := waitForHealth(cmd.Context(), cmd.ErrOrStderr(), healthURL, 2*time.Minute, tunnelDone, log); err != nil {
		if msg := strings.TrimSpace(tunnelStderr.String()); msg != "" {
			return fmt.Errorf("%w: ssh reported: %s", err, msg)
		}

		return err
	}

	// Find the local opencode binary.
	opencodePath, err := exec.LookPath("opencode")
	if err != nil {
		return fmt.Errorf("finding opencode binary: %w (is opencode installed locally?)", err)
	}

	attachURL := fmt.Sprintf("http://127.0.0.1:%d", localPort)

	attachArgs := []string{"attach", attachURL}

	if dir := stringFlag(cmd, "dir"); dir != "" {
		attachArgs = append(attachArgs, "--dir", dir)
	}

	if session := stringFlag(cmd, "session"); session != "" {
		attachArgs = append(attachArgs, "--session", session)
	}

	log.Debug("attaching to opencode server", "url", attachURL, "args", attachArgs)

	ctx := cmd.Context()

	// G204: opencodePath comes from exec.LookPath; attachArgs are typed flags.
	attachCmd := exec.CommandContext(ctx, opencodePath, attachArgs...) //nolint:gosec // See note above.
	// The TUI is interactive and needs the real terminal, so these are the
	// process streams rather than the command's captured writers.
	attachCmd.Stdin = os.Stdin
	attachCmd.Stdout = os.Stdout
	attachCmd.Stderr = os.Stderr

	// On cancellation -- SIGTERM, a closed terminal, --timeout -- ask the TUI
	// to exit so it can restore the terminal, which SIGKILL would leave in
	// raw mode on the alternate screen.
	attachCmd.Cancel = func() error { return attachCmd.Process.Signal(syscall.SIGTERM) }
	attachCmd.WaitDelay = 5 * time.Second

	if err := attachCmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return fmt.Errorf("opencode attach: %w", err)
	}

	return nil
}

// tunnelArgs builds the arguments for the SSH tunnel to a box's OpenCode
// server, which target reaches. The server is managed by a systemd user
// service on the VM, so only port forwarding (-N) is needed.
func tunnelArgs(target sshTarget, localPort int) []string {
	return target.args(
		// Without this, ssh only warns when it cannot bind the local port and
		// keeps running; the health check then succeeds against whatever
		// already listens there, and the TUI attaches to the wrong server.
		"-o", "ExitOnForwardFailure=yes",
		"-N",
		// Bound to loopback explicitly: with no address, ssh binds every
		// interface when GatewayPorts is set, and OpenCode, which runs
		// commands on the box, would be open to the network.
		"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", localPort, boxsetup.OpenCodePort),
	)
}

// freeLocalPort returns a loopback port that is free right now.
func freeLocalPort(ctx context.Context) (int, error) {
	var lc net.ListenConfig

	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("finding a free local port: %w", err)
	}

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)

	if err := ln.Close(); err != nil {
		return 0, fmt.Errorf("finding a free local port: %w", err)
	}

	if !ok {
		return 0, fmt.Errorf("finding a free local port: unexpected address %v", ln.Addr())
	}

	return tcpAddr.Port, nil
}

// checkLocalPortFree reports an error if nothing can listen on a loopback
// port right now, because something already does.
func checkLocalPortFree(ctx context.Context, port int) error {
	var lc net.ListenConfig

	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("local port %d is in use or unavailable (%w); choose another with --port, "+
			"or leave --port out to use a free one", port, err)
	}

	return ln.Close()
}

// tailBuffer keeps the last limit bytes written to it. It is safe for
// concurrent use, since exec copies a process's output from its own
// goroutine.
type tailBuffer struct {
	limit int

	mu  sync.Mutex
	buf []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.limit; over > 0 {
		b.buf = b.buf[over:]
	}

	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return string(b.buf)
}

// waitForHealth polls a URL until it returns HTTP 200 or the timeout expires.
// It also watches tunnelDone — if the tunnel process exits early, we return
// immediately with an error instead of polling until timeout.
func waitForHealth(
	ctx context.Context, progress io.Writer, url string, timeout time.Duration,
	tunnelDone <-chan struct{}, log *slog.Logger,
) error {
	const pollInterval = 2 * time.Second

	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 3 * time.Second}
	tunnelExited := errors.New("SSH tunnel exited before OpenCode server became ready")

	writeProgress(progress, "Waiting for OpenCode server...")
	defer writeProgress(progress, "\n")

	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("OpenCode server not ready after %s", timeout)
		}

		select {
		case <-tunnelDone:
			return tunnelExited
		default:
		}

		log.Debug("polling OpenCode health", "url", url)

		if healthOK(ctx, client, url, log) {
			writeProgress(progress, " ready")
			return nil
		}

		writeProgress(progress, ".")

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tunnelDone:
			return tunnelExited
		case <-time.After(pollInterval):
		}
	}
}

// healthOK performs a single health probe, reporting whether it returned 200.
func healthOK(ctx context.Context, client *http.Client, url string, log *slog.Logger) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}

	resp, err := client.Do(req)
	if err != nil {
		return false
	}

	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Debug("closing health response body", "error", closeErr)
		}
	}()

	return resp.StatusCode == http.StatusOK
}
