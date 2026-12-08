package podman

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// exited is a command that exited with code.
type exited struct{ code int }

func (e exited) Error() string { return fmt.Sprintf("exit status %d", e.code) }
func (e exited) ExitCode() int { return e.code }

// call is one podman command a scripted engine was run with.
type call struct {
	args  string
	stdin string
}

// scripted returns a podman CLI engine whose podman answers each command, by
// its arguments joined with spaces, as answers says, and the commands it ran.
// A command without an answer succeeds with no output.
func scripted(answers map[string]func() ([]byte, error)) (*podmanCLI, *[]call) {
	var calls []call

	return &podmanCLI{run: func(_ context.Context, stdin io.Reader, args ...string) ([]byte, error) {
		c := call{args: strings.Join(args, " ")}

		if stdin != nil {
			in, err := io.ReadAll(stdin)
			if err != nil {
				return nil, err
			}

			c.stdin = string(in)
		}

		calls = append(calls, c)

		if answer, ok := answers[c.args]; ok {
			return answer()
		}

		return nil, nil
	}}, &calls
}

func answer(out string) func() ([]byte, error) {
	return func() ([]byte, error) { return []byte(out), nil }
}

func exitWith(code int) func() ([]byte, error) {
	return func() ([]byte, error) { return nil, exited{code} }
}

func TestPodmanCLI_LooksUp(t *testing.T) {
	cli, _ := scripted(map[string]func() ([]byte, error){
		"container exists c1": answer(""),
		"container inspect --format json c1": answer(
			`[{"Id":"c1id","Name":"codebox-x","State":{"Status":"running"},"Config":{"Labels":{"a":"b"}},` +
				`"NetworkSettings":{"Networks":{"codebox-x":{},"podman":{}}},"EffectiveCaps":["CAP_CHOWN"],"Image":"i1id"}]`),
		"container exists gone": exitWith(1),
		"volume exists v1":      answer(""),
		"volume inspect --format json v1": answer(
			`[{"Name":"v1","Labels":{"a":"b"}}]`),
		"volume exists gone": exitWith(1),
		"image exists i1":    answer(""),
		"image inspect --format json i1": answer(
			`[{"Id":"i1id","Labels":{"a":"b"},"RepoTags":["localhost/codebox-x:k","localhost/backup:1"]}]`),
		"image exists gone": exitWith(1),
		"network exists n1": answer(""),
		"network inspect --format json n1": answer(`[{"name":"n1","driver":"bridge","labels":{"a":"b"},` +
			`"ipv6_enabled":true,"subnets":[{"subnet":"10.89.250.0/24","gateway":"10.89.250.1",` +
			`"lease_range":{"start_ip":"10.89.250.1","end_ip":"10.89.250.127"}}],` +
			`"routes":[{"destination":"10.0.0.0/8","gateway":"10.89.250.254"}]}]`),
		"network ls --format json": answer(`[{"name":"podman","subnets":[{"subnet":"10.88.0.0/16"}]},` +
			`{"name":"dual","subnets":[{"subnet":"10.89.1.0/24"},{"subnet":"fd00::/64"}]},{"name":"none"}]`),
		"network exists gone": exitWith(1),
	})

	ctx := t.Context()

	c, err := cli.container(ctx, "c1")
	if err != nil || c == nil || c.id != "c1id" || c.name != "codebox-x" || !c.running() || c.labels["a"] != "b" ||
		!slices.Equal(c.networks, []string{"codebox-x", "podman"}) || !slices.Equal(c.caps, []string{"CAP_CHOWN"}) ||
		c.image != "i1id" {
		t.Errorf("container = %+v, %v", c, err)
	}

	v, err := cli.volume(ctx, "v1")
	if err != nil || v == nil || v.name != "v1" || v.labels["a"] != "b" {
		t.Errorf("volume = %+v, %v", v, err)
	}

	img, err := cli.image(ctx, "i1")
	if err != nil || img == nil || img.id != "i1id" || img.labels["a"] != "b" ||
		!slices.Equal(img.tags, []string{"localhost/codebox-x:k", "localhost/backup:1"}) {
		t.Errorf("image = %+v, %v", img, err)
	}

	if c, err := cli.container(ctx, "gone"); c != nil || err != nil {
		t.Errorf("a container that does not exist: %+v, %v; want nil, nil", c, err)
	}

	if v, err := cli.volume(ctx, "gone"); v != nil || err != nil {
		t.Errorf("a volume that does not exist: %+v, %v; want nil, nil", v, err)
	}

	if img, err := cli.image(ctx, "gone"); img != nil || err != nil {
		t.Errorf("an image that does not exist: %+v, %v; want nil, nil", img, err)
	}

	n, err := cli.network(ctx, "n1")
	if err != nil || n == nil || n.name != "n1" || n.driver != "bridge" || n.labels["a"] != "b" || !n.ipv6 ||
		n.subnet != "10.89.250.0/24" || n.gateway != "10.89.250.1" ||
		n.leaseStart != "10.89.250.1" || n.leaseEnd != "10.89.250.127" ||
		!slices.Equal(n.routes, []route{{"10.0.0.0/8", "10.89.250.254"}}) {
		t.Errorf("network = %+v, %v", n, err)
	}

	all, err := cli.networks(ctx)

	subnets := make([]string, len(all))
	for i, n := range all {
		subnets[i] = n.subnet
	}

	if err != nil || !slices.Equal(subnets, []string{"10.88.0.0/16", "10.89.1.0/24", "fd00::/64"}) {
		t.Errorf("networks' subnets = %q, %v", subnets, err)
	}

	if n, err := cli.network(ctx, "gone"); n != nil || err != nil {
		t.Errorf("a network that does not exist: %+v, %v; want nil, nil", n, err)
	}
}

// TestPodmanCLI_LookupFailures: podman failing, rather than finding nothing,
// is an error, as is output it cannot read.
func TestPodmanCLI_LookupFailures(t *testing.T) {
	cli, _ := scripted(map[string]func() ([]byte, error){
		"container exists broken":                answer(""),
		"container inspect --format json broken": answer("not json"),
		"volume exists broken":                   exitWith(125),
		"image exists broken":                    answer(""),
		"image inspect --format json broken":     exitWith(125),
		"network exists dual":                    answer(""),
		"network inspect --format json dual": answer(
			`[{"name":"dual","subnets":[{"subnet":"10.89.250.0/24"},{"subnet":"fd00::/64"}]}]`),
	})

	ctx := t.Context()

	if _, err := cli.container(ctx, "broken"); err == nil {
		t.Error("container: unreadable inspect output, want an error")
	}

	if _, err := cli.volume(ctx, "broken"); exitCode(err) != 125 {
		t.Errorf("volume: error = %v, want podman's failure", err)
	}

	if _, err := cli.image(ctx, "broken"); exitCode(err) != 125 {
		t.Errorf("image: error = %v, want podman's failure", err)
	}

	if _, err := cli.network(ctx, "dual"); err == nil {
		t.Error("network: two subnets, want an error")
	}
}

func TestPodmanCLI_Changes(t *testing.T) {
	cli, calls := scripted(map[string]func() ([]byte, error){
		"create --pull=never --http-proxy=false --name codebox-x --hostname codebox-x --systemd always --network codebox-x " +
			"--cap-drop NET_ADMIN --cap-drop NET_RAW --label a=1 --label b=2 " +
			"--volume codebox-x-home:/home/dev --volume codebox-x-tailscale:/var/lib/tailscale localhost/codebox-x:k": answer(
			"c1id\n"),
	})

	ctx := t.Context()
	labels := map[string]string{"b": "2", "a": "1"}

	if err := cli.build(ctx, "localhost/codebox-x:k", labels, "FROM scratch\n"); err != nil {
		t.Fatalf("build: %v", err)
	}

	if err := cli.createVolume(ctx, "codebox-x-home", labels); err != nil {
		t.Fatalf("createVolume: %v", err)
	}

	if err := cli.createNetwork(ctx, network{
		name: "codebox-x", labels: map[string]string{"m": "true"}, subnet: "10.89.250.0/24", gateway: "10.89.250.1",
		ipRange: "10.89.250.0/25", routes: []route{{"10.0.0.0/8", "10.89.250.254"}, {"100.64.0.0/10", "10.89.250.254"}},
	}); err != nil {
		t.Fatalf("createNetwork: %v", err)
	}

	id, err := cli.createContainer(ctx, containerSpec{
		name: "codebox-x", hostname: "codebox-x", image: "localhost/codebox-x:k", network: "codebox-x",
		capDrop: []string{"NET_ADMIN", "NET_RAW"}, labels: labels,
		mounts: []mount{{"codebox-x-home", "/home/dev"}, {"codebox-x-tailscale", "/var/lib/tailscale"}},
	})
	if err != nil || id != "c1id" {
		t.Fatalf("createContainer = %q, %v", id, err)
	}

	for _, err := range []error{
		cli.start(ctx, "c1id"),
		cli.stop(ctx, "c1id"),
		cli.removeContainer(ctx, "c1id"),
		cli.removeVolume(ctx, "codebox-x-home"),
		cli.removeImage(ctx, "localhost/codebox-x:k"),
		cli.removeNetwork(ctx, "codebox-x"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}

	if _, err := cli.exec(ctx, "c1id", strings.NewReader("secret"), "sh", "-c", "cat"); err != nil {
		t.Fatal(err)
	}

	if _, err := cli.exec(ctx, "c1id", nil, "tailscale", "logout"); err != nil {
		t.Fatal(err)
	}

	want := []call{
		{"build --pull=newer --tag localhost/codebox-x:k --label a=1 --label b=2 -", "FROM scratch\n"},
		{"volume create --label a=1 --label b=2 codebox-x-home", ""},
		{"network create --label m=true --subnet 10.89.250.0/24 --gateway 10.89.250.1 --ip-range 10.89.250.0/25 " +
			"--route 10.0.0.0/8,10.89.250.254 --route 100.64.0.0/10,10.89.250.254 codebox-x", ""},
		{"create --pull=never --http-proxy=false --name codebox-x --hostname codebox-x --systemd always --network codebox-x " +
			"--cap-drop NET_ADMIN --cap-drop NET_RAW --label a=1 --label b=2 " +
			"--volume codebox-x-home:/home/dev --volume codebox-x-tailscale:/var/lib/tailscale localhost/codebox-x:k", ""},
		{"start c1id", ""},
		{"stop --time 30 c1id", ""},
		{"rm --force --time 30 c1id", ""},
		{"volume rm codebox-x-home", ""},
		{"image rm localhost/codebox-x:k", ""},
		{"network rm codebox-x", ""},
		{"exec --interactive c1id sh -c cat", "secret"},
		{"exec c1id tailscale logout", ""},
	}

	if !slices.Equal(*calls, want) {
		t.Errorf("podman ran\n%q\nwant\n%q", *calls, want)
	}
}

func TestPodmanCLI_VolumeUsers(t *testing.T) {
	cli, calls := scripted(map[string]func() ([]byte, error){
		"ps --all --no-trunc --filter volume=v1 --format {{.ID}}": answer("c1\nc2\n"),
	})

	if users, err := cli.volumeUsers(t.Context(), "v1"); err != nil || !slices.Equal(users, []string{"c1", "c2"}) {
		t.Errorf("volumeUsers = %q, %v", users, err)
	}

	if err := cli.unpause(t.Context(), "c1"); err != nil {
		t.Fatal(err)
	}

	if last := (*calls)[len(*calls)-1].args; last != "unpause c1" {
		t.Errorf("ran %q, want unpause c1", last)
	}
}

func TestPodmanCLI_Info(t *testing.T) {
	cli, _ := scripted(map[string]func() ([]byte, error){
		"info --format json": answer(`{"host":{"serviceIsRemote":true,"security":{"rootless":true}}}`),
	})

	if info, err := cli.info(t.Context()); err != nil || info != (engineInfo{rootless: true, remote: true}) {
		t.Errorf("info = %+v, %v", info, err)
	}

	cli, _ = scripted(map[string]func() ([]byte, error){"info --format json": answer("not json")})

	if _, err := cli.info(t.Context()); err == nil {
		t.Error("unreadable info: want an error")
	}

	cli, _ = scripted(map[string]func() ([]byte, error){"info --format json": exitWith(125)})

	if _, err := cli.info(t.Context()); exitCode(err) != 125 {
		t.Errorf("info = %v, want podman's failure", err)
	}
}

func TestPodmanCLI_Connections(t *testing.T) {
	cli, _ := scripted(map[string]func() ([]byte, error){
		"system connection list --format json": answer(`[{"Name":"podman-machine-default",` +
			`"URI":"ssh://core@127.0.0.1:53298/run/user/501/podman/podman.sock","IsMachine":true,"Default":true},` +
			`{"Name":"server","URI":"ssh://root@example.com/run/podman/podman.sock","Default":false}]`),
	})

	got, err := cli.connections(t.Context())
	if err != nil || !slices.Equal(got, []connection{
		{name: "podman-machine-default", isDefault: true, isMachine: true}, {name: "server"},
	}) {
		t.Errorf("connections = %+v, %v", got, err)
	}

	cli, _ = scripted(map[string]func() ([]byte, error){"system connection list --format json": answer("[")})

	if _, err := cli.connections(t.Context()); err == nil {
		t.Error("unreadable list: want an error")
	}
}

func TestPodmanCLI_LoginState(t *testing.T) {
	settle, poll := tailscaleSettle, statePoll
	tailscaleSettle, statePoll = 200*time.Millisecond, time.Millisecond

	t.Cleanup(func() { tailscaleSettle, statePoll = settle, poll })

	// states answers 'tailscale status --json' with each in turn, the last
	// for good; a state is reported with a non-zero exit, as tailscale does
	// in some.
	states := func(each ...string) func() ([]byte, error) {
		return func() ([]byte, error) {
			state := each[0]
			if len(each) > 1 {
				each = each[1:]
			}

			if state == "garbage" {
				return []byte("not json"), nil
			}

			return []byte(`{"Version":"1.106.4","BackendState":"` + state + `"}`), exited{1}
		}
	}

	status := "tailscale status --json --peers=false"

	cli, _ := scripted(map[string]func() ([]byte, error){
		"exec settles sh -c " + waitForTailscaled:  answer(""),
		"exec settles " + status:                   states("NoState", "Starting", "NeedsLogin"),
		"exec starting sh -c " + waitForTailscaled: answer(""),
		"exec starting " + status:                  states("Starting"),
		"exec garbage sh -c " + waitForTailscaled:  answer(""),
		"exec garbage " + status:                   states("garbage"),
		"exec nodaemon sh -c " + waitForTailscaled: exitWith(1),
	})

	for id, want := range map[string]string{"settles": "NeedsLogin", "starting": "Starting"} {
		if state, err := cli.loginState(t.Context(), id); state != want || err != nil {
			t.Errorf("%s: loginState = %q, %v; want %q", id, state, err, want)
		}
	}

	if _, err := cli.loginState(t.Context(), "garbage"); err == nil {
		t.Error("unreadable status: want an error")
	}

	if _, err := cli.loginState(t.Context(), "nodaemon"); exitCode(err) != 1 {
		t.Errorf("tailscaled never started: %v, want the failure", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := cli.loginState(ctx, "starting"); !errors.Is(err, context.Canceled) {
		t.Errorf("interrupted: %v, want the interrupt", err)
	}
}

func TestPodmanCLI_CreateContainerFailures(t *testing.T) {
	spec := containerSpec{name: "codebox-x", hostname: "codebox-x", image: "img"}

	cli, _ := scripted(map[string]func() ([]byte, error){
		"create --pull=never --http-proxy=false --name codebox-x --hostname codebox-x --systemd always img": answer("\n"),
	})

	if _, err := cli.createContainer(t.Context(), spec); err == nil {
		t.Error("no ID reported: want an error")
	}

	cli, _ = scripted(map[string]func() ([]byte, error){
		"create --pull=never --http-proxy=false --name codebox-x --hostname codebox-x --systemd always img": exitWith(125),
	})

	if _, err := cli.createContainer(t.Context(), spec); exitCode(err) != 125 {
		t.Errorf("error = %v, want podman's failure", err)
	}
}

// TestPodmanCLI_RemoveImage: an image podman removed, but not an image it
// was built from, which a container outside its list holds, is told from
// one it did not remove.
func TestPodmanCLI_RemoveImage(t *testing.T) {
	inUse := func() ([]byte, error) {
		return nil, &commandError{
			args: []string{"image", "rm"}, err: exited{2},
			stderr: "Error: image used by 39973d52be6e: image is in use by a container: consider listing external containers",
		}
	}

	// exit is podman's exit status the error carries, 0 for none; kept is
	// set for errImageParentsKept.
	for name, tt := range map[string]struct {
		rm, exists func() ([]byte, error)
		exit       int
		kept       bool
	}{
		"removed":             {rm: answer("")},
		"its parent held":     {rm: inUse, exists: exitWith(1), exit: 2, kept: true},
		"itself in use":       {rm: inUse, exists: answer(""), exit: 2},
		"another failure":     {rm: exitWith(125), exists: exitWith(1), exit: 125},
		"cannot tell if gone": {rm: inUse, exists: exitWith(125), exit: 2},
	} {
		cli, _ := scripted(map[string]func() ([]byte, error){"image rm x": tt.rm, "image exists x": tt.exists})

		err := cli.removeImage(t.Context(), "x")

		if code := exitCode(err); errors.Is(err, errImageParentsKept) != tt.kept || (err == nil) != (tt.exit == 0) ||
			err != nil && code != tt.exit {
			t.Errorf("%s: removeImage = %v (exit %d), want exit %d, parents kept %v", name, err, code, tt.exit, tt.kept)
		}
	}
}

// stubPodman puts a podman on PATH that runs script.
func stubPodman(t *testing.T, script string) {
	t.Helper()

	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "podman"), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", dir)
}

func TestRunPodman(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}

	t.Run("output", func(t *testing.T) {
		stubPodman(t, `IFS= read -r line; printf '%s|' "$@"; printf '%s' "$line"`)

		out, err := runPodman(t.Context(), strings.NewReader("in"), "a", "b c")
		if err != nil || string(out) != "a|b c|in" {
			t.Errorf("output %q, error %v", out, err)
		}
	})

	t.Run("failure", func(t *testing.T) {
		stubPodman(t, `echo noise; echo "Error: no such thing" >&2; exit 125`)

		_, err := runPodman(t.Context(), nil, "volume", "rm", "x")
		if exitCode(err) != 125 || !strings.Contains(err.Error(), "podman volume") ||
			!strings.Contains(err.Error(), "Error: no such thing") {
			t.Errorf("error = %v, want podman's exit status and what it reported", err)
		}
	})

	t.Run("canceled", func(t *testing.T) {
		stubPodman(t, `sleep 10`)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		if _, err := runPodman(ctx, nil, "build"); !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want the cancellation", err)
		}
	})

	// A build interrupted has the step it runs ended, not podman, which
	// then cleans up after itself: again and again, as it starts another,
	// until it stops.
	t.Run("build interrupted", func(t *testing.T) {
		if _, ok := descendants(os.Getpid()); !ok {
			t.Skip("needs /proc")
		}

		sleep, err := exec.LookPath("sleep")
		if err != nil {
			t.Skip("needs sleep")
		}

		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		stubPodman(t, sleep+" 0.3\n"+sleep+" 300 &\nwait $!\necho > \"$TMPDIR/cleaned\"\nexit 1\n")

		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(100*time.Millisecond, cancel)

		start := time.Now()

		if _, err := runPodman(ctx, nil, "build"); !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want the cancellation", err)
		}

		if _, err := os.Stat(filepath.Join(tmp, "cleaned")); err != nil || time.Since(start) > 10*time.Second {
			t.Errorf("podman cleaned up: %v, after %s; want it let to, at once", err, time.Since(start))
		}
	})

	// A build runs in a process group of its own, which Ctrl-C at a
	// terminal does not signal: codebox stops it. Nothing else does.
	t.Run("build in a group of its own", func(t *testing.T) {
		if _, ok := descendants(os.Getpid()); !ok {
			t.Skip("needs /proc")
		}

		stubPodman(t, `read -r stat < /proc/$$/stat; echo "$stat"`)

		for command, own := range map[string]bool{"build": true, "ps": false} {
			out, err := runPodman(t.Context(), nil, command)
			if err != nil {
				t.Fatal(err)
			}

			_, rest, _ := strings.Cut(string(out), ") ")

			fields := strings.Fields(rest)
			if len(fields) < 3 || (fields[2] != strconv.Itoa(syscall.Getpgrp())) != own {
				t.Errorf("podman %s ran in group %v, this process's is %d; want its own %v", command, fields,
					syscall.Getpgrp(), own)
			}
		}
	})

	// One that will not stop is killed, in time.
	t.Run("build that will not stop", func(t *testing.T) {
		if _, ok := descendants(os.Getpid()); !ok {
			t.Skip("needs /proc")
		}

		sleep, err := exec.LookPath("sleep")
		if err != nil {
			t.Skip("needs sleep")
		}

		delay := buildStopDelay
		buildStopDelay = 200 * time.Millisecond

		t.Cleanup(func() { buildStopDelay = delay })

		stubPodman(t, "exec "+sleep+" 300\n")

		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()

		start := time.Now()

		if _, err := runPodman(ctx, nil, "build"); !errors.Is(err, context.DeadlineExceeded) ||
			time.Since(start) > 10*time.Second {
			t.Errorf("error = %v after %s, want the deadline, soon after", err, time.Since(start))
		}
	})

	t.Run("environment", func(t *testing.T) {
		stubPodman(t, `printf '%s|%s|%s|%s|%s|%s|%s' "$TAILSCALE_AUTHKEY" "$HCLOUD_TOKEN" "$GH_TOKEN" `+
			`"$CONTAINER_HOST" "$XDG_RUNTIME_DIR" "$CONTAINERS_CONF" "$https_proxy"`)

		for name, value := range map[string]string{
			"TAILSCALE_AUTHKEY": "tskey-auth-secret", "HCLOUD_TOKEN": "hcloud-secret", "GH_TOKEN": "ghp-secret",
			"CONTAINER_HOST": "ssh://elsewhere", "XDG_RUNTIME_DIR": "/run/user/1000",
			"CONTAINERS_CONF": "/etc/containers/x.conf", "https_proxy": "http://user:password@proxy:3128",
		} {
			t.Setenv(name, value)
		}

		// The proxy, which may hold its password, for a build alone.
		for command, want := range map[string]string{
			"create": "||||/run/user/1000|/etc/containers/x.conf|",
			"exec":   "||||/run/user/1000|/etc/containers/x.conf|",
			"build":  "||||/run/user/1000|/etc/containers/x.conf|http://user:password@proxy:3128",
		} {
			out, err := runPodman(t.Context(), nil, command)
			if err != nil || string(out) != want {
				t.Errorf("podman %s saw %q (%v), want %q: what it reads, and no credential", command, out, err, want)
			}
		}
	})

	t.Run("not installed", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())

		if _, err := runPodman(t.Context(), nil, "ps"); !errors.Is(err, errNoPodman) {
			t.Errorf("error = %v, want errNoPodman", err)
		}
	})
}

func TestLastLines(t *testing.T) {
	if got := lastLines("a\nb\nc\n", 2); got != "b\nc" {
		t.Errorf("lastLines = %q", got)
	}

	if got := lastLines("  a  ", 2); got != "a" {
		t.Errorf("lastLines = %q", got)
	}
}
