package podman

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
			`[{"Id":"c1id","Name":"codebox-x","State":{"Status":"running"},"Config":{"Labels":{"a":"b"}}}]`),
		"container exists gone": exitWith(1),
		"volume exists v1":      answer(""),
		"volume inspect --format json v1": answer(
			`[{"Name":"v1","Labels":{"a":"b"}}]`),
		"volume exists gone": exitWith(1),
		"image exists i1":    answer(""),
		"image inspect --format json i1": answer(
			`[{"Id":"i1id","Labels":{"a":"b"}}]`),
		"image exists gone": exitWith(1),
	})

	ctx := t.Context()

	c, err := cli.container(ctx, "c1")
	if err != nil || c == nil || c.id != "c1id" || c.name != "codebox-x" || !c.running() || c.labels["a"] != "b" {
		t.Errorf("container = %+v, %v", c, err)
	}

	v, err := cli.volume(ctx, "v1")
	if err != nil || v == nil || v.name != "v1" || v.labels["a"] != "b" {
		t.Errorf("volume = %+v, %v", v, err)
	}

	img, err := cli.image(ctx, "i1")
	if err != nil || img == nil || img.id != "i1id" || img.labels["a"] != "b" {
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
}

func TestPodmanCLI_Changes(t *testing.T) {
	cli, calls := scripted(map[string]func() ([]byte, error){
		"create --name codebox-x --hostname codebox-x --systemd always --label a=1 --label b=2 " +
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

	id, err := cli.createContainer(ctx, containerSpec{
		name: "codebox-x", hostname: "codebox-x", image: "localhost/codebox-x:k", labels: labels,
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
		{"create --name codebox-x --hostname codebox-x --systemd always --label a=1 --label b=2 " +
			"--volume codebox-x-home:/home/dev --volume codebox-x-tailscale:/var/lib/tailscale localhost/codebox-x:k", ""},
		{"start c1id", ""},
		{"stop --time 30 c1id", ""},
		{"rm --force --time 30 c1id", ""},
		{"volume rm codebox-x-home", ""},
		{"image rm localhost/codebox-x:k", ""},
		{"exec --interactive c1id sh -c cat", "secret"},
		{"exec c1id tailscale logout", ""},
	}

	if !slices.Equal(*calls, want) {
		t.Errorf("podman ran\n%q\nwant\n%q", *calls, want)
	}
}

func TestPodmanCLI_CreateContainerFailures(t *testing.T) {
	spec := containerSpec{name: "codebox-x", hostname: "codebox-x", image: "img"}

	cli, _ := scripted(map[string]func() ([]byte, error){
		"create --name codebox-x --hostname codebox-x --systemd always img": answer("\n"),
	})

	if _, err := cli.createContainer(t.Context(), spec); err == nil {
		t.Error("no ID reported: want an error")
	}

	cli, _ = scripted(map[string]func() ([]byte, error){
		"create --name codebox-x --hostname codebox-x --systemd always img": exitWith(125),
	})

	if _, err := cli.createContainer(t.Context(), spec); exitCode(err) != 125 {
		t.Errorf("error = %v, want podman's failure", err)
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
