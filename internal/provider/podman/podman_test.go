package podman

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/plombardi89/codebox/internal/provider"
)

const testAuthKey = "tskey-auth-test"

// newRequest returns the request that creates a box called mybox, with the
// profile python, whose packages are python3.
func newRequest() provider.Request {
	return provider.Request{
		Box:    &provider.Box{Name: "mybox", Provider: Name, Instance: Name, Profile: "python"},
		Config: &Config{},
		Create: &provider.CreateInputs{AuthKey: provider.NewSecret(testAuthKey), Packages: []string{"python3"}},
	}
}

// existing returns req as it acts on the box as it exists.
func existing(req provider.Request) provider.Request {
	return provider.Request{Box: req.Box, Config: req.Config}
}

// withKey returns req with an auth key, as the CLI calls Up again after
// provider.ErrNeedsJoin.
func withKey(req provider.Request) provider.Request {
	req.RejoinKey = provider.NewSecret(testAuthKey)

	return req
}

// created returns a provider and its engine with the box req creates.
func created(t *testing.T, req provider.Request) (*podmanProvider, *fakeEngine) {
	t.Helper()

	p, e := newTestProvider()

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("creating Up: %v", err)
	}

	return p, e
}

// again returns req for the box as Find finds it now, as the next command
// acts on it, failing the test if Find finds none.
func again(t *testing.T, p *podmanProvider, req provider.Request) provider.Request {
	t.Helper()

	b, err := p.Find(t.Context(), &Config{}, req.Box.Name)
	if err != nil || b == nil {
		t.Fatalf("Find(%s) = %+v, %v", req.Box.Name, b, err)
	}

	req.Box = b

	return req
}

// boxLabels returns the labels of a resource of kind of the box name's,
// created with the profile python.
func boxLabels(name, kind string) map[string]string {
	return withKind(provider.Labels(name, "python", Name, nil), kind)
}

// TestCreate_BuildsJoinsAndRecords: a box's image is built with its prompt
// and profile packages, and tagged with its ID; its container mounts its
// volumes, has its tailnet name, and joins the tailnet with the auth key,
// which is given on standard input, not on the command line. Every resource
// is labeled as the box's, with the profile it was created with, and what
// it made is recorded in the box, as Find finds it.
func TestCreate_BuildsJoinsAndRecords(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)

	box, n := req.Box, resourceNames("mybox")

	if len(e.builds) != 1 || !strings.Contains(e.builds[0], "[codebox:mybox]") ||
		!strings.Contains(e.builds[0], "'python3'") {
		t.Errorf("built %q, want the box's prompt and profile packages", e.builds)
	}

	spec := e.uses[box.VMID]
	if spec.name != "codebox-mybox" || spec.hostname != "codebox-mybox" ||
		!slices.Equal(spec.mounts, []mount{{n.homeVolume, "/home/dev"}, {n.tailscaleVolume, "/var/lib/tailscale"}}) {
		t.Errorf("container created as %+v", spec)
	}

	if len(e.execs) != 1 {
		t.Fatalf("ran %d commands in the container, want the join", len(e.execs))
	}

	join := e.execs[0]
	if want := []string{"sh", "-c", joinScript, "join", "codebox-mybox"}; !slices.Equal(join.args, want) ||
		join.stdin != testAuthKey || join.id != box.VMID {
		t.Errorf("join ran %q in %s with %q on stdin", join.args, join.id, join.stdin)
	}

	imageID := spec.image
	tag := "localhost/codebox-mybox:" + imageID[:12]

	if want := map[string]string{
		KeyContainerID: box.VMID, KeyHomeVolume: n.homeVolume, KeyTailscaleVolume: n.tailscaleVolume,
		KeyNetwork: n.network, KeyImage: tag, KeyImageID: imageID, KeyImages: imageID,
	}; !maps.Equal(box.Resources, want) {
		t.Errorf("Resources = %v, want %v", box.Resources, want)
	}

	if box.Status != provider.StatusUp || box.Image != tag || !slices.Equal(e.imgs[imageID].tags, []string{tag}) {
		t.Errorf("box %q from %q, image tagged %q; want up, from %s", box.Status, box.Image, e.imgs[imageID].tags, tag)
	}

	for _, r := range []struct {
		what, kind string
		labels     map[string]string
	}{
		{"container", kindContainer, e.ctrs[box.VMID].labels},
		{"image", kindImage, e.imgs[imageID].labels},
		{"network", kindNetwork, e.nets[n.network].labels},
		{"home volume", kindVolume, e.vols[n.homeVolume].labels},
		{"Tailscale volume", kindVolume, e.vols[n.tailscaleVolume].labels},
	} {
		if want := boxLabels("mybox", r.kind); !maps.Equal(r.labels, want) {
			t.Errorf("%s labeled %v, want %v", r.what, r.labels, want)
		}
	}

	if found := again(t, p, req).Box; !reflect.DeepEqual(found, box) {
		t.Errorf("Find = %+v, want %+v", found, box)
	}
}

// The package list alone would exceed a cloud's user-data limit. Only the
// packages go into the image; the key is for the running container.
func TestCreate_LargeProfile(t *testing.T) {
	req := newRequest()
	for i := range 4000 {
		req.Create.Packages = append(req.Create.Packages, fmt.Sprintf("some-rather-long-package-name-%05d", i))
	}

	p, e := newTestProvider()
	if err := p.CheckRebuild(t.Context(), req); err != nil {
		t.Fatal(err)
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatal(err)
	}

	if len(e.builds) != 1 || !strings.Contains(e.builds[0], "some-rather-long-package-name-03999") ||
		strings.Contains(e.builds[0], testAuthKey) {
		t.Error("expected one build with the full package list and no auth key")
	}
}

func TestJoinScript_KeepsTheKeyOffTheCommandLine(t *testing.T) {
	for _, want := range []string{
		"cat > " + authKeyPath, "--auth-key=file:" + authKeyPath, `--hostname="$1"`, "--ssh",
		"--accept-dns=false", "rm -f " + authKeyPath,
	} {
		if !strings.Contains(joinScript, want) {
			t.Errorf("join script has no %q", want)
		}
	}
}

// TestCreate_AContainerThatCannotJoinIsKept: a container that cannot join the
// tailnet is kept, with whatever is on it. The next 'up' finds it not on the
// tailnet, asks for an auth key, and joins the same container with it.
func TestCreate_AContainerThatCannotJoinIsKept(t *testing.T) {
	p, e := newTestProvider()
	e.fail["exec"] = errFake
	e.execOutput = "backend error: invalid key: unable to validate API key\n"

	var step string

	req := newRequest()
	req.Progress = func(label string) { step = label }

	err := p.Up(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "invalid key") || !strings.Contains(err.Error(), "codebox up mybox") {
		t.Fatalf("Up = %v, want the join's failure, and how to try again", err)
	}

	if step != "Joining Tailscale" {
		t.Errorf("failure reported at %q, want the Tailscale join", step)
	}

	id := req.Box.Resources[KeyContainerID]
	if _, ok := e.ctrs[id]; !ok || req.Box.VMID != id {
		t.Fatalf("the container is gone, or not recorded (%q)", id)
	}

	delete(e.fail, "exec")

	req = again(t, p, req)

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsJoin) {
		t.Fatalf("resuming Up = %v, want ErrNeedsJoin", err)
	}

	if err := p.Up(t.Context(), withKey(existing(req))); err != nil {
		t.Fatalf("resuming Up with a key: %v", err)
	}

	if box := req.Box; box.VMID != id || !e.joined[id] || box.Status != provider.StatusUp {
		t.Errorf("container %s, joined %v, box %q; want the same one, on the tailnet, up", box.VMID, e.joined[id],
			box.Status)
	}
}

// TestCreate_AFailedJoinNeverReportsTheKey: what a failed join reports is
// the box's own, and the key is cut from it, should anything have repeated
// it.
func TestCreate_AFailedJoinNeverReportsTheKey(t *testing.T) {
	p, e := newTestProvider()
	e.fail["exec"] = fmt.Errorf("podman exec: exit status 1: bad key %s", testAuthKey)
	e.execOutput = "backend error: invalid key " + testAuthKey + "\n"

	err := p.Up(t.Context(), newRequest())
	if err == nil || strings.Contains(err.Error(), testAuthKey) || !strings.Contains(err.Error(), "invalid key [REDACTED]") {
		t.Errorf("Up = %v, want the failure without the key", err)
	}

	// A key with a newline, as from 'export TAILSCALE_AUTHKEY=$(cat file)',
	// repeated at the end of what podman reported, which it trims.
	p, e = newTestProvider()
	e.fail["exec"] = fmt.Errorf("podman exec: exit status 1: bad key %s", testAuthKey)

	req := newRequest()
	req.Create.AuthKey = provider.NewSecret(testAuthKey + "\n")

	if err := p.Up(t.Context(), req); err == nil || strings.Contains(err.Error(), testAuthKey) {
		t.Errorf("Up = %v, want the failure without the key", err)
	}
}

// TestCreate_Refusals: a podman box is reached only over the tailnet, so it
// cannot be created without an auth key, and its profile packages must be
// package names; nor is a box created over another of its name. Each is
// refused before anything is made, by CheckRebuild as by a create.
func TestCreate_Refusals(t *testing.T) {
	for name, change := range map[string]func(*provider.Request){
		"no auth key":         func(r *provider.Request) { r.Create.AuthKey = provider.Secret{} },
		"a bad package":       func(r *provider.Request) { r.Create.Packages = []string{"$(id)"} },
		"another's settings":  func(r *provider.Request) { r.Config = struct{}{} },
		"a box of the name's": func(*provider.Request) {},
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()

			if name == "a box of the name's" {
				if err := p.Up(t.Context(), newRequest()); err != nil {
					t.Fatal(err)
				}
			}

			req := newRequest()
			change(&req)

			writes := e.writeCount()

			if err := p.CheckRebuild(t.Context(), req); err == nil {
				t.Error("CheckRebuild accepted it")
			}

			if err := p.Up(t.Context(), req); err == nil {
				t.Error("Up created it")
			}

			if e.writeCount() != writes {
				t.Error("a refused create changed something")
			}
		})
	}
}

// TestRebuild_LeavesTheTailnetAndReplacesTheImage: a rebuild takes a running
// box off the tailnet before its container goes, so that the name is free
// for the new one, and the new build of its image replaces the old, which
// is removed. Neither failing stops the rebuild: a build that could not be
// removed is still the box's, which Find finds, for the next rebuild, or
// 'rm', to remove.
func TestRebuild_LeavesTheTailnetAndReplacesTheImage(t *testing.T) {
	for _, failing := range []bool{false, true} {
		req := newRequest()
		p, e := created(t, req)
		first := req.Box.Resources[KeyImageID]

		if failing {
			e.fail["exec"] = errFake
		}

		req = again(t, p, req)

		if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
			t.Fatalf("DestroyVM (failing %v): %v", failing, err)
		}

		if last := e.execs[len(e.execs)-1]; !slices.Equal(last.args, []string{"tailscale", "logout"}) {
			t.Errorf("last ran %q, want the box to leave the tailnet", last.args)
		}

		delete(e.fail, "exec")

		if failing {
			e.fail["removeImage"] = errFake
		}

		if err := p.Up(t.Context(), again(t, p, req)); err != nil {
			t.Fatalf("rebuilding Up (failing %v): %v", failing, err)
		}

		_, kept := e.imgs[first]
		if kept != failing || len(e.imgs) != 2-boolInt(!failing) {
			t.Errorf("failing %v: the first image kept %v, %d images", failing, kept, len(e.imgs))
		}

		if got := strings.Fields(again(t, p, req).Box.Resources[KeyImages]); len(got) != len(e.imgs) {
			t.Errorf("failing %v: Find finds the builds %q, want each of %d", failing, got, len(e.imgs))
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}

	return 0
}

// TestRebuild_ABuildThatChangesNothingIsKept: a build of what the box's image
// was built from, with the same labels, is the same image, which podman's
// cache makes again: it is the box's still, tagged once, and not removed as
// an earlier build.
func TestRebuild_ABuildThatChangesNothingIsKept(t *testing.T) {
	p, e := newTestProvider()
	e.reuseBuilds = true

	req := newRequest()

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatal(err)
	}

	id := req.Box.Resources[KeyImageID]
	req = again(t, p, req)

	if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	if err := p.Up(t.Context(), again(t, p, req)); err != nil {
		t.Fatalf("rebuilding Up: %v", err)
	}

	if box := again(t, p, req).Box; box.Resources[KeyImages] != id || len(e.imgs) != 1 ||
		!slices.Equal(e.imgs[id].tags, []string{resourceNames("mybox").tag(id)}) {
		t.Errorf("builds %q, %d images, tags %q; want the one image, tagged once", box.Resources[KeyImages],
			len(e.imgs), e.imgs[id].tags)
	}
}

// TestEngineFailures: podman failing at any step fails the operation, with
// what failed.
func TestEngineFailures(t *testing.T) {
	create := func(p *podmanProvider, req provider.Request) error { return p.Up(t.Context(), req) }
	resume := func(p *podmanProvider, req provider.Request) error {
		return p.Up(t.Context(), existing(again(t, p, req)))
	}
	down := func(p *podmanProvider, req provider.Request) error {
		return p.Down(t.Context(), existing(again(t, p, req)))
	}
	destroy := func(p *podmanProvider, req provider.Request) error {
		return p.DestroyVM(t.Context(), existing(again(t, p, req)))
	}
	remove := func(p *podmanProvider, req provider.Request) error {
		return p.Delete(t.Context(), existing(again(t, p, req)))
	}
	find := func(p *podmanProvider, _ provider.Request) error {
		_, err := p.Find(t.Context(), &Config{}, "mybox")

		return err
	}
	list := func(p *podmanProvider, _ provider.Request) error {
		_, err := p.List(t.Context(), &Config{})

		return err
	}

	for _, tt := range []struct {
		op, want string
		// exists is set for a failure on a box that has been created, and
		// before is what is done to it first; nil for nothing.
		exists bool
		before func(p *podmanProvider, req provider.Request) error
		run    func(p *podmanProvider, req provider.Request) error
	}{
		{"build", "building the box's image", false, nil, create},
		{"tag", "tagging the box's image", false, nil, create},
		{"image", "looking up image", false, nil, create},
		{"networks", "listing podman networks", false, nil, create},
		{"createNetwork", "creating podman network", false, nil, create},
		{"createVolume", "creating volume", false, nil, create},
		{"createContainer", "creating container", false, nil, create},
		{"start", "starting container", false, nil, create},
		{"container", "looking up container", false, nil, create},
		{"volume", "looking up volume", false, nil, create},
		{"network", "looking up network", false, nil, create},
		{"start", "starting container", true, down, resume},
		{"stop", "stopping container", true, nil, down},
		{"container", "looking up container", true, nil, down},
		{"volume", "looking up volume", true, nil, down},
		{"network", "looking up network", true, nil, down},
		{"image", "looking up image", true, nil, down},
		{"volumeUsers", "finding what uses volume", true, nil, destroy},
		{"removeContainer", "removing container", true, nil, destroy},
		{"removeVolume", "removing volume", true, nil, destroy},
		{"removeImage", "removing image", true, nil, remove},
		{"removeNetwork", "removing network", true, nil, remove},
		{"containers", "listing containers", true, nil, find},
		{"volumes", "listing volumes", true, nil, find},
		{"labeledNetworks", "listing networks", true, nil, find},
		{"images", "listing images", true, nil, list},
	} {
		p, e := newTestProvider()
		req := newRequest()

		if tt.exists {
			if err := p.Up(t.Context(), req); err != nil {
				t.Fatal(err)
			}
		}

		if tt.before != nil {
			if err := tt.before(p, again(t, p, req)); err != nil {
				t.Fatal(err)
			}
		}

		e.fail[tt.op] = errFake

		if err := tt.run(p, req); !errors.Is(err, errFake) || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s failing: %v, want %q and the failure", tt.op, err, tt.want)
		}
	}
}

// TestFind_Status: a box is up while its container runs, down while it is
// stopped, or was never started, and as podman says otherwise.
func TestFind_Status(t *testing.T) {
	for status, want := range map[string]string{
		"running": provider.StatusUp, "exited": provider.StatusDown, "created": provider.StatusDown,
		"stopped": provider.StatusDown, "paused": "paused",
	} {
		req := newRequest()
		p, e := created(t, req)
		e.ctrs[req.Box.VMID].status = status

		if box := again(t, p, req).Box; box.Status != want || box.VMID != req.Box.VMID {
			t.Errorf("a container %s: box %q, VMID %q; want %q, %q", status, box.Status, box.VMID, want, req.Box.VMID)
		}
	}
}

// TestFind_NoBox: Find finds nothing of a box that has no resources, and
// List no box.
func TestFind_NoBox(t *testing.T) {
	p, e := newTestProvider()

	// Another box's.
	if err := p.Up(t.Context(), newRequest()); err != nil {
		t.Fatal(err)
	}

	// Not a box's: not labeled as one, or as one whose name no box has.
	e.ctrs["plain"] = &container{id: "plain", name: "plain", status: "running"}
	e.vols["bad-name"] = &volume{name: "bad-name", labels: map[string]string{
		provider.LabelManaged: "true", provider.LabelBox: "-bad",
	}}

	if b, err := p.Find(t.Context(), &Config{}, "other"); b != nil || err != nil {
		t.Errorf("Find(other) = %+v, %v; want nothing", b, err)
	}

	boxes, err := p.List(t.Context(), &Config{})
	if err != nil || len(boxes) != 1 || boxes[0].Name != "mybox" {
		t.Errorf("List = %v, %v; want mybox alone", boxes, err)
	}
}

// TestFind_Incomplete: a box whose create was cut short, or whose container
// is gone, is found incomplete, with what is left of it, and the profile its
// newest build says it was created with -- not its network, which keeps the
// labels it was made with.
func TestFind_Incomplete(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)

	if err := p.DestroyVM(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatal(err)
	}

	box := again(t, p, req).Box
	if box.Status != provider.StatusIncomplete || box.VMID != "" || box.Profile != "python" ||
		box.Resources[KeyNetwork] == "" || box.Resources[KeyImages] == "" || box.Image != box.Resources[KeyImage] {
		t.Errorf("Find = %+v, want incomplete, with its network and image, created with python", box)
	}

	// Created again with go, leaving the build of python, which could not be
	// removed, and destroyed.
	e.fail["removeImage"] = errFake
	req = again(t, p, req)
	req.Box.Profile = "go"

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatal(err)
	}

	delete(e.fail, "removeImage")

	newest := req.Box.Resources[KeyImageID]

	if err := p.DestroyVM(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatal(err)
	}

	box = again(t, p, req).Box
	if box.Profile != "go" || box.Resources[KeyImageID] != newest || len(strings.Fields(box.Resources[KeyImages])) != 2 ||
		e.nets[box.Resources[KeyNetwork]].labels[provider.LabelProfile] != "python" {
		t.Errorf("Find = %+v, want the profile of the newest of two builds, go, the network made with python", box)
	}
}

// TestFind_Legacy: a box with a resource of any kind an earlier codebox
// labeled is refused, naming it, and listed as a conflict.
func TestFind_Legacy(t *testing.T) {
	for _, kind := range []string{kindContainer, kindVolume, kindNetwork, kindImage} {
		t.Run(kind, func(t *testing.T) {
			req := newRequest()
			p, e := created(t, req)
			box := req.Box

			switch kind {
			case kindContainer:
				e.ctrs[box.VMID].labels = legacyLabels(e.ctrs[box.VMID].labels)
			case kindVolume:
				v := e.vols[box.Resources[KeyHomeVolume]]
				v.labels = legacyLabels(v.labels)
			case kindNetwork:
				n := e.nets[box.Resources[KeyNetwork]]
				n.labels = legacyLabels(n.labels)
			case kindImage:
				img := e.imgs[box.Resources[KeyImageID]]
				img.labels = legacyLabels(img.labels)
			}

			if b, err := p.Find(t.Context(), &Config{}, "mybox"); !errors.Is(err, provider.ErrConflict) ||
				!strings.Contains(err.Error(), kind) {
				t.Errorf("Find = %+v, %v; want ErrConflict, naming the %s", b, err, kind)
			}

			boxes, err := p.List(t.Context(), &Config{})
			if err != nil || len(boxes) != 1 || boxes[0].Status != provider.StatusConflict {
				t.Errorf("List = %v, %v; want mybox, conflict", boxes, err)
			}
		})
	}
}

// TestFind_TwoContainersAreAConflict: a box two containers claim, as two
// commands creating it at once could leave it, is refused, naming both.
func TestFind_TwoContainersAreAConflict(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)

	twin, err := e.createContainer(t.Context(), containerSpec{
		name: "twin", image: req.Box.Resources[KeyImageID], labels: boxLabels("mybox", kindContainer),
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = p.Find(t.Context(), &Config{}, "mybox")
	if !errors.Is(err, provider.ErrConflict) || !strings.Contains(err.Error(), "codebox-mybox") ||
		!strings.Contains(err.Error(), "twin ("+twin[:12]+")") {
		t.Errorf("Find = %v, want ErrConflict, naming both containers", err)
	}
}

// TestFind_OnlyBuildsAreTheBoxs: an image is a build of the box's image only
// if it is labeled as one, and tagged with its own ID in the repository of
// the box's builds. Any other is not the box's, though it has its labels, or
// a tag there: Find finds nothing of the box's in it.
func TestFind_OnlyBuildsAreTheBoxs(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	n := resourceNames("mybox")

	for name, tt := range map[string]struct {
		labels map[string]string
		tag    string
		build  bool
	}{
		"a build":                     {labels: boxLabels("mybox", kindImage), tag: n.tag(id), build: true},
		"a tag of another image's ID": {labels: boxLabels("mybox", kindImage), tag: n.repository + ":fedcba987654"},
		"a tag of the box's, by hand": {labels: boxLabels("mybox", kindImage), tag: n.repository + ":latest"},
		"a tag elsewhere":             {labels: boxLabels("mybox", kindImage), tag: "localhost/mine:" + id[:12]},
		"another box's labels":        {labels: boxLabels("other", kindImage), tag: n.tag(id)},
		"a container's labels":        {labels: boxLabels("mybox", kindContainer), tag: n.tag(id)},
		"no labels":                   {tag: n.tag(id)},
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()
			e.imgs[id] = &image{id: id, labels: tt.labels, tags: []string{tt.tag}}

			b, err := p.Find(t.Context(), &Config{}, "mybox")
			if err != nil || (b != nil) != tt.build || (tt.build && b.Resources[KeyImages] != id) {
				t.Errorf("Find = %+v, %v; want a build found: %v", b, err, tt.build)
			}

			if boxes, err := p.List(t.Context(), &Config{}); err != nil || len(boxes) != boolInt(tt.build) {
				t.Errorf("List = %v, %v; want a box listed: %v", boxes, err, tt.build)
			}
		})
	}
}

// TestDelete_LeavesImagesMadeFromTheBoxs: an image made from the box's -- a
// 'podman commit' of its container, or one built FROM its image -- has the
// box's labels, but is not a build of its image, and 'rm' leaves it.
func TestDelete_LeavesImagesMadeFromTheBoxs(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	box := req.Box

	e.imgs["committed"] = &image{
		id: "committed", labels: maps.Clone(e.ctrs[box.VMID].labels), tags: []string{"localhost/snapshot:1"},
	}
	e.imgs["derived"] = &image{
		id: "derived", labels: boxLabels("mybox", kindImage), tags: []string{resourceNames("mybox").repository + ":mine"},
	}

	if err := p.Delete(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if len(e.imgs) != 2 || e.imgs["committed"] == nil || e.imgs["derived"] == nil {
		t.Errorf("images left %v, want the committed and the derived images alone", slices.Collect(maps.Keys(e.imgs)))
	}

	if b, err := p.Find(t.Context(), &Config{}, "mybox"); b != nil || err != nil {
		t.Errorf("Find = %+v, %v; want nothing of the box's", b, err)
	}
}

// TestDelete_UntagsABuildWithTagsOfItsOwn: a build of the box's image given
// another tag, as by a user keeping it, is only untagged by 'rm', by its ID:
// it is kept, with that tag, and no longer the box's. Should podman not
// untag it, 'rm' says so, and keeps the box's tag, for the next to remove.
func TestDelete_UntagsABuildWithTagsOfItsOwn(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	id, tag := req.Box.Resources[KeyImageID], req.Box.Resources[KeyImage]

	e.imgs[id].tags = append(e.imgs[id].tags, "localhost/mine:1")
	e.fail["untag"] = errFake

	if err := p.Delete(t.Context(), existing(again(t, p, req))); !errors.Is(err, errFake) ||
		!strings.Contains(err.Error(), "untagging image "+id) {
		t.Fatalf("Delete = %v, want the failure to untag the image", err)
	}

	delete(e.fail, "untag")

	if err := p.Delete(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatalf("Delete again: %v", err)
	}

	if img := e.imgs[id]; img == nil || !slices.Equal(img.tags, []string{"localhost/mine:1"}) {
		t.Errorf("image %+v, want it kept, with its own tag alone, not %s", img, tag)
	}

	if b, err := p.Find(t.Context(), &Config{}, "mybox"); b != nil || err != nil {
		t.Errorf("Find = %+v, %v; want nothing of the box's", b, err)
	}
}

// TestList: List reports every box on this machine's podman, sorted by
// name, each as Find finds it -- up, down or incomplete -- and those Find
// refuses as a conflict; it passes over what is no box's.
func TestList(t *testing.T) {
	p, e := newTestProvider()

	for _, name := range []string{"up", "down", "incomplete", "twin"} {
		req := newRequest()
		req.Box = &provider.Box{Name: name, Provider: Name, Profile: "python"}

		if err := p.Up(t.Context(), req); err != nil {
			t.Fatal(err)
		}

		switch name {
		case "down":
			e.ctrs[req.Box.VMID].status = "exited"
		case "incomplete":
			if err := p.DestroyVM(t.Context(), existing(again(t, p, req))); err != nil {
				t.Fatal(err)
			}
		case "twin":
			if _, err := e.createContainer(t.Context(), containerSpec{
				name: "twin-copy", image: req.Box.Resources[KeyImageID], labels: boxLabels("twin", kindContainer),
			}); err != nil {
				t.Fatal(err)
			}
		}
	}

	e.vols["old"] = &volume{name: "old", labels: legacyLabels(map[string]string{provider.LabelBox: "old"})}
	e.ctrs["plain"] = &container{id: "plain", name: "plain", status: "running", labels: map[string]string{"x": "y"}}

	boxes, err := p.List(t.Context(), &Config{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	want := map[string]string{
		"down": provider.StatusDown, "incomplete": provider.StatusIncomplete, "old": provider.StatusConflict,
		"twin": provider.StatusConflict, "up": provider.StatusUp,
	}

	var names []string

	for _, b := range boxes {
		names = append(names, b.Name)

		if b.Status != want[b.Name] || b.Provider != Name {
			t.Errorf("List reports %s as %q of %q, want %q of podman", b.Name, b.Status, b.Provider, want[b.Name])
		}

		if found, err := p.Find(t.Context(), &Config{}, b.Name); err == nil && !reflect.DeepEqual(found, b) {
			t.Errorf("List reports %+v, Find %+v", b, found)
		}
	}

	if !slices.Equal(names, slices.Sorted(maps.Keys(want))) {
		t.Errorf("List = %v, want %v", names, slices.Sorted(maps.Keys(want)))
	}
}

func TestNew(t *testing.T) {
	p := New(slog.New(slog.DiscardHandler))

	pp, ok := p.(*podmanProvider)
	if !ok || p.Name() != "podman" || pp.getenv == nil || pp.lookPath == nil {
		t.Fatalf("New = %T named %q", p, p.Name())
	}

	if _, ok := pp.engine.(*podmanCLI); !ok {
		t.Errorf("engine = %T, want podman", pp.engine)
	}

	fs := pflag.NewFlagSet("up", pflag.ContinueOnError)
	p.RegisterFlags(fs)

	if fs.HasFlags() {
		t.Error("the podman provider has flags")
	}

	if cfg, err := p.ParseConfig(fs, nil, nil); err != nil || cfg == nil {
		t.Errorf("ParseConfig = %v, %v", cfg, err)
	}
}

// TestUp_AContainerNotOnTheTailnetJoinsAgain: a container not on the
// tailnet -- its create stopped before it joined, or Tailscale removed its
// machine while it was stopped -- is joined again, with whatever is on it:
// 'up' asks for an auth key, removing nothing, and joins the same container
// with it.
func TestUp_AContainerNotOnTheTailnetJoinsAgain(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, p *podmanProvider, e *fakeEngine, req provider.Request){
		"its create stopped before it joined": func(t *testing.T, p *podmanProvider, e *fakeEngine, req provider.Request) {
			t.Helper()

			e.fail["start"] = errFake

			if err := p.Up(t.Context(), req); !errors.Is(err, errFake) {
				t.Fatalf("creating Up = %v, want the failed start", err)
			}

			delete(e.fail, "start")
		},
		"its machine was removed from the tailnet": func(t *testing.T, p *podmanProvider, e *fakeEngine, req provider.Request) {
			t.Helper()

			if err := p.Up(t.Context(), req); err != nil {
				t.Fatal(err)
			}

			if err := p.Down(t.Context(), existing(again(t, p, req))); err != nil {
				t.Fatal(err)
			}

			clear(e.joined)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()
			req := newRequest()
			setup(t, p, e, req)

			req = again(t, p, req)
			id := req.Box.Resources[KeyContainerID]

			if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsJoin) {
				t.Fatalf("resuming Up = %v, want ErrNeedsJoin", err)
			}

			if _, ok := e.ctrs[id]; !ok || again(t, p, req).Box.VMID != id {
				t.Fatal("the container was removed, or is not found")
			}

			if err := p.Up(t.Context(), withKey(existing(req))); err != nil {
				t.Fatalf("resuming Up with a key: %v", err)
			}

			if box := req.Box; box.VMID != id || !e.joined[id] || box.Status != provider.StatusUp {
				t.Errorf("container %s, joined %v, box %q; want the same one, on the tailnet, up",
					box.VMID, e.joined[id], box.Status)
			}
		})
	}
}

// TestUp_ACreateAgainOfAContainerNotOnTheTailnet: a create request finds
// such a container too, and joins it with its key.
func TestUp_ACreateAgainOfAContainerNotOnTheTailnet(t *testing.T) {
	p, e := newTestProvider()
	req := newRequest()
	e.fail["start"] = errFake

	if err := p.Up(t.Context(), req); !errors.Is(err, errFake) {
		t.Fatalf("creating Up = %v, want the failed start", err)
	}

	delete(e.fail, "start")

	first := req.Box.VMID
	req = again(t, p, req)

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("creating Up again: %v", err)
	}

	if req.Box.VMID != first || !e.joined[first] || len(e.ctrs) != 1 {
		t.Errorf("container %s of %d, joined %v; want the same one, on the tailnet",
			req.Box.VMID, len(e.ctrs), e.joined[first])
	}
}

// TestUp_WhatTailscaleReports: a box is up once Tailscale on it is on the
// tailnet; one stopped is joined again, as one never joined is. One whose
// machine awaits approval, or whose Tailscale says anything else, is not up,
// and the error says so; nothing is removed.
func TestUp_WhatTailscaleReports(t *testing.T) {
	for login, want := range map[string]string{
		"Running":          "",
		"Stopped":          "must join it again",
		"NeedsMachineAuth": "approved in the Tailscale admin console",
		"Starting":         "reports Starting",
	} {
		req := newRequest()
		p, e := created(t, req)
		e.states[req.Box.VMID] = login

		err := p.Up(t.Context(), existing(again(t, p, req)))
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: Up = %v, want %q", login, err, want)
		}

		if len(e.ctrs) != 1 {
			t.Errorf("%s: the container was removed", login)
		}
	}
}

func TestUp_TailscaleStateUnknown(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	e.fail["loginState"] = errFake

	if err := p.Up(t.Context(), existing(again(t, p, req))); !errors.Is(err, errFake) ||
		!strings.Contains(err.Error(), "on the tailnet") {
		t.Errorf("resuming Up = %v, want the failure to find out", err)
	}

	if len(e.ctrs) != 1 {
		t.Error("the container was removed")
	}
}

// TestCreate_OnlyWithRootlessPodmanHere: a box's container is made only by a
// podman that runs it rootless, as a box needs, and on this machine -- but
// on macOS, where podman runs containers in a VM of its own, a podman
// machine, its default connection. Any other is refused, before anything is
// made, by a create as by CheckRebuild, and Find does not look for boxes
// with it: a search that failed, not podman missing from the machine. So is
// podman pointed elsewhere by its environment.
func TestCreate_OnlyWithRootlessPodmanHere(t *testing.T) {
	machine := []connection{{name: "podman-machine-default", isDefault: true, isMachine: true}}

	for _, tt := range []struct {
		name      string
		how       engineInfo
		machineVM bool
		conns     []connection
		env       string
		refused   bool
	}{
		{name: "rootless, local", how: engineInfo{rootless: true}},
		{name: "rootful", how: engineInfo{rootless: false}, refused: true},
		{name: "a service elsewhere", how: engineInfo{rootless: true, remote: true}, refused: true},
		{name: "CONTAINER_HOST", how: engineInfo{rootless: true}, env: "CONTAINER_HOST", refused: true},
		{
			name: "a podman machine on macOS", how: engineInfo{rootless: true, remote: true}, machineVM: true,
			conns: machine,
		},
		{
			name: "CONTAINER_CONNECTION on macOS", how: engineInfo{rootless: true, remote: true}, machineVM: true,
			conns: machine, env: "CONTAINER_CONNECTION", refused: true,
		},
		{
			name: "a service elsewhere on macOS", how: engineInfo{rootless: true, remote: true}, machineVM: true,
			conns: []connection{
				{name: "podman-machine-default", isMachine: true},
				{name: "server", isDefault: true},
			},
			refused: true,
		},
		{
			name: "no default connection on macOS", how: engineInfo{rootless: true, remote: true}, machineVM: true,
			refused: true,
		},
		{
			name: "a rootful podman machine", how: engineInfo{rootless: false, remote: true}, machineVM: true,
			conns: machine, refused: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, e := newTestProvider()
			p.machineVM = tt.machineVM
			p.getenv = func(name string) string {
				if name == tt.env {
					return "ssh://elsewhere"
				}

				return ""
			}
			e.how, e.conns = tt.how, tt.conns

			_, findErr := p.Find(t.Context(), &Config{}, "mybox")

			for op, err := range map[string]error{
				"Find":         findErr,
				"CheckRebuild": p.CheckRebuild(t.Context(), newRequest()),
				"creating Up":  p.Up(t.Context(), newRequest()),
			} {
				if refused := errors.Is(err, errEngine); refused != tt.refused || (!refused && err != nil) ||
					errors.Is(err, provider.ErrNotConfigured) {
					t.Errorf("%s = %v, want refused: %v", op, err, tt.refused)
				}
			}

			if tt.refused && e.writeCount() != 0 {
				t.Errorf("%d changes made by a refused create", e.writeCount())
			}
		})
	}

	p, e := newTestProvider()
	e.fail["info"] = errFake

	if err := p.Up(t.Context(), newRequest()); !errors.Is(err, errFake) {
		t.Errorf("Up with podman not saying how it runs containers = %v, want the failure", err)
	}

	e.fail["info"], e.how = nil, engineInfo{rootless: true, remote: true}
	p.machineVM = true
	e.fail["connections"] = errFake

	if err := p.Up(t.Context(), newRequest()); !errors.Is(err, errFake) {
		t.Errorf("Up with podman not listing its connections = %v, want the failure", err)
	}
}

// operations are what acts on a box as it was found, by what is done to req,
// the request of its create.
func operations(t *testing.T, p *podmanProvider, req provider.Request) map[string]error {
	t.Helper()

	_, findErr := p.Find(t.Context(), &Config{}, req.Box.Name)
	_, listErr := p.List(t.Context(), &Config{})

	return map[string]error{
		"Find":         findErr,
		"List":         listErr,
		"resuming Up":  p.Up(t.Context(), existing(req)),
		"creating Up":  p.Up(t.Context(), req),
		"Down":         p.Down(t.Context(), existing(req)),
		"DestroyVM":    p.DestroyVM(t.Context(), existing(req)),
		"Delete":       p.Delete(t.Context(), existing(req)),
		"CheckRebuild": p.CheckRebuild(t.Context(), req),
	}
}

// TestEveryOperationChecksPodman: podman is checked before every operation
// acts on a box, and before Find and List look for one, not only before a
// create: one that has become rootful, or is pointed elsewhere, since the
// box was made is refused.
func TestEveryOperationChecksPodman(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	req = again(t, p, req)
	e.how = engineInfo{rootless: false}

	writes := e.writeCount()

	for name, err := range operations(t, p, req) {
		if !errors.Is(err, errEngine) || errors.Is(err, provider.ErrNotConfigured) {
			t.Errorf("%s = %v, want errEngine", name, err)
		}
	}

	if e.writeCount() != writes {
		t.Error("a refused operation changed something")
	}
}

// TestNotConfiguredWithoutPodman: on a machine without podman, no box of the
// provider's is looked for, and none acted on: podman is not configured
// here, which is not a failed search.
func TestNotConfiguredWithoutPodman(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	req = again(t, p, req)

	p.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	e.fail["info"] = errors.New("podman ran")

	writes := e.writeCount()

	for name, err := range operations(t, p, req) {
		if !errors.Is(err, provider.ErrNotConfigured) || !strings.Contains(err.Error(), "podman is not installed") {
			t.Errorf("%s = %v, want ErrNotConfigured", name, err)
		}
	}

	if e.writeCount() != writes {
		t.Error("an operation without podman changed something")
	}
}

// TestRebuild_RefusesWhatWouldStopIt: a rebuild removes the box's container
// and volumes before it creates the new ones, so what would make the create
// fail -- another container holding the name the box's needs, a volume a
// container besides the box's uses -- is refused first, by CheckRebuild,
// with nothing removed, and by DestroyVM and Delete themselves.
func TestRebuild_RefusesWhatWouldStopIt(t *testing.T) {
	for name, tt := range map[string]struct {
		setup func(e *fakeEngine, box *provider.Box)
		want  error
		// destroys is set when DestroyVM and Delete refuse too.
		destroys bool
	}{
		"another container holds the box's name": {
			setup: func(e *fakeEngine, box *provider.Box) {
				e.ctrs[box.VMID].name = "renamed"
				e.ctrs["intruder"] = &container{id: "intruder", name: "codebox-mybox", status: "running"}
			},
			want: provider.ErrForeign,
		},
		"another container uses the box's volume": {
			setup: func(e *fakeEngine, box *provider.Box) {
				e.uses["intruder"] = containerSpec{mounts: []mount{{box.Resources[KeyTailscaleVolume], "/x"}}}
			},
			want:     errVolumeInUse,
			destroys: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			req := newRequest()
			p, e := created(t, req)
			req = again(t, p, req)
			tt.setup(e, req.Box)

			writes := e.writeCount()

			if err := p.CheckRebuild(t.Context(), req); !errors.Is(err, tt.want) {
				t.Errorf("CheckRebuild = %v, want %v", err, tt.want)
			}

			if tt.destroys {
				if err := p.DestroyVM(t.Context(), existing(req)); !errors.Is(err, tt.want) {
					t.Errorf("DestroyVM = %v, want %v", err, tt.want)
				}

				if err := p.Delete(t.Context(), existing(req)); !errors.Is(err, tt.want) {
					t.Errorf("Delete = %v, want %v", err, tt.want)
				}
			}

			if e.writeCount() != writes || len(e.vols) != 2 {
				t.Errorf("%d changes, %d volumes left; want nothing removed", e.writeCount()-writes, len(e.vols))
			}
		})
	}
}

// TestCheckRebuild_ABoxWithNothingLeft: a rebuild of a box none of whose
// resources exist any more creates it afresh, as 'up --recreate' promises,
// and CheckRebuild says so; it changes nothing of the box as it was found.
func TestCheckRebuild_ABoxWithNothingLeft(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	req = again(t, p, req)

	clear(e.ctrs)
	clear(e.uses)
	clear(e.vols)
	clear(e.imgs)
	clear(e.nets)

	before := *req.Box
	before.Resources = maps.Clone(req.Box.Resources)

	if err := p.CheckRebuild(t.Context(), req); err != nil {
		t.Errorf("CheckRebuild = %v, want the box created afresh", err)
	}

	if !reflect.DeepEqual(*req.Box, before) {
		t.Errorf("CheckRebuild changed the box to %+v, from %+v", *req.Box, before)
	}

	if err := p.Up(t.Context(), req); err != nil || len(e.ctrs) != 1 {
		t.Errorf("creating Up = %v, %d containers; want the box created afresh", err, len(e.ctrs))
	}
}

// TestCreate_RefusesANameTaken: a container, volume or network that has a
// name the box's needs, and that Find did not find, is not taken for the
// box's: one of another's is someone else's (provider.ErrForeign), and one
// labeled as the box's was made since, as by another command creating the
// box at the same time (provider.ErrConflict). Nothing is made.
func TestCreate_RefusesANameTaken(t *testing.T) {
	for name, tt := range map[string]struct {
		occupy func(e *fakeEngine)
		want   error
	}{
		"a container of another's": {
			occupy: func(e *fakeEngine) { e.ctrs["x"] = &container{id: "x", name: "codebox-mybox"} },
			want:   provider.ErrForeign,
		},
		"a container of the box's image's, by hand": {
			occupy: func(e *fakeEngine) {
				e.ctrs["x"] = &container{id: "x", name: "codebox-mybox", labels: boxLabels("mybox", kindImage)}
			},
			want: provider.ErrForeign,
		},
		"a container of the box's": {
			occupy: func(e *fakeEngine) {
				e.ctrs["x"] = &container{id: "x", name: "codebox-mybox", labels: boxLabels("mybox", kindContainer)}
			},
			want: provider.ErrConflict,
		},
		"a volume of another's": {
			occupy: func(e *fakeEngine) { e.vols["codebox-mybox-home"] = &volume{name: "codebox-mybox-home"} },
			want:   provider.ErrForeign,
		},
		"a volume of the box's": {
			occupy: func(e *fakeEngine) {
				e.vols["codebox-mybox-tailscale"] = &volume{
					name: "codebox-mybox-tailscale", labels: boxLabels("mybox", kindVolume),
				}
			},
			want: provider.ErrConflict,
		},
		"a network of another's": {
			occupy: func(e *fakeEngine) { e.nets["codebox-mybox"] = &network{name: "codebox-mybox"} },
			want:   provider.ErrForeign,
		},
		"a network of the box's": {
			occupy: func(e *fakeEngine) {
				e.nets["codebox-mybox"] = &network{name: "codebox-mybox", labels: boxLabels("mybox", kindNetwork)}
			},
			want: provider.ErrConflict,
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()
			tt.occupy(e)

			if err := p.CheckRebuild(t.Context(), newRequest()); !errors.Is(err, tt.want) {
				t.Errorf("CheckRebuild = %v, want %v", err, tt.want)
			}

			if err := p.Up(t.Context(), newRequest()); !errors.Is(err, tt.want) {
				t.Errorf("Up = %v, want %v", err, tt.want)
			}

			if e.writeCount() != 0 {
				t.Error("the refused create changed something")
			}
		})
	}
}

// TestCreate_ATagTakenByAnotherImage: the tag of the box's new build is the
// build's own; another image given it by hand is not untagged, and the
// create stops.
func TestCreate_ATagTakenByAnotherImage(t *testing.T) {
	for name, tt := range map[string]struct {
		labels map[string]string
		want   error
	}{
		"another's": {want: provider.ErrForeign},
		"the box's": {labels: boxLabels("mybox", kindImage), want: provider.ErrConflict},
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()

			var tag string

			e.afterBuild = func(id string) {
				e.mu.Lock()
				defer e.mu.Unlock()

				tag = resourceNames("mybox").tag(id)
				e.imgs["stranger"] = &image{id: "stranger", labels: tt.labels, tags: []string{tag}}
			}

			if err := p.Up(t.Context(), newRequest()); !errors.Is(err, tt.want) ||
				!strings.Contains(err.Error(), "image "+tag) {
				t.Errorf("Up = %v, want %v, naming the image %s", err, tt.want, tag)
			}

			if !slices.Equal(e.imgs["stranger"].tags, []string{tag}) || len(e.ctrs) != 0 {
				t.Errorf("the stranger is tagged %q, %d containers; want it kept as it is, and none made",
					e.imgs["stranger"].tags, len(e.ctrs))
			}
		})
	}
}

// TestOperations_RefuseWhatIsNoLongerTheBoxs: a resource Find found for the
// box that is no longer labeled as its own -- or, for a build of its image,
// tagged as one -- is not acted on by any operation, which changes nothing.
func TestOperations_RefuseWhatIsNoLongerTheBoxs(t *testing.T) {
	for kind, change := range map[string]func(e *fakeEngine, box *provider.Box){
		kindContainer: func(e *fakeEngine, box *provider.Box) { e.ctrs[box.VMID].labels = nil },
		kindVolume: func(e *fakeEngine, box *provider.Box) {
			e.vols[box.Resources[KeyTailscaleVolume]].labels = boxLabels("someone-else", kindVolume)
		},
		kindNetwork: func(e *fakeEngine, box *provider.Box) {
			e.nets[box.Resources[KeyNetwork]].labels = boxLabels("mybox", kindVolume)
		},
		kindImage: func(e *fakeEngine, box *provider.Box) { e.imgs[box.Resources[KeyImageID]].tags = nil },
	} {
		t.Run(kind, func(t *testing.T) {
			req := newRequest()
			p, e := created(t, req)
			req = again(t, p, req)
			change(e, req.Box)

			writes := e.writeCount()

			for op, err := range operations(t, p, req) {
				if op != "Find" && op != "List" && !errors.Is(err, provider.ErrNotOwned) {
					t.Errorf("%s = %v, want ErrNotOwned", op, err)
				}
			}

			if e.writeCount() != writes {
				t.Error("a refused operation changed something")
			}
		})
	}
}

// TestOwnership_OnlyWhatCodeboxMadeIsTheBoxs: a container made from the
// box's image by anything else has the box's labels, its image's, but is
// not the box's: Find does not take it for the box's, nor does Delete remove
// it, and it holds the name the box's container needs. The image it uses is
// not removed from under it: 'rm' fails, naming it, until it is gone.
func TestOwnership_OnlyWhatCodeboxMadeIsTheBoxs(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)

	if err := p.DestroyVM(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatal(err)
	}

	tag := req.Box.Resources[KeyImage]

	// 'podman run --name codebox-mybox <the box's image>'.
	lookalike, err := e.createContainer(t.Context(), containerSpec{name: "codebox-mybox", image: tag})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.start(t.Context(), lookalike); err != nil {
		t.Fatal(err)
	}

	req = again(t, p, req)
	if req.Box.VMID != "" || req.Box.Status != provider.StatusIncomplete {
		t.Errorf("Find = %+v, want the box incomplete: the look-alike is not its container", req.Box)
	}

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Errorf("resuming Up = %v, want ErrNeedsCreate: the look-alike is not the box's", err)
	}

	if err := p.Up(t.Context(), req); !errors.Is(err, provider.ErrForeign) ||
		!strings.Contains(err.Error(), "container codebox-mybox already exists") {
		t.Errorf("creating Up = %v, want the name refused", err)
	}

	if err := p.Delete(t.Context(), existing(req)); err == nil || !strings.Contains(err.Error(), "image "+tag) {
		t.Errorf("Delete = %v, want the image in use named", err)
	}

	if _, ok := e.ctrs[lookalike]; !ok {
		t.Error("the look-alike was removed")
	}

	if err := e.removeContainer(t.Context(), lookalike); err != nil {
		t.Fatal(err)
	}

	if err := p.Delete(t.Context(), existing(again(t, p, req))); err != nil || e.imageLocked(tag) != nil {
		t.Errorf("Delete once the look-alike is gone = %v, image left: %v", err, e.imageLocked(tag) != nil)
	}
}

// TestOwnership_ACommittedSnapshotIsNotTheBoxs: 'podman commit' of the box's
// container makes an image with its labels, and a container made from it
// has them too: it is labeled as the box's container, but is made from an
// image codebox did not build, and whether it is the box's is not for codebox
// to say. Find refuses the box; the box as it was found before is neither
// resumed nor created over it, and 'rm' of it leaves it.
func TestOwnership_ACommittedSnapshotIsNotTheBoxs(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	req = again(t, p, req)
	box := req.Box

	e.imgs["snapshot"] = &image{id: "snapshot", labels: maps.Clone(e.ctrs[box.VMID].labels)}

	// 'podman stop', 'podman rm', and 'podman run --name codebox-mybox snapshot'.
	if err := e.removeContainer(t.Context(), box.VMID); err != nil {
		t.Fatal(err)
	}

	snapshot, err := e.createContainer(t.Context(), containerSpec{name: "codebox-mybox", image: "snapshot"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := p.Find(t.Context(), &Config{}, "mybox"); !errors.Is(err, provider.ErrConflict) ||
		!strings.Contains(err.Error(), "not a build") {
		t.Errorf("Find = %v, want ErrConflict, saying the container's image is not a build of the box's", err)
	}

	if boxes, err := p.List(t.Context(), &Config{}); err != nil || len(boxes) != 1 ||
		boxes[0].Status != provider.StatusConflict {
		t.Errorf("List = %v, %v; want mybox, a conflict", boxes, err)
	}

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Errorf("resuming Up = %v, want ErrNeedsCreate: the snapshot is not the box's", err)
	}

	if err := p.Up(t.Context(), req); !errors.Is(err, provider.ErrConflict) ||
		!strings.Contains(err.Error(), "container codebox-mybox, labeled as box") {
		t.Errorf("creating Up = %v, want the name refused", err)
	}

	if err := p.Delete(t.Context(), existing(req)); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if c, ok := e.ctrs[snapshot]; !ok || c.running() || e.imgs["snapshot"] == nil {
		t.Error("the snapshot was taken for the box's: started or removed")
	}
}

// TestRebuild_AReplacedBuildTaggedSinceIsKept: a build a rebuild replaced
// that has a tag of its own -- a backup the user made -- is untagged, not
// removed, and is no longer the box's.
func TestRebuild_AReplacedBuildTaggedSinceIsKept(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)

	old := e.imgs[req.Box.Resources[KeyImageID]]
	old.tags = append(old.tags, "localhost/backup:1")

	if err := p.DestroyVM(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatal(err)
	}

	if err := p.Up(t.Context(), again(t, p, req)); err != nil {
		t.Fatalf("rebuilding Up: %v", err)
	}

	if e.imgs[old.id] == nil || !slices.Equal(e.imgs[old.id].tags, []string{"localhost/backup:1"}) {
		t.Errorf("the backup was removed, or kept its build's tag: %+v", e.imgs[old.id])
	}

	if builds := again(t, p, req).Box.Resources[KeyImages]; strings.Contains(builds, old.id) {
		t.Errorf("Find finds the builds %q, want the backup not among them", builds)
	}
}

// TestRebuild_EarlierBuildsAreRemovedLater: a build a rebuild replaced that
// could not be removed then is still a build of the box's, which Find
// finds, with any other a rebuild could not remove: the next rebuild removes
// them, 'rm' at the latest.
func TestRebuild_EarlierBuildsAreRemovedLater(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)

	var replaced []string

	e.fail["removeImage"] = errFake

	for range 2 {
		req = again(t, p, req)
		replaced = append(replaced, req.Box.Resources[KeyImageID])

		if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
			t.Fatal(err)
		}

		if err := p.Up(t.Context(), again(t, p, req)); err != nil {
			t.Fatalf("rebuilding Up: %v", err)
		}
	}

	req = again(t, p, req)

	// The newest first: the container's.
	if builds := strings.Fields(req.Box.Resources[KeyImages]); len(builds) != 3 ||
		builds[0] != req.Box.Resources[KeyImageID] || !slices.Contains(builds, replaced[0]) ||
		!slices.Contains(builds, replaced[1]) {
		t.Fatalf("Find finds the builds %q, want the container's, then %q", builds, replaced)
	}

	delete(e.fail, "removeImage")

	if err := p.DestroyVM(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	if err := p.Up(t.Context(), again(t, p, req)); err != nil || len(e.imgs) != 1 {
		t.Fatalf("rebuilding Up = %v, %d images left; want the new build alone", err, len(e.imgs))
	}

	e.fail["removeImage"] = errFake

	if err := p.DestroyVM(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatal(err)
	}

	if err := p.Up(t.Context(), again(t, p, req)); err != nil {
		t.Fatal(err)
	}

	delete(e.fail, "removeImage")

	if err := p.Delete(t.Context(), existing(again(t, p, req))); err != nil || len(e.imgs) != 0 {
		t.Errorf("Delete = %v, %d images left; want none", err, len(e.imgs))
	}
}

// TestRebuild_CutShortAfterTheBuild: a rebuild cut short once the new image
// is built leaves the box incomplete, with its new build, which Find finds:
// the next create builds and replaces it, and 'rm' removes every build.
func TestRebuild_CutShortAfterTheBuild(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)

	if err := p.DestroyVM(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatal(err)
	}

	e.fail["createVolume"] = errFake

	if err := p.Up(t.Context(), again(t, p, req)); !errors.Is(err, errFake) {
		t.Fatalf("rebuilding Up = %v, want it cut short", err)
	}

	delete(e.fail, "createVolume")

	req = again(t, p, req)
	if req.Box.Status != provider.StatusIncomplete || len(strings.Fields(req.Box.Resources[KeyImages])) != 1 {
		t.Errorf("Find = %+v, want the box incomplete, with the new build", req.Box)
	}

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Errorf("resuming Up = %v, want ErrNeedsCreate", err)
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("creating Up: %v", err)
	}

	if err := p.Delete(t.Context(), existing(again(t, p, req))); err != nil {
		t.Fatal(err)
	}

	if len(e.imgs) != 0 {
		t.Errorf("%d images left; want none", len(e.imgs))
	}
}

// TestImage_OnlyTheOneCodeboxBuilt: an image built from the box's, and given
// its tag, has the box's labels, its parent's, but is not a build of the
// box's image: its tag does not name its ID. Nor is the box's build one,
// untagged. The box's container is made from an image that is not a build of
// its image, so Find refuses the box, and what was found of it before is not
// acted on; the derived image is not removed.
func TestImage_OnlyTheOneCodeboxBuilt(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	req = again(t, p, req)

	tag := req.Box.Resources[KeyImage]
	built := e.imgs[req.Box.Resources[KeyImageID]]

	// 'podman build -t <the box's tag>' of 'FROM <the box's tag>'.
	built.tags = nil
	e.imgs["derived"] = &image{id: "derived", labels: maps.Clone(built.labels), tags: []string{tag}}

	if _, err := p.Find(t.Context(), &Config{}, "mybox"); !errors.Is(err, provider.ErrConflict) {
		t.Errorf("Find = %v, want ErrConflict", err)
	}

	for name, err := range map[string]error{
		"resuming Up": p.Up(t.Context(), existing(req)),
		"Delete":      p.Delete(t.Context(), existing(req)),
	} {
		if !errors.Is(err, provider.ErrNotOwned) {
			t.Errorf("%s = %v, want ErrNotOwned", name, err)
		}
	}

	if e.imgs["derived"] == nil {
		t.Error("the derived image was removed")
	}
}

// TestCreate_AVolumeRemovedMeanwhileIsNotMounted: podman makes a volume a
// container mounts that does not exist, unlabeled. One removed while the
// box is created would be: the new container goes, before it is started or
// given a key, and the box is not left on a volume that is not its own.
func TestCreate_AVolumeRemovedMeanwhileIsNotMounted(t *testing.T) {
	p, e := newTestProvider()
	req := newRequest()
	home := resourceNames("mybox").homeVolume

	e.onWrite = func() {
		e.mu.Lock()
		defer e.mu.Unlock()

		// As the container is created, after both volumes.
		if len(e.vols) == 2 && len(e.ctrs) == 0 {
			delete(e.vols, home)
		}
	}

	err := p.Up(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "podman volume rm "+home) {
		t.Fatalf("Up = %v, want the volume named, and how to remove it", err)
	}

	if len(e.ctrs) != 0 || len(e.execs) != 0 || req.Box.Resources[KeyContainerID] != "" || req.Box.VMID != "" {
		t.Error("the container was kept, or given the key")
	}

	// As the error says: the volume is removed, and 'codebox up' run again,
	// which finds no container, and creates one.
	e.onWrite = nil

	if err := e.removeVolume(t.Context(), home); err != nil {
		t.Fatal(err)
	}

	req = again(t, p, req)

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Fatalf("resuming Up = %v, want ErrNeedsCreate", err)
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("Up again: %v", err)
	}

	if v := e.vols[home]; v == nil || !ownedAs(v.labels, "mybox", kindVolume) {
		t.Errorf("home volume %+v, want the box's", v)
	}
}

// goneOnceMounted is an engine on which a volume, name, is gone once a
// container has been made.
type goneOnceMounted struct {
	*fakeEngine

	name string
}

func (g goneOnceMounted) volume(ctx context.Context, name string) (*volume, error) {
	g.mu.Lock()
	made := len(g.ctrs) > 0
	g.mu.Unlock()

	if made && name == g.name {
		return nil, nil
	}

	return g.fakeEngine.volume(ctx, name)
}

// TestCreate_AVolumeGoneMeanwhile: a volume the new container mounts that
// is gone is not the box's either: the container goes, and the error says
// to run 'codebox up' again, with nothing to remove.
func TestCreate_AVolumeGoneMeanwhile(t *testing.T) {
	p, e := newTestProvider()
	home := resourceNames("mybox").homeVolume
	p.engine = goneOnceMounted{fakeEngine: e, name: home}

	err := p.Up(t.Context(), newRequest())
	if err == nil || !strings.Contains(err.Error(), home+", which box \"mybox\"'s new container mounts, is gone") ||
		strings.Contains(err.Error(), "podman volume rm") {
		t.Fatalf("Up = %v, want the volume reported gone, with nothing to remove", err)
	}

	if len(e.ctrs) != 0 || len(e.execs) != 0 {
		t.Error("the container was kept, or given the key")
	}

	// A container that cannot be removed is reported too.
	e.fail["removeContainer"] = errFake

	if err := p.Up(t.Context(), again(t, p, newRequest())); !errors.Is(err, errFake) ||
		!strings.Contains(err.Error(), "removing the new container") {
		t.Errorf("Up = %v, want the failure to remove the container", err)
	}

	delete(e.fail, "removeContainer")

	// The next 'up' finds the container that was left, whose home volume is
	// not the box's, and neither starts it nor creates another.
	req := again(t, p, newRequest())
	writes := e.writeCount()

	for op, err := range map[string]error{
		"resuming Up": p.Up(t.Context(), existing(req)),
		"creating Up": p.Up(t.Context(), req),
	} {
		if !errors.Is(err, errForeignMount) || !strings.Contains(err.Error(), home+", which box \"mybox\"'s container") {
			t.Errorf("%s = %v, want the volume reported not the box's", op, err)
		}
	}

	if c := e.ctrs[req.Box.VMID]; c == nil || c.running() || len(e.ctrs) != 1 || e.writeCount() != writes {
		t.Errorf("container %+v of %d, %d changes; want it kept, not started, and nothing changed", c, len(e.ctrs),
			e.writeCount()-writes)
	}
}

// TestUp_AContainerLeftOnAVolumeNotTheBoxs: a create cut short once the box's
// container was made, before it was found to mount a volume podman made in
// place of the box's, leaves the container. The next 'up' does not start it,
// and says how to clear it: removed, with the volume, as it says, the box is
// finished by 'up', with its own volumes.
func TestUp_AContainerLeftOnAVolumeNotTheBoxs(t *testing.T) {
	p, e := newTestProvider()
	home := resourceNames("mybox").homeVolume

	e.onWrite = func() {
		e.mu.Lock()
		defer e.mu.Unlock()

		// As the container is created, after both volumes.
		if len(e.vols) == 2 && len(e.ctrs) == 0 {
			delete(e.vols, home)
		}
	}
	e.fail["removeContainer"] = errFake

	if err := p.Up(t.Context(), newRequest()); !errors.Is(err, errFake) {
		t.Fatalf("Up = %v, want the container's removal failed", err)
	}

	e.onWrite = nil
	delete(e.fail, "removeContainer")

	req := again(t, p, newRequest())

	err := p.Up(t.Context(), existing(req))
	if !errors.Is(err, errForeignMount) || !strings.Contains(err.Error(), "'podman rm -f codebox-mybox'") ||
		!strings.Contains(err.Error(), "'podman volume rm "+home+"'") {
		t.Fatalf("resuming Up = %v, want the volume refused, and how to clear it", err)
	}

	if e.ctrs[req.Box.VMID].running() {
		t.Error("the container was started")
	}

	for _, err := range []error{e.removeContainer(t.Context(), req.Box.VMID), e.removeVolume(t.Context(), home)} {
		if err != nil {
			t.Fatal(err)
		}
	}

	req = again(t, p, req)

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, provider.ErrNeedsCreate) {
		t.Fatalf("resuming Up = %v, want ErrNeedsCreate", err)
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("creating Up: %v", err)
	}

	if v := e.vols[home]; v == nil || !ownedAs(v.labels, "mybox", kindVolume) || !e.ctrs[req.Box.VMID].running() {
		t.Errorf("home volume %+v; want the box's, and the box up", v)
	}
}

// TestUp_RefusesAContainerNotOnTheBoxsVolumes: a container labeled as the
// box's, and made from a build of its image -- restored, or copied from
// another -- that does not mount the box's volumes, by their names, where
// the box's container does, is not resumed, stopped or running: whether it
// mounts another volume labeled as the box's, an unlabeled one, a host
// directory, or the box's volumes in each other's places. Nothing is
// started, joined or changed.
func TestUp_RefusesAContainerNotOnTheBoxsVolumes(t *testing.T) {
	n := resourceNames("mybox")

	for name, mounts := range map[string][]mount{
		"another volume labeled as the box's": {{"restored-home", homePath}, {n.tailscaleVolume, tailscalePath}},
		"an unlabeled volume":                 {{n.homeVolume, homePath}, {"restored-tailscale", tailscalePath}},
		"a host directory":                    {{n.homeVolume, homePath}, {"", tailscalePath}},
		"the box's volumes swapped":           {{n.tailscaleVolume, homePath}, {n.homeVolume, tailscalePath}},
		"no Tailscale volume":                 {{n.homeVolume, homePath}},
	} {
		for _, running := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, running %v", name, running), func(t *testing.T) {
				req := newRequest()
				p, e := created(t, req)
				c := e.ctrs[req.Box.VMID]

				e.vols["restored-home"] = &volume{name: "restored-home", labels: boxLabels("mybox", kindVolume)}
				e.vols["restored-tailscale"] = &volume{name: "restored-tailscale"}
				c.mounts = mounts

				if !running {
					c.status = "exited"
				}

				req = again(t, p, req)
				writes, execs := e.writeCount(), len(e.execs)

				for op, err := range map[string]error{
					"resuming Up": p.Up(t.Context(), existing(req)),
					"creating Up": p.Up(t.Context(), req),
				} {
					if !errors.Is(err, errForeignMount) || !strings.Contains(err.Error(), "'podman rm -f codebox-mybox'") {
						t.Errorf("%s = %v, want the container refused, and how to clear it", op, err)
					}
				}

				if e.writeCount() != writes || len(e.execs) != execs || c.running() != running {
					t.Errorf("%d changes, %d commands run in the container, running %v; want nothing done",
						e.writeCount()-writes, len(e.execs)-execs, c.running())
				}
			})
		}
	}
}

// mountsElsewhere is an engine whose containers mount a host directory
// where Tailscale keeps its state, whatever they were created to mount.
type mountsElsewhere struct {
	*fakeEngine
}

func (m mountsElsewhere) container(ctx context.Context, ref string) (*container, error) {
	c, err := m.fakeEngine.container(ctx, ref)
	if c != nil {
		c.mounts = slices.DeleteFunc(c.mounts, func(x mount) bool { return x.path == tailscalePath })
		c.mounts = append(c.mounts, mount{path: tailscalePath})
	}

	return c, err
}

// TestCreate_TheNewContainersMountsAreChecked: the box's new container is
// neither started nor given the key unless it mounts the box's volumes
// where it was created to.
func TestCreate_TheNewContainersMountsAreChecked(t *testing.T) {
	p, e := newTestProvider()
	p.engine = mountsElsewhere{e}

	if err := p.Up(t.Context(), newRequest()); !errors.Is(err, errForeignMount) {
		t.Errorf("Up = %v, want the container's mounts refused", err)
	}

	for _, c := range e.ctrs {
		if c.running() || len(e.execs) != 0 {
			t.Error("the container was started, or given the key")
		}
	}
}

// TestDestroy_LogsOutOnlyTheBoxsMachine: a running box's container leaves
// the tailnet before it is removed only if it runs on the box's Tailscale
// volume, as Find found it, mounted where Tailscale keeps its state. One
// restored, or copied from another, on another's state is another's machine,
// which is left on the tailnet, with a warning saying why; the container is
// removed all the same, by DestroyVM as by Delete.
func TestDestroy_LogsOutOnlyTheBoxsMachine(t *testing.T) {
	n := resourceNames("mybox")

	for name, tt := range map[string]struct {
		change func(e *fakeEngine, id string)
		logout bool
	}{
		"the box's": {change: func(*fakeEngine, string) {}, logout: true},
		"on another Tailscale volume": {change: func(e *fakeEngine, id string) {
			e.vols["restored"] = &volume{name: "restored"}
			e.ctrs[id].mounts = []mount{{n.homeVolume, homePath}, {"restored", tailscalePath}}
		}},
		"on a Tailscale volume not the box's": {change: func(e *fakeEngine, _ string) {
			e.vols[n.tailscaleVolume].labels = nil
		}},
	} {
		for _, op := range []string{"DestroyVM", "Delete"} {
			t.Run(name+", "+op, func(t *testing.T) {
				req := newRequest()
				p, e := created(t, req)
				id := req.Box.VMID

				var logs strings.Builder

				p.log = slog.New(slog.NewTextHandler(&logs, nil))

				tt.change(e, id)

				req = again(t, p, req)

				destroy := p.DestroyVM
				if op == "Delete" {
					destroy = p.Delete
				}

				if err := destroy(t.Context(), existing(req)); err != nil {
					t.Fatalf("%s: %v", op, err)
				}

				loggedOut := slices.ContainsFunc(e.execs, func(x fakeExec) bool {
					return x.id == id && slices.Equal(x.args, []string{"tailscale", "logout"})
				})

				if loggedOut != tt.logout || tt.logout == strings.Contains(logs.String(), "not taking the box's container") {
					t.Errorf("logged out %v, want %v; logs:\n%s", loggedOut, tt.logout, logs.String())
				}

				if _, ok := e.ctrs[id]; ok {
					t.Error("the container was not removed")
				}
			})
		}
	}
}

// TestCreate_AFirstBuildCutShortKeepsTheProfile: a box whose first create is
// cut short before its image is built has neither a container nor a build to
// say what it was created with; its network, made first, does, so that 'up'
// finishes the box with the profile it was created with.
func TestCreate_AFirstBuildCutShortKeepsTheProfile(t *testing.T) {
	p, e := newTestProvider()
	e.fail["build"] = errFake

	if err := p.Up(t.Context(), newRequest()); !errors.Is(err, errFake) {
		t.Fatalf("Up = %v, want the build failed", err)
	}

	delete(e.fail, "build")

	req := again(t, p, newRequest())
	if box := req.Box; box.Profile != "python" || box.Status != provider.StatusIncomplete ||
		box.Resources[KeyImages] != "" || box.Resources[KeyNetwork] == "" {
		t.Fatalf("Find = %+v, want the box incomplete, with its network alone, created with python", box)
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("creating Up: %v", err)
	}

	if built := e.imgs[req.Box.Resources[KeyImageID]]; built == nil || built.labels[provider.LabelProfile] != "python" {
		t.Errorf("built %+v, want the image built with python", built)
	}

	if found := again(t, p, req).Box; found.Profile != "python" {
		t.Errorf("Find reports the profile %q, want python", found.Profile)
	}
}

// TestCreate_ANewContainerIsANewMachine: a container made for a box whose
// Tailscale volume survives its earlier container -- removed outside
// codebox, or by a DestroyVM cut short before the volumes were -- mounts a
// fresh one, so that it joins the tailnet as a new machine. The old volume
// is gone; the home volume, and what is in it, is kept.
func TestCreate_ANewContainerIsANewMachine(t *testing.T) {
	for name, lose := range map[string]func(t *testing.T, p *podmanProvider, e *fakeEngine, req provider.Request){
		"its container removed outside codebox": func(_ *testing.T, _ *podmanProvider, e *fakeEngine, req provider.Request) {
			delete(e.ctrs, req.Box.VMID)
			delete(e.uses, req.Box.VMID)
		},
		"a DestroyVM cut short": func(t *testing.T, p *podmanProvider, e *fakeEngine, req provider.Request) {
			t.Helper()

			e.fail["removeVolume"] = errFake

			if err := p.DestroyVM(t.Context(), existing(again(t, p, req))); !errors.Is(err, errFake) {
				t.Fatalf("DestroyVM = %v, want it cut short", err)
			}

			delete(e.fail, "removeVolume")
		},
	} {
		t.Run(name, func(t *testing.T) {
			req := newRequest()
			p, e := created(t, req)
			n := resourceNames("mybox")
			home, old := e.vols[n.homeVolume], e.vols[n.tailscaleVolume]

			lose(t, p, e, req)

			req = again(t, p, req)
			if req.Box.Resources[KeyTailscaleVolume] != n.tailscaleVolume || req.Box.VMID != "" {
				t.Fatalf("Find = %+v, want the box incomplete, with its Tailscale volume", req.Box)
			}

			if err := p.Up(t.Context(), req); err != nil {
				t.Fatalf("creating Up: %v", err)
			}

			fresh := e.vols[n.tailscaleVolume]
			if fresh == nil || fresh == old || !ownedAs(fresh.labels, "mybox", kindVolume) || e.vols[n.homeVolume] != home {
				t.Errorf("Tailscale volume %p, was %p, home kept %v; want a fresh Tailscale volume of the box's",
					fresh, old, e.vols[n.homeVolume] == home)
			}

			if mounts := e.uses[req.Box.VMID].mounts; !slices.Contains(mounts, mount{n.tailscaleVolume, tailscalePath}) {
				t.Errorf("the new container mounts %v, want the Tailscale volume", mounts)
			}
		})
	}
}

// TestDelete_ATagMovedToAnotherImage: a build of the box's image is removed
// by its ID, as it is then: its tag, moved to another image since the build
// was found, names that image, which is left alone. The build is removed,
// unless it has tags of its own, which keep it.
func TestDelete_ATagMovedToAnotherImage(t *testing.T) {
	for name, tt := range map[string]struct {
		// tags are the build's once its tag is moved, and kept whether it
		// is.
		tags []string
		kept bool
	}{
		"the build untagged":            {},
		"the build tagged by its owner": {tags: []string{"localhost/mine:1"}, kept: true},
	} {
		t.Run(name, func(t *testing.T) {
			req := newRequest()
			p, e := created(t, req)
			req = again(t, p, req)
			id, tag := req.Box.Resources[KeyImageID], req.Box.Resources[KeyImage]

			e.imgs["other"] = &image{id: "other"}

			// 'podman tag other <the build's tag>', as the box is deleted.
			e.onWrite = func() {
				e.mu.Lock()
				defer e.mu.Unlock()

				if len(e.ctrs) == 0 && e.imgs["other"].tags == nil {
					e.imgs[id].tags, e.imgs["other"].tags = tt.tags, []string{tag}
				}
			}

			if err := p.Delete(t.Context(), existing(req)); err != nil {
				t.Fatalf("Delete: %v", err)
			}

			if other := e.imgs["other"]; other == nil || !slices.Equal(other.tags, []string{tag}) {
				t.Errorf("the image the tag was moved to is %+v, want it left alone", other)
			}

			if build := e.imgs[id]; (build != nil) != tt.kept || (tt.kept && !slices.Equal(build.tags, tt.tags)) {
				t.Errorf("the build is %+v, want it kept: %v", build, tt.kept)
			}
		})
	}
}

// TestCreate_FromTheImageBuilt: the box's container is made from the image
// codebox built, by its ID, though its tag has been moved to another since.
func TestCreate_FromTheImageBuilt(t *testing.T) {
	p, e := newTestProvider()
	req := newRequest()

	e.onWrite = func() {
		e.mu.Lock()
		defer e.mu.Unlock()

		// After both volumes, as the container is created.
		if len(e.vols) == 2 && len(e.ctrs) == 0 && e.imgs["other"] == nil {
			for _, img := range e.imgs {
				e.imgs["other"] = &image{id: "other", tags: img.tags}
				img.tags = nil
			}
		}
	}

	if err := p.Up(t.Context(), req); err != nil {
		t.Fatalf("Up: %v", err)
	}

	if got, want := e.uses[req.Box.VMID].image, req.Box.Resources[KeyImageID]; got != want || got == "other" {
		t.Errorf("container made from image %q, want %q, the one built", got, want)
	}
}

// TestStart_TheNetworkIsCheckedAfresh: podman attaches a container to its
// network by name. One that another took since the box's network was
// checked -- as the image was built, or while the box was stopped -- is
// refused before the container is started, whether it is the box's or not.
func TestStart_TheNetworkIsCheckedAfresh(t *testing.T) {
	for name, replace := range map[string]func(n *network){
		"by a plain bridge":           func(n *network) { n.labels, n.routes = nil, nil },
		"by one of the box's, unsafe": func(n *network) { n.routes = nil },
	} {
		t.Run(name, func(t *testing.T) {
			p, e := newTestProvider()
			netName := resourceNames("mybox").network

			e.onWrite = func() {
				e.mu.Lock()
				defer e.mu.Unlock()

				// As the container is made, long after the network was
				// checked.
				if len(e.vols) == 2 && len(e.ctrs) == 0 {
					replace(e.nets[netName])
				}
			}

			err := p.Up(t.Context(), newRequest())
			if !errors.Is(err, provider.ErrNotOwned) && !errors.Is(err, errUnsafeNetwork) {
				t.Errorf("creating Up = %v, want the network refused", err)
			}

			for _, c := range e.ctrs {
				if c.running() || len(e.execs) != 0 {
					t.Error("the container was started, or given the key")
				}
			}
		})
	}

	// A stopped box's network that is gone is not started without it.
	req := newRequest()
	p, e := created(t, req)
	req = again(t, p, req)

	if err := p.Down(t.Context(), existing(req)); err != nil {
		t.Fatal(err)
	}

	delete(e.nets, req.Box.Resources[KeyNetwork])

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, errUnsafeNetwork) || e.ctrs[req.Box.VMID].running() {
		t.Errorf("resuming Up = %v, want the box refused, the container not started", err)
	}

	// Nor is one whose container is gone.
	delete(e.ctrs, req.Box.VMID)

	if err := p.checkBoxContainer(t.Context(), req.Box, req.Box.VMID); err == nil ||
		!strings.Contains(err.Error(), "is gone") {
		t.Errorf("checkBoxContainer = %v, want the container gone", err)
	}
}

// TestPaused: podman neither starts nor stops a paused container. 'up'
// unpauses the box's; 'down' unpauses it, then stops it.
func TestPaused(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	req = again(t, p, req)
	id := req.Box.VMID

	e.ctrs[id].status = "paused"

	if err := p.Down(t.Context(), existing(req)); err != nil || e.ctrs[id].status != "exited" {
		t.Errorf("Down = %v, container %s; want it stopped", err, e.ctrs[id].status)
	}

	e.ctrs[id].status = "paused"

	if err := p.Up(t.Context(), existing(again(t, p, req))); err != nil || e.ctrs[id].status != "running" {
		t.Errorf("Up = %v, container %s; want it running", err, e.ctrs[id].status)
	}

	e.ctrs[id].status = "paused"
	e.fail["unpause"] = errFake
	req = again(t, p, req)

	if err := p.Down(t.Context(), existing(req)); !errors.Is(err, errFake) || req.Box.Status == provider.StatusDown {
		t.Errorf("Down = %v, box %q; want the failure, and the box not reported down", err, req.Box.Status)
	}

	if err := p.Up(t.Context(), existing(req)); !errors.Is(err, errFake) {
		t.Errorf("Up = %v, want the failure", err)
	}
}

// TestDelete_AnImageBuildLeftovers: an image whose own removal took, but not
// that of an image it was built from, which a container a build cut short
// left holds, does not stop 'rm': the box's image is gone, and the rest of
// it is removed.
func TestDelete_AnImageBuildLeftovers(t *testing.T) {
	req := newRequest()
	p, e := created(t, req)
	req = again(t, p, req)
	e.parentsKept = true

	if err := p.Delete(t.Context(), existing(req)); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if len(e.imgs) != 0 || len(e.nets) != 0 || len(req.Box.Resources) != 0 || req.Box.Image != "" {
		t.Errorf("images %d, networks %d, box %+v; want all of the box gone", len(e.imgs), len(e.nets), req.Box)
	}
}
