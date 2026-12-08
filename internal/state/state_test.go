package state_test

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/plombardi89/codebox/internal/state"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func newTestState() *state.Box {
	return &state.Box{
		Name:     "testbox",
		Provider: "hetzner",
		Status:   "up",
		IP:       "1.2.3.4",
		SSHPort:  22,
		Image:    "fedora-43",
		ProviderData: map[string]string{
			"server_id": "12345",
			"region":    "eu-central",
		},
		CreatedAt: time.Date(2025, 6, 15, 10, 30, 0, 0, time.UTC),
		UpdatedAt: time.Date(2025, 6, 15, 11, 0, 0, 0, time.UTC),
	}
}

// TestLoad_ReadsEveryField decodes a state.json as codebox writes it today.
// A Save and Load round trip cannot catch a renamed JSON tag, since both sides
// change together; a literal file can. A lost tag orphans the persisted value,
// and for ProviderData that means losing the IDs needed to delete a VM.
func TestLoad_ReadsEveryField(t *testing.T) {
	const golden = `{
  "schema_version": 1,
  "name": "mybox",
  "provider": "hetzner",
  "status": "up",
  "ip": "192.0.2.1",
  "ssh_port": 2222,
  "image": "fedora-43",
  "profile": "python",
  "provider_data": {
    "server_id": "12345",
    "ssh_key_id": "678"
  },
  "network": "public",
  "ssh_allow_cidr": "198.51.100.0/24",
  "tailscale_host": "codebox-mybox-1.tail.ts.net",
  "tailscale_ssh": true,
  "ttl_grants": [
    {"id": "grant-1", "cidr": "203.0.113.7/32", "expires": "2025-06-15T12:00:00Z"}
  ],
  "created_at": "2025-06-15T10:30:00Z",
  "updated_at": "2025-06-15T11:00:00Z"
}`

	path := state.Path(t.TempDir())
	if err := os.WriteFile(path, []byte(golden), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	got, err := state.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	want := &state.Box{
		SchemaVersion: 1,
		Name:          "mybox",
		Provider:      "hetzner",
		Status:        state.StatusUp,
		IP:            "192.0.2.1",
		SSHPort:       2222,
		Image:         "fedora-43",
		Profile:       "python",
		ProviderData:  map[string]string{"server_id": "12345", "ssh_key_id": "678"},
		Network:       state.NetworkPublic,
		SSHAllowCIDR:  "198.51.100.0/24",
		TailscaleHost: "codebox-mybox-1.tail.ts.net",
		TailscaleSSH:  true,
		TTLGrants: []state.TTLGrant{
			{ID: "grant-1", CIDR: "203.0.113.7/32", Expires: time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)},
		},
		CreatedAt: time.Date(2025, 6, 15, 10, 30, 0, 0, time.UTC),
		UpdatedAt: time.Date(2025, 6, 15, 11, 0, 0, 0, time.UTC),
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load decoded\n%+v\nwant\n%+v", got, want)
	}
}

func TestLoadCorrupt(t *testing.T) {
	dir := t.TempDir()
	stateFile := state.Path(dir)

	if err := os.WriteFile(stateFile, []byte("{not valid json!!!"), 0o644); err != nil {
		t.Fatalf("failed to write corrupt file: %v", err)
	}

	_, err := state.Load(stateFile)
	if err == nil {
		t.Fatal("Load of corrupt file should return error")
	}
}

// TestListAll returns every readable box and warns once about a corrupt one.
// Entries that are not boxes are passed over without a word: once a user
// created a profile at <dataDir>/profiles, every 'codebox ls' warned about it.
func TestListAll(t *testing.T) {
	root := t.TempDir()

	for _, dir := range []string{"good", "corrupt", "profiles", "ssh", "mutagen", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	good := newTestState()
	good.Name = "good"

	if err := state.Save(state.Path(filepath.Join(root, "good")), good, discardLogger()); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if err := os.WriteFile(state.Path(filepath.Join(root, "corrupt")), []byte("corrupt"), 0o600); err != nil {
		t.Fatalf("writing corrupt state: %v", err)
	}

	var logged strings.Builder

	log := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))

	states, err := state.ListAll(root, log)
	if err != nil {
		t.Fatalf("ListAll: %v", err)
	}

	if len(states) != 1 || states[0].Name != "good" {
		t.Fatalf("ListAll returned %d boxes, want only the good one", len(states))
	}

	out := logged.String()

	if n := strings.Count(out, "skipping unreadable box directory"); n != 1 || !strings.Contains(out, "name=corrupt") {
		t.Errorf("want one warning, about the corrupt box; got %d:\n%s", n, out)
	}

	for _, noisy := range []string{"profiles", "ssh", "mutagen", ".hidden"} {
		if strings.Contains(out, "name="+noisy) {
			t.Errorf("ListAll warned about the non-box entry %q:\n%s", noisy, out)
		}
	}
}

func TestListAll_NonExistent(t *testing.T) {
	root := filepath.Join(t.TempDir(), "does-not-exist")

	states, err := state.ListAll(root, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("ListAll on non-existent dir failed: %v", err)
	}

	if len(states) != 0 {
		t.Fatalf("ListAll on non-existent dir returned %d states, want 0", len(states))
	}
}

func TestSave_FilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := state.Path(dir)

	if err := state.Save(path, newTestState(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	// ProviderData holds cloud resource identifiers; keep it owner-only.
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("state.json perm = %04o, want 0600", perm)
	}
}

// TestSave_UpgradesVersion1 covers a box written before version 2: it is
// read as it was, and saved as the current version, with nothing else
// changed, so that a codebox that predates it refuses it from then on.
func TestSave_UpgradesVersion1(t *testing.T) {
	path := state.Path(t.TempDir())

	v1 := `{"schema_version":1,"name":"mybox","provider":"hetzner","status":"up","ssh_port":2222,` +
		`"network":"tailscale","provider_data":{"server_id":"12345"}}`
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	box, err := state.Load(path)
	if err != nil || box.SchemaVersion != 1 {
		t.Fatalf("Load = %+v, %v; want version 1 read", box, err)
	}

	if err := state.Save(path, box, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	saved, err := state.Load(path)
	if err != nil {
		t.Fatalf("Load after Save: %v", err)
	}

	box.SchemaVersion = state.SchemaVersion
	if saved.SchemaVersion != state.SchemaVersion || !reflect.DeepEqual(saved, box) {
		t.Errorf("saved\n%+v\nwant\n%+v", saved, box)
	}
}

// TestLoad_RejectsNewerSchema ensures a state file written by a future
// codebox is refused rather than silently downgraded, which would drop unknown
// fields on the next Save.
func TestLoad_RejectsNewerSchema(t *testing.T) {
	dir := t.TempDir()
	path := state.Path(dir)

	future := `{"schema_version": 9999, "name": "mybox"}`
	if err := os.WriteFile(path, []byte(future), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	_, err := state.Load(path)
	if err == nil {
		t.Fatal("Load accepted a newer schema version, want an error")
	}

	if !errors.Is(err, state.ErrSchemaTooNew) {
		t.Errorf("error = %v, want it to wrap ErrSchemaTooNew", err)
	}
}

// TestLoad_RejectsUnversionedFile ensures a state file without a schema
// version is refused. codebox has always written the version, so such a file
// was produced by something else, and decoding it would silently yield empty
// fields -- including the resource IDs needed to delete a box.
func TestLoad_RejectsUnversionedFile(t *testing.T) {
	dir := t.TempDir()
	path := state.Path(dir)

	unversioned := `{"Name":"mybox","Provider":"hetzner","ProviderData":{"server_id":"12345"}}`
	if err := os.WriteFile(path, []byte(unversioned), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	_, err := state.Load(path)
	if !errors.Is(err, state.ErrSchemaUnsupported) {
		t.Fatalf("Load error = %v, want ErrSchemaUnsupported", err)
	}
}

// TestSetUp_PreservesNonDefaultPort covers imported boxes that listen on a
// port other than the default; SetUp used to overwrite it unconditionally.
func TestSetUp_PreservesNonDefaultPort(t *testing.T) {
	b := &state.Box{SSHPort: 2200}
	b.SetUp("1.2.3.4")

	if b.SSHPort != 2200 {
		t.Errorf("SSHPort = %d, want the existing 2200 to be preserved", b.SSHPort)
	}

	fresh := &state.Box{}
	fresh.SetUp("1.2.3.4")

	if fresh.SSHPort != state.DefaultSSHPort {
		t.Errorf("SSHPort = %d, want the default %d applied", fresh.SSHPort, state.DefaultSSHPort)
	}
}

func TestHost_FollowsTheNetworkMode(t *testing.T) {
	tests := []struct {
		name string
		box  state.Box
		want string
	}{
		{
			name: "tailnet box uses its resolved name",
			box:  state.Box{Name: "mybox", Network: state.NetworkTailscale, TailscaleHost: "codebox-mybox-1.tail.ts.net", IP: "192.0.2.1"},
			want: "codebox-mybox-1.tail.ts.net",
		},
		{
			// The public IP is firewalled for a tailnet box, so falling back
			// to it made every command hang on an impossible connect.
			name: "tailnet box never falls back to its public IP",
			box:  state.Box{Name: "mybox", Network: state.NetworkTailscale, IP: "192.0.2.1"},
			want: "codebox-mybox",
		},
		{
			name: "public box uses its IP",
			box:  state.Box{Name: "mybox", Network: state.NetworkPublic, IP: "192.0.2.1"},
			want: "192.0.2.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.box.Host(); got != tt.want {
				t.Errorf("Host() = %q, want %q", got, tt.want)
			}

			if got := tt.box.PublicHost(); got != tt.box.IP {
				t.Errorf("PublicHost() = %q, want the IP %q", got, tt.box.IP)
			}
		})
	}
}

// TestLoad_NetworkMode covers state written before the mode was recorded: such
// a box is assumed to be on the tailnet, the default. Its tailnet name is no
// guide -- it was cleared after a failed wait, so a tailnet box without one was
// taken for a public box and dialed on its firewalled IP. A recorded mode is
// kept; public is the case that differs from the default.
func TestLoad_NetworkMode(t *testing.T) {
	for _, tt := range []struct {
		name string
		json string
		want string
	}{
		{"unrecorded, with a tailnet name", `{"schema_version":1,"name":"mybox","tailscale_host":"codebox-mybox"}`, state.NetworkTailscale},
		{"unrecorded, without a tailnet name", `{"schema_version":1,"name":"mybox"}`, state.NetworkTailscale},
		{"recorded public", `{"schema_version":1,"name":"mybox","network":"public"}`, state.NetworkPublic},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := state.Path(t.TempDir())
			if err := os.WriteFile(path, []byte(tt.json), 0o600); err != nil {
				t.Fatalf("writing state: %v", err)
			}

			got, err := state.Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			if got.Network != tt.want {
				t.Errorf("Network = %q, want %q", got.Network, tt.want)
			}
		})
	}
}

// TestTTLGrants covers the records of --ttl grants: each has an ID of its own,
// so a command holding one can tell whether it still does, and they can be
// removed one at a time, by range, or all at once when the box's cloud
// resources are deleted.
func TestTTLGrants(t *testing.T) {
	var box state.Box

	expires := time.Now().Add(time.Hour)

	a := box.AddTTLGrant("203.0.113.7/32", expires)
	b := box.AddTTLGrant("198.51.100.0/24", expires)
	c := box.AddTTLGrant("203.0.113.7/32", expires.Add(time.Hour))

	if a == "" || a == b || a == c || b == c {
		t.Fatalf("grant IDs %q, %q, %q are not distinct", a, b, c)
	}

	if !box.HasTTLGrant(a) || box.HasTTLGrant("no-such-grant") {
		t.Error("HasTTLGrant does not report exactly the recorded grants")
	}

	if g, ok := box.TTLGrantFor("203.0.113.7/32"); !ok || g.ID != c {
		t.Errorf("TTLGrantFor = (%+v, %v), want the grant that runs longest", g, ok)
	}

	if _, ok := box.TTLGrantFor("192.0.2.0/24"); ok {
		t.Error("TTLGrantFor found a grant for a range that has none")
	}

	box.RemoveTTLGrant(b)

	if box.HasTTLGrant(b) || !box.HasTTLGrant(a) {
		t.Error("RemoveTTLGrant did not remove exactly the one grant")
	}

	if removed := box.RemoveTTLGrantsFor("203.0.113.7/32"); len(removed) != 2 || len(box.TTLGrants) != 0 {
		t.Errorf("RemoveTTLGrantsFor removed %v, leaving %v; want both grants of the range", removed, box.TTLGrants)
	}

	box.AddTTLGrant("203.0.113.7/32", expires)
	box.SetDeleted()

	if len(box.TTLGrants) != 0 {
		t.Error("a box whose cloud resources were deleted still records grants on them")
	}
}

// TestLoadBox_RequiresTheDirectorysName: paths to a box's keys and state are
// built from the name its state records. A state file copied into another
// box's directory, or edited to name something else, would have commands
// for one box act on another's, so it is refused -- and skipped by ListAll.
func TestLoadBox_RequiresTheDirectorysName(t *testing.T) {
	root := t.TempDir()

	for dir, recorded := range map[string]string{
		"good":   "good",
		"copied": "good",
		"escape": "../escape",
		"Upper":  "Upper",
	} {
		box := newTestState()
		box.Name = recorded

		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}

		if err := state.Save(state.Path(filepath.Join(root, dir)), box, discardLogger()); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}

	if st, err := state.LoadBox(root, "good"); err != nil || st.Name != "good" {
		t.Errorf("LoadBox(good) = (%v, %v), want the box", st, err)
	}

	for _, dir := range []string{"copied", "escape", "Upper"} {
		if _, err := state.LoadBox(root, dir); err == nil {
			t.Errorf("LoadBox(%s) accepted a state that does not name its directory validly", dir)
		}
	}

	if _, err := state.LoadBox(root, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadBox(missing) error = %v, want fs.ErrNotExist", err)
	}

	boxes, err := state.ListAll(root, discardLogger())
	if err != nil {
		t.Fatalf("ListAll: %v", err)
	}

	if len(boxes) != 1 || boxes[0].Name != "good" {
		t.Errorf("ListAll returned %d boxes, want only the good one", len(boxes))
	}
}
