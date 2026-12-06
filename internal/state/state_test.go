package state_test

import (
	"errors"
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
		CreatedAt:     time.Date(2025, 6, 15, 10, 30, 0, 0, time.UTC),
		UpdatedAt:     time.Date(2025, 6, 15, 11, 0, 0, 0, time.UTC),
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load decoded\n%+v\nwant\n%+v", got, want)
	}
}

func TestSaveAtomic(t *testing.T) {
	dir := t.TempDir()
	stateFile := state.Path(dir)

	original := newTestState()

	if err := state.Save(stateFile, original, discardLogger()); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Verify the file exists.
	if _, err := os.Stat(stateFile); err != nil {
		t.Fatalf("state file does not exist after Save: %v", err)
	}

	// Verify the file contains valid JSON by loading it back.
	loaded, err := state.Load(stateFile)
	if err != nil {
		t.Fatalf("Load after Save failed: %v", err)
	}

	if loaded.Name != original.Name {
		t.Errorf("round-trip Name = %q, want %q", loaded.Name, original.Name)
	}
}

func TestLoadMissing(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "nonexistent", "state.json")

	_, err := state.Load(stateFile)
	if err == nil {
		t.Fatal("Load of missing file should return error")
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

func TestListAll(t *testing.T) {
	root := t.TempDir()

	// Create 3 subdirectories with state files.
	for _, name := range []string{"box1", "box2", "box3"} {
		boxDir := filepath.Join(root, name)
		if err := os.MkdirAll(boxDir, 0o755); err != nil {
			t.Fatalf("failed to create dir %s: %v", name, err)
		}

		stateFile := state.Path(boxDir)
		if name == "box3" {
			// Write invalid JSON for box3.
			if err := os.WriteFile(stateFile, []byte("corrupt"), 0o644); err != nil {
				t.Fatalf("failed to write corrupt state for %s: %v", name, err)
			}

			continue
		}

		s := &state.Box{
			Name:     name,
			Provider: "azure",
			Status:   "up",
		}
		if err := state.Save(stateFile, s, discardLogger()); err != nil {
			t.Fatalf("Save failed for %s: %v", name, err)
		}
	}

	states, err := state.ListAll(root, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("ListAll failed: %v", err)
	}

	if len(states) != 2 {
		t.Fatalf("ListAll returned %d states, want 2", len(states))
	}
}

func TestListAll_EmptyDir(t *testing.T) {
	root := t.TempDir()

	states, err := state.ListAll(root, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("ListAll on empty dir failed: %v", err)
	}

	if len(states) != 0 {
		t.Fatalf("ListAll on empty dir returned %d states, want 0", len(states))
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

// TestListAll_SkipsProfilesDirectory covers a persistent UX wart: ListAll
// walked every subdirectory of the data dir, so once a user created a profile
// at <dataDir>/profiles, *every* `codebox ls` printed
// "warning: skipping profiles: ... no such file or directory".
func TestListAll_SkipsProfilesDirectory(t *testing.T) {
	root := t.TempDir()

	// A real box.
	boxDir := filepath.Join(root, "mybox")
	if err := os.MkdirAll(boxDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	st := newTestState()
	st.Name = "mybox"

	if err := state.Save(state.Path(boxDir), st, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Non-box entries that must be ignored without complaint.
	for _, dir := range []string{"profiles", "ssh", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	var logged strings.Builder

	log := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))

	states, err := state.ListAll(root, log)
	if err != nil {
		t.Fatalf("ListAll: %v", err)
	}

	if len(states) != 1 {
		t.Fatalf("ListAll returned %d boxes, want 1", len(states))
	}

	for _, noisy := range []string{"profiles", "ssh", ".hidden"} {
		if strings.Contains(logged.String(), noisy) {
			t.Errorf("ListAll warned about the non-box entry %q: %s", noisy, logged.String())
		}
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
// taken for a public box and dialled on its firewalled IP. A recorded mode is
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
