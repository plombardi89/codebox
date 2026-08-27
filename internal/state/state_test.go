package state_test

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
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

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	stateFile := state.Path(dir)

	original := newTestState()

	if err := state.Save(stateFile, original, discardLogger()); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := state.Load(stateFile)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if loaded.Name != original.Name {
		t.Errorf("Name = %q, want %q", loaded.Name, original.Name)
	}

	if loaded.Provider != original.Provider {
		t.Errorf("Provider = %q, want %q", loaded.Provider, original.Provider)
	}

	if loaded.Status != original.Status {
		t.Errorf("Status = %q, want %q", loaded.Status, original.Status)
	}

	if loaded.IP != original.IP {
		t.Errorf("IP = %q, want %q", loaded.IP, original.IP)
	}

	if loaded.SSHPort != original.SSHPort {
		t.Errorf("SSHPort = %d, want %d", loaded.SSHPort, original.SSHPort)
	}

	if loaded.Image != original.Image {
		t.Errorf("Image = %q, want %q", loaded.Image, original.Image)
	}

	if !loaded.CreatedAt.Equal(original.CreatedAt) {
		t.Errorf("CreatedAt = %v, want %v", loaded.CreatedAt, original.CreatedAt)
	}

	if !loaded.UpdatedAt.Equal(original.UpdatedAt) {
		t.Errorf("UpdatedAt = %v, want %v", loaded.UpdatedAt, original.UpdatedAt)
	}

	if len(loaded.ProviderData) != len(original.ProviderData) {
		t.Fatalf("ProviderData length = %d, want %d", len(loaded.ProviderData), len(original.ProviderData))
	}

	for k, v := range original.ProviderData {
		if loaded.ProviderData[k] != v {
			t.Errorf("ProviderData[%q] = %q, want %q", k, loaded.ProviderData[k], v)
		}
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

// TestSaveLoad_RoundTripsAllFields guards against a field being renamed
// without its JSON tag, which would silently orphan the persisted value. For
// ProviderData that means losing the IDs needed to delete a running VM.
func TestSaveLoad_RoundTripsAllFields(t *testing.T) {
	dir := t.TempDir()
	path := state.Path(dir)

	want := &state.Box{
		Name:     "mybox",
		Provider: "hetzner",
		Status:   state.StatusUp,
		IP:       "1.2.3.4",
		SSHPort:  2222,
		Image:    "fedora-43",
		Profile:  "python",
		ProviderData: map[string]string{
			"server_id":  "12345",
			"ssh_key_id": "678",
		},
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}

	if err := state.Save(path, want, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := state.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Name != want.Name || got.Provider != want.Provider || got.Status != want.Status {
		t.Errorf("identity fields did not round-trip: got %+v", got)
	}

	if got.IP != want.IP || got.SSHPort != want.SSHPort {
		t.Errorf("network fields did not round-trip: got IP=%q port=%d", got.IP, got.SSHPort)
	}

	if got.Image != want.Image || got.Profile != want.Profile {
		t.Errorf("image/profile did not round-trip: got image=%q profile=%q", got.Image, got.Profile)
	}

	for k, v := range want.ProviderData {
		if got.ProviderData[k] != v {
			t.Errorf("ProviderData[%q] = %q, want %q; cloud resource IDs were lost", k, got.ProviderData[k], v)
		}
	}

	if got.SchemaVersion != state.SchemaVersion {
		t.Errorf("SchemaVersion = %d, want %d", got.SchemaVersion, state.SchemaVersion)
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

// TestLoad_MigratesUnversionedFile covers state written before versioning
// existed. The v0 format had no struct tags, so its keys are Go field names.
//
// encoding/json accepts a case-insensitive match but not one across a
// separator, so "ProviderData" does not bind to `json:"provider_data"`.
// Decoding a v0 file through the current struct silently produced an empty
// ProviderData -- discarding the cloud resource identifiers that are the only
// way to find and delete a running VM.
func TestLoad_MigratesUnversionedFile(t *testing.T) {
	dir := t.TempDir()
	path := state.Path(dir)

	// The real pre-versioning payload, as written by json.MarshalIndent over
	// the old tag-less struct.
	legacy := `{
  "Name": "mybox",
  "Provider": "hetzner",
  "Status": "up",
  "IP": "192.0.2.1",
  "SSHPort": 2222,
  "Image": "fedora-43",
  "Profile": "python",
  "ProviderData": {
    "server_id": "12345",
    "ssh_key_id": "678"
  },
  "CreatedAt": "2026-01-02T03:04:05Z",
  "UpdatedAt": "2026-01-02T03:04:05Z"
}`

	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	got, err := state.Load(path)
	if err != nil {
		t.Fatalf("Load on a pre-versioning file: %v", err)
	}

	if got.SchemaVersion != state.SchemaVersion {
		t.Errorf("SchemaVersion = %d, want it migrated to %d", got.SchemaVersion, state.SchemaVersion)
	}

	// The identifiers are the whole point: without server_id, rm cannot find
	// the VM and up would create a second one alongside it.
	if got.ProviderData["server_id"] != "12345" {
		t.Errorf("ProviderData[server_id] = %q, want 12345; the VM is now unreachable and still billing",
			got.ProviderData["server_id"])
	}

	if got.ProviderData["ssh_key_id"] != "678" {
		t.Errorf("ProviderData[ssh_key_id] = %q, want 678", got.ProviderData["ssh_key_id"])
	}

	if got.SSHPort != 2222 {
		t.Errorf("SSHPort = %d, want 2222", got.SSHPort)
	}

	for _, f := range []struct{ name, got, want string }{
		{"Name", got.Name, "mybox"},
		{"Provider", got.Provider, "hetzner"},
		{"Status", got.Status, "up"},
		{"IP", got.IP, "192.0.2.1"},
		{"Image", got.Image, "fedora-43"},
		{"Profile", got.Profile, "python"},
	} {
		if f.got != f.want {
			t.Errorf("%s = %q, want %q", f.name, f.got, f.want)
		}
	}

	if got.CreatedAt.IsZero() {
		t.Error("CreatedAt was lost in migration")
	}
}

// TestLoad_MigrationSurvivesRoundTrip is the failure mode that makes the data
// loss permanent: the first Save after a lossy Load writes the loss to disk.
func TestLoad_MigrationSurvivesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := state.Path(dir)

	legacy := `{"Name":"mybox","Provider":"hetzner","Status":"up","SSHPort":2222,` +
		`"ProviderData":{"server_id":"12345"}}`

	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	loaded, err := state.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if err := state.Save(path, loaded, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded, err := state.Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	if reloaded.ProviderData["server_id"] != "12345" {
		t.Errorf("server_id = %q after a Load/Save/Load cycle, want 12345",
			reloaded.ProviderData["server_id"])
	}
}

// TestLoad_UnversionedWithoutPortGetsDefault covers a v0 file missing the
// port, which would otherwise produce `ssh -p 0`.
func TestLoad_UnversionedWithoutPortGetsDefault(t *testing.T) {
	dir := t.TempDir()
	path := state.Path(dir)

	if err := os.WriteFile(path, []byte(`{"Name":"mybox","Provider":"hetzner"}`), 0o600); err != nil {
		t.Fatalf("writing state: %v", err)
	}

	got, err := state.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.SSHPort != state.DefaultSSHPort {
		t.Errorf("SSHPort = %d, want the default %d", got.SSHPort, state.DefaultSSHPort)
	}

	if got.Status != state.StatusUnknown {
		t.Errorf("Status = %q, want %q", got.Status, state.StatusUnknown)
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
