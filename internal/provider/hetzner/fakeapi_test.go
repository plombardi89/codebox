package hetzner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/hetznercloud/hcloud-go/v2/hcloud/schema"
	"golang.org/x/crypto/ssh"
)

// fakeAPI is an in-memory stand-in for the parts of the Hetzner Cloud API
// codebox uses. It lets the real provider code run end to end without
// network access, and records every request so tests can assert on the wire
// format.
//
// It deliberately mirrors API behaviour that matters to codebox, such as
// name uniqueness, rejecting a firewall that is still applied to a server,
// and rejecting a null rule list.
type fakeAPI struct {
	t   *testing.T
	srv *httptest.Server
	mux *http.ServeMux

	mu        sync.Mutex
	nextID    int64
	servers   map[int64]*schema.Server
	sshKeys   map[int64]*schema.SSHKey
	firewalls map[int64]*schema.Firewall
	requests  []fakeRequest

	// writes counts the requests received that change something, and
	// onWrite, if set, is called as each arrives.
	writes  int
	onWrite func()

	// hooks intercept requests by mux pattern, e.g. "POST /servers". A hook
	// returns true when it has written a response itself.
	hooks map[string]func(w http.ResponseWriter, r *http.Request) bool

	// nextActionStatus is the status given to the next_actions of a server
	// create. Empty means success.
	nextActionStatus string

	// pendingActions makes new successful actions start out running, so
	// clients poll GET /actions for them. The fake does not answer those
	// polls: a test using this hooks that route.
	pendingActions bool

	// createActionStatus, when set, gives firewall creates an action with
	// this status, as the API does when it applies the rules at once.
	createActionStatus string

	// lingerAfterDelete is how many GETs a deleted server keeps answering
	// before it disappears, mimicking asynchronous deletion.
	lingerAfterDelete int
	lingering         map[int64]int

	// shutdownPolls is how many GETs a server sent an ACPI shutdown keeps
	// its status before it is off, as a guest takes time to stop. A
	// negative value is a guest that ignores the request.
	shutdownPolls int
	shuttingDown  map[int64]int

	// actions are the actions created, by ID, as GET /actions reports
	// them. stuckCommands names commands whose actions never finish.
	actions       map[int64]schema.Action
	stuckCommands map[string]bool
}

// fakeRequest is one request the fake received.
type fakeRequest struct {
	Pattern string
	Path    string
	Body    []byte
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()

	f := &fakeAPI{
		t:            t,
		mux:          http.NewServeMux(),
		nextID:       100,
		servers:      map[int64]*schema.Server{},
		sshKeys:      map[int64]*schema.SSHKey{},
		firewalls:    map[int64]*schema.Firewall{},
		hooks:        map[string]func(http.ResponseWriter, *http.Request) bool{},
		lingering:    map[int64]int{},
		shuttingDown: map[int64]int{},
		actions:      map[int64]schema.Action{},
	}

	f.routes()
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)

	return f
}

// newTestProvider returns a provider wired to a fresh fake API.
func newTestProvider(t *testing.T) (*hetznerProvider, *fakeAPI) {
	t.Helper()

	api := newFakeAPI(t)

	p := &hetznerProvider{
		log:       slog.New(slog.DiscardHandler),
		newClient: func() (*hcloud.Client, error) { return api.client(), nil },
		timing: timing{
			statusPoll:       time.Millisecond,
			statusDeadline:   time.Second,
			gonePoll:         time.Millisecond,
			goneDeadline:     time.Second,
			shutdownDeadline: time.Second,
		},
	}

	return p, api
}

// client returns an hcloud client pointed at the fake.
func (f *fakeAPI) client() *hcloud.Client {
	return hcloud.NewClient(
		hcloud.WithEndpoint(f.srv.URL),
		hcloud.WithToken("test-token"),
		hcloud.WithPollOpts(hcloud.PollOpts{BackoffFunc: hcloud.ConstantBackoff(time.Millisecond)}),
		hcloud.WithRetryOpts(hcloud.RetryOpts{BackoffFunc: hcloud.ConstantBackoff(time.Millisecond), MaxRetries: 0}),
	)
}

// hook registers an interceptor for a mux pattern.
func (f *fakeAPI) hook(pattern string, fn func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.hooks[pattern] = fn
}

// failOn makes every request matching pattern fail with an API error.
func (f *fakeAPI) failOn(pattern string, status int, code string) {
	f.hook(pattern, func(w http.ResponseWriter, _ *http.Request) bool {
		writeError(w, status, code, "injected failure")

		return true
	})
}

// blockOn makes requests matching pattern hang until the client gives up,
// which is how a cancelled context looks from the server side.
func (f *fakeAPI) blockOn(pattern string) {
	f.hook(pattern, func(_ http.ResponseWriter, r *http.Request) bool {
		<-r.Context().Done()

		return true
	})
}

// requestsFor returns the recorded requests matching a mux pattern.
func (f *fakeAPI) requestsFor(pattern string) []fakeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []fakeRequest

	for _, r := range f.requests {
		if r.Pattern == pattern {
			out = append(out, r)
		}
	}

	return out
}

// serverActions returns the actions requested of servers, such as
// "shutdown", in the order they were requested.
func (f *fakeAPI) serverActions() []string {
	var out []string

	for _, r := range f.requestsFor("POST /servers/{id}/actions/{action}") {
		out = append(out, path.Base(r.Path))
	}

	return out
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	_, pattern := f.mux.Handler(r)

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	r.Body = io.NopCloser(bytes.NewReader(body))

	f.mu.Lock()
	f.requests = append(f.requests, fakeRequest{Pattern: pattern, Path: r.URL.Path, Body: body})

	var onWrite func()

	if r.Method != http.MethodGet {
		f.writes++
		onWrite = f.onWrite
	}

	hook := f.hooks[pattern]
	f.mu.Unlock()

	if onWrite != nil {
		onWrite()
	}

	if hook != nil && hook(w, r) {
		return
	}

	f.mux.ServeHTTP(w, r)
}

func (f *fakeAPI) routes() {
	f.mux.HandleFunc("GET /actions", f.listActions)

	f.mux.HandleFunc("GET /ssh_keys", f.listSSHKeys)
	f.mux.HandleFunc("POST /ssh_keys", f.createSSHKey)
	f.mux.HandleFunc("GET /ssh_keys/{id}", f.getSSHKey)
	f.mux.HandleFunc("DELETE /ssh_keys/{id}", f.deleteSSHKey)

	f.mux.HandleFunc("GET /firewalls", f.listFirewalls)
	f.mux.HandleFunc("POST /firewalls", f.createFirewall)
	f.mux.HandleFunc("GET /firewalls/{id}", f.getFirewall)
	f.mux.HandleFunc("DELETE /firewalls/{id}", f.deleteFirewall)
	f.mux.HandleFunc("POST /firewalls/{id}/actions/set_rules", f.setFirewallRules)
	f.mux.HandleFunc("POST /firewalls/{id}/actions/apply_to_resources", f.applyFirewall)
	f.mux.HandleFunc("POST /firewalls/{id}/actions/remove_from_resources", f.removeFirewall)

	f.mux.HandleFunc("GET /server_types", f.listServerTypes)
	f.mux.HandleFunc("GET /locations", f.listLocations)
	f.mux.HandleFunc("GET /images", f.listImages)

	f.mux.HandleFunc("GET /servers", f.listServers)
	f.mux.HandleFunc("POST /servers", f.createServer)
	f.mux.HandleFunc("GET /servers/{id}", f.getServer)
	f.mux.HandleFunc("DELETE /servers/{id}", f.deleteServer)
	f.mux.HandleFunc("POST /servers/{id}/actions/{action}", f.serverAction)
}

// --- helpers ---------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, schema.ErrorResponse{Error: schema.Error{Code: code, Message: msg}})
}

// pathID parses the {id} path segment; an unparsable ID matches nothing.
func pathID(r *http.Request) int64 {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return -1
	}

	return id
}

// newIDLocked allocates an ID. f.mu must be held.
func (f *fakeAPI) newIDLocked() int64 {
	f.nextID++

	return f.nextID
}

// newActionLocked returns a completed action. f.mu must be held.
func (f *fakeAPI) newActionLocked(command, status string) schema.Action {
	if status == "" {
		status = "success"
	}

	now := time.Now()
	a := schema.Action{
		ID:       f.newIDLocked(),
		Status:   status,
		Command:  command,
		Progress: 100,
		Started:  now,
		Finished: &now,
	}

	if status == "error" {
		a.Error = &schema.ActionError{Code: "action_failed", Message: "injected action failure"}
	}

	if (f.pendingActions || f.stuckCommands[command]) && status == "success" {
		a.Status = "running"
		a.Progress = 0
		a.Finished = nil
	}

	f.actions[a.ID] = a

	return a
}

// listActions reports the actions asked for by ID, as clients waiting for
// them poll.
func (f *fakeAPI) listActions(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := []schema.Action{}

	for _, raw := range r.URL.Query()["id"] {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			continue
		}

		if a, ok := f.actions[id]; ok {
			out = append(out, a)
		}
	}

	writeJSON(w, http.StatusOK, schema.ActionListResponse{Actions: out})
}

// --- SSH keys --------------------------------------------------------------

// addSSHKey seeds an SSH key and returns it.
func (f *fakeAPI) addSSHKey(name, publicKey string, labels map[string]string) schema.SSHKey {
	f.mu.Lock()
	defer f.mu.Unlock()

	k := schema.SSHKey{
		ID:          f.newIDLocked(),
		Name:        name,
		PublicKey:   publicKey,
		Fingerprint: fakeFingerprint(f.t, publicKey),
		Labels:      labels,
		Created:     time.Now(),
	}
	f.sshKeys[k.ID] = &k

	return k
}

func fakeFingerprint(t *testing.T, publicKey string) string {
	t.Helper()

	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		t.Fatalf("fake API: parsing public key: %v", err)
	}

	return ssh.FingerprintLegacyMD5(pub)
}

func (f *fakeAPI) listSSHKeys(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	name := r.URL.Query().Get("name")
	fp := r.URL.Query().Get("fingerprint")

	out := []schema.SSHKey{}

	for _, k := range f.sshKeys {
		if name != "" && k.Name != name {
			continue
		}

		if fp != "" && k.Fingerprint != fp {
			continue
		}

		out = append(out, *k)
	}

	writeJSON(w, http.StatusOK, schema.SSHKeyListResponse{SSHKeys: out})
}

func (f *fakeAPI) createSSHKey(w http.ResponseWriter, r *http.Request) {
	var req schema.SSHKeyCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	f.mu.Lock()

	for _, k := range f.sshKeys {
		if k.Name == req.Name || k.PublicKey == req.PublicKey {
			f.mu.Unlock()
			writeError(w, http.StatusConflict, "uniqueness_error", "SSH key not unique")

			return
		}
	}

	f.mu.Unlock()

	var labels map[string]string
	if req.Labels != nil {
		labels = *req.Labels
	}

	k := f.addSSHKey(req.Name, req.PublicKey, labels)

	writeJSON(w, http.StatusCreated, schema.SSHKeyCreateResponse{SSHKey: k})
}

func (f *fakeAPI) getSSHKey(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	f.mu.Lock()
	defer f.mu.Unlock()

	k, ok := f.sshKeys[id]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "ssh key not found")
		return
	}

	writeJSON(w, http.StatusOK, schema.SSHKeyGetResponse{SSHKey: *k})
}

func (f *fakeAPI) deleteSSHKey(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.sshKeys[id]; !ok {
		writeError(w, http.StatusNotFound, "not_found", "ssh key not found")
		return
	}

	delete(f.sshKeys, id)
	w.WriteHeader(http.StatusNoContent)
}

// --- firewalls -------------------------------------------------------------

// addFirewall seeds a firewall and returns its ID.
func (f *fakeAPI) addFirewall(name string, labels map[string]string, rules []schema.FirewallRule) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()

	fw := &schema.Firewall{
		ID:        f.newIDLocked(),
		Name:      name,
		Labels:    labels,
		Created:   time.Now(),
		Rules:     rules,
		AppliedTo: []schema.FirewallResource{},
	}
	if fw.Rules == nil {
		fw.Rules = []schema.FirewallRule{}
	}

	f.firewalls[fw.ID] = fw

	return fw.ID
}

// firewall returns a copy of a stored firewall.
func (f *fakeAPI) firewall(id int64) (schema.Firewall, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	fw, ok := f.firewalls[id]
	if !ok {
		return schema.Firewall{}, false
	}

	return *fw, true
}

// firewallByName returns a copy of a stored firewall looked up by name.
func (f *fakeAPI) firewallByName(name string) (schema.Firewall, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, fw := range f.firewalls {
		if fw.Name == name {
			return *fw, true
		}
	}

	return schema.Firewall{}, false
}

// addRule appends a rule to a stored firewall, as an operator would in the
// console.
func (f *fakeAPI) addRule(firewallID int64, rule schema.FirewallRule) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if fw, ok := f.firewalls[firewallID]; ok {
		fw.Rules = append(fw.Rules, rule)
	}
}

func rulesFromRequest(in []schema.FirewallRuleRequest) []schema.FirewallRule {
	out := make([]schema.FirewallRule, 0, len(in))

	for _, r := range in {
		out = append(out, schema.FirewallRule(r))
	}

	return out
}

func (f *fakeAPI) listFirewalls(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	name := r.URL.Query().Get("name")
	out := []schema.Firewall{}

	for _, fw := range f.firewalls {
		if name != "" && fw.Name != name {
			continue
		}

		out = append(out, *fw)
	}

	writeJSON(w, http.StatusOK, schema.FirewallListResponse{Firewalls: out})
}

func (f *fakeAPI) createFirewall(w http.ResponseWriter, r *http.Request) {
	var req schema.FirewallCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	if _, exists := f.firewallByName(req.Name); exists {
		writeError(w, http.StatusConflict, "uniqueness_error", "firewall name not unique")
		return
	}

	var labels map[string]string
	if req.Labels != nil {
		labels = *req.Labels
	}

	id := f.addFirewall(req.Name, labels, rulesFromRequest(req.Rules))

	f.mu.Lock()
	fw := *f.firewalls[id]

	actions := []schema.Action{}
	if f.createActionStatus != "" {
		actions = append(actions, f.newActionLocked("set_firewall_rules", f.createActionStatus))
	}
	f.mu.Unlock()

	writeJSON(w, http.StatusCreated, schema.FirewallCreateResponse{Firewall: fw, Actions: actions})
}

func (f *fakeAPI) getFirewall(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	fw, ok := f.firewall(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "firewall not found")
		return
	}

	writeJSON(w, http.StatusOK, schema.FirewallGetResponse{Firewall: fw})
}

func (f *fakeAPI) deleteFirewall(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	f.mu.Lock()
	defer f.mu.Unlock()

	fw, ok := f.firewalls[id]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "firewall not found")
		return
	}

	if len(fw.AppliedTo) > 0 {
		writeError(w, http.StatusConflict, "resource_in_use", "firewall is still applied")
		return
	}

	delete(f.firewalls, id)
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeAPI) setFirewallRules(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	// The real API rejects a null rule list; an empty list is how all rules
	// are removed. Check the raw body, since a decoded nil slice and an empty
	// one are indistinguishable.
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	rulesJSON, ok := raw["rules"]
	if !ok || string(rulesJSON) == "null" {
		writeError(w, http.StatusBadRequest, "invalid_input", "invalid input in field 'rules'")
		return
	}

	var rules []schema.FirewallRuleRequest
	if err := json.Unmarshal(rulesJSON, &rules); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	fw, ok := f.firewalls[id]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "firewall not found")
		return
	}

	fw.Rules = rulesFromRequest(rules)

	writeJSON(w, http.StatusCreated, schema.FirewallActionSetRulesResponse{
		Actions: []schema.Action{f.newActionLocked("set_firewall_rules", "")},
	})
}

func (f *fakeAPI) applyFirewall(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	var req schema.FirewallActionApplyToResourcesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	fw, ok := f.firewalls[id]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "firewall not found")
		return
	}

	for _, res := range req.ApplyTo {
		if res.Server != nil {
			f.attachLocked(fw, res.Server.ID)
		}
	}

	writeJSON(w, http.StatusCreated, schema.FirewallActionApplyToResourcesResponse{
		Actions: []schema.Action{f.newActionLocked("apply_firewall", "")},
	})
}

func (f *fakeAPI) removeFirewall(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	var req schema.FirewallActionRemoveFromResourcesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	fw, ok := f.firewalls[id]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "firewall not found")
		return
	}

	for _, res := range req.RemoveFrom {
		if res.Server != nil {
			f.detachLocked(fw, res.Server.ID)
		}
	}

	writeJSON(w, http.StatusCreated, schema.FirewallActionRemoveFromResourcesResponse{
		Actions: []schema.Action{f.newActionLocked("remove_firewall", "")},
	})
}

// attachLocked applies a firewall to a server. f.mu must be held.
func (f *fakeAPI) attachLocked(fw *schema.Firewall, serverID int64) {
	for _, a := range fw.AppliedTo {
		if a.Server != nil && a.Server.ID == serverID {
			return
		}
	}

	fw.AppliedTo = append(fw.AppliedTo, schema.FirewallResource{
		Type:   "server",
		Server: &schema.FirewallResourceServer{ID: serverID},
	})
}

// detachLocked removes a firewall from a server. f.mu must be held.
func (f *fakeAPI) detachLocked(fw *schema.Firewall, serverID int64) {
	fw.AppliedTo = slices.DeleteFunc(fw.AppliedTo, func(a schema.FirewallResource) bool {
		return a.Server != nil && a.Server.ID == serverID
	})
}

// --- server types, locations and images ------------------------------------

// The locations the fake knows, and the server types and images in them.
var (
	fakeLocations   = []string{"hel1", "fsn1", "nbg1"}
	fakeServerTypes = map[string]struct {
		arch      string
		locations []string
	}{
		"cx33":  {"x86", fakeLocations},
		"cpx31": {"x86", fakeLocations},
		"cpx41": {"x86", fakeLocations},
		"cax11": {"arm", []string{"fsn1"}},
	}
	fakeImages = map[string][]string{
		"fedora-45":       {"x86", "arm"},
		"fedora-x86-only": {"x86"},
	}
)

func (f *fakeAPI) listServerTypes(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	out := []schema.ServerType{}

	if st, ok := fakeServerTypes[name]; ok {
		t := schema.ServerType{ID: int64(len(name)), Name: name, Architecture: st.arch}

		for i, l := range st.locations {
			t.Locations = append(t.Locations, schema.ServerTypeLocation{ID: int64(i + 1), Name: l})
		}

		out = append(out, t)
	}

	writeJSON(w, http.StatusOK, schema.ServerTypeListResponse{ServerTypes: out})
}

func (f *fakeAPI) listLocations(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	out := []schema.Location{}

	if i := slices.Index(fakeLocations, name); i >= 0 {
		out = append(out, schema.Location{ID: int64(i + 1), Name: name})
	}

	writeJSON(w, http.StatusOK, schema.LocationListResponse{Locations: out})
}

func (f *fakeAPI) listImages(w http.ResponseWriter, r *http.Request) {
	name, arch := r.URL.Query().Get("name"), r.URL.Query().Get("architecture")
	out := []schema.Image{}

	if slices.Contains(fakeImages[name], arch) {
		out = append(out, schema.Image{ID: int64(len(name)), Name: hcloud.Ptr(name), Architecture: arch, Type: "system"})
	}

	writeJSON(w, http.StatusOK, schema.ImageListResponse{Images: out})
}

// --- servers ---------------------------------------------------------------

// addServer seeds a server and returns its ID.
func (f *fakeAPI) addServer(name, status string, labels map[string]string) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.addServerLocked(name, status, labels)
}

func (f *fakeAPI) addServerLocked(name, status string, labels map[string]string) int64 {
	id := f.newIDLocked()

	f.servers[id] = &schema.Server{
		ID:      id,
		Name:    name,
		Status:  status,
		Created: time.Now(),
		Labels:  labels,
		PublicNet: schema.ServerPublicNet{
			IPv4: schema.ServerPublicNetIPv4{ID: id, IP: fmt.Sprintf("203.0.113.%d", id%250)},
		},
	}

	return id
}

// server returns a copy of a stored server, or the zero value if absent.
func (f *fakeAPI) server(id int64) schema.Server {
	f.mu.Lock()
	defer f.mu.Unlock()

	if s, ok := f.servers[id]; ok {
		return *s
	}

	return schema.Server{}
}

// setServerStatus changes a stored server's status.
func (f *fakeAPI) setServerStatus(id int64, status string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if s, ok := f.servers[id]; ok {
		s.Status = status
	}
}

// writeCount reports how many requests that change something were received.
func (f *fakeAPI) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.writes
}

// serverCount reports how many servers exist.
func (f *fakeAPI) serverCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.servers)
}

// sshKeyCount reports how many SSH keys exist.
func (f *fakeAPI) sshKeyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.sshKeys)
}

// firewallCount reports how many firewalls exist.
func (f *fakeAPI) firewallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.firewalls)
}

func (f *fakeAPI) listServers(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	name := r.URL.Query().Get("name")
	out := []schema.Server{}

	for _, s := range f.servers {
		if name != "" && s.Name != name {
			continue
		}

		out = append(out, *s)
	}

	writeJSON(w, http.StatusOK, schema.ServerListResponse{Servers: out})
}

func (f *fakeAPI) createServer(w http.ResponseWriter, r *http.Request) {
	var req schema.ServerCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	for _, s := range f.servers {
		if s.Name == req.Name {
			writeError(w, http.StatusConflict, "uniqueness_error", "server name is already used")
			return
		}
	}

	var labels map[string]string
	if req.Labels != nil {
		labels = *req.Labels
	}

	id := f.addServerLocked(req.Name, "running", labels)
	f.servers[id].ServerType = schema.ServerType{Name: req.ServerType.Name}
	f.servers[id].Location = schema.Location{Name: req.Location}

	for _, fwReq := range req.Firewalls {
		if fw, ok := f.firewalls[fwReq.Firewall]; ok {
			f.attachLocked(fw, id)
		}
	}

	writeJSON(w, http.StatusCreated, schema.ServerCreateResponse{
		Server:      *f.servers[id],
		Action:      f.newActionLocked("create_server", ""),
		NextActions: []schema.Action{f.newActionLocked("start_server", f.nextActionStatus)},
	})
}

func (f *fakeAPI) getServer(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	f.mu.Lock()
	defer f.mu.Unlock()

	s, ok := f.servers[id]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return
	}

	if n, deleting := f.lingering[id]; deleting {
		if n <= 0 {
			delete(f.servers, id)
			delete(f.lingering, id)
			writeError(w, http.StatusNotFound, "not_found", "server not found")

			return
		}

		f.lingering[id] = n - 1
	}

	if n, stopping := f.shuttingDown[id]; stopping {
		switch {
		case n == 0:
			s.Status = "off"

			delete(f.shuttingDown, id)
		case n > 0:
			f.shuttingDown[id] = n - 1
		}
	}

	writeJSON(w, http.StatusOK, schema.ServerGetResponse{Server: *s})
}

func (f *fakeAPI) deleteServer(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.servers[id]; !ok {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return
	}

	for _, fw := range f.firewalls {
		f.detachLocked(fw, id)
	}

	if f.lingerAfterDelete > 0 {
		f.lingering[id] = f.lingerAfterDelete
	} else {
		delete(f.servers, id)
	}

	writeJSON(w, http.StatusOK, schema.ServerDeleteResponse{Action: f.newActionLocked("delete_server", "")})
}

func (f *fakeAPI) serverAction(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)

	f.mu.Lock()
	defer f.mu.Unlock()

	s, ok := f.servers[id]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return
	}

	switch r.PathValue("action") {
	case "poweron":
		s.Status = "running"
	case "poweroff":
		s.Status = "off"

		delete(f.shuttingDown, id)
	case "shutdown":
		// The action completes once the guest has been asked; the guest
		// stops in its own time, or not at all.
		if f.shutdownPolls == 0 {
			s.Status = "off"
		} else {
			f.shuttingDown[id] = f.shutdownPolls
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid_input", "unsupported action")
		return
	}

	writeJSON(w, http.StatusCreated, schema.ServerActionPoweronResponse{
		Action: f.newActionLocked(r.PathValue("action"), ""),
	})
}

// attach applies a stored firewall to a stored server.
func (f *fakeAPI) attach(firewallID, serverID int64) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if fw, ok := f.firewalls[firewallID]; ok {
		f.attachLocked(fw, serverID)
	}
}

// detach removes a stored firewall from a stored server.
func (f *fakeAPI) detach(firewallID, serverID int64) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if fw, ok := f.firewalls[firewallID]; ok {
		f.detachLocked(fw, serverID)
	}
}
