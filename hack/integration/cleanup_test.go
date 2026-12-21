package integration

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/plombardi89/codebox/internal/sshconfig"
	"github.com/plombardi89/codebox/internal/tailnet"
)

func TestTailscaleCleanup(t *testing.T) {
	t.Setenv(tailnet.TagEnv, "tag:tests")

	const list = `{"devices":[
		{"id":"1","nodeId":"old","hostname":"codebox-it-test","tags":["tag:tests"],"expired":true},
		{"id":"2","nodeId":"new","hostname":"codebox-it-test","tags":["tag:tests"]},
		{"id":"3","nodeId":"other","hostname":"codebox-work","tags":["tag:tests"]}]}`

	for _, tc := range []struct {
		name, before, after string
		status              int
		want                []string
		wantErr             string
	}{
		{"rebuild", list, `{"devices":[]}`, 204, []string{"/device/1", "/device/2"}, ""},
		{"already gone", list, `{"devices":[]}`, 404, []string{"/device/1", "/device/2"}, ""},
		{"wrong tag", strings.ReplaceAll(list, "tag:tests", "tag:other"), "", 204, nil, "unverified"},
		{"unrelated namesake", strings.Replace(list, `"old"`, `"unknown"`, 1), `{"devices":[]}`, 204, []string{"/device/2"}, "unverified"},
		{"delete refused", list, "", 403, []string{"/device/1", "/device/2"}, "HTTP 403"},
		{"still present", list, list, 200, []string{"/device/1", "/device/2"}, "still listed"},
		{"invalid verification", list, `{}`, 204, []string{"/device/1", "/device/2"}, "no device list"},
		{"wrong tailnet", `{"devices":[]}`, "", 204, nil, "no pinned machines"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var deleted []string

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("missing API authorization")
				}

				switch r.Method {
				case http.MethodGet:
					if r.URL.Path != "/tailnet/-/devices" {
						t.Errorf("unexpected list path: %s", r.URL.Path)
					}

					if len(deleted) == 0 {
						fmt.Fprint(w, tc.before)
					} else {
						fmt.Fprint(w, tc.after)
					}
				case http.MethodDelete:
					deleted = append(deleted, r.URL.Path)

					w.WriteHeader(tc.status)
				default:
					t.Errorf("unexpected method: %s", r.Method)
				}
			}))

			api := tailscaleAPI{base: srv.URL, key: "test-token"}
			err := api.cleanup(t.Context(), "it-test", sshconfig.NodeAlias("it-test", "old"), sshconfig.NodeAlias("it-test", "new"))

			srv.Close()

			if !slices.Equal(deleted, tc.want) {
				t.Errorf("deleted %v, want %v", deleted, tc.want)
			}

			if (err == nil) != (tc.wantErr == "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestTailscalePreflight(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("preflight must only list devices")
		}

		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "private error details", http.StatusUnauthorized)

			return
		}

		fmt.Fprint(w, `{"devices":[{"hostname":"codebox-it-existing"}]}`)
	}))
	defer srv.Close()

	api := tailscaleAPI{base: srv.URL, key: "test-token"}
	if err := api.checkUnused(t.Context(), "it-new"); err != nil {
		t.Fatal(err)
	}

	if err := api.checkUnused(t.Context(), "it-existing"); err == nil {
		t.Error("accepted an existing hostname")
	}

	api.key = "bad-token"

	if err := api.checkUnused(t.Context(), "it-new"); err == nil || !strings.Contains(err.Error(), "401") ||
		strings.Contains(err.Error(), api.key) || strings.Contains(err.Error(), "private") {
		t.Error("expected a safe authentication error")
	}
}
