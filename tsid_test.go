package tsid

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func TestUnmarshalCaddyfile(t *testing.T) {
	cases := map[string]struct {
		input       string
		wantAccept  []tailcfg.PeerCapability
		wantRequire []tailcfg.PeerCapability
		wantErr     bool
	}{
		"empty": {
			input: "tsid",
		},
		"capabilities": {
			input: `tsid {
				accept_app_capabilities example.com/cap/foo example.com/cap/bar
				accept_app_capabilities bücher.de/cap/rolle
				require_app_capabilities example.com/cap/foo
				require_app_capabilities example.org/cap/bar/baz
			}`,
			wantAccept: []tailcfg.PeerCapability{
				"example.com/cap/foo",
				"example.com/cap/bar",
				"bücher.de/cap/rolle",
			},
			wantRequire: []tailcfg.PeerCapability{
				"example.com/cap/foo",
				"example.org/cap/bar/baz",
			},
		},
		"directive args": {
			input:   "tsid unexpected",
			wantErr: true,
		},
		"unknown subdirective": {
			input:   "tsid {\n\tunknown example.com/cap/foo\n}",
			wantErr: true,
		},
		"empty capability list": {
			input:   "tsid {\n\taccept_app_capabilities\n}",
			wantErr: true,
		},
		"invalid capability": {
			input:   "tsid {\n\trequire_app_capabilities invalid\n}",
			wantErr: true,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var m Middleware
			err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tc.input))
			if (err != nil) != tc.wantErr {
				t.Fatalf("UnmarshalCaddyfile() error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}

			if !slices.Equal(m.AcceptAppCaps, tc.wantAccept) {
				t.Errorf("AcceptAppCaps = %v, want %v", m.AcceptAppCaps, tc.wantAccept)
			}
			if !slices.Equal(m.RequireAppCaps, tc.wantRequire) {
				t.Errorf("RequireAppCaps = %v, want %v", m.RequireAppCaps, tc.wantRequire)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestServeHTTP(t *testing.T) {
	peerJSON, err := json.Marshal(&apitype.WhoIsResponse{
		UserProfile: &tailcfg.UserProfile{
			ID:            42,
			DisplayName:   "Alice",
			LoginName:     "alice@example.com",
			ProfilePicURL: "https://example.com/alice.png",
		},
		Node: &tailcfg.Node{
			ID:   7,
			Name: "laptop.tailnet.ts.net.",
			Hostinfo: (&tailcfg.Hostinfo{
				OS:          "linux",
				OSVersion:   "6.12",
				DeviceModel: "ThinkPad",
				Machine:     "x86_64",
			}).View(),
		},
		CapMap: tailcfg.PeerCapMap{
			"example.com/cap/allow":        nil,
			"example.com/cap/foo":          {tailcfg.RawMessage(`{"role":"admin"}`)},
			"bücher.de/cap/rolle":          {tailcfg.RawMessage(`{"role":"prüfer"}`)},
			"example.com/cap/not-accepted": {tailcfg.RawMessage(`{"role":"owner"}`)},
		},
	})
	if err != nil {
		t.Fatalf("marshal peer: %v", err)
	}

	wantBaseVars := map[string]any{
		"tailscale.id":                "userid:42",
		"tailscale.name":              "Alice",
		"tailscale.email":             "alice@example.com",
		"tailscale.profile_pic_url":   "https://example.com/alice.png",
		"tailscale.node.id":           "nodeid:7",
		"tailscale.node.name":         "laptop.tailnet.ts.net.",
		"tailscale.node.os":           "linux",
		"tailscale.node.os_version":   "6.12",
		"tailscale.node.device_model": "ThinkPad",
		"tailscale.node.machine":      "x86_64",
	}

	cases := map[string]struct {
		remoteAddr  string
		acceptCaps  []tailcfg.PeerCapability
		requireCaps []tailcfg.PeerCapability
		whoisStatus int
		wantStatus  int
		wantAppCaps string
	}{
		"non-tailscale IP": {
			remoteAddr: "192.0.2.1:1234",
			wantStatus: http.StatusForbidden,
		},
		"unknown peer": {
			whoisStatus: http.StatusNotFound,
			wantStatus:  http.StatusForbidden,
		},
		"missing required capability": {
			requireCaps: []tailcfg.PeerCapability{"example.com/cap/allow", "example.com/cap/missing"},
			whoisStatus: http.StatusOK,
			wantStatus:  http.StatusForbidden,
		},
		"authorized with accepted capabilities": {
			acceptCaps:  []tailcfg.PeerCapability{"example.com/cap/foo", "example.com/cap/missing", "bücher.de/cap/rolle"},
			requireCaps: []tailcfg.PeerCapability{"example.com/cap/allow"},
			whoisStatus: http.StatusOK,
			wantAppCaps: `{"bücher.de/cap/rolle":[{"role":"prüfer"}],"example.com/cap/foo":[{"role":"admin"}]}`,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m := &Middleware{
				AcceptAppCaps:  tc.acceptCaps,
				RequireAppCaps: tc.requireCaps,
				lc: local.Client{
					OmitAuth: true,
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
						if tc.whoisStatus == 0 {
							t.Fatal("unexpected WhoIs request")
						}
						var body []byte
						if tc.whoisStatus == http.StatusOK {
							body = peerJSON
						}
						return &http.Response{
							StatusCode: tc.whoisStatus,
							Body:       io.NopCloser(bytes.NewReader(body)),
						}, nil
					}),
				},
			}

			vars := map[string]any{}
			ctx := context.WithValue(t.Context(), caddyhttp.VarsCtxKey, vars)
			req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
			req.RemoteAddr = cmp.Or(tc.remoteAddr, "100.64.0.1:1234")
			req.Header.Set("Tailscale-App-Capabilities", "spoofed")

			nextCalled := false
			next := caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
				nextCalled = true
				if got := r.Header.Get("Tailscale-App-Capabilities"); got != "" {
					t.Errorf("incoming Tailscale-App-Capabilities header = %q, want empty", got)
				}
				return nil
			})

			err := m.ServeHTTP(httptest.NewRecorder(), req, next)
			if tc.wantStatus != 0 {
				var handlerErr caddyhttp.HandlerError
				if !errors.As(err, &handlerErr) || handlerErr.StatusCode != tc.wantStatus {
					t.Fatalf("ServeHTTP() error = %v, want status %d", err, tc.wantStatus)
				}
				if nextCalled {
					t.Fatal("next handler was called on rejected request")
				}
				return
			}

			if err != nil {
				t.Fatalf("ServeHTTP() error = %v", err)
			}
			if !nextCalled {
				t.Fatal("next handler was not called")
			}

			rawCaps, _ := vars["tailscale.app_capabilities"].(string)
			decodedCaps, err := new(mime.WordDecoder).DecodeHeader(rawCaps)
			if err != nil {
				t.Fatalf("decode app_capabilities %q: %v", rawCaps, err)
			}
			if decodedCaps != tc.wantAppCaps {
				t.Errorf("decoded app_capabilities = %q, want %q", decodedCaps, tc.wantAppCaps)
			}
			delete(vars, "tailscale.app_capabilities")

			if !maps.Equal(vars, wantBaseVars) {
				t.Errorf("vars = %v, want %v", vars, wantBaseVars)
			}
		})
	}
}
