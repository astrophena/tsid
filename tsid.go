// © 2021 Ilya Mateyko. All rights reserved.
// Use of this source code is governed by the ISC
// license that can be found in the LICENSE.md file.

// Package tsid is a Caddy plugin that restricts access to Tailscale peers
// and sets Caddy placeholders for the connecting user, node, and app capabilities.
package tsid

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"regexp"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"tailscale.com/client/local"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
)

func init() {
	caddy.RegisterModule(new(Middleware))
	httpcaddyfile.RegisterHandlerDirective("tsid", parseCaddyfileHandler)
	httpcaddyfile.RegisterDirectiveOrder("tsid", httpcaddyfile.After, "basicauth")
}

func parseCaddyfileHandler(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	m := new(Middleware)
	err := m.UnmarshalCaddyfile(h.Dispenser)
	return m, err
}

// Middleware restricts requests to Tailscale peers
// and sets Caddy placeholders from the peer's WhoIs response.
type Middleware struct {
	// AcceptAppCaps lists app capabilities to expose in
	// {http.vars.tailscale.app_capabilities}.
	AcceptAppCaps []tailcfg.PeerCapability `json:"accept_app_capabilities,omitempty"`

	// RequireAppCaps lists app capabilities the peer must have.
	RequireAppCaps []tailcfg.PeerCapability `json:"require_app_capabilities,omitempty"`

	lc local.Client
}

// CaddyModule returns the Caddy module information.
func (*Middleware) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.tsid",
		New: func() caddy.Module { return new(Middleware) },
	}
}

// An application capability name has the form {domain}/{name}.
var validAppCap = regexp.MustCompile(`^([\pL\pN-]+\.)+[\pL\pN-]+/[\pL\pN-/]+$`)

// UnmarshalCaddyfile implements [caddyfile.Unmarshaler].
func (m *Middleware) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}

		for nesting := d.Nesting(); d.NextBlock(nesting); {
			var dst *[]tailcfg.PeerCapability
			switch d.Val() {
			case "accept_app_capabilities":
				dst = &m.AcceptAppCaps
			case "require_app_capabilities":
				dst = &m.RequireAppCaps
			default:
				return d.Errf("unrecognized subdirective %q", d.Val())
			}

			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}

			for _, arg := range args {
				if !validAppCap.MatchString(arg) {
					return d.Errf("%q does not match the form {domain}/{name}, where domain must be a fully qualified domain name", arg)
				}
				*dst = append(*dst, tailcfg.PeerCapability(arg))
			}
		}
	}

	return nil
}

// ServeHTTP implements [caddyhttp.MiddlewareHandler].
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	r.Header.Del("Tailscale-App-Capabilities")

	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}
	if !tsaddr.IsTailscaleIP(addr.Addr()) {
		return caddyhttp.Error(http.StatusForbidden, errors.New("not a Tailscale IP"))
	}

	ctx := r.Context()

	whois, err := m.lc.WhoIs(ctx, r.RemoteAddr)
	if err != nil {
		if errors.Is(err, local.ErrPeerNotFound) {
			return caddyhttp.Error(http.StatusForbidden, errors.New("not authorized"))
		}
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}

	for _, cap := range m.RequireAppCaps {
		if !whois.CapMap.HasCapability(cap) {
			return caddyhttp.Error(http.StatusForbidden, fmt.Errorf("missing required Tailscale app capability: %s", cap))
		}
	}

	// User information.
	caddyhttp.SetVar(ctx, "tailscale.id", whois.UserProfile.ID.String())
	caddyhttp.SetVar(ctx, "tailscale.name", whois.UserProfile.DisplayName)
	caddyhttp.SetVar(ctx, "tailscale.email", whois.UserProfile.LoginName)
	caddyhttp.SetVar(ctx, "tailscale.profile_pic_url", whois.UserProfile.ProfilePicURL)

	// Node information.
	caddyhttp.SetVar(ctx, "tailscale.node.id", whois.Node.ID.String())
	caddyhttp.SetVar(ctx, "tailscale.node.name", whois.Node.Name)
	caddyhttp.SetVar(ctx, "tailscale.node.os", whois.Node.Hostinfo.OS())
	caddyhttp.SetVar(ctx, "tailscale.node.os_version", whois.Node.Hostinfo.OSVersion())
	caddyhttp.SetVar(ctx, "tailscale.node.device_model", whois.Node.Hostinfo.DeviceModel())
	caddyhttp.SetVar(ctx, "tailscale.node.machine", whois.Node.Hostinfo.Machine())

	if len(m.AcceptAppCaps) > 0 {
		caps := make(tailcfg.PeerCapMap, len(m.AcceptAppCaps))
		for _, cap := range m.AcceptAppCaps {
			if whois.CapMap.HasCapability(cap) {
				caps[cap] = whois.CapMap[cap]
			}
		}

		b, err := json.Marshal(caps)
		if err != nil {
			return caddyhttp.Error(http.StatusInternalServerError, err)
		}
		caddyhttp.SetVar(ctx, "tailscale.app_capabilities", mime.QEncoding.Encode("utf-8", string(b)))
	}

	return next.ServeHTTP(w, r)
}

var (
	_ caddyhttp.MiddlewareHandler = (*Middleware)(nil)
	_ caddyfile.Unmarshaler       = (*Middleware)(nil)
)
