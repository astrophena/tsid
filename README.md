`tsid` is a [Caddy] plugin that restricts access to [Tailscale] peers
and sets [placeholders] for the connecting user, node, and app capabilities:

| Placeholder                               | Description                                         |
| ----------------------------------------- | --------------------------------------------------- |
| `{http.vars.tailscale.id}`                | User ID                                             |
| `{http.vars.tailscale.name}`              | User display name                                   |
| `{http.vars.tailscale.email}`             | User login name or email                            |
| `{http.vars.tailscale.profile_pic_url}`   | User profile picture URL                            |
| `{http.vars.tailscale.node.id}`           | Node ID                                             |
| `{http.vars.tailscale.node.name}`         | Node name                                           |
| `{http.vars.tailscale.node.os}`           | Node OS                                             |
| `{http.vars.tailscale.node.os_version}`   | Node OS version                                     |
| `{http.vars.tailscale.node.device_model}` | Node device model                                   |
| `{http.vars.tailscale.node.machine}`      | Node architecture (e.g., `x86_64`, `arm64`)         |
| `{http.vars.tailscale.app_capabilities}`  | Accepted app capabilities (RFC 2047 Q-encoded JSON) |

## Usage

1. Build Caddy with [xcaddy]:

       $ xcaddy build --with go.astrophena.name/tsid

2. Add `tsid` to your Caddyfile:

       tsid
       respond "Hello, {http.vars.tailscale.name}!"

### App capabilities

Use `accept_app_capabilities` to expose specific capabilities in
`{http.vars.tailscale.app_capabilities}`
and `require_app_capabilities` to deny peers that lack any listed capability:

    tsid {
        accept_app_capabilities example.com/cap/foo example.com/cap/bar
        require_app_capabilities example.com/cap/foo
    }

    reverse_proxy localhost:3000 {
        header_up Tailscale-App-Capabilities {http.vars.tailscale.app_capabilities}
    }

Incoming `Tailscale-App-Capabilities` headers are always stripped.
`require_app_capabilities` checks capability presence only and ignores values.

## License

[ISC] © Ilya Mateyko

[Caddy]: https://caddyserver.com
[Tailscale]: https://tailscale.com
[placeholders]: https://caddyserver.com/docs/conventions#placeholders
[xcaddy]: https://github.com/caddyserver/xcaddy
[ISC]: LICENSE.md
