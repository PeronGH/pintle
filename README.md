# pintle

Lightweight unofficial CLI client for EagleCloud Yunshu Chisel-derived POP tunnels, exposing a local mixed SOCKS5 (TCP + UDP) + HTTP (`CONNECT` and plain HTTP) proxy, direct TCP+UDP forwarding, and ICMPv4 `ping` over [`github.com/PeronGH/chisel`](https://github.com/PeronGH/chisel).

## Usage

Install with `brew install PeronGH/tap/pintle`, [winget](https://github.com/PeronGH/homebrew-tap#readme) or `go install github.com/PeronGH/pintle@latest`, or download a binary from the [latest release](https://github.com/PeronGH/pintle/releases/latest). Every push to `main` is released.

```bash
# Authenticate via browser SSO and save the session in your user config directory (see --auth)
pintle login --server https://ztna.example.com:8443 --corp acme

# Confirm login and inspect how the control plane sees this device or all devices
pintle whoami
pintle device
pintle device list

# Open an enterprise web portal page (workbench, software, permission, isolation, guest)
pintle portal workbench
pintle portal permission --no-browser

# Listen on one or more local ports (TCP and UDP on each port: <listen>=<line>[:<groups>][@<server>][+...][/<remote>])
pintle listen 1080=ga 1081=pa 1082=pa:us
pintle listen 0.0.0.0:1080=ga@198.51.100.10:2115 18080=pa/app.internal:443

# Split traffic: pa takes what its rules cover, and the last target takes the rest
pintle listen 1080=pa+ga 1081=pa+direct

# Register a listener as the system proxy until exit (no root; macOS needs an admin account)
pintle listen system=pa+ga

# Control a proxy on 127.0.0.1:1080 from a system tray icon, detached from the terminal
pintle tray
pintle tray pa:us+direct ga

# Send ICMPv4 echo requests through a POP tunnel
pintle ping ga 8.8.8.8 -c 4
pintle ping pa:us app.internal

# List available IA, GA, and PA POP servers and PA connection groups
pintle servers

# Fetch routing and bypass rules, for all lines or only the given ones
pintle rules
pintle rules pa

# Fetch 802.1X (NAC) wired and Wi-Fi connection profiles
pintle nac
```

Re-running `pintle login` keeps the saved session if it is still valid; otherwise, or with `--force`, it starts a new SSO login reusing the saved `control_server`, `corp_code`, `source_id`, and `device_id`.

Bare ports bind to `127.0.0.1` on both TCP and UDP. Omitting `/<remote>` exposes a mixed SOCKS5 (`CONNECT` and `UDP ASSOCIATE`) + HTTP proxy on the same port:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 http://example.com/
```

## License

[AGPL-3.0-only](LICENSE)
