# yunshu

Lightweight CLI client for EagleCloud Yunshu Chisel-derived POP tunnels, exposing a local mixed SOCKS5 + HTTP (`CONNECT` and plain HTTP) proxy over [`github.com/PeronGH/chisel`](https://github.com/PeronGH/chisel).

## Usage

```bash
go build -o yunshu .

# Authenticate via browser SSO and write ./yunshu-state.json (mode 0600)
./yunshu login --server https://ztna.example.com:8443 --corp acme

# Start the local mixed SOCKS5 + HTTP proxy using ./yunshu-state.json (--line ia, ga, or pa)
./yunshu --line pa

# List available IA/GA and PA POP servers from ./yunshu-state.json
./yunshu servers

# Refresh user attributes and IA/PA POP lists without re-logging in
./yunshu refresh

# Fetch 802.1X (NAC) wired and Wi-Fi connection profiles
./yunshu nac
```

Re-running `./yunshu login` reuses `control_server`, `corp_code`, `device_id`, and any manually pinned POP `fingerprint` values from the existing state file.

Both SOCKS5 and HTTP proxy clients share the same `--listen` address (default `127.0.0.1:1080`):

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 http://example.com/
```

Additional direct TCP port forwards can be passed with repeatable `--remote` flags (e.g. `--remote 127.0.0.1:18080:app.internal:443`).
