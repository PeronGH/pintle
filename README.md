# yunshu

Lightweight CLI client for EagleCloud Yunshu Chisel-derived POP tunnels, exposing a local mixed SOCKS5 + HTTP (`CONNECT` and plain HTTP) proxy over [`github.com/PeronGH/chisel`](https://github.com/PeronGH/chisel).

## Usage

```bash
go build -o yunshu .

# Authenticate via browser SSO and write ./yunshu-auth.json (mode 0600)
./yunshu login --server https://ztna.example.com:8443 --corp acme

# Listen on one or more local ports (<listen>=<line>[@<server>][/<remote>])
./yunshu listen 1080=ga 1081=pa
./yunshu listen 0.0.0.0:1080=ga@198.51.100.10:2115 18080=pa/app.internal:443

# List available IA/GA and PA POP servers
./yunshu servers

# Fetch 802.1X (NAC) wired and Wi-Fi connection profiles
./yunshu nac
```

Re-running `./yunshu login` reuses `control_server`, `corp_code`, `source_id`, and `device_id` from the existing auth file.

`./yunshu listen` automatically starts browser SSO login and saves `./yunshu-auth.json` if no auth file exists, the token is empty, or the saved token is rejected with HTTP 401 (reusing saved metadata, or accepting `--server`/`--corp`/`--source-id` flags or interactive terminal prompts on first run).

Bare ports bind to `127.0.0.1`; omitting `/<remote>` exposes a mixed SOCKS5 + HTTP proxy on the same port:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 http://example.com/
```
