# yunshu

Lightweight CLI client for EagleCloud Yunshu Chisel-derived POP tunnels, exposing a local mixed SOCKS5 + HTTP (`CONNECT` and plain HTTP) proxy over [`github.com/PeronGH/chisel`](https://github.com/PeronGH/chisel).

## Usage

```bash
go build -o yunshu .

./yunshu \
  -server https://pop.example.com:2117 \
  -line pa \
  -token-file /path/to/jwt \
  -fingerprint '<POP_SSH_SHA256_FINGERPRINT>' \
  -tls-skip-verify \
  -listen 127.0.0.1:1080
```

`-token-file` should contain the raw control-plane JWT (mode `0600`, without the `__Host-brizoo-token=` prefix).

Both SOCKS5 and HTTP proxy clients can use the same `-listen` address:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 http://example.com/
```

Additional direct TCP port forwards can be passed with repeatable `-remote` flags (e.g. `-remote 127.0.0.1:18080:app.internal:443`).
