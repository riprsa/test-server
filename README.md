# test-server

Single-binary Go test server with:
- HTTP/0.9-ish raw TCP endpoint
- HTTP/1.x + h2c (cleartext HTTP/2)
- HTTPS (HTTP/1.1 + HTTP/2 via ALPN)
- HTTP/3 (QUIC)
- WS and WSS (`/ws`)
- TLS mode: self-signed (default) or ACME/Let's Encrypt

## Run (self-signed, local)
```bash
go mod tidy
go run .
```

Default listeners:
- HTTP/0.9-ish: `:8081`
- HTTP/h1+h2c: `:8080`
- HTTPS/h1+h2: `:8443`
- HTTP/3: `:8444`

A self-signed cert is auto-generated into `./certs/` if missing.

## Run with Let's Encrypt (real domain)
Requirements:
- domain A/AAAA points to this host
- ports `80/tcp`, `443/tcp`, `443/udp` reachable

```bash
export TS_TLS_MODE=acme
export TS_DOMAIN=your-domain.example
export TS_EMAIL=you@example.com
export TS_ACME_HTTP_ADDR=:80
export TS_HTTPS_ADDR=:443
export TS_HTTP3_ADDR=:443

go run .
```

## Endpoints
- `/` protocol info
- `/http1` requires HTTP/1.x
- `/http2` requires HTTP/2
- `/http3` requires HTTP/3
- `/echo`
- `/ws` websocket echo (works as WS on HTTP and WSS on HTTPS)

## Example curls
```bash
# HTTP/1.1
curl -v http://127.0.0.1:8080/http1

# h2c (cleartext HTTP/2)
curl --http2-prior-knowledge -v http://127.0.0.1:8080/http2

# HTTPS + HTTP/2 (self-signed => -k)
curl -k --http2 -v https://127.0.0.1:8443/http2

# HTTP/3 (self-signed => -k)
curl -k --http3 -v https://127.0.0.1:8444/http3

# HTTP/0.9-ish
printf 'GET /\r\n' | nc 127.0.0.1 8081
```

## Env
- `TS_TLS_MODE` (`self-signed` default, or `acme`)
- `TS_DOMAIN` (required for `acme`)
- `TS_EMAIL` (optional, recommended for `acme`)
- `TS_ACME_CACHE_DIR` (default `./certs/acme-cache`)
- `TS_ACME_HTTP_ADDR` (default `:80`)
- `TS_HTTP09_ADDR` (default `:8081`)
- `TS_HTTP_ADDR` (default `:8080`)
- `TS_HTTPS_ADDR` (default `:8443`)
- `TS_HTTP3_ADDR` (default `:8444`)
- `TS_CERT_FILE` (default `./certs/server-cert.pem`, self-signed mode)
- `TS_KEY_FILE` (default `./certs/server-key.pem`, self-signed mode)
