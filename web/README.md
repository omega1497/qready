# Domain-Check von Klarnis: qready web checker (optional)

Built on qready, the open-source scanner by Klarnis.

A tiny FastAPI app that runs the same passive check as `qready index` for **one** domain and shows the result
in plain German: hybrid post-quantum key exchange (X25519MLKEM768) yes/no, TLS version, certificate type.

Not deployed by default. The static landing page in `docs/` works without it.

## What it does and does not do

- `GET /` form, `POST /check` result page, `GET /healthz` for health checks.
- Per check: one normal TLS handshake and one PQC ClientHello probe to port 443 (`qready.index.survey_one`).
- Requires the visitor to confirm they are authorised to have the domain checked.
- **No storage**: results are rendered once and not saved; no cookies, no access log in the Docker image,
  `Cache-Control: no-store`.
- **SSRF guard**: only hostnames (no IPs, ports, user info); `localhost` and internal suffixes
  (`.local`, `.internal`, `.lan`, ...) rejected; every A/AAAA record must be a public address
  (private, loopback, link-local incl. `169.254.169.254`, CGNAT, multicast, reserved are rejected;
  IPv4-mapped/6to4/NAT64 addresses are unwrapped first). Port is fixed to 443.
  Residual risk: DNS rebinding between the check and the connection. Impact is limited (port 443, a TLS
  ClientHello only, nothing returned except handshake metadata), but if you run this inside a network with
  sensitive internal TLS services, also block private ranges with an egress firewall.
- **Rate limit**: in-memory, per client IP (default 5 checks per 10 minutes) plus a global cap of
  concurrent checks. Memory-only means it resets on restart and is per instance: run a single instance.
- **Timeouts**: per socket operation and for the whole check.

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `QREADY_RATE_LIMIT` | `5` | checks per client IP per window |
| `QREADY_RATE_WINDOW` | `600` | window in seconds |
| `QREADY_SOCKET_TIMEOUT` | `6` | seconds per connect/read |
| `QREADY_TOTAL_TIMEOUT` | `25` | seconds for the whole check |
| `QREADY_MAX_CONCURRENT` | `4` | concurrent checks across all users |
| `QREADY_SITE_URL` | `https://omega1497.github.io/qready` | website for the header link, Impressum, Datenschutz and "Demo anfragen" (later `https://klarnis.de`) |
| `QREADY_TRUST_PROXY` | `0` | set `1` behind Fly.io/Render so the client IP comes from `Fly-Client-IP` / `X-Forwarded-For` |
| `PORT` | `8000` | listen port (Docker image) |

## Run locally

From the repository root:

```bash
pip install -e ".[web]"
uvicorn web.app:app --port 8000
# or with Docker
docker build -f web/Dockerfile -t qready-web .
docker run --rm -p 8000:8000 qready-web
```

Do not run it behind a corporate TLS-inspection proxy; the app detects intercepted certificates and refuses to
show results. Tests: `pip install -e ".[dev,web]" httpx && pytest -q tests/test_web.py`.

## Deploy on Fly.io

```bash
fly launch --no-deploy --dockerfile web/Dockerfile --name qready-check --region fra
fly secrets set QREADY_TRUST_PROXY=1     # or put it under [env] in fly.toml
fly scale count 1                        # in-memory rate limit: keep one instance
fly deploy --dockerfile web/Dockerfile
```

In the generated `fly.toml`, make sure `internal_port = 8000` and add an HTTP health check on `/healthz`.

## Deploy on Render

One click: [Deploy to Render](https://render.com/deploy?repo=https://github.com/omega1497/qready) uses `render.yaml` (free instance, Frankfurt, `QREADY_TRUST_PROXY=1`, health check on `/healthz`). Manual steps:

1. New > Web Service > connect the GitHub repository.
2. Runtime: Docker. Dockerfile path: `web/Dockerfile`. Docker build context: `.` (repository root).
3. Environment: `QREADY_TRUST_PROXY=1`. Render sets `PORT` itself; the image honours it.
4. Health check path: `/healthz`. Instances: 1.

## Before going live

- Add an Impressum and a privacy notice (link to the landing page's, or add them to the footer in `app.py`).
  The hosting provider processes visitor IP addresses; the app itself keeps IPs only in memory for the
  rate-limit window.
- Decide whether checks of third-party domains are acceptable to you. The consent checkbox is a declaration,
  not a verification of ownership.
