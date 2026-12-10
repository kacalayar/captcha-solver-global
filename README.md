<div align="center">

# Captcha Solver

**Self-hosted HTTP sidecar for solving browser-based challenges via anti-detect Chromium.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-OpenAPI%203-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Engine](https://img.shields.io/badge/Engine-CloakBrowser-111827)](https://github.com/CloakHQ/CloakBrowser)
[![Solvers](https://img.shields.io/badge/Supported%20Types-10-2563EB)](#supported-solvers)

[Quick Start](#quick-start) · [Supported Solvers](#supported-solvers) · [API Reference](#api-reference) · [Solver Guides](#solver-guides) · [Deployment](#deployment--configuration)

</div>

---

## Overview

**Captcha Solver** is a local HTTP sidecar built on **FastAPI** and **CloakBrowser** (self-hosted, anti-detect Chromium). It resolves CAPTCHA and anti-bot challenges natively inside a real browser engine — avoiding per-solve third-party API costs for browser-based flows.

> [!NOTE]
> **Harvest-only boundary:** This service strictly solves challenges and returns replayable tokens or clearance cookies. Form reconnaissance (CSRF tokens, honeypots) and account registration belong to the **caller**, never to this sidecar.

---

## Supported Solvers

| Type | Category | Required Params | Output Artifact | Docs |
| :--- | :--- | :--- | :--- | :--- |
| `turnstile` | Widget | `sitekey`, `url` | `token` | [turnstile/README.md](turnstile/README.md) |
| `recaptcha` | Widget (v2 / v3 / invisible / Enterprise) | `sitekey`, `url` | `token` (+ `score` for v3) | [recaptcha/README.md](recaptcha/README.md) |
| `hcaptcha` | Widget (checkbox / invisible / real-page) | `sitekey`, `url` | `token` | [hcaptcha/README.md](hcaptcha/README.md) |
| `cloudflare` | Page-level (Managed / JS challenge) | `url` | `cf_clearance` + cookie jar | [cloudflare/README.md](cloudflare/README.md) |
| `awswaf` | Page-level (silent JS challenge) | `url` | `aws_waf_token` + `token` | [awswaf/README.md](awswaf/README.md) |
| `botguard` | Page-level (Google OAuth) | `email` *(self-URL)* | `bgRequest` token | [botguard/README.md](botguard/README.md) |
| `datadome` | Page-level (site-agnostic) | `url` (+ optional `referer`) | `datadome` cookie | [datadome/README.md](datadome/README.md) |
| `perimeterx` | Page-level (HUMAN Press & Hold) | `render_flow` or `url` | `_px3` cookie bundle | [perimeterx/README.md](perimeterx/README.md) |
| `akamai` | Page-level (Bot Manager `bmak`) | `url` | `_abck` + `bm_sz` cookies | [akamai/README.md](akamai/README.md) |
| `aliyun` | Self-hosted (Captcha 2.0 slide-puzzle) | `scene_id`, `prefix` | `{sceneId, certifyId, deviceToken, data}` | [aliyun/README.md](aliyun/README.md) |

---

## Architecture

```text
Client ──HTTP──▶ server.py (FastAPI, :8877)
                     │
                     │ dispatch by `type` (+ SSRF guard & global timeout)
                     ├── turnstile/solve.py     CloakBrowser (headless / headful)
                     ├── recaptcha/solve.py     CloakBrowser (headed via Xvfb)
                     ├── hcaptcha/solve.py      CloakBrowser (+ Mistral vision pool)
                     ├── cloudflare/solve.py    CloakBrowser — cf_clearance harvester
                     ├── awswaf/solve.py        CloakBrowser — aws-waf-token harvester
                     ├── botguard/solve.py      CloakBrowser — Google OAuth bgRequest
                     ├── datadome/solve.py      CloakBrowser — datadome clearance cookie
                     ├── perimeterx/solve.py    CloakBrowser — CDP press-hold → _px3
                     ├── akamai/solve.py        CloakBrowser — bmak telemetry → _abck
                     └── aliyun/solve.py        CloakBrowser — OpenCV gap detect + quadratic drag
```

Each sub-solver launches CloakBrowser via `cloakbrowser.launch_async()`, resolves or harvests the challenge, and returns a normalized response envelope.

---

## Quick Start

### Prerequisites

- **Python 3.10+**
- **Xvfb** (required on headless Linux servers for headed browser modes)

### Installation

```bash
git clone <your-repo-url> captcha-solver
cd captcha-solver

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Run Locally

```bash
# Direct run (listens on :8877)
./run.sh

# Headless Linux server with virtual display (recommended)
xvfb-run -a --server-args="-screen 0 1920x1080x24" ./run.sh
```

> [!TIP]
> Override the virtual environment path if needed: `VENV=/path/to/venv ./run.sh`.

### Smoke Test

```bash
# Liveness & supported solver list
curl http://127.0.0.1:8877/health

# Solve a Turnstile widget
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"turnstile","sitekey":"0x4AAAAAAA...","url":"https://target.com"}'
```

---

## API Reference

### Endpoints

| Method | Path | Auth (Public) | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Liveness check and list of 10 supported solver types |
| `GET` | `/status` | Bearer token | Service status and currently running solve tasks |
| `GET` | `/stats` | Bearer token | Cumulative solve statistics (success rate %, avg latency, per-type breakdown) |
| `GET` | `/logs` | Bearer token | Recent solve events (ring buffer of last 100 events; `lines` caps at 200) |
| `POST` | `/solve` | Bearer token | Solve a challenge synchronously, dispatched by `type` |
| `POST` | `/solve/async` | Bearer token | Queue a challenge asynchronously (`202` + `job_id`, avoids gateway 502 timeouts) |
| `GET` | `/jobs/{job_id}` | Bearer token | Poll status and result of an async solve job |
| `GET` | `/docs` | Public | Interactive **Scalar** API reference with runnable request examples |
| `GET` | `/redoc` | Public | Clean **ReDoc** reference documentation |
| `GET` | `/openapi.json` | Public | Raw OpenAPI 3 specification |

> [!NOTE]
> Set `BEARER_TOKEN` to enforce Bearer authentication directly inside FastAPI (recommended for Docker/PaaS deployments such as EasyPanel or Railway). When `BEARER_TOKEN` is unset, the app enforces no auth locally and delegates protection to a reverse proxy (e.g., Caddy), keeping `/health` and docs endpoints public.

### Interactive Docs

Open `http://127.0.0.1:8877/docs` (**Scalar**) or `http://127.0.0.1:8877/redoc` (**ReDoc**). Scalar includes:
- A **preset examples selector** on `POST /solve` for quick testing.
- A **Server selector** to switch between `Local` and `Public` (`SOLVER_PUBLIC_URL`).
- Persistent **Bearer Auth** (`persist_auth=True`) that forwards your token on live test requests.

### Request Schema (`POST /solve`)

```jsonc
{
  // Core fields
  "type": "turnstile",                    // Required: turnstile | recaptcha | hcaptcha | cloudflare | awswaf | botguard | datadome | perimeterx | akamai | aliyun
  "sitekey": "0x4AAAAAAA...",             // Widget types only (omit for page-level & aliyun)
  "url": "https://target.com",            // Required for most types (optional for botguard, perimeterx, aliyun)

  // Common optional fields
  "action": "submit",                     // Turnstile / reCAPTCHA action (or "invisible" for hCaptcha)
  "cdata": "...",                         // Turnstile customer data bound to token
  "real_page": false,                     // Solve on the live target page instead of a stub
  "timeout_s": 60,                        // Global deadline in seconds (returns 408 on expiry)
  "proxy": "http://user:pass@ip:port",    // Per-request proxy (cloudflare, awswaf, datadome, perimeterx, akamai, aliyun)
  "user_agent": "Mozilla/5.0 ...",        // hCaptcha: UA that will submit the token
  "fingerprint": {                        // hCaptcha: same profile as the submitting browser
    "platform": "Win32", "locale": "en-US", "timezone_id": "America/New_York",
    "viewport": { "width": 1366, "height": 900 },
    "webgl_vendor": "Google Inc. (Intel)", "webgl_renderer": "ANGLE (...)"
  },
  "pre_actions": [                        // UI steps executed before solving (real_page mode)
    { "type": "click", "selector": "#start", "timeout": 10000 }
  ],
  "post_fetch": [                         // Same-session API calls after solving (use "__TOKEN__" placeholder)
    { "url": "https://target.com/verify", "method": "POST", "body": { "token": "__TOKEN__" } }
  ],

  // reCAPTCHA
  "version": "v2",                        // v2 | v3 | invisible
  "secret": "...",                        // Target secret key for v3 score verification
  "enterprise": false,                    // Load enterprise.js / grecaptcha.enterprise

  // Turnstile solve-and-verify
  "verify_url": "https://target.com/verify",
  "verify_payload": { "...": "..." },
  "page_url": "https://target.com",

  // BotGuard
  "email": "user@example.com",            // Drives sign-in to MI613e lookup token
  "password": "...",                      // Optional: drives to B4hajb hard-gate token

  // DataDome
  "referer": "https://github.com/",       // Optional framing Referer

  // PerimeterX
  "render_flow": "outlook_signup",        // Named trigger from perimeterx/renderers/ (null if gate renders on load)

  // Aliyun Captcha 2.0
  "scene_id": "1r7eif79x",                // Required: target site's SceneId
  "prefix": "13lbkb5",                    // Required: captcha-open endpoint prefix
  "region": "sgp"                         // Optional: sgp (default) | cn | intl
}
```

> [!NOTE]
> **Trailing-slash route interception:** Bare-domain `url` values (e.g., `https://example.com`) are automatically matched via a `/**` glob so navigation requests with trailing slashes are reliably intercepted.

### Uniform Response Contract

Every response follows two simple rules — **2xx → read `solved`; non-2xx → read `detail`. Never both.**

1. **Solve executed (`200 OK`)** — Always includes top-level `"solved": true | false`. Solver-specific fields (`token`, `cf_clearance`, `aws_waf_token`, `_abck`, `cookies`, `user_agent`, `score`, `elapsed`, `method`, etc.) are returned alongside. A failed solve still returns `200` with `"solved": false` and an `error` message.

   ```json
   {
     "type": "turnstile",
     "solved": true,
     "token": "<solved-token>",
     "elapsed": 4.1,
     "method": "route-intercept"
   }
   ```

2. **Request rejected or crashed (`4xx` / `5xx`)** — Standard FastAPI `{ "detail": ... }` payload (no `solved` field):

   | Status | Meaning |
   | :--- | :--- |
   | `400` | Unsupported `type`, missing required field, or SSRF-blocked host |
   | `408` | Exceeded `timeout_s` deadline (browser resources released) |
   | `422` | Request body failed Pydantic schema validation (`detail` is a list) |
   | `500` | Unhandled solver or browser launch error |

### More `curl` Examples

```bash
# reCAPTCHA Enterprise v3
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"recaptcha","version":"v3","enterprise":true,"sitekey":"6Lc...","url":"https://target.com","action":"login"}'

# Cloudflare clearance (full-page Managed / JS challenge)
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"cloudflare","url":"https://protected.example.com","proxy":"http://user:pass@ip:port","timeout_s":60}'

# AWS WAF silent JS challenge
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"awswaf","url":"https://protected.example.com","proxy":"http://user:pass@ip:port"}'
```

---

## Solver Guides

> [!IMPORTANT]
> **Replay Contract (Page-Level Clearance Cookies):**
> Clearance cookies (`cf_clearance`, `aws-waf-token`, `datadome`, `_px3`, `_abck`) are cryptographically or heuristically bound to **Exit IP + TLS/JA3 Fingerprint + User-Agent** and have short TTLs.
> - Always solve and replay through the **same proxy IP** (residential/mobile proxies are strongly recommended; datacenter IPs are heavily scored).
> - Replay the exact returned `user_agent` and `Accept-Language` headers.
> - Use a TLS-matching HTTP client (e.g., `curl_cffi`, `curl-impersonate`, or CloakBrowser) — plain `requests` / `httpx` / `curl` will typically be re-challenged due to JA3 mismatch.

<details>
<summary><strong>Cloudflare (<code>cf_clearance</code>)</strong> — Full-page Managed & JS interstitials</summary>

Passes full-page Cloudflare interstitials (Managed Challenge checkbox and passive JS challenge) on the live target URL and returns `cf_clearance`, the full cookie jar, and headers. Stub-page Turnstile tokens are rejected on Managed Challenges (`code 1201`), so use `type: "cloudflare"` instead.

- Requires a headful display (`TURNSTILE_HEADLESS=0` under Xvfb) for interactive checkbox clicks.
- Pair with `TURNSTILE_GEOIP=1` when using proxies to align timezone, locale, and WebGL.
- Typical TTL is 15–30 minutes; treat as ephemeral. See [cloudflare/README.md](cloudflare/README.md).

</details>

<details>
<summary><strong>AWS WAF (<code>aws-waf-token</code>)</strong> — Silent JS challenge</summary>

Navigates the live target URL, waits for the background AWS WAF JS challenge to mint `aws-waf-token`, and returns the token alongside the cookie jar. Detects CloudFront block pages early and retries once through the proxy.

- **Scope:** Silent JS challenge only (does not solve interactive visual AWS WAF puzzles).
- See [awswaf/README.md](awswaf/README.md).

</details>

<details>
<summary><strong>BotGuard (<code>bgRequest</code>)</strong> — Google OAuth anti-automation token</summary>

Drives Google's OAuth sign-in flow in CloakBrowser (defaults to Google's sign-in URL, no sitekey required) and extracts the `bgRequest` token:

```bash
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"botguard","email":"user@example.com","password":"optional-for-hard-gate"}'
```

- `email` harvests the `MI613e` account-lookup soft-signal token.
- `password` (optional) advances to the password step for the `B4hajb` hard-gate token.
- Session-bound: replay with the returned session cookies and `user_agent`. See [botguard/README.md](botguard/README.md).

</details>

<details>
<summary><strong>DataDome (<code>datadome</code>)</strong> — Site-agnostic clearance cookie</summary>

Loads a caller-supplied DataDome-fronted `url` (running `tags.js`), allows the silent PoW payload to post to `api-js.datadome.co/js/`, and harvests the `datadome` cookie.

```bash
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"datadome","url":"https://target.example.com/challenge","referer":"https://target.example.com/","proxy":"http://user:pass@ip:port"}'
```

- No sites, `ddk`, or referers are hardcoded. See [datadome/README.md](datadome/README.md).

</details>

<details>
<summary><strong>PerimeterX / HUMAN (<code>_px3</code>)</strong> — Press & Hold CDP gesture</summary>

Surfaces the PerimeterX Press & Hold gate and performs a real CDP `mouseDown → hold → mouseUp` gesture so the SHA-256 hashcash PoW Worker and biomechanics sensor mint `_px3`.

```bash
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"perimeterx","render_flow":"outlook_signup","proxy":"http://user:pass@ip:port"}'
```

- `render_flow` (default `outlook_signup`) selects a throwaway navigation trigger from `perimeterx/renderers/` when the gate does not render on plain page load. Pass `render_flow: null` with a `url` if the gate renders directly on load.
- If a session silent-passes without showing a gate, the solver honestly reports `solved: false` / `gate_reached: false`.
- `_px3` is bound to `_pxvid` + IP + UA. See [perimeterx/README.md](perimeterx/README.md).

</details>

<details>
<summary><strong>Akamai Bot Manager (<code>_abck</code>)</strong> — Telemetry sensor harvester</summary>

Loads an Akamai-fronted page, lets `bmak` fetch `bm_sz` and post accepted browser telemetry, and polls `_abck` until the unvalidated `~-1~-1~-1~` sentinel drops.

```bash
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"akamai","url":"https://www.akamai-fronted-site.com/","proxy":"http://user:pass@ip:port","timeout_s":90}'
```

- Validation is heuristic (`abck_validated_heuristic`); confirm with an actual replay.
- Supports `pre_actions` and `post_fetch` for deployments requiring a gated fetch before the cookie flips. See [akamai/README.md](akamai/README.md).

</details>

<details>
<summary><strong>Aliyun Captcha 2.0 (Slide-Puzzle)</strong> — Self-hosted OpenCV + quadratic drag</summary>

Mounts the Aliyun Captcha 2.0 SDK on a minimal self-hosted page (no `sitekey` or `url` required), locates the puzzle gap via OpenCV Sobel-x gradient matching (`gap_cv.py`), and drags along the inverted quadratic handle-to-piece curve until server verdict `T001`.

```bash
curl -X POST http://127.0.0.1:8877/solve \
  -H "Content-Type: application/json" \
  -d '{"type":"aliyun","scene_id":"1r7eif79x","prefix":"13lbkb5","region":"sgp","timeout_s":90}'
```

- Returns `{sceneId, certifyId, deviceToken, data}` — replay immediately into `VerifyCaptchaV3` (one-time-use, session- and time-bound). See [aliyun/README.md](aliyun/README.md).

</details>

---

## Deployment & Configuration

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8877` | HTTP listen port (auto-injected on Railway / PaaS) |
| `BEARER_TOKEN` | *(unset)* | Static Bearer token enforced by FastAPI on `/solve`, `/status`, and `/logs` (leave unset for local dev or reverse-proxy-only auth) |
| `MISTRAL_API_KEYS` | *(unset)* | Comma- or newline-separated Mistral API keys used as fallback when `common/apikey.txt` is not mounted |
| `CLOAKBROWSER_LICENSE_KEY` | *(unset)* | CloakBrowser license key (if required by your CloakBrowser tier) so auth persists across redeploys |
| `CLOAKBROWSER_CACHE_DIR` | `/root/.cloakbrowser` *(Docker)* | Directory where CloakBrowser caches its Chromium binary; mount a persistent volume here on PaaS |
| `TURNSTILE_HEADLESS` | `1` | Set `0` to run Turnstile & Cloudflare solvers headful (required for interactive checkboxes; default `0` in Docker) |
| `TURNSTILE_PROXY` | *(unset)* | Default proxy URL for Turnstile, Cloudflare, and AWS WAF |
| `TURNSTILE_GEOIP` | *(unset)* | Set `1` to align browser timezone, locale, and WebGL to the proxy exit IP |
| `RECAPTCHA_HEADLESS` | `0` | Set `1` to force headless mode for reCAPTCHA (lower success rate) |
| `RECAPTCHA_PROXY` | *(unset)* | Proxy URL for reCAPTCHA browser sessions |
| `RECAPTCHA_GEOIP` | *(unset)* | Set `1` to align browser geo fingerprint to the reCAPTCHA proxy IP |
| `HCAPTCHA_HEADLESS` | `0` | Set `1` to force headless mode for hCaptcha (defaults to headful `0`) |
| `HCAPTCHA_PROXY` | *(unset)* | Proxy URL for hCaptcha browser sessions |
| `HCAPTCHA_GEOIP` | *(unset)* | Set `1` to align browser geo fingerprint to the hCaptcha proxy IP |
| `SOLVER_PUBLIC_URL` | `https://solver.example.com` | Public base URL displayed in the Scalar/ReDoc server selector |
| `SOLVER_ALLOW_PRIVATE` | *(unset)* | Set `1` to disable the SSRF guard for private/loopback targets (**keep unset in production**) |

### Browser Display Modes

- **reCAPTCHA** runs **headed by default** (`RECAPTCHA_HEADLESS=0`) because headless mode is aggressively scored. Always wrap the server in `xvfb-run` on headless Linux hosts.
- **Turnstile / Cloudflare** default to headless standalone (`TURNSTILE_HEADLESS=1`), but should be run with `TURNSTILE_HEADLESS=0` under Xvfb in production so interactive checkbox paths work.

### Deploy with Docker / Docker Compose

The repository includes a production-ready [Dockerfile](Dockerfile) (with `xvfb` and all Chromium/OpenCV system dependencies pre-installed) and [docker-compose.yml](docker-compose.yml).

```bash
# Using Docker Compose (recommended — sets shm_size: 1gb)
BEARER_TOKEN="your-strong-random-token" docker compose up -d --build

# Or plain Docker
docker build -t captcha-solver .
docker run -d --name captcha-solver \
  --shm-size=1g \
  -p 8877:8877 \
  -e BEARER_TOKEN="your-strong-random-token" \
  -e SOLVER_PUBLIC_URL="https://solver.example.com" \
  captcha-solver
```

### Deploy to EasyPanel

1. Create a new **App** service in EasyPanel and connect this GitHub repository.
2. Under **Source → Build**, select **Dockerfile** (defaults to `./Dockerfile`).
3. Under **Environment**, set at minimum:
   ```env
   BEARER_TOKEN=your-strong-random-token
   SOLVER_PUBLIC_URL=https://solver.yourdomain.com
   TURNSTILE_HEADLESS=0
   RECAPTCHA_HEADLESS=0
   ```
   *(Optional: add `TURNSTILE_PROXY`, `TURNSTILE_GEOIP=1`, `RECAPTCHA_PROXY`, or `MISTRAL_API_KEYS` for image-challenge fallback.)*
4. Under **Domains**, add your domain and map the container port to **`8877`**.
5. Under **Mounts / Storage**, attach a persistent volume to **`/root/.cloakbrowser`** so CloakBrowser's binary cache survives redeploys (and set `CLOAKBROWSER_LICENSE_KEY` in Environment if you use a license key).
6. Under **Resources**, allocate at least **2 GB RAM** (1 GB minimum for single low-concurrency solves; 2–4 GB recommended for Chromium stability).
7. Click **Deploy** and verify `https://solver.yourdomain.com/health` and `https://solver.yourdomain.com/docs`.

### Deploy to Railway

1. Create a **New Project → Deploy from GitHub Repo** and select this repository.
2. Railway automatically detects the root [Dockerfile](Dockerfile) and injects `PORT` at runtime (`server.py` binds to `0.0.0.0:$PORT` automatically).
3. Open **Variables** and configure:
   ```env
   BEARER_TOKEN=your-strong-random-token
   SOLVER_PUBLIC_URL=https://<your-service>.up.railway.app
   TURNSTILE_HEADLESS=0
   RECAPTCHA_HEADLESS=0
   # Optional:
   # MISTRAL_API_KEYS=key1,key2
   # CLOAKBROWSER_LICENSE_KEY=your-license-key
   ```
4. *(Recommended)* Attach a **Volume** mounted at **`/root/.cloakbrowser`** so CloakBrowser does not re-download its Chromium binary on every redeploy.
5. Under **Settings → Deploy**, set the **Healthcheck Path** to `/health`.
6. Under **Settings → Networking**, generate a public domain (or attach a custom domain) and verify `/health` and `/docs`.

> [!TIP]
> **PaaS & Datacenter IP Tip:** Cloud PaaS providers (Railway, EasyPanel VPS, Fly.io, Render) run on datacenter IPs that are heavily scored by Cloudflare, Akamai, DataDome, and PerimeterX. Pass a residential/mobile proxy via `TURNSTILE_PROXY` / `RECAPTCHA_PROXY` or the per-request `proxy` field for best pass rates.

### Production Service (`systemd`)

Example unit file at `/etc/systemd/system/captcha-solver.service`:

```ini
[Unit]
Description=Captcha Solver HTTP Sidecar
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/captcha-solver
ExecStart=/usr/bin/xvfb-run -a --server-args="-screen 0 1920x1080x24" \
    /opt/captcha-solver/.venv/bin/python3 server.py
Environment=PORT=8877
Environment=TURNSTILE_HEADLESS=0
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now captcha-solver.service
sudo systemctl status captcha-solver.service
sudo journalctl -u captcha-solver.service -f
```

### Remote Access & Authentication

Because the sidecar has no built-in auth, expose it behind a reverse proxy (e.g., Caddy + Cloudflare Tunnel) that enforces a static Bearer token on all paths except `/health`, `/docs`, `/redoc`, and `/openapi.json`.

Copy `.solver-token.env.example` to `.solver-token.env` (`chmod 600`) and pass the token in requests:

```bash
TOKEN=$(cut -d= -f2 .solver-token.env)

# Public health check (no token)
curl https://solver.example.com/health

# Authenticated solve request
curl -X POST https://solver.example.com/solve \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"type":"turnstile","sitekey":"0x4AAAAAAA...","url":"https://target.com"}'
```

Requests to protected routes without a valid token return `403 Forbidden`.

### Security: SSRF Guard

> [!WARNING]
> `/solve` navigates and fetches caller-supplied URLs (`url`, `verify_url`, `page_url`, `post_fetch[].url`) directly from the browser session. By default, the server rejects (`400`) non-`http(s)` schemes and any host resolving to **private, loopback, link-local, reserved, multicast, or unspecified** IP ranges. Only set `SOLVER_ALLOW_PRIVATE=1` in isolated local development.

---

## Project Structure

```text
captcha-solver-global/
├── server.py                   # FastAPI dispatcher (:8877), Scalar docs, SSRF guard, optional Bearer auth
├── Dockerfile                  # Production container (Python 3.12 + Chromium deps + Xvfb)
├── docker-compose.yml          # Ready-to-run Compose stack (shm_size: 1gb)
├── .dockerignore               # Excludes secrets, venvs, and local artifacts from image builds
├── run.sh                      # Virtualenv launcher script
├── requirements.txt            # Python runtime dependencies
├── .solver-token.env.example   # Bearer token template for reverse-proxy auth
├── proxies.txt.example         # Example proxy list format
├── common/
│   ├── browser.py              # Shared helpers (selectors, pre_actions, post_fetch, browser kwargs)
│   ├── mistral.py              # Shared Mistral vision KeyPool (round-robin + failover)
│   └── apikey.txt              # Mistral API keys, one per line (gitignored, chmod 600)
├── turnstile/                  # Cloudflare Turnstile widget solver
├── recaptcha/                  # Google reCAPTCHA v2 / v3 / invisible / Enterprise (+ image_solve.py)
├── hcaptcha/                   # hCaptcha widget solver (+ image_solve.py)
├── cloudflare/                 # Cloudflare full-page cf_clearance harvester
├── awswaf/                     # AWS WAF silent JS challenge harvester
├── botguard/                   # Google OAuth bgRequest token extractor
├── datadome/                   # DataDome clearance cookie harvester
├── perimeterx/                 # HUMAN / PerimeterX Press & Hold (_px3) + site renderers/
├── akamai/                     # Akamai Bot Manager (_abck) telemetry harvester
└── aliyun/                     # Aliyun Captcha 2.0 slide-puzzle (OpenCV gap_cv.py + quadratic drag)
```

> [!NOTE]
> Vision-based image challenges (reCAPTCHA / hCaptcha) share the consolidated `common/mistral.py` key pool (`common/apikey.txt`, gitignored). Legacy Whisper audio-challenge fallbacks have been removed.
