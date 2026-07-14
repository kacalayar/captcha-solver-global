     1|# Captcha Solver
     2|
     3|Local captcha-solving HTTP sidecar built on the `cloakbrowser` Python library
     4|(self-hosted, anti-detect Chromium). Solves CAPTCHA challenges natively by
     5|running them in a real browser engine — no per-solve cost to external providers
     6|for the browser-based paths.
     7|
     8|**Scope:** a solver SOLVES the captcha + harvests a replayable token. Account
     9|creation and form recon (CSRF/honeypot scraping, filling account fields) are the
    10|**caller's** job, not this service.
    11|
    12|Supported types (10): **Turnstile**, **reCAPTCHA** (v2 / v3 / invisible, incl.
    13|Enterprise), **hCaptcha** (checkbox / invisible / real-page), **Cloudflare**
    14|(`cf_clearance`), **AWS WAF** (`aws-waf-token`, silent JS challenge), **BotGuard**
    15|(Google OAuth `bgRequest` token), **DataDome** (`datadome` clearance cookie —
    16|caller passes the DataDome-fronted url + referer, e.g. GitHub's octocaptcha signup
    17|gate), **PerimeterX** (HUMAN "Press & Hold" → `_px3` cookie via a real CDP press-hold
    18|gesture that drives the SHA-256 hashcash PoW Worker + biomechanics), **Akamai**
    19|(Bot Manager `_abck` clearance cookie via the `bmak` telemetry sensor), **Aliyun**
    20|(Captcha 2.0 slide-puzzle → `{certifyId, deviceToken, data}` token via cv2 gap
    21|detection + a quadratic handle→piece drag; params `scene_id` + `prefix`, no sitekey).
    22|
    23|## Architecture
    24|
    25|```
    26|client ──HTTP──> server.py (FastAPI, :8877)
    27|                     │ dispatch by `type`
    28|                     ├── turnstile/solve.py     (CloakBrowser, headless)
    29|                     ├── recaptcha/solve.py      (CloakBrowser, headed via Xvfb)
    30|                     ├── hcaptcha/solve.py       (CloakBrowser)
    31|                     ├── cloudflare/solve.py     (CloakBrowser — cf_clearance harvester)
    32|                     ├── awswaf/solve.py         (CloakBrowser — aws-waf-token harvester)
    33|                     ├── botguard/solve.py       (CloakBrowser — Google OAuth bgRequest token)
    34|                     ├── datadome/solve.py       (CloakBrowser — datadome cookie; caller passes url+referer)
    35|                     ├── perimeterx/solve.py     (CloakBrowser — _px3 via CDP press-hold; renderers/ trigger the gate)
    36|                     ├── akamai/solve.py         (CloakBrowser — _abck via bmak telemetry sensor)
    37|                     └── aliyun/solve.py         (CloakBrowser — slide-puzzle; cv2 gap detect + quadratic drag)
    38|```
    39|
    40|Each sub-solver launches CloakBrowser via `cloakbrowser.launch_async()`,
    41|drives/harvests the challenge, and returns a replayable token. Every solver is
    42|**harvest-only** — it never creates accounts or fills account fields.
    43|
    44|## Endpoints
    45|
    46|| Method | Path       | Auth        | Description                                  |
    47|| ------ | ---------- | ----------- | -------------------------------------------- |
    48|| GET    | `/health`  | public      | Liveness + supported types (10)              |
    49|| GET    | `/status`  | token       | Service status + list of currently running tasks |
    50|| GET    | `/logs`    | token       | Last N solve events (buffer holds up to 100; `lines` caps at 200 but returns only what's buffered; `total` is the full buffer size) |
    51|| POST   | `/solve`   | token       | Solve a captcha (dispatch by `type`)         |
    52|| GET    | `/docs`    | public      | **Swagger UI** — interactive API docs        |
    53|| GET    | `/redoc`   | public      | **ReDoc** — reference API docs               |
    54|| GET    | `/openapi.json` | public | Raw OpenAPI 3 schema                          |
    55|
    56|`/health` and the docs paths (`/docs`, `/redoc`, `/openapi.json`) are public.
    57|Everything else — including `/solve`, `/status`, `/logs` — requires a Bearer
    58|token **when accessed through the public domain** (Caddy allow-lists the docs
    59|paths, see "Remote access" below). On localhost the service itself enforces no auth.
    60|
    61|### Interactive docs (Swagger)
    62|
    63|FastAPI auto-generates OpenAPI docs from the typed models — no separate spec to
    64|maintain. Open in a browser (no token needed):
    65|
    66|- **Swagger UI** — <https://solver.example.com/docs> (or `http://127.0.0.1:8877/docs` on-box).
    67|  Every field is described; the `POST /solve` body has a **dropdown of ready-to-run
    68|  examples** (Turnstile, reCAPTCHA v2/v3, hCaptcha, real-page) for "Try it out"; and
    69|  `400/408/500` responses are documented. Examples use placeholder sitekeys only.
    70|  A **servers dropdown** switches the base URL between Public (`https://solver.example.com`)
    71|  and Local (`http://127.0.0.1:8877`), and an **Authorize** button accepts the Bearer token
    72|  and forwards it on "Try it out" (real enforcement still lives at the Caddy layer).
    73|- **ReDoc** — <https://solver.example.com/redoc> — a clean reference layout.
    74|
    75|> Note the path is `/redoc` (no trailing "s"). The docs are exposed publicly by an
    76|> allow-list in the Caddy vhost; `/solve` and the monitoring endpoints stay token-gated.
    77|
    78|## Running
    79|
    80|Runs as a **systemd system service** (`captcha-solver.service`, enabled, reboot-safe):
    81|
    82|```bash
    83|sudo systemctl status captcha-solver.service     # active (running)
    84|sudo systemctl restart captcha-solver.service     # picks up code changes
    85|sudo systemctl stop captcha-solver.service
    86|sudo journalctl -u captcha-solver.service -f       # live logs
    87|```
    88|
    89|The unit (`/etc/systemd/system/captcha-solver.service`) runs the server headful
    90|under a virtual display so the interactive Turnstile/reCAPTCHA paths work on a
    91|headless box:
    92|
    93|```ini
    94|ExecStart=/usr/bin/xvfb-run -a --server-args="-screen 0 1920x1080x24" \
    95|    /opt/captcha-solver/venv/bin/python3 server.py
    96|Environment=PORT=8877
    97|Environment=TURNSTILE_HEADLESS=0
    98|Restart=always
    99|```
   100|
   101|For ad-hoc/dev runs without systemd there is also `run.sh` (sources the venv,
   102|execs `server.py` on `:8877`); wrap it in `xvfb-run` if you need a headful
   103|browser.
   104|
   105|### Browser display modes
   106|
   107|- Under the service, the whole process runs inside `xvfb-run`, so every solver
   108|  has a virtual display available.
   109|- **Turnstile**: the service sets `TURNSTILE_HEADLESS=0` (headful) — needed for
   110|  the interactive checkbox path. Standalone it defaults to headless
   111|  (`TURNSTILE_HEADLESS=1`).
   112|- **reCAPTCHA** runs **headed** by default (`RECAPTCHA_HEADLESS=0`) because
   113|  headless is more aggressively detected. Run it under a virtual display
   114|  (e.g. `xvfb-run ./run.sh`) on a headless server, or set
   115|  `RECAPTCHA_HEADLESS=1` to force headless (lower success rate).
   116|
   117|### Environment variables
   118|
   119|| Variable                | Default | Effect                                      |
   120|| ----------------------- | ------- | ------------------------------------------- |
   121|| `PORT`                  | `8877`  | Listen port                                 |
   122|| `TURNSTILE_HEADLESS`    | `1`     | `0` = run Turnstile headed                  |
   123|| `TURNSTILE_PROXY`       | unset   | Proxy URL for Turnstile browser             |
   124|| `TURNSTILE_GEOIP`       | unset   | `1` = align browser timezone/locale/WebGL to the proxy exit IP (shared by Turnstile + cloudflare + awswaf) |
   125|| `RECAPTCHA_HEADLESS`    | `0`     | `1` = run reCAPTCHA headless                |
   126|| `RECAPTCHA_PROXY`       | unset   | Proxy URL for reCAPTCHA browser             |
   127|| `RECAPTCHA_GEOIP`       | unset   | `1` = same geo alignment for the reCAPTCHA browser |
   128|| `SOLVER_ALLOW_PRIVATE`  | unset   | `1` = allow `url`/`verify_url`/`post_fetch` targets on private/loopback/link-local hosts (SSRF guard off). Leave unset in prod. |
   129|| `SOLVER_PUBLIC_URL`     | (placeholder) | Public base URL shown in the OpenAPI docs (servers dropdown + contact). Set to your real domain at runtime. |
   130|
   131|### SSRF guard
   132|
   133|`/solve` navigates and fetches caller-supplied URLs (`url`, `verify_url`, `page_url`,
   134|`post_fetch[].url`) from the browser's own session. By default the server rejects
   135|(`400`) any of these that resolve to a **private, loopback, link-local, reserved,
   136|multicast, or unspecified** address, and any non-`http(s)` scheme. Set `SOLVER_ALLOW_PRIVATE=1` only
   137|when you deliberately need to hit an internal target.
   138|
   139|## Request format (`POST /solve`)
   140|
   141|```jsonc
   142|{
   143|  "type": "turnstile",          // turnstile | recaptcha | hcaptcha | cloudflare | awswaf | botguard | datadome | perimeterx | akamai | aliyun  (required)
   144|  "sitekey": "0x4AAA...",        // site key (widget types only — cloudflare/awswaf/botguard/
   145|                                 //   datadome/perimeterx/akamai/aliyun are page-level and need NO sitekey)
   146|  "url": "https://target.com",   // page the captcha is on            (required; NOT needed for aliyun)
   147|
   148|  // optional, all types
   149|  "action": "submit",            // turnstile/reCAPTCHA action
   150|  "cdata": "...",                // turnstile customer data bound to token
   151|  "real_page": false,            // solve on the live target page, not a stub
   152|  "timeout_s": 60,
   153|  "proxy": "http://user:***@ip:port",  // cloudflare/awswaf only (per-request); turnstile/recaptcha use the TURNSTILE_PROXY / RECAPTCHA_PROXY env vars
   154|  "pre_actions": [               // run before solving (real_page mode)
   155|    { "type": "click", "selector": "#start", "timeout": 10000 }
   156|  ],
   157|  "post_fetch": [                // fire requests after solving (real_page mode)
   158|    { "url": "https://target.com/verify", "method": "POST", "body": {} }
   159|  ],
   160|
   161|  // reCAPTCHA only
   162|  "version": "v2",               // v2 | v3 | invisible
   163|  "secret": "...",               // target's secret key (v3 score check)
   164|  "enterprise": false,
   165|
   166|  // turnstile solve-and-verify
   167|  "verify_url": "https://target.com/verify",
   168|  "verify_payload": { "...": "..." },
   169|  "page_url": "https://target.com",
   170|
   171|  // datadome only
   172|  "referer": "https://github.com/",   // framing referer so DataDome serves the real config
   173|
   174|  // perimeterx only
   175|  "render_flow": "outlook_signup",    // named trigger that makes the gate render
   176|
   177|  // aliyun only (no sitekey, no url)
   178|  "scene_id": "1r7eif79x",            // target site's captcha SceneId          (required)
   179|  "prefix": "13lbkb5",                // captcha-open endpoint prefix           (required)
   180|  "region": "sgp"                     // sgp (default) | cn | intl
   181|}
   182|```
   183|
   184|> **Route interception & trailing slashes.** For the page-level paths the solver
   185|> intercepts the target `url` via a `/**` glob (`route_glob`), so a bare-domain
   186|> `url` like `https://ex.com` is matched as `https://ex.com/**` and the navigation's
   187|> trailing-slash request is caught (a bare domain used to be a silent miss → hang).
   188|> URLs that already carry a path were unaffected. Transparent to callers — no API change.
   189|
   190|### Response contract (uniform across all types)
   191|
   192|Two rules cover every response — **2xx → read `solved`; non-2xx → read `detail`.
   193|Never both.**
   194|
   195|1. **The solve ran.** → HTTP **200** with a top-level `"solved": true|false`. Callers
   196|   check `solved` and do **not** branch per-type. Per-type detail rides alongside:
   197|   `token` (turnstile / recaptcha / hcaptcha), `cf_clearance` (cloudflare — **no**
   198|   `token` field), `aws_waf_token` + `token` (awswaf), and
   199|   `score` / `expires_in` / `cookies` / `user_agent` / `verify_success` / `method` /
   200|   `elapsed` where applicable. A solve that ran but failed is still **200** with
   201|   `solved:false` + `error` (e.g. Turnstile that mints no token — it no longer
   202|   raises/confuses with 408).
   203|
   204|   ```jsonc
   205|   { "type": "turnstile", "solved": true, "token": "<solved-token>", "elapsed": 4.1, "method": "…" }
   206|   ```
   207|
   208|2. **The request never solved.** → **4xx/5xx** with FastAPI's `{ "detail": … }`
   209|   envelope (no `solved` field):
   210|
   211|   | Code  | When                                                              |
   212|   | ----- | ----------------------------------------------------------------- |
   213|   | `400` | bad/unsupported `type`, missing `url`/`sitekey`, SSRF-blocked host |
   214|   | `408` | exceeded `timeout_s`                                               |
   215|   | `422` | request body failed schema validation (`detail` is a list)        |
   216|   | `500` | solver crashed (e.g. browser launch failure)                      |
   217|
   218|## Examples
   219|
   220|Local (no token needed):
   221|
   222|```bash
   223|# Health
   224|curl http://127.0.0.1:8877/health
   225|
   226|# Turnstile
   227|curl -X POST http://127.0.0.1:8877/solve \
   228|  -H "Content-Type: application/json" \
   229|  -d '{"type":"turnstile","sitekey":"0x4AAA...","url":"https://target.com"}'
   230|
   231|# reCAPTCHA Enterprise v3
   232|curl -X POST http://127.0.0.1:8877/solve \
   233|  -H "Content-Type: application/json" \
   234|  -d '{"type":"recaptcha","version":"v3","enterprise":true,"sitekey":"6Lc...","url":"https://target.com","action":"login"}'
   235|
   236|# AWS WAF (silent challenge — no sitekey; pass a proxy for replay)
   237|curl -X POST http://127.0.0.1:8877/solve \
   238|  -H "Content-Type: application/json" \
   239|  -d '{"type":"awswaf","url":"https://protected.example.com","proxy":"http://user:***@ip:port"}'
   240|```
   241|
   242|## Remote access (public domain)
   243|
   244|Exposed at **`https://solver.example.com`** via Cloudflare Tunnel
   245|(`<tunnel-id>`) → Caddy vhost `:<caddy-port>` → this service on `:8877`.
   246|
   247|Because the solver has **no built-in auth** and a public solve would burn
   248|CloakBrowser resources for anyone, the Caddy vhost enforces a **static Bearer
   249|token** on every path except `/health`:
   250|
   251|```bash
   252|# token lives in ~/scripts/captcha-solver/.solver-token.env  (chmod 600)
   253|TOKEN=$(cut -d= -f2 ~/scripts/captcha-solver/.solver-token.env)
   254|
   255|# health — public, no token
   256|curl https://solver.example.com/health
   257|
   258|# solve — token required
   259|curl -X POST https://solver.example.com/solve \
   260|  -H "Authorization: Bearer *** \
   261|  -H "Content-Type: application/json" \
   262|  -d '{"type":"turnstile","sitekey":"0x4AAA...","url":"https://target.com"}'
   263|```
   264|
   265|Requests to protected paths without a valid token get `403 Forbidden`.
   266|
   267|## Cloudflare clearance (`cf_clearance`)
   268|
   269|`POST /solve` with `type: "cloudflare"` passes the **full-page Cloudflare
   270|interstitial** (both **Managed Challenge** — with a Turnstile checkbox — and the
   271|passive **JS challenge**, "Checking your browser…") and returns the `cf_clearance`
   272|cookie plus everything needed to replay it.
   273|
   274|> **Why not just solve the Turnstile?** A Managed Challenge's checkbox can't be
   275|> beaten via the stub-page path — a token minted in a stub context is rejected
   276|> (`code 1201`). Harvest `cf_clearance` on the real page instead (that's this endpoint).
   277|
   278|```bash
   279|curl -X POST http://127.0.0.1:8877/solve \
   280|  -H "Content-Type: application/json" \
   281|  -d '{"type":"cloudflare","url":"https://protected.example.com",
   282|       "proxy":"http://user:***@ip:port","timeout_s":60}'
   283|```
   284|
   285|Response (extras on top of the usual envelope):
   286|
   287|```jsonc
   288|{
   289|  "type": "cloudflare",
   290|  "success": true,
   291|  "cf_clearance": { "name": "cf_clearance", "value": "…", "domain": ".example.com", "expires": … },
   292|  "cookies": [ /* full jar — build a Cookie header */ ],
   293|  "user_agent": "Mozilla/5.0 …",           // MUST be replayed verbatim
   294|  "headers": { "User-Agent": "…", "Accept-Language": "…" },
   295|  "proxy": "http://…",
   296|  "warning": "cf_clearance is bound to IP + JA3/TLS + User-Agent…"
   297|}
   298|```
   299|
   300|### Replay contract — read this
   301|
   302|`cf_clearance` is **bound to four things at once**: the **exit IP**, the **JA3/TLS
   303|fingerprint**, the **User-Agent**, and the specific challenge. To reuse it:
   304|
   305|- Replay from the **same proxy IP** you solved on → pass `proxy` (or set
   306|  `TURNSTILE_PROXY`; the cloudflare path shares Turnstile's env). A cookie solved on
   307|  the server's own IP only works from that IP.
   308|- Send the **exact `user_agent`** returned, and a matching `Accept-Language`.
   309|- Use a client whose **TLS fingerprint matches** (curl-impersonate or another
   310|  CloakBrowser). Plain `requests` / `httpx` / `curl` get **re-challenged** even with
   311|  the right IP + UA, because their JA3 differs.
   312|
   313|### Limitations (be realistic)
   314|
   315|- **Datacenter IPs are scored harshly.** Managed / "Under Attack" mode may never let a
   316|  raw VPS/datacenter IP through — the checkbox stays unsolved. A **residential/mobile
   317|  proxy** is usually required. On failure the solver returns `success:false` + `error`
   318|  (and 408 if it exceeds `timeout_s`), it does not hang.
   319|- **Short TTL.** `cf_clearance` typically lives ~15–30 min (site-configurable) — treat
   320|  it as ephemeral and re-solve on expiry.
   321|- **Needs a headful browser.** Set `TURNSTILE_HEADLESS=0` (run under Xvfb — the systemd
   322|  unit already does) so the Managed-Challenge checkbox click works. Pair with
   323|  `TURNSTILE_GEOIP=1` when proxying, so timezone/locale/WebGL align to the exit IP.
   324|
   325|## AWS WAF (`aws-waf-token`)
   326|
   327|`POST /solve` with `type: "awswaf"` navigates the **real target URL**, lets the
   328|**silent AWS WAF JS challenge** run to completion (it sets an `aws-waf-token`
   329|cookie with no visible widget), polls the cookie jar, and returns the token plus
   330|everything needed to replay it. **No sitekey needed** — it is page-level.
   331|
   332|> **Silent challenge only.** This path passes the background JS challenge. It does
   333|> **not** solve the interactive AWS WAF *visual* puzzle.
   334|
   335|```bash
   336|curl -X POST http://127.0.0.1:8877/solve \
   337|  -H "Content-Type: application/json" \
   338|  -d '{"type":"awswaf","url":"https://protected.example.com",
   339|       "proxy":"http://user:***@ip:port","timeout_s":60}'
   340|```
   341|
   342|Response (extras on top of the usual envelope):
   343|
   344|```jsonc
   345|{
   346|  "type": "awswaf",
   347|  "solved": true,
   348|  "token": "…",                              // the aws-waf-token cookie value
   349|  "aws_waf_token": { "name": "aws-waf-token", "value": "…", "domain": "…", "expires": … },
   350|  "success": true,
   351|  "cookies": [ /* full jar — build a Cookie header */ ],
   352|  "user_agent": "Mozilla/5.0 …",             // MUST be replayed verbatim
   353|  "headers": { "User-Agent": "…", "Accept-Language": "…" },
   354|  "proxy": "http://…",
   355|  "warning": "aws-waf-token is bound to IP + JA3/TLS + User-Agent…"
   356|}
   357|```
   358|
   359|Like `cf_clearance`, the token is **replay-bound to the exit IP + JA3/TLS
   360|fingerprint + User-Agent** — pass `proxy` and replay from the same IP with the
   361|returned `user_agent` (see the Cloudflare "Replay contract" above; it applies
   362|verbatim). If AWS returns a **CloudFront block** page, the solver detects it early
   363|(title check) and retries once through the proxy before giving up.
   364|
   365|## BotGuard (Google OAuth `bgRequest` token)
   366|
   367|`POST /solve` with `type: "botguard"` drives Google's OAuth sign-in in CloakBrowser
   368|and extracts the `bgRequest` **BotGuard token** (the anti-automation token Google
   369|attaches to the account-lookup / password RPCs). Page-level, self-URL (defaults to
   370|the Google sign-in URL), no sitekey.
   371|
   372|```bash
   373|curl -X POST http://127.0.0.1:8877/solve -H "Content-Type: application/json" \
   374|  -d '{"type":"botguard","email":"user@example.com","password":"optional-for-hard-gate-token"}'
   375|```
   376|
   377|- `email` drives the flow to the account-lookup RPC (`MI613e` soft-signal token).
   378|- `password` (optional) drives to the password step for the `B4hajb` hard-gate token.
   379|- The token is **session-bound** — replay from the harvested session cookies + UA.
   380|
   381|## DataDome (`datadome` clearance cookie)
   382|
   383|`POST /solve` with `type: "datadome"` loads a **caller-supplied** DataDome-fronted
   384|`url` (the page/iframe that runs `tags.js`), lets the silent PoW payload post to
   385|`api-js.datadome.co/js/`, and harvests the `datadome` cookie from the response. The
   386|solver is **site-agnostic** — it hardcodes no site, ddk, or referer. See
   387|`datadome/README.md` for the full contract.
   388|
   389|```bash
   390|# GitHub signup (octocaptcha broker, backend DataDome v5.8.0):
   391|curl -X POST http://127.0.0.1:8877/solve -H "Content-Type: application/json" \
   392|  -d '{"type":"datadome",
   393|       "url":"https://octocaptcha.com/datadome?origin_page=github_signup_redesign",
   394|       "referer":"https://github.com/",
   395|       "proxy":"http://user:***@ip:port"}'
   396|```
   397|
   398|- `url` (**required**): the DataDome-fronted page the caller wants cleared.
   399|- `referer` (optional): framing Referer so DataDome scores the same config.
   400|- Cookie is **IP + UA bound** — replay from the same proxy IP + returned `user_agent`.
   401|- octocaptcha specifics (URL, referer) belong to the caller — the caller's
   402|  auto-register script also scrapes GitHub's `timestamp_secret`/honeypot for the
   403|  signup POST. That form recon is NOT this service's job.
   404|
   405|## PerimeterX (HUMAN "Press & Hold" → `_px3`)
   406|
   407|`POST /solve` with `type: "perimeterx"` reaches the HUMAN/PerimeterX press-hold gate,
   408|actuates a **real CDP `mouseDown → hold → mouseUp`** (which lets the SHA-256 hashcash
   409|PoW Web Worker finish + the sensor VM record biomechanics → PerimeterX mints `_px3`),
   410|and harvests the cookie bundle. See `perimeterx/README.md` for the full contract.
   411|
   412|```bash
   413|curl -X POST http://127.0.0.1:8877/solve -H "Content-Type: application/json" \
   414|  -d '{"type":"perimeterx","render_flow":"outlook_signup","proxy":"http://user:***@ip:port"}'
   415|```
   416|
   417|- `render_flow` (optional, default `outlook_signup`): named site trigger from
   418|  `perimeterx/renderers/` that surfaces the gate when it doesn't render on a plain
   419|  load. For Outlook the gate only appears after a **throwaway** signup form walk
   420|  (no standalone URL) — those typed values are disposable triggers, NOT account data;
   421|  the solver never submits CreateAccount.
   422|- `url` + `render_flow=null` for deployments whose gate renders on load.
   423|- `_px3` is **bound to `_pxvid` + IP + UA** with a short TTL — replay the whole cookie
   424|  bundle from the same proxy IP + returned `user_agent`, within TTL.
   425|- The gate is **intermittent** (silent-pass on some sessions) — no gate → the solver
   426|  honestly reports `solved:false` / `gate_reached:false`, never a fake success.
   427|
   428|## Files
   429|
   430|```
   431|captcha-solver/
   432|├── server.py              # FastAPI dispatcher (:8877), SSRF guard, global timeout
   433|├── run.sh                 # venv launcher
   434|├── requirements.txt       # declarative dep manifest (already in the project venv)
   435|├── .solver-token.env      # Bearer token for remote access (chmod 600, gitignored)
   436|├── common/
   437|│   ├── mistral.py         # shared Mistral vision KeyPool (round-robin + failover)
   438|│   ├── browser.py         # shared helpers: selector/pre_actions/browser_kwargs/post_fetch
   439|│   └── apikey.txt         # single Mistral key pool, one per line (chmod 600, gitignored)
   440|├── turnstile/solve.py     # Turnstile solver (CloakBrowser, headless)
   441|├── recaptcha/solve.py     # reCAPTCHA v2/v3/invisible (CloakBrowser, headed)
   442|├── recaptcha/image_solve.py
   443|├── hcaptcha/solve.py      # hCaptcha solver
   444|├── hcaptcha/image_solve.py
   445|├── cloudflare/solve.py    # cf_clearance (full-page Managed / JS challenge) harvester
   446|├── cloudflare/_selfcheck.py
   447|├── awswaf/                # aws-waf-token (silent JS challenge) harvester
   448|│   ├── solve.py
   449|│   ├── _selfcheck.py
   450|│   └── __init__.py
   451|├── botguard/              # Google OAuth bgRequest token extraction
   452|│   ├── solve.py
   453|│   └── README.md
   454|├── datadome/              # datadome clearance cookie (site-agnostic; caller passes url+referer)
   455|│   ├── solve.py
   456|│   ├── _selfcheck.py
   457|│   └── README.md
   458|└── perimeterx/            # HUMAN "Press & Hold" → _px3 (CDP press-hold + PoW)
   459|    ├── solve.py           #   site-agnostic core: detect gate → press-hold → harvest
   460|    ├── renderers/         #   per-site gate triggers (render_flow param)
   461|    │   ├── __init__.py    #     RENDERERS registry
   462|    │   └── outlook.py     #     outlook_signup: throwaway form nav to surface the gate
   463|    └── README.md
   464|```
   465|
   466|> The per-package `mistral.py` and `apikey.txt` were consolidated into `common/`
   467|> (they had diverged; the key files were byte-identical). The legacy Whisper-based
   468|> audio-challenge fallback was removed — it was dead code and reliably IP-blocked.
   469|