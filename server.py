"""Captcha solver HTTP sidecar — unified endpoints."""
import asyncio
import ipaddress
import itertools
import logging
import os
import secrets
import socket
import time
from collections import deque
from typing import Any, Optional
from urllib.parse import urlparse

from fastapi import Body, Depends, FastAPI, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from scalar_fastapi import get_scalar_api_reference

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("captcha-solver")

_DESCRIPTION = """
Local captcha-solving HTTP sidecar built on **CloakBrowser** (self-hosted anti-detect
Chromium). Solves challenges by driving them in a real browser engine.

**Supported:** Turnstile · reCAPTCHA (v2 / v3 / invisible, incl. Enterprise) · hCaptcha ·
Cloudflare clearance (`cf_clearance` — full-page Managed / JS challenge) ·
AWS WAF (`aws-waf-token` — silent JS challenge).

Dispatch is by the `type` field of `POST /solve`; optional fields select the variant
(`version`, `real_page`, `verify_url`, …). `/health` is public; behind the public
domain every other path needs a Bearer token (enforced at the Caddy layer).

Caller-supplied URLs (`url`, `verify_url`, `page_url`, `post_fetch[].url`) are fetched
from the browser session and are **SSRF-guarded**: private/loopback/link-local targets
are rejected unless `SOLVER_ALLOW_PRIVATE=1`.
"""

_TAGS = [
    {"name": "solve", "description": "Solve a captcha challenge."},
    {"name": "monitoring", "description": "Liveness, current tasks, recent solve log."},
]

# Public base URL shown in the OpenAPI docs (contact + servers dropdown). The repo ships a
# neutral placeholder; the live service injects its real domain at runtime via SOLVER_PUBLIC_URL.
_PUBLIC_URL = os.getenv("SOLVER_PUBLIC_URL", "https://solver.example.com")

app = FastAPI(
    title="Captcha Solver",
    description=_DESCRIPTION,
    version="1.0.0",
    openapi_tags=_TAGS,
    contact={"name": "solver", "url": _PUBLIC_URL},
    servers=[
        {"url": _PUBLIC_URL, "description": "Public (Bearer token required)"},
        {"url": "http://127.0.0.1:8877", "description": "Local (no auth)"},
    ],
    docs_url=None,  # Replaced by Scalar API Reference at /docs
)


@app.get("/docs", include_in_schema=False)
async def scalar_docs():
    return get_scalar_api_reference(
        openapi_url=app.openapi_url,
        title=f"{app.title} — API Reference",
        persist_auth=True,
    )


# Bearer scheme: when BEARER_TOKEN env is set (e.g. Railway/EasyPanel/Docker), FastAPI
# enforces it directly on /solve, /status, and /logs. When unset, enforcement is left
# to an upstream reverse proxy (Caddy) or disabled for local development.
_BEARER_TOKEN = os.getenv("BEARER_TOKEN", "").strip()
_bearer_scheme = HTTPBearer(
    auto_error=False,
    description="Bearer token (enforced when BEARER_TOKEN is set or via reverse proxy). "
    "Ignored for unauthenticated local calls.",
)


def _bearer(creds: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme)):
    if not _BEARER_TOKEN:
        return None
    if not creds or not secrets.compare_digest(creds.credentials, _BEARER_TOKEN):
        raise HTTPException(status_code=403, detail="Invalid or missing Bearer token")
    return creds.credentials
SUPPORTED = ["turnstile", "recaptcha", "hcaptcha", "cloudflare", "awswaf", "botguard", "datadome", "perimeterx", "akamai", "aliyun"]
# Page-level solvers that harvest a cookie/token from the live page (no sitekey needed).
_PAGE_LEVEL = ("cloudflare", "awswaf", "botguard", "datadome", "perimeterx", "akamai")
# Solvers that supply their own canonical URL (caller need not pass `url`).
# datadome is NOT here: the caller passes the DataDome-fronted url (+ referer) itself.
_SELF_URL = ("botguard", "perimeterx", "aliyun")
# Allow private/loopback targets only when explicitly opted in (dev/testing).
_ALLOW_PRIVATE = os.getenv("SOLVER_ALLOW_PRIVATE") == "1"

# ── Monitoring ring buffer & cumulative stats ────────────────────────
_started_at = time.time()
_solve_log = deque(maxlen=100)
# Concurrent solves of different types can run at once (per-type locks), so track
# current tasks by id rather than a single global that they'd clobber.
_solve_current: dict = {}
_task_ids = itertools.count(1)
_stats_by_type: dict[str, dict[str, Any]] = {}
_jobs: dict[str, dict[str, Any]] = {}
_MAX_JOBS = 200


def _record_stat(type_: str, ok: bool, elapsed: Optional[float] = None,
                 error: Optional[str] = None, timed_out: bool = False):
    """Update cumulative per-type solve statistics."""
    s = _stats_by_type.setdefault(type_, {
        "total": 0, "succeeded": 0, "failed": 0, "timed_out": 0,
        "elapsed_sum": 0.0, "elapsed_count": 0,
        "last_status": None, "last_error": None, "last_at": None,
    })
    s["total"] += 1
    if ok:
        s["succeeded"] += 1
        s["last_status"] = "success"
    else:
        s["failed"] += 1
        if timed_out:
            s["timed_out"] += 1
            s["last_status"] = "timeout"
        else:
            s["last_status"] = "failed"
        if error:
            s["last_error"] = str(error)[:200]
    if isinstance(elapsed, (int, float)) and elapsed >= 0:
        s["elapsed_sum"] += float(elapsed)
        s["elapsed_count"] += 1
    s["last_at"] = time.time()


def _is_solved(result: dict) -> bool:
    """The ONE success predicate for every solver type — the single source of truth for
    the injected `solved` field + logs. Token solvers signal via truthy `token`, realpage
    variants via `verify_success`, page-level cookie solvers via `success`/`cf_clearance`;
    a truthy value in ANY of these = solved.
    """
    return bool(result.get("token") or result.get("cf_clearance")
                or result.get("verify_success") or result.get("success"))


def _log_solve(type_: str, sitekey: Optional[str], url: str, result: dict):
    """Push a solve event to the ring buffer and update cumulative stats."""
    sitekey = sitekey or ""  # cloudflare has no sitekey
    solved = _is_solved(result)
    ok = solved and not result.get("error")
    _record_stat(type_, ok=ok, elapsed=result.get("elapsed"), error=result.get("error"))
    _solve_log.appendleft({
        "type": type_,
        "sitekey": sitekey[:12] + ("..." if len(sitekey) > 12 else ""),
        "url": url[:60] + ("..." if len(url) > 60 else ""),
        "token": solved,
        "error": result.get("error"),
        "elapsed": result.get("elapsed"),
        "method": result.get("method"),
        "timestamp": time.time(),
        "success": ok,
    })


def _assert_public_url(raw: str, field: str):
    """Reject non-http(s) schemes and private/loopback/link-local/reserved hosts.

    Guards the SSRF surface: /solve navigates and fetches caller-supplied URLs from
    the server's browser session (credentials:'include'). ponytail: validate-then-
    fetch has a DNS-rebinding TOCTOU window; add pinned resolution if it matters.
    """
    if not raw:
        return
    u = urlparse(raw)
    if u.scheme not in ("http", "https"):
        raise HTTPException(400, f"{field}: only http/https URLs allowed")
    host = u.hostname
    if not host:
        raise HTTPException(400, f"{field}: URL has no host")
    if _ALLOW_PRIVATE:
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise HTTPException(400, f"{field}: host does not resolve")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise HTTPException(400, f"{field}: private/loopback host blocked")


def _validate_urls(req: "SolveRequest"):
    _assert_public_url(req.url, "url")
    _assert_public_url(req.verify_url, "verify_url")
    _assert_public_url(req.page_url, "page_url")
    for pf in (req.post_fetch or []):
        _assert_public_url(pf.url, "post_fetch.url")


class PreAction(BaseModel):
    """One UI step to run before the captcha appears (real_page mode)."""
    type: str = Field(..., description="click | fill | select | press | wait",
                      examples=["click"])
    selector: Optional[str] = Field(
        None, description="Target selector. Formats: CSS (default), XPath (//…), "
        "text=…, regex=…, role=name[name='…']", examples=["text=Continue with Email"])
    value: Optional[str] = Field(
        None, description="Value for fill/select/press, or seconds for wait")
    timeout: Optional[int] = Field(10000, description="Element wait timeout (ms)")


class PostFetch(BaseModel):
    """An API call fired from the SAME browser session after solving."""
    url: str = Field(..., description="Endpoint to call (SSRF-guarded, same as top-level url)",
                     examples=["https://target.com/api/verify"])
    method: Optional[str] = Field("POST", examples=["POST"])
    body: Optional[dict] = Field(
        None, description="JSON body. Use the literal __TOKEN__ anywhere to inject the "
        "solved token.", examples=[{"token": "__TOKEN__"}])


class SolveRequest(BaseModel):
    # Required
    type: str = Field(..., description="Captcha type — dispatch key.",
                      examples=["turnstile"])
    sitekey: Optional[str] = Field(
        None, description="Site key from the target page. Required for turnstile/recaptcha/"
        "hcaptcha; not used for type=cloudflare (page-level clearance).",
        examples=["0x4AAAAAAA..."])
    rqdata: Optional[str] = Field(
        None, description="hCaptcha enterprise: rqdata bound to the challenge. The returned "
        "`ekey` pairs with the token; pass both to the verifier.")
    user_agent: Optional[str] = Field(
        None, description="hCaptcha: UA that will submit the token. The sidecar reuses it so "
        "the token fingerprint matches the caller.")
    fingerprint: Optional[dict] = Field(
        None, description="hCaptcha: caller browser profile (ua, platform, locale, timezone_id, "
        "viewport, webgl_vendor, webgl_renderer). Keeps the solving browser identical to the "
        "one that will verify the token.")
    url: Optional[str] = Field(None, description="Page the captcha is on (also the intercept origin). "
                     "Required for all types except botguard (which defaults to the Google sign-in page).",
                     examples=["https://target.com"])

    # All-captcha optional
    action: Optional[str] = Field(
        None, description="Turnstile action, or reCAPTCHA v3/invisible action. "
        "For hCaptcha, the literal \"invisible\" selects the invisible-execute path.")
    cdata: Optional[str] = Field(None, description="Turnstile customer data bound into the token.")
    real_page: Optional[bool] = Field(
        False, description="Solve on the live target page (navigate + drive) instead of a stub.")
    timeout_s: Optional[int] = Field(
        60, description="Overall solve deadline (seconds). Enforced server-side; on expiry the "
        "call returns 408 and the browser is released.")
    pre_actions: Optional[list[PreAction]] = Field(None, description="Steps to run before solving (real_page).")
    post_fetch: Optional[list[PostFetch]] = Field(None, description="API calls after solving (real_page).")
    proxy: Optional[str] = Field(
        None, description="Per-request proxy (scheme://user:pass@host:port). Honored for "
        "type=cloudflare and type=awswaf (overrides the shared TURNSTILE_PROXY env fallback); "
        "their cookies are IP-bound, so replay from this same proxy IP. For turnstile/recaptcha "
        "set TURNSTILE_PROXY / RECAPTCHA_PROXY instead — the per-request field is not wired for "
        "those.")

    # reCAPTCHA-only
    version: Optional[str] = Field(None, description="reCAPTCHA only: v2 | v3 | invisible (default v2).")
    secret: Optional[str] = Field(None, description="reCAPTCHA v3 only: target's secret key, to also return the score.")
    enterprise: Optional[bool] = Field(False, description="reCAPTCHA only: load enterprise.js / grecaptcha.enterprise.")

    # solve-and-verify (turnstile)
    verify_url: Optional[str] = Field(None, description="Turnstile: verify the token from the same session at this URL.")
    verify_payload: Optional[dict] = Field(None, description="Turnstile: body for verify_url; token is injected as \"token\".")
    page_url: Optional[str] = Field(None, description="Turnstile: origin to intercept (defaults to verify_url).")

    # botguard-only (Google OAuth token extraction)
    email: Optional[str] = Field(None, description="BotGuard: account email to enter — drives the sign-in flow to the token-bearing RPC.")
    password: Optional[str] = Field(None, description="BotGuard: optional password — if set, drives to the password step and grabs the B4hajb hard-gate token instead of the MI613e lookup token.")

    # datadome-only (DataDome bot-management clearance cookie)
    referer: Optional[str] = Field(None, description="datadome: optional framing Referer so DataDome serves the same config/scoring as the real flow. The caller supplies its own site's referer (e.g. https://github.com/ when harvesting via octocaptcha). Pair with a `url` pointing at the DataDome-fronted page that loads tags.js.")

    # perimeterx-only (HUMAN/PerimeterX 'Press & Hold')
    render_flow: Optional[str] = Field(None, description="perimeterx: named site trigger that makes the gate render when it doesn't show on plain load (default 'outlook_signup'). Throwaway navigation only — NOT account creation. Pass null with a `url` for deployments whose gate renders on goto(). Harvests the _px3 clearance cookie (bound to _pxvid+IP+UA; replay under the same proxy+UA within TTL).")

    # aliyun-only (Aliyun Captcha 2.0 slide-puzzle). No sitekey — the challenge identity
    # is scene_id + prefix (prefix selects the captcha-open endpoint). Harvest-only:
    # returns {sceneId, certifyId, deviceToken, data}; the caller replays it immediately
    # into VerifyCaptchaV3 (token is session-bound + one-time-use, deviceToken time-bound).
    scene_id: Optional[str] = Field(None, description="aliyun: the SceneId of the target site's captcha (e.g. read from the page config). Required for type=aliyun.")
    prefix: Optional[str] = Field(None, description="aliyun: the captcha-open endpoint prefix (e.g. '13lbkb5' -> <prefix>.captcha-open-southeast.aliyuncs.com). Required for type=aliyun.")
    region: Optional[str] = Field(None, description="aliyun: captcha region — 'sgp' (default), 'cn', or 'intl'.")


# Named request examples → Scalar renders these as a preset picker on /solve.
_SOLVE_EXAMPLES = {
    "turnstile": {
        "summary": "Turnstile (route-intercept)",
        "value": {"type": "turnstile", "sitekey": "0x4AAAAAAA...", "url": "https://target.com"},
    },
    "recaptcha_v3": {
        "summary": "reCAPTCHA v3 Enterprise (score)",
        "value": {"type": "recaptcha", "version": "v3", "enterprise": True,
                  "sitekey": "6Lc...", "url": "https://target.com", "action": "login"},
    },
    "recaptcha_v2": {
        "summary": "reCAPTCHA v2 checkbox",
        "value": {"type": "recaptcha", "version": "v2", "sitekey": "6Lf...", "url": "https://target.com/form"},
    },
    "hcaptcha": {
        "summary": "hCaptcha (checkbox)",
        "value": {"type": "hcaptcha", "sitekey": "10000000-ffff-ffff-ffff-000000000001",
                  "url": "https://target.com"},
    },
    "turnstile_realpage": {
        "summary": "Turnstile on the live page (pre_actions + post_fetch)",
        "value": {"type": "turnstile", "real_page": True, "url": "https://app.example.com/login",
                  "pre_actions": [{"type": "fill", "selector": "input[type=email]", "value": "u@ex.com"},
                                  {"type": "click", "selector": "button[type=submit]"}],
                  "post_fetch": [{"url": "https://app.example.com/api/verify",
                                  "body": {"token": "__TOKEN__"}}]},
    },
    "cloudflare_clearance": {
        "summary": "Cloudflare clearance (cf_clearance — Managed or JS challenge)",
        "value": {"type": "cloudflare", "url": "https://protected.example.com",
                  "proxy": "http://user:***@ip:port"},
    },
    "aws_waf": {
        "summary": "AWS WAF token (silent JS challenge → aws-waf-token)",
        "value": {"type": "awswaf", "url": "https://protected.example.com/waitlist",
                  "proxy": "http://user:***@ip:port"},
    },
    "botguard": {
        "summary": "BotGuard (Google OAuth bgRequest token + session cookies)",
        "value": {"type": "botguard", "email": "user@example.com",
                  "password": "optional-for-hard-gate-token"},
    },
    "datadome": {
        "summary": "DataDome clearance cookie — caller passes the DataDome-fronted url (+ referer)",
        "value": {"type": "datadome",
                  "url": "https://octocaptcha.com/datadome?origin_page=github_signup_redesign",
                  "referer": "https://github.com/",
                  "proxy": "http://user:***@ip:port"},
    },
    "akamai": {
        "summary": "Harvest an Akamai Bot Manager _abck clearance cookie (caller passes the Akamai-fronted url)",
        "value": {"type": "akamai",
                  "url": "https://www.example-akamai-site.com/",
                  "proxy": "http://user:***@ip:port"},
    },
    "perimeterx": {
        "summary": "PerimeterX/HUMAN 'Press & Hold' → harvest _px3 clearance cookie (render_flow trigger)",
        "value": {"type": "perimeterx", "render_flow": "outlook_signup",
                  "proxy": "http://user:***@ip:port"},
    },
}


# ── Response models (documentation shapes; solvers return supersets) ──
class SolveResponse(BaseModel):
    type: str = Field(..., description="Echoes the request type — the dispatch discriminator.",
                      examples=["turnstile"])
    solved: bool = Field(..., description="THE success signal. True iff the captcha was solved, "
                         "uniform across every type — read this instead of branching per-type.")
    token: Optional[str] = Field(None, description="Solved token for token types (turnstile/"
                                 "recaptcha/hcaptcha). Absent for type=cloudflare (see cf_clearance); "
                                 "empty string on a failed/realpage solve — trust `solved`, not this.")
    method: Optional[str] = Field(None, description="Which path solved it (route | execute | real-page | image | …).")
    elapsed: Optional[float] = Field(None, description="Solve time (seconds).")
    error: Optional[str] = Field(None, description="Set when the solve failed but returned 200.")
    # Per-type success/detail discriminators (present only for their type):
    verify_success: Optional[bool] = Field(None, description="realpage variants: token harvested + verified.")
    success: Optional[bool] = Field(None, description="Page-level (cloudflare/awswaf): cookie obtained.")
    cf_clearance: Optional[dict] = Field(None, description="type=cloudflare: the cf_clearance cookie record.")
    model_config = {"extra": "allow"}  # solvers add expires_in, score, cookies, user_agent, post_fetch, …


class ErrorResponse(BaseModel):
    detail: str = Field(..., description="Human-readable error message")


# Schematized non-2xx responses for /solve (422 is auto-documented by FastAPI).
_SOLVE_ERROR_RESPONSES = {
    400: {"model": ErrorResponse, "description": "Bad request — unsupported type, missing sitekey for a widget type, or an SSRF-rejected URL"},
    408: {"model": ErrorResponse, "description": "Global deadline (timeout_s) exceeded before a result"},
    500: {"model": ErrorResponse, "description": "Unhandled solver error"},
}


class HealthResponse(BaseModel):
    status: str = Field(examples=["ok"])
    supported_types: list[str] = Field(examples=[["turnstile", "recaptcha", "hcaptcha"]])


class StatusResponse(BaseModel):
    services: dict[str, str]
    current: list[dict[str, Any]] = Field(description="Currently running solve tasks.")


class LogsResponse(BaseModel):
    logs: list[dict[str, Any]]
    total: int


class TypeStats(BaseModel):
    total: int
    succeeded: int
    failed: int
    timed_out: int
    success_rate: float = Field(description="Percentage of succeeded solves (0.0 - 100.0).")
    avg_elapsed_s: Optional[float] = Field(None, description="Average solve duration in seconds.")
    last_status: Optional[str] = None
    last_error: Optional[str] = None
    last_at: Optional[float] = None


class StatsResponse(BaseModel):
    uptime_s: float = Field(description="Server uptime in seconds.")
    total: int
    succeeded: int
    failed: int
    timed_out: int
    success_rate: float = Field(description="Overall success rate percentage (0.0 - 100.0).")
    avg_elapsed_s: Optional[float] = Field(None, description="Overall average solve duration in seconds.")
    by_type: dict[str, TypeStats] = Field(description="Per-solver breakdown.")


class AsyncJobAccepted(BaseModel):
    job_id: str = Field(examples=["a1b2c3d4e5f60718293a4b5c"])
    status: str = Field(examples=["pending"])
    poll_url: str = Field(examples=["/jobs/a1b2c3d4e5f60718293a4b5c"])


class AsyncJobStatus(BaseModel):
    job_id: str
    status: str = Field(description="pending | running | done | error")
    type: str
    created_at: float
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    result: Optional[dict[str, Any]] = Field(None, description="Populated when status == 'done' (same shape as POST /solve).")
    error: Optional[str] = Field(None, description="Populated when status == 'error'.")
    status_code: Optional[int] = Field(None, description="HTTP-equivalent status code (200, 408, 500).")


@app.get("/health", response_model=HealthResponse, tags=["monitoring"],
         operation_id="health",
         summary="Liveness + supported types (public, no auth)")
async def health():
    """Public liveness probe. Lists the captcha types this service can solve."""
    return {"status": "ok", "supported_types": SUPPORTED}


def _extract(req: SolveRequest):
    """Unpack pre_actions + post_fetch for realpage endpoints."""
    actions = [a.model_dump() for a in req.pre_actions] if req.pre_actions else None
    fetches = [f.model_dump() for f in req.post_fetch] if req.post_fetch else None
    return actions, fetches


async def _dispatch(req: SolveRequest) -> dict:
    """Run the actual solver for req.type/version and return its result dict.

    Result always carries a top-level "type"; the caller logs + returns it.
    """
    if req.type == "turnstile":
        from turnstile.solve import solve_turnstile, solve_and_verify, solve_turnstile_realpage
        # route-intercept turnstile raises TimeoutError on no-token; catch it here so an
        # unsolved turnstile returns a uniform 200 {error}, not a collision with the real
        # asyncio deadline (408).
        try:
            if req.verify_url and req.verify_payload:
                r = await solve_and_verify(
                    req.sitekey, req.verify_url, req.verify_payload, req.action,
                    cdata=req.cdata, page_url=req.page_url)
            elif req.real_page:
                actions, fetches = _extract(req)
                r = await solve_turnstile_realpage(
                    req.url, req.sitekey, req.timeout_s, actions, fetches)
            else:
                r = await solve_turnstile(req.sitekey, req.url, req.action, req.cdata)
        except TimeoutError as e:
            r = {"token": "", "error": str(e), "method": "route"}
        return {"type": "turnstile", **r}

    if req.type == "hcaptcha":
        from hcaptcha.solve import solve_hcaptcha, solve_hcaptcha_invisible, solve_hcaptcha_realpage
        if req.action == "invisible":
            r = await solve_hcaptcha_invisible(
                req.sitekey, req.url, req.rqdata, req.proxy, req.user_agent, req.fingerprint)
        elif req.real_page:
            actions, fetches = _extract(req)
            r = await solve_hcaptcha_realpage(
                req.url, req.sitekey, req.timeout_s, actions, fetches, req.proxy,
                req.user_agent, req.fingerprint)
        else:
            r = await solve_hcaptcha(
                req.sitekey, req.url, proxy=req.proxy, user_agent=req.user_agent,
                fingerprint=req.fingerprint)
        return {"type": "hcaptcha", **r}

    if req.type == "cloudflare":
        from cloudflare.solve import solve_cf_clearance
        actions, fetches = _extract(req)
        r = await solve_cf_clearance(req.url, req.proxy, req.timeout_s, actions, fetches)
        return {"type": "cloudflare", **r}

    if req.type == "awswaf":
        from awswaf.solve import solve_aws_waf
        actions, fetches = _extract(req)
        r = await solve_aws_waf(req.url, req.proxy, req.timeout_s, actions, fetches)
        return {"type": "awswaf", **r}

    if req.type == "botguard":
        from botguard.solve import solve_botguard
        actions, _ = _extract(req)
        r = await solve_botguard(
            url=req.url, email=req.email, password=req.password,
            proxy=req.proxy, timeout_s=req.timeout_s or 90, pre_actions=actions)
        return {"type": "botguard", **r}

    if req.type == "datadome":
        from datadome.solve import solve_datadome
        r = await solve_datadome(
            url=req.url, referer=req.referer,
            proxy=req.proxy, timeout_s=req.timeout_s or 60)
        return {"type": "datadome", **r}

    if req.type == "perimeterx":
        from perimeterx.solve import solve_perimeterx
        r = await solve_perimeterx(
            url=req.url, render_flow=req.render_flow or "outlook_signup",
            proxy=req.proxy, timeout_s=req.timeout_s or 200)
        return {"type": "perimeterx", **r}

    if req.type == "akamai":
        from akamai.solve import solve_akamai
        actions, fetches = _extract(req)
        r = await solve_akamai(req.url, req.proxy, req.timeout_s or 90, actions, fetches)
        return {"type": "akamai", **r}

    if req.type == "aliyun":
        from aliyun.solve import solve_aliyun
        r = await solve_aliyun(
            scene_id=req.scene_id, prefix=req.prefix, region=req.region or "sgp",
            proxy=req.proxy, timeout_s=req.timeout_s or 90)
        return {"type": "aliyun", **r}

    # reCAPTCHA
    from recaptcha.solve import (
        solve_recaptcha_v3, solve_recaptcha_v3_realpage, solve_recaptcha_invisible,
        solve_recaptcha_v2, solve_recaptcha_v2_realpage,
    )
    version = req.version or "v2"  # default v2 (checkbox)
    if version == "v3":
        if req.real_page:
            actions, _ = _extract(req)
            r = await solve_recaptcha_v3_realpage(
                req.url, req.sitekey, req.action or "submit",
                enterprise=req.enterprise, timeout_s=req.timeout_s, pre_actions=actions)
        else:
            r = await solve_recaptcha_v3(
                req.sitekey, req.url, req.action or "submit",
                req.secret, enterprise=req.enterprise)
    elif version == "invisible":
        r = await solve_recaptcha_invisible(
            req.sitekey, req.url, req.action or "submit", enterprise=req.enterprise)
    elif version == "v2":
        if req.real_page:
            actions, fetches = _extract(req)
            r = await solve_recaptcha_v2_realpage(
                req.url, req.sitekey, actions, fetches, timeout_s=req.timeout_s)
        else:
            r = await solve_recaptcha_v2(req.sitekey, req.url, enterprise=req.enterprise)
    else:
        raise HTTPException(400, f"Unknown version: {version}. Use v3|invisible|v2")
    return {"type": "recaptcha", **r}


def _validate_solve_request(req: SolveRequest):
    if req.type not in SUPPORTED:
        raise HTTPException(400, f"Unsupported type: {req.type}. Supported: {SUPPORTED}")
    if req.type not in _SELF_URL and not req.url:
        raise HTTPException(400, f"url is required for type={req.type}")
    if req.type == "aliyun":
        if not req.scene_id or not req.prefix:
            raise HTTPException(400, "scene_id and prefix are required for type=aliyun")
    elif req.type not in _PAGE_LEVEL and not req.sitekey:
        raise HTTPException(400, f"sitekey is required for type={req.type}")
    _validate_urls(req)


async def _execute_solve(req: SolveRequest) -> dict:
    sk = req.sitekey or ""  # page-level / aliyun have no sitekey
    url_log = req.url or ""
    log.info("Solve: type=%s sitekey=%s url=%s", req.type, sk[:12], url_log)

    task_id = next(_task_ids)
    _solve_current[task_id] = {
        "type": req.type,
        "sitekey": sk[:12] + ("..." if len(sk) > 12 else ""),
        "url": url_log[:60] + ("..." if len(url_log) > 60 else ""),
        "version": req.version or None,
        "started_at": time.time(),
    }
    try:
        # Global deadline: a hung browser can't wedge the per-type lock forever — the
        # timeout cancels the coroutine, releasing the lock (caller sees 408). A solver's
        # own no-token TimeoutError is caught INSIDE _dispatch, so a bare TimeoutError
        # here is only ever the real deadline.
        async with asyncio.timeout(req.timeout_s or 60):
            result = await _dispatch(req)
        # ONE success signal for every type — callers read result["solved"], never branch.
        result["solved"] = _is_solved(result)
        _log_solve(req.type, req.sitekey, url_log, result)
        return result
    except (TimeoutError, asyncio.TimeoutError):
        msg = f"solve timed out after {req.timeout_s or 60}s"
        _record_stat(req.type, ok=False, elapsed=float(req.timeout_s or 60), error=msg, timed_out=True)
        raise HTTPException(408, msg)
    except HTTPException:
        raise
    except Exception as e:
        log.error("Solve failed: %s", e, exc_info=True)
        _record_stat(req.type, ok=False, error=str(e))
        raise HTTPException(500, str(e))
    finally:
        _solve_current.pop(task_id, None)


def _prune_jobs():
    if len(_jobs) <= _MAX_JOBS:
        return
    finished = [jid for jid, j in _jobs.items() if j["status"] in ("done", "error")]
    for jid in finished[:len(_jobs) - _MAX_JOBS]:
        _jobs.pop(jid, None)


async def _run_async_job(job_id: str, req: SolveRequest):
    job = _jobs[job_id]
    job["status"] = "running"
    job["started_at"] = time.time()
    try:
        result = await _execute_solve(req)
        job["status"] = "done"
        job["status_code"] = 200
        job["result"] = result
    except HTTPException as e:
        job["status"] = "error"
        job["status_code"] = e.status_code
        job["error"] = str(e.detail)
    except Exception as e:
        job["status"] = "error"
        job["status_code"] = 500
        job["error"] = str(e)
    finally:
        job["finished_at"] = time.time()
        _prune_jobs()


@app.post("/solve/async", status_code=202, response_model=AsyncJobAccepted, tags=["solve"],
          operation_id="solveAsync",
          dependencies=[Depends(_bearer)],
          summary="Queue a solve job asynchronously (avoids gateway 502 timeouts)")
async def solve_async(req: SolveRequest = Body(..., openapi_examples=_SOLVE_EXAMPLES)):
    """Validate and queue a captcha solve in the background.

    Returns `202 Accepted` immediately with a `job_id` so reverse proxies / PaaS
    gateways never time out with `502 Bad Gateway` during slow solves or queues.
    Poll `GET /jobs/{job_id}` until `status` is `done` or `error`.
    """
    _validate_solve_request(req)
    job_id = secrets.token_hex(12)
    _jobs[job_id] = {
        "job_id": job_id,
        "status": "pending",
        "type": req.type,
        "created_at": time.time(),
        "started_at": None,
        "finished_at": None,
        "result": None,
        "error": None,
        "status_code": None,
    }
    _prune_jobs()
    asyncio.create_task(_run_async_job(job_id, req))
    return {"job_id": job_id, "status": "pending", "poll_url": f"/jobs/{job_id}"}


@app.get("/jobs/{job_id}", response_model=AsyncJobStatus, tags=["solve"],
         operation_id="getJob",
         dependencies=[Depends(_bearer)],
         summary="Poll status/result of an async solve job")
async def get_job(job_id: str):
    """Fetch the current state and result of a job created via `POST /solve/async`."""
    job = _jobs.get(job_id)
    if not job:
        raise HTTPException(404, f"Job not found: {job_id}")
    return job


@app.post("/solve", response_model=SolveResponse, tags=["solve"],
          operation_id="solve",
          dependencies=[Depends(_bearer)],
          summary="Solve a captcha (dispatch by type)",
          responses=_SOLVE_ERROR_RESPONSES)
async def solve(req: SolveRequest = Body(..., openapi_examples=_SOLVE_EXAMPLES)):
    """Solve any supported captcha and return the token.

    Dispatch is by `type`; the variant is selected by optional fields:

    - **Turnstile** — default route-intercept; `verify_url`+`verify_payload` to
      solve-and-verify; `real_page:true` to drive the live page (pre_actions/post_fetch).
    - **reCAPTCHA** — `version`: `v2` (checkbox + Mistral image fallback, `real_page` supported),
      `v3` (score; pass `secret` to also return the score), `invisible`. `enterprise:true`
      for Enterprise keys.
    - **hCaptcha** — default checkbox (Mistral image/drag fallback); `action:"invisible"`
      for the execute path; `real_page:true` for the live page.
    - **cloudflare** — pass the full-page Cloudflare interstitial (Managed or JS challenge)
      and return the `cf_clearance` cookie + `user_agent` + all cookies. No `sitekey`;
      pass `proxy` so the cookie is bound to a replayable IP. See the README for the
      replay contract (IP + JA3 + UA must match).
    - **awswaf** — navigate an AWS-WAF-protected URL, let the silent JS challenge set
      `aws-waf-token`, and return it + `user_agent` + all cookies. No `sitekey`; pass
      `proxy` (same IP-bound replay contract as cloudflare). Silent challenge only —
      no interactive visual-puzzle support.

    **Success signal:** every response carries a uniform top-level `solved` bool — read
    it and don't branch per-type. Type-specific detail still rides along (`token`,
    `cf_clearance`, `score`, `expires_in`, `cookies`, `user_agent`, `post_fetch`, …).

    **Error contract (two rules):** a solve that ran but didn't succeed returns **200**
    with `solved:false` + `error` set. A **4xx/5xx** means the request never solved —
    FastAPI's `{detail}` envelope (400 bad input, 408 timeout, 422 schema, 500 crash).
    So: 2xx → read `solved`; non-2xx → read `detail`. Never both.
    """
    _validate_solve_request(req)
    return await _execute_solve(req)


@app.get("/logs", response_model=LogsResponse, tags=["monitoring"],
         operation_id="getLogs",
         dependencies=[Depends(_bearer)],
         summary="Recent solve events (ring buffer)")
async def get_logs(lines: int = Query(50, ge=1, le=200, description="How many recent events (max 200)")):
    """Last N solve events (max 200). Tokens are recorded as a boolean, never stored.
    `total` is the full ring-buffer size; `logs` is the requested slice of it."""
    # lines is already clamped to [1,200] by Query(ge/le) — no re-clamp needed.
    return {"logs": list(_solve_log)[:lines], "total": len(_solve_log)}


@app.get("/status", response_model=StatusResponse, tags=["monitoring"],
         operation_id="status",
         dependencies=[Depends(_bearer)],
         summary="Service status + currently running tasks")
async def solver_status():
    """Per-type online status and the list of in-flight solve tasks."""
    return {
        "services": {t: "online" for t in SUPPORTED},
        "current": list(_solve_current.values()),
    }


@app.get("/stats", response_model=StatsResponse, tags=["monitoring"],
         operation_id="stats",
         dependencies=[Depends(_bearer)],
         summary="Cumulative solve statistics (success rate, latency, per-type breakdown)")
async def solver_stats():
    """Aggregate success/failure counts, success rate (%), and average solve duration since startup."""
    total = succeeded = failed = timed_out = 0
    elapsed_sum = 0.0
    elapsed_count = 0
    by_type: dict[str, dict[str, Any]] = {}
    for t, s in sorted(_stats_by_type.items()):
        t_total = s["total"]
        total += t_total
        succeeded += s["succeeded"]
        failed += s["failed"]
        timed_out += s["timed_out"]
        elapsed_sum += s["elapsed_sum"]
        elapsed_count += s["elapsed_count"]
        by_type[t] = {
            "total": t_total,
            "succeeded": s["succeeded"],
            "failed": s["failed"],
            "timed_out": s["timed_out"],
            "success_rate": round((s["succeeded"] / t_total) * 100.0, 1) if t_total else 0.0,
            "avg_elapsed_s": round(s["elapsed_sum"] / s["elapsed_count"], 2) if s["elapsed_count"] else None,
            "last_status": s["last_status"],
            "last_error": s["last_error"],
            "last_at": s["last_at"],
        }
    return {
        "uptime_s": round(time.time() - _started_at, 1),
        "total": total,
        "succeeded": succeeded,
        "failed": failed,
        "timed_out": timed_out,
        "success_rate": round((succeeded / total) * 100.0, 1) if total else 0.0,
        "avg_elapsed_s": round(elapsed_sum / elapsed_count, 2) if elapsed_count else None,
        "by_type": by_type,
    }


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8877"))
    log.info("Starting Captcha Solver on 0.0.0.0:%d (DISPLAY=%s)", port, os.getenv("DISPLAY", "unset"))
    uvicorn.run(app, host="0.0.0.0", port=port)
