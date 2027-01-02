import base64, binascii, json, logging, os, re, secrets, threading
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from scanner import dnsclient
from scanner.engine import run_scan, ScanFailed, diff_against
from scanner.net import SafeFetcher, BlockedTarget, FetchError, normalize_host
from . import monitor, security
from .monitor import send_email
from .config import Config
from .db import Database, UniqueViolation
from .explain import explain, chat, explain_report
from .report import build_pdf

log = logging.getLogger("blacksignal")
HERE = Path(__file__).parent
MAX_BODY = 8192

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
class Credentials(Strict):
    email: str = Field(max_length=254)
    password: str = Field(min_length=1, max_length=128)
class ForgotPassword(Strict):
    email: str = Field(max_length=254)
class ResetPassword(Strict):
    token: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=9, max_length=128)
class NewTarget(Strict):
    url: str = Field(min_length=3, max_length=300)
    authorized: bool
class NewScan(Strict):
    target_id: int = Field(gt=0)
class ChatTurn(Strict):
    role: str = Field(pattern="^(user|assistant)$")
    text: str = Field(max_length=2000)
class ChatRequest(Strict):
    question: str = Field(min_length=1, max_length=2000)
    history: list[ChatTurn] = Field(default_factory=list, max_length=20)
PLAN_PRICES_EGP = {"pro": 99, "advanced": 199, "business": 399}
PLAN_TARGET_LIMITS = {"free": 3, "pro": 10, "advanced": 25, "business": 100}
PLAN_DURATION_DAYS = 30

def effective_plan(user_row) -> str:
    """A paid plan lapses back to 'free' once its expiry has passed. Checked lazily, here,
    on every request that cares -- not by a cron job that downgrades accounts in the
    background, which would need yet another always-on worker. plan_expires_at comes back
    from the database as Postgres' own text format (see db.py's TextLoader), not a datetime,
    so it's parsed here rather than compared as a string."""
    plan, exp = user_row.get("plan") or "free", user_row.get("plan_expires_at")
    if plan != "free" and exp is not None and datetime.fromisoformat(exp) < datetime.now(timezone.utc):
        return "free"
    return plan

class PaymentSubmission(Strict):
    # Egyptian mobile prefixes (010/011/012/015), as used by Orange Cash, Vodafone Cash, etc.
    phone_from: str = Field(pattern=r"^01[0125]\d{8}$")
    amount: str = Field(pattern=r"^\d{1,6}(\.\d{1,2})?$")  # a string, not float: exact money, no rounding surprises
    requested_plan: str = Field(pattern="^(pro|advanced|business)$")
    screenshot_data_url: str = Field(min_length=20, max_length=2_900_000)  # ~2MB image, base64-inflated
    note: str = Field(default="", max_length=300)
class PaymentReview(Strict):
    decision: str = Field(pattern="^(approved|rejected)$")
    note: str = Field(default="", max_length=300)
class TargetReview(Strict):
    decision: str = Field(pattern="^(approved|rejected)$")
    note: str = Field(default="", max_length=300)

MAX_SCREENSHOT_BYTES = 2 * 1024 * 1024
_DATA_URL_RE = re.compile(r"^data:image/(png|jpe?g|webp);base64,([A-Za-z0-9+/]+=*)$")

def decode_screenshot(data_url: str) -> tuple[str, bytes]:
    """Parses a data: URL, decodes it, and sniffs the real image format from its magic
    bytes rather than trusting the claimed mime type -- so what gets stored and served back
    is always actually the kind of image it says it is."""
    m = _DATA_URL_RE.match(data_url.strip())
    if not m: raise ValueError("Attach a PNG, JPEG or WEBP screenshot")
    try:
        raw = base64.b64decode(m.group(2), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Screenshot data is corrupted")
    if not raw or len(raw) > MAX_SCREENSHOT_BYTES:
        raise ValueError("Screenshot must be a real image under 2 MB")
    if raw[:8] == b"\x89PNG\r\n\x1a\n": return "image/png", raw
    if raw[:3] == b"\xff\xd8\xff": return "image/jpeg", raw
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP": return "image/webp", raw
    raise ValueError("Attach a PNG, JPEG or WEBP screenshot")

class ApiError(Exception):
    def __init__(self, status, msg): self.status, self.msg = status, msg

def host_from_input(value):
    v = value.strip()
    try:
        p = urlsplit(v if "://" in v else "https://" + v)
        if p.scheme not in ("http", "https") or p.username or p.password or p.port not in (None, 80, 443):
            raise BlockedTarget("Only http(s) URLs on ports 80/443 are accepted")
        return normalize_host(p.hostname or "")
    except ValueError:
        raise BlockedTarget("Invalid URL")

class ScanWorker:
    """Durable, multi-instance-safe background queue: `scans` itself is the queue, and
    'UPDATE ... WHERE id = (SELECT ... FOR UPDATE SKIP LOCKED)' is the standard atomic
    pattern for having any number of workers each claim a different row with no double
    processing and no separate broker. Not used on a serverless host: a thread started
    inside a request handler there gets killed the moment the response is sent, before a
    scan could ever finish, which is what inline_scans is for instead."""
    def __init__(self, db, run_one, poll_interval=0.5):
        self.stop, self.db, self.run_one, self.poll_interval = threading.Event(), db, run_one, poll_interval
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while not self.stop.is_set():
            try:
                row = self.db.one("""UPDATE scans SET status='running' WHERE id = (
                        SELECT id FROM scans WHERE status='queued' ORDER BY id
                        FOR UPDATE SKIP LOCKED LIMIT 1)
                    RETURNING id, host, user_id""")
            except Exception:
                row = None
                log.exception("scan worker could not poll for queued scans")
            if not row:
                self.stop.wait(self.poll_interval); continue
            try:
                self.run_one(row["id"], row["host"], row["user_id"])
            except Exception:
                log.exception("scan worker failed on scan %s", row["id"])

    def shutdown(self, wait=True):
        self.stop.set()
        if wait: self.thread.join(timeout=5)

class _NoopWorker:
    """Placeholder for inline_scans mode, where there is no background thread to stop."""
    def shutdown(self, wait=True): pass

def create_app(cfg: Config | None = None, *, fetcher_factory=SafeFetcher, dns_query=dnsclient.query):
    cfg = cfg or Config.from_env()
    db = Database(cfg.database_url)
    db.migrate(HERE / "schema.sql")
    def expire_stale_scans():  # other instances may be scanning, so only expire old ones
        db.all("""UPDATE scans SET status='failed', error='Interrupted before completion', finished_at=now()
            WHERE status IN ('queued','running') AND created_at < now() - interval '6 minutes'""")
    expire_stale_scans()
    limiter = security.DbRateLimiter(db)
    alerter = monitor.Alerter(cfg)  # also used below to ping the admin about new payments
    cookie = "__Host-bs_session" if cfg.production else "bs_session"

    def client_ip(req):
        if cfg.proxy_hops:
            xff = [x.strip() for x in req.headers.get("x-forwarded-for", "").split(",") if x.strip()]
            if len(xff) >= cfg.proxy_hops: return xff[-cfg.proxy_hops][:60]
        return req.client.host if req.client else "unknown"

    def audit(req, user_id, action, detail=""):
        db.all("INSERT INTO audit_log (user_id, ip, action, detail) VALUES ($1,$2,$3,$4)", user_id, client_ip(req), action, detail[:300])

    def limit(key, n, window):
        if not limiter.allow(key, n, window): raise ApiError(429, "Too many requests. Try again later.")

    def session_for(req):
        tok = req.cookies.get(cookie)
        if not tok or "\0" in tok or len(tok) > 100: return None
        return db.one("""UPDATE sessions s SET last_seen=now() FROM users u WHERE s.token_hash=$1 AND u.id=s.user_id
            AND s.last_seen > now() - interval '2 hours' AND s.created_at > now() - interval '24 hours'
            RETURNING s.user_id, s.csrf, s.token_hash, u.email, u.role, u.plan, u.plan_expires_at""", security.token_hash(tok))

    def require_admin(user):
        if user["role"] != "admin": raise ApiError(403, "Admin access required")

    def api(model=None, auth=True, max_body=MAX_BODY):
        """Common gate: rate limit, origin + content type, session, CSRF, validation."""
        def wrap(fn):
            async def endpoint(req):
                try:
                    unsafe = req.method not in ("GET", "HEAD")
                    raw = b""
                    if unsafe:
                        async for chunk in req.stream():
                            raw += chunk
                            if len(raw) > max_body: raise ApiError(413, "Request too large")
                    def work():
                        limit(f"ip:{client_ip(req)}", 240, 60)
                        if unsafe:
                            origin = req.headers.get("origin")
                            host = req.headers.get("host", "")
                            # A request is also fine when its Origin is simply this same deployment,
                            # whatever hostname that happens to be (PUBLIC_ORIGIN covers the one
                            # canonical domain; Vercel preview deployments get a fresh hostname per
                            # deploy, so pinning only to PUBLIC_ORIGIN would 403 every preview build).
                            if (cfg.public_origin and origin != cfg.public_origin
                                    and origin != f"https://{host}"): raise ApiError(403, "Origin not allowed")
                            if req.headers.get("content-type", "").split(";")[0].strip() != "application/json":
                                raise ApiError(415, "JSON required")
                        user = session_for(req) if auth else None
                        if auth:
                            if not user: raise ApiError(401, "Sign in required")
                            if unsafe and not secrets.compare_digest(req.headers.get("x-csrf-token", "").encode(), user["csrf"].encode()):
                                raise ApiError(403, "CSRF token missing or invalid")
                        data = None
                        if model:
                            try: data = model.model_validate_json(raw)
                            except ValidationError: raise ApiError(422, "Invalid input")
                        return fn(req, user, data)
                    out = await run_in_threadpool(work)
                    return out if isinstance(out, Response) else JSONResponse(out)
                except ApiError as e:
                    return JSONResponse({"error": e.msg}, e.status)
                except Exception:
                    log.exception("unhandled error")
                    return JSONResponse({"error": "Internal error"}, 500)
            return endpoint
        return wrap

    def pid(req):
        v = req.path_params["id"]
        if v > 2**62: raise ApiError(404, "Not found")
        return v

    def me_payload(user_id, email, role, plan, plan_expires_at):
        plan = effective_plan({"plan": plan, "plan_expires_at": plan_expires_at})
        used = db.one("SELECT count(*) AS n FROM targets WHERE user_id=$1", user_id)["n"]
        return {"email": email, "role": role, "plan": plan, "plan_expires_at": plan_expires_at,
                "targets_used": used, "targets_limit": PLAN_TARGET_LIMITS[plan]}

    def start_session(req, user_id, email, role="user", plan="free", plan_expires_at=None):
        tok, csrf = security.new_token(), security.new_token()
        db.all("DELETE FROM sessions WHERE last_seen < now() - interval '2 hours'")
        db.all("INSERT INTO sessions (token_hash, user_id, csrf) VALUES ($1,$2,$3)", security.token_hash(tok), user_id, csrf)
        payload = me_payload(user_id, email, role, plan, plan_expires_at)
        payload["csrf"] = csrf
        resp = JSONResponse(payload)
        resp.set_cookie(cookie, tok, max_age=86400, httponly=True, secure=cfg.production, samesite="strict", path="/")
        return resp

    @api(Credentials, auth=False)
    def register(req, _, d):
        if not cfg.allow_registration: raise ApiError(403, "Registration is closed")
        limit(f"reg:{client_ip(req)}", 5, 3600)
        email = d.email.strip().lower()
        if not re.fullmatch(r"[^@\s\x00-\x1f]+@[^@\s\x00-\x1f]+\.[a-z]{2,}", email): raise ApiError(422, "Enter a valid email")
        if len(d.password) < 9: raise ApiError(422, "Password must be at least 9 characters")
        role = "admin" if email in cfg.admin_emails else "user"
        try:
            u = db.one("INSERT INTO users (email, password_hash, role) VALUES ($1,$2,$3) RETURNING id",
                       email, security.hash_password(d.password), role)
        except UniqueViolation:
            raise ApiError(409, "Could not create that account")
        audit(req, u["id"], "register")
        return start_session(req, u["id"], email, role)

    @api(Credentials, auth=False)
    def login(req, _, d):
        email = d.email.strip().lower()
        if "\0" in email: raise ApiError(422, "Invalid input")
        limit(f"login-ip:{client_ip(req)}", 20, 900)
        limit(f"login-acct:{email}", 8, 900)
        u = db.one("SELECT id, password_hash, role, plan, plan_expires_at FROM users WHERE email=$1", email)
        if not security.verify_password(d.password, u["password_hash"] if u else None):
            audit(req, u["id"] if u else None, "login_failed")
            raise ApiError(401, "Wrong email or password")
        role = u["role"]
        if email in cfg.admin_emails and role != "admin":  # ADMIN_EMAILS added after this account existed
            db.all("UPDATE users SET role='admin' WHERE id=$1", u["id"]); role = "admin"
        audit(req, u["id"], "login")
        return start_session(req, u["id"], email, role, u["plan"], u["plan_expires_at"])

    RESET_TOKEN_TTL_MINUTES = 60

    @api(ForgotPassword, auth=False)
    def forgot_password(req, _, d):
        """Always answers the same way whether or not the account exists, so this endpoint
        can't be used to discover which emails are registered."""
        email = d.email.strip().lower()
        limit(f"forgot-ip:{client_ip(req)}", 10, 3600)
        limit(f"forgot-acct:{email}", 5, 3600)
        u = db.one("SELECT id FROM users WHERE email=$1", email)
        if u:
            token = security.new_token()
            db.all("""INSERT INTO password_resets (user_id, token_hash, expires_at)
                      VALUES ($1, $2, now() + make_interval(mins => $3))""",
                   u["id"], security.token_hash(token), RESET_TOKEN_TTL_MINUTES)
            link = f"{cfg.public_origin}/#reset/{token}"
            send_email(cfg, email, "Reset your BLACK SIGNAL password",
                       f"Open this link to set a new password. It expires in {RESET_TOKEN_TTL_MINUTES} minutes "
                       f"and can only be used once:\n\n{link}\n\nIf you didn't request this, ignore this email.")
            audit(req, u["id"], "password_reset_requested")
        return {"ok": True}

    @api(ResetPassword, auth=False)
    def reset_password(req, _, d):
        limit(f"reset-ip:{client_ip(req)}", 20, 3600)
        row = db.one("""UPDATE password_resets SET used_at=now()
                        WHERE token_hash=$1 AND used_at IS NULL AND expires_at > now()
                        RETURNING user_id""", security.token_hash(d.token))
        if not row: raise ApiError(400, "This reset link is invalid or has expired")
        db.all("UPDATE users SET password_hash=$1 WHERE id=$2", security.hash_password(d.password), row["user_id"])
        db.all("DELETE FROM sessions WHERE user_id=$1", row["user_id"])  # a reset also signs out every device
        audit(req, row["user_id"], "password_reset_completed")
        return {"ok": True}

    @api()
    def logout(req, user, _):
        db.all("DELETE FROM sessions WHERE token_hash=$1", user["token_hash"])
        audit(req, user["user_id"], "logout")
        resp = JSONResponse({"ok": True}); resp.delete_cookie(cookie, path="/", secure=cfg.production, httponly=True, samesite="strict")
        return resp

    @api()
    def me(req, user, _):
        payload = me_payload(user["user_id"], user["email"], user["role"], user["plan"], user["plan_expires_at"])
        payload["csrf"] = user["csrf"]
        return payload

    def target_view(t):
        return {"id": t["id"], "host": t["host"], "status": t["status"], "note": t["note"],
                "created_at": t["created_at"], "reviewed_at": t["reviewed_at"]}

    @api()
    def list_targets(req, user, _):
        return [target_view(t) for t in db.all("SELECT * FROM targets WHERE user_id=$1 ORDER BY id DESC", user["user_id"])]

    @api(NewTarget)
    def add_target(req, user, d):
        if not d.authorized: raise ApiError(422, "Confirm that you own this site or are authorized to test it")
        try: host = host_from_input(d.url)
        except BlockedTarget as e: raise ApiError(422, str(e))
        limit(f"target:{user['user_id']}", 20, 3600)  # anti-abuse rate limit, separate from the plan's total cap below
        cap = PLAN_TARGET_LIMITS[effective_plan(user)]
        if db.one("SELECT count(*) AS n FROM targets WHERE user_id=$1", user["user_id"])["n"] >= cap:
            raise ApiError(409, f"Target limit reached for your plan ({cap})")
        try:
            t = db.one("INSERT INTO targets (user_id, host, token) VALUES ($1,$2,$3) RETURNING *", user["user_id"], host, secrets.token_hex(20))
        except UniqueViolation:
            raise ApiError(409, "Target already added")
        audit(req, user["user_id"], "target_added", host)
        # Ownership is no longer checked automatically (no more DNS/meta-tag/file proof) --
        # an admin has to look at the site and approve or reject the claim by hand, same as a
        # manual payment review. Ping the admin the same way submit_payment() does below.
        alerter.notify("BLACK SIGNAL: New ownership request",
                        f"{user['email']} claims ownership of {host} and is waiting for review.\n"
                        f"Review it in the admin panel (target #{t['id']}).")
        return target_view(t)

    def own_target(user, tid):
        t = db.one("SELECT * FROM targets WHERE id=$1 AND user_id=$2", tid, user["user_id"])
        if not t: raise ApiError(404, "Not found")
        return t

    @api()
    def delete_target(req, user, _):
        t = own_target(user, pid(req))
        db.all("DELETE FROM targets WHERE id=$1", t["id"]); audit(req, user["user_id"], "target_deleted", t["host"])
        return {"ok": True}

    def execute_scan(scan_id, host, user_id):
        try:
            db.all("UPDATE scans SET status='running' WHERE id=$1", scan_id)
            def progress(pct, stage): db.all("UPDATE scans SET progress=$1, stage=$2 WHERE id=$3", pct, stage, scan_id)
            res = run_scan(host, progress, fetcher=fetcher_factory(host, max_requests=55, deadline_s=90), dns_query=dns_query)
            prev = db.one("""SELECT result FROM scans WHERE user_id=$1 AND host=$2 AND status='completed' AND id<>$3
                              ORDER BY id DESC LIMIT 1""", user_id, host, scan_id)
            if prev and prev["result"]:
                res = diff_against(res, prev["result"])
            db.all("UPDATE scans SET status='completed', progress=100, result=$1, finished_at=now() WHERE id=$2", res, scan_id)
        except Exception as e:
            if not isinstance(e, (ScanFailed, BlockedTarget, FetchError)): log.exception("scan %s failed", scan_id)
            msg = str(e) if isinstance(e, (ScanFailed, BlockedTarget, FetchError)) else "Unexpected scanner error"
            db.all("UPDATE scans SET status='failed', error=$1, finished_at=now() WHERE id=$2", msg, scan_id)

    # On a serverless host (inline_scans) a thread started here would be killed the moment
    # the request's response is sent, so there the scan has to run inside the request
    # instead -- see create_scan below. Anywhere else, this worker claims queued scans off
    # the `scans` table itself (see ScanWorker) entirely independently of any HTTP request.
    pool = _NoopWorker() if cfg.inline_scans else ScanWorker(db, execute_scan)

    # 24/7 uptime monitor: same inline_scans/serverless reasoning as the ScanWorker above,
    # plus its own opt-out (cfg.monitor_enabled) so it only ever runs where it was asked to.
    uptime_monitor = (monitor.UptimeMonitor(
            db, lambda: monitor.check_url(f"{cfg.public_origin}/healthz"), alerter,
            interval=cfg.monitor_interval_seconds)
        if cfg.monitor_enabled and cfg.public_origin else monitor._NoopMonitor())

    @api(NewScan)
    def create_scan(req, user, d):
        t = own_target(user, d.target_id)
        if t["status"] != "approved": raise ApiError(403, "Wait for an admin to approve this target before scanning")
        limit(f"scan:{user['user_id']}", 10, 3600)
        limit(f"scan-host:{t['host']}", 6, 3600)
        expire_stale_scans()
        try:
            s = db.one("INSERT INTO scans (user_id, host, status) VALUES ($1,$2,'queued') RETURNING id", user["user_id"], t["host"])
        except UniqueViolation:
            raise ApiError(409, "You already have a scan running")
        audit(req, user["user_id"], "scan_started", t["host"])
        if cfg.inline_scans:  # serverless: nothing else will ever pick this up, so do it now
            execute_scan(s["id"], t["host"], user["user_id"])
        # otherwise: leave it 'queued' -- the ScanWorker background thread owns running it
        return {"id": s["id"]}

    @api()
    def target_history(req, user, _):
        t = own_target(user, pid(req))
        rows = db.all("""SELECT id, status, created_at, finished_at, result->'summary' AS summary
            FROM scans WHERE user_id=$1 AND host=$2 AND status IN ('completed','failed') ORDER BY id ASC""",
            user["user_id"], t["host"])
        return rows

    @api()
    def list_scans(req, user, _):
        return db.all("""SELECT id, host, status, progress, stage, error, created_at, result->'summary' AS summary
            FROM scans WHERE user_id=$1 ORDER BY id DESC LIMIT 100""", user["user_id"])

    def own_scan(user, sid):
        s = db.one("SELECT id, host, status, progress, stage, error, created_at, result FROM scans WHERE id=$1 AND user_id=$2", sid, user["user_id"])
        if not s: raise ApiError(404, "Not found")
        return s

    @api()
    def get_scan(req, user, _): return own_scan(user, pid(req))

    @api()
    def scan_pdf(req, user, _):
        limit(f"pdf:{user['user_id']}", 30, 600)
        s = own_scan(user, pid(req))
        if s["status"] != "completed": raise ApiError(409, "Scan is not complete")
        audit(req, user["user_id"], "report_downloaded", s["host"])
        return Response(build_pdf(s), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="blacksignal-report-{s["id"]}.pdf"'})

    @api()
    def explain_finding(req, user, _):
        s = own_scan(user, pid(req)); i = req.path_params["index"]
        findings = (s["result"] or {}).get("findings", [])
        if i >= len(findings): raise ApiError(404, "Not found")
        limit(f"ai:{user['user_id']}", 40, 3600)
        return explain(findings[i], cfg)

    @api()
    def explain_report_endpoint(req, user, _):
        s = own_scan(user, pid(req))
        if s["status"] != "completed" or not s["result"]: raise ApiError(409, "Scan is not complete")
        limit(f"ai-report:{user['user_id']}", 20, 3600)
        return explain_report(s["result"], cfg)

    @api(model=ChatRequest)
    def chat_finding(req, user, data):
        s = own_scan(user, pid(req)); i = req.path_params["index"]
        findings = (s["result"] or {}).get("findings", [])
        if i >= len(findings): raise ApiError(404, "Not found")
        limit(f"ai-chat:{user['user_id']}", 30, 3600)
        return chat(findings[i], cfg, [t.model_dump() for t in data.history], data.question)

    @api()
    def admin_stats(req, user, _):
        require_admin(user)
        by_status = db.all("SELECT status, count(*) AS n FROM scans GROUP BY status")
        return {"users": db.one("SELECT count(*) AS n FROM users")["n"],
                "targets": db.one("SELECT count(*) AS n FROM targets")["n"],
                "scans": sum(r["n"] for r in by_status),
                "scans_by_status": {r["status"]: r["n"] for r in by_status},
                "scans_last_7d": db.one("SELECT count(*) AS n FROM scans WHERE created_at > now() - interval '7 days'")["n"]}

    @api()
    def admin_users(req, user, _):
        require_admin(user)
        return db.all("""SELECT u.id, u.email, u.role, u.created_at,
                                 (SELECT count(*) FROM targets t WHERE t.user_id = u.id) AS targets,
                                 (SELECT count(*) FROM scans s WHERE s.user_id = u.id) AS scans
                          FROM users u ORDER BY u.id""")

    @api()
    def admin_incidents(req, user, _):
        require_admin(user)
        return {"monitor_enabled": cfg.monitor_enabled,
                "incidents": db.all("SELECT id, kind, detail, created_at FROM incidents ORDER BY id DESC LIMIT 100")}

    @api()
    def admin_targets(req, user, _):
        require_admin(user)
        # Pending requests first (oldest first, so the queue clears in order), then everything
        # else newest first -- mirrors admin_payments below.
        return db.all("""SELECT t.id, t.user_id, u.email, t.host, t.status, t.note, t.created_at, t.reviewed_at
                          FROM targets t JOIN users u ON u.id = t.user_id
                          ORDER BY (t.status = 'pending') DESC, t.id DESC LIMIT 200""")

    @api(TargetReview)
    def review_target(req, user, d):
        require_admin(user)
        tid = pid(req)
        # Approving sets verified_at (create_scan no longer checks it, but it's what the
        # scans/history UI and admin_stats' "verified" notion of a target still key off of).
        row = db.one("""UPDATE targets SET status=$1, note=$2, reviewed_at=now(), reviewed_by=$3,
                                verified_at = CASE WHEN $1 = 'approved' THEN now() ELSE NULL END,
                                method = CASE WHEN $1 = 'approved' THEN 'admin_review' ELSE NULL END
                         WHERE id=$4 AND status='pending' RETURNING id, status, host""",
                      d.decision, d.note.strip(), user["user_id"], tid)
        if not row: raise ApiError(404, "Not found or already reviewed")
        audit(req, user["user_id"], f"target_{d.decision}", f"target #{tid} ({row['host']})")
        return {"id": row["id"], "status": row["status"]}

    @api(PaymentSubmission, max_body=3_100_000)
    def submit_payment(req, user, d):
        limit(f"payment-submit:{user['user_id']}", 5, 3600)  # manual review doesn't scale to spam
        if Decimal(d.amount) <= 0: raise ApiError(422, "Amount must be greater than zero")
        try:
            mime, raw = decode_screenshot(d.screenshot_data_url)
        except ValueError as e:
            raise ApiError(422, str(e))
        row = db.one("""INSERT INTO payments (user_id, phone_from, amount, requested_plan, screenshot, screenshot_mime, note)
                         VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, status, created_at""",
                      user["user_id"], d.phone_from, Decimal(d.amount), d.requested_plan, raw, mime, d.note.strip())
        audit(req, user["user_id"], "payment_submitted", f"{d.requested_plan} plan, {d.amount} EGP from {d.phone_from}")
        expected = PLAN_PRICES_EGP[d.requested_plan]
        mismatch = "" if Decimal(d.amount) == expected else f" (expected {expected} EGP for this plan -- double check before approving)"
        alerter.notify("BLACK SIGNAL: New payment submitted",
                        f"{user['email']} requests the {d.requested_plan} plan ({d.amount} EGP from {d.phone_from}){mismatch}.\n"
                        f"Review it in the admin panel (payment #{row['id']}).")
        return row

    @api()
    def my_payments(req, user, _):
        # amount::text -- NUMERIC comes back as a Decimal, which the JSON encoder can't serialize
        return db.all("""SELECT id, phone_from, amount::text AS amount, requested_plan, status, note, created_at, reviewed_at
                          FROM payments WHERE user_id=$1 ORDER BY id DESC""", user["user_id"])

    @api()
    def admin_payments(req, user, _):
        require_admin(user)
        return db.all("""SELECT p.id, p.user_id, u.email, p.phone_from, p.amount::text AS amount, p.requested_plan,
                                 p.screenshot_mime, p.status, p.note, p.created_at, p.reviewed_at
                          FROM payments p JOIN users u ON u.id = p.user_id
                          ORDER BY p.id DESC LIMIT 200""")

    @api()
    def admin_payment_screenshot(req, user, _):
        require_admin(user)
        row = db.one("SELECT screenshot, screenshot_mime FROM payments WHERE id=$1", pid(req))
        if not row: raise ApiError(404, "Not found")
        return Response(bytes(row["screenshot"]), media_type=row["screenshot_mime"])

    @api(PaymentReview)
    def review_payment(req, user, d):
        require_admin(user)
        target = pid(req)
        row = db.one("""UPDATE payments SET status=$1, note=$2, reviewed_at=now(), reviewed_by=$3
                         WHERE id=$4 AND status='pending' RETURNING id, status, user_id, requested_plan""",
                      d.decision, d.note.strip(), user["user_id"], target)
        if not row: raise ApiError(404, "Not found or already reviewed")
        if d.decision == "approved":
            # Manual review grants the plan directly -- there's no automated billing here, so
            # this *is* the moment of purchase as far as the app is concerned.
            db.all("UPDATE users SET plan=$1, plan_expires_at=now() + make_interval(days => $2) WHERE id=$3",
                   row["requested_plan"], PLAN_DURATION_DAYS, row["user_id"])
        audit(req, user["user_id"], f"payment_{d.decision}", f"payment #{target} -> {row['requested_plan']}")
        return {"id": row["id"], "status": row["status"]}

    async def health(req):
        try:
            await run_in_threadpool(db.one, "SELECT 1 AS ok")
            return JSONResponse({"status": "ok"})
        except Exception:
            return JSONResponse({"status": "unavailable"}, 503)

    static = HERE / "static"
    @api(auth=False)
    def site_config(req, _, __):
        return {"contact_email": cfg.contact_email, "adsense_client": cfg.adsense_client, "adsense_slot": cfg.adsense_slot,
                "payment_receive_number": cfg.payment_receive_number}

    async def ads_txt(req):  # only published once ads are configured; never a placeholder id
        if not cfg.adsense_client: return Response("Not found", 404, media_type="text/plain")
        pub = cfg.adsense_client.replace("ca-", "", 1)
        return Response(f"google.com, {pub}, DIRECT, f08c47fec0942fa0\n", media_type="text/plain")

    async def index(req): return FileResponse(static / "index.html")

    async def robots_txt(req):
        origin = cfg.public_origin or ""
        body = "User-agent: *\nAllow: /\nDisallow: /api/\n" + (f"Sitemap: {origin}/sitemap.xml\n" if origin else "")
        return Response(body, media_type="text/plain; charset=utf-8")

    async def sitemap_xml(req):
        # The app is a single-page client: every server path other than "/" either is an
        # API route or 404s, so the only real, fetchable document to list is "/" itself --
        # listing the client-side "#about" style routes would be a fake entry (they're not
        # separate server resources), which we don't do.
        origin = cfg.public_origin or f"{req.url.scheme}://{req.url.netloc}"
        body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                f"  <url><loc>{origin}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n"
                "</urlset>\n")
        return Response(body, media_type="application/xml; charset=utf-8")

    async def ownership_file(req):  # lets the operator prove control of this very site
        proof = os.environ.get("OWNERSHIP_PROOF", "").strip()
        return Response(proof, media_type="text/plain") if proof else Response("Not found", 404, media_type="text/plain")

    async def security_txt(req):  # RFC 9116 -- how to report a vulnerability in this site
        if not cfg.contact_email:
            return Response("Not found", 404, media_type="text/plain")
        expires = (datetime.now(timezone.utc) + timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        body = (f"Contact: mailto:{cfg.contact_email}\n"
                f"Expires: {expires}\n"
                f"Canonical: {cfg.public_origin}/.well-known/security.txt\n"
                f"Preferred-Languages: en, ar\n")
        return Response(body, media_type="text/plain; charset=utf-8")

    routes = [
        Route("/healthz", health),
        Route("/api/register", register, methods=["POST"]), Route("/api/login", login, methods=["POST"]),
        Route("/api/forgot-password", forgot_password, methods=["POST"]),
        Route("/api/reset-password", reset_password, methods=["POST"]),
        Route("/api/logout", logout, methods=["POST"]), Route("/api/me", me),
        Route("/api/targets", list_targets), Route("/api/targets", add_target, methods=["POST"]),
        Route("/api/targets/{id:int}/history", target_history),
        Route("/api/targets/{id:int}", delete_target, methods=["DELETE"]),
        Route("/api/scans", list_scans), Route("/api/scans", create_scan, methods=["POST"]),
        Route("/api/scans/{id:int}", get_scan), Route("/api/scans/{id:int}/report.pdf", scan_pdf),
        Route("/api/scans/{id:int}/findings/{index:int}/explain", explain_finding),
        Route("/api/scans/{id:int}/explain-report", explain_report_endpoint),
        Route("/api/scans/{id:int}/findings/{index:int}/chat", chat_finding, methods=["POST"]),
        Route("/api/admin/stats", admin_stats), Route("/api/admin/users", admin_users),
        Route("/api/admin/incidents", admin_incidents),
        Route("/api/admin/targets", admin_targets),
        Route("/api/admin/targets/{id:int}/review", review_target, methods=["POST"]),
        Route("/api/payments", my_payments), Route("/api/payments", submit_payment, methods=["POST"]),
        Route("/api/admin/payments", admin_payments),
        Route("/api/admin/payments/{id:int}/screenshot", admin_payment_screenshot),
        Route("/api/admin/payments/{id:int}/review", review_payment, methods=["POST"]),
        Route("/.well-known/black-signal.txt", ownership_file),
        Route("/.well-known/security.txt", security_txt),
        Route("/api/config", site_config), Route("/ads.txt", ads_txt),
        Route("/robots.txt", robots_txt), Route("/sitemap.xml", sitemap_xml),
        Route("/", index), Mount("/static", StaticFiles(directory=static, check_dir=False))]

    app = Starlette(routes=routes)
    app.state.db, app.state.pool, app.state.cfg, app.state.monitor = db, pool, cfg, uptime_monitor

    csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    if cfg.adsense_client:  # widen only while approved ads are switched on
        g = "https://pagead2.googlesyndication.com https://partner.googleadservices.com https://tpc.googlesyndication.com https://www.googletagservices.com"
        csp = (f"default-src 'none'; script-src 'self' {g}; style-src 'self'; img-src 'self' data: https:; "
               f"connect-src 'self' https://pagead2.googlesyndication.com https://*.g.doubleclick.net https://*.google.com; "
               f"frame-src https://googleads.g.doubleclick.net https://tpc.googlesyndication.com https://*.safeframe.googlesyndication.com; "
               f"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    headers = {"Content-Security-Policy": csp,
               "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
               "Permissions-Policy": "camera=(), microphone=(), geolocation=()", "Cross-Origin-Opener-Policy": "same-origin",
               "Cross-Origin-Resource-Policy": "same-origin"}
    if cfg.production: headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    async def secured(scope, receive, send):
        async def _send(m):
            if m["type"] == "http.response.start":
                h = list(m.get("headers", []))
                h += [(k.lower().encode(), v.encode()) for k, v in headers.items()]
                if scope["path"].startswith("/api/"): h.append((b"cache-control", b"no-store"))
                m = {**m, "headers": h}
            await send(m)
        await app(scope, receive, _send if scope["type"] == "http" else send)
    secured.state = app.state
    return secured
