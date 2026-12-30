import os, re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

_NO_TLS_NEEDED = {"db", "localhost", "127.0.0.1"}  # "db" matches docker-compose.yml's service
# name: traffic to it never leaves the "internal: true" Docker network in the first place.

def _require_tls(url):
    """Defense in depth: in production, never connect to Postgres without TLS, even if
    whoever set DATABASE_URL forgot sslmode -- a hosted provider (Neon, Render) already
    defaults to this, but a self-hosted database on a reachable host might not. Leaves an
    explicit, stronger sslmode (verify-full, etc.) alone; only fills in the gap when
    nothing was set. Skipped for the docker-compose/local-Postgres case above, where the
    traffic never reaches a network TLS would protect against."""
    p = urlsplit(url)
    if p.hostname in _NO_TLS_NEEDED:
        return url
    q = dict(parse_qsl(p.query))
    if "sslmode" not in q:
        q["sslmode"] = "require"
        p = p._replace(query=urlencode(q))
    return urlunsplit(p)

@dataclass
class Config:
    database_url: str
    production: bool = True
    public_origin: str = ""
    allow_registration: bool = True
    proxy_hops: int = 0
    anthropic_key: str = ""
    ai_model: str = "claude-haiku-5-5"
    contact_email: str = ""
    adsense_client: str = ""   # only set when ads are approved and enabled
    adsense_slot: str = ""
    inline_scans: bool = False  # serverless hosts stop background work after the response
    admin_emails: frozenset = frozenset()  # granted the admin role on register/login; see ADMIN_EMAILS
    monitor_enabled: bool = False  # 24/7 uptime monitor; needs a long-lived process (not Vercel)
    monitor_interval_seconds: int = 60
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    alert_email_to: str = ""
    payment_receive_number: str = ""  # shown to users as where to send a manual transfer
    bootstrap_secret: str = ""  # TEMPORARY: see main.py's bootstrap_admin_password

    @classmethod
    def from_env(cls):
        e = os.environ
        if not e.get("DATABASE_URL"):
            raise SystemExit("DATABASE_URL is required")
        prod = e.get("APP_ENV", "production") != "development"
        vercel = bool(e.get("VERCEL"))
        vercel_host = e.get("VERCEL_PROJECT_PRODUCTION_URL")
        origin = (e.get("PUBLIC_ORIGIN") or e.get("RENDER_EXTERNAL_URL")
                  or (f"https://{vercel_host}" if vercel_host else "")).rstrip("/")
        if prod and not origin.startswith("https://"):
            raise SystemExit("PUBLIC_ORIGIN must be an https:// URL in production")
        db_url = _require_tls(e["DATABASE_URL"]) if prod else e["DATABASE_URL"]
        cfg = cls(db_url, prod, origin, e.get("ALLOW_REGISTRATION", "true") == "true",
                   int(e.get("TRUSTED_PROXY_HOPS", "1" if vercel else "0")), e.get("ANTHROPIC_API_KEY", ""),
                   e.get("AI_MODEL", "claude-haiku-5-5"), inline_scans=vercel)
        # Ads stay off unless ADS_ENABLED=true AND both ids are well-formed (they end up in HTML and CSP).
        email = e.get("CONTACT_EMAIL", "").strip()
        cfg.contact_email = email if re.fullmatch(r"[^@\s<>\"']+@[^@\s<>\"']+\.[A-Za-z]{2,}", email) else ""
        client, slot = e.get("ADSENSE_CLIENT", "").strip(), e.get("ADSENSE_SLOT", "").strip()
        if e.get("ADS_ENABLED") == "true" and re.fullmatch(r"ca-pub-\d{10,20}", client) and re.fullmatch(r"\d{6,20}", slot):
            cfg.adsense_client, cfg.adsense_slot = client, slot
        cfg.admin_emails = frozenset(a.strip().lower() for a in e.get("ADMIN_EMAILS", "").split(",") if a.strip())
        # On, by default, wherever the process actually stays alive between requests (Render,
        # a VPS, Docker Compose); never on Vercel, where a background thread would be killed
        # the instant the request that started it finishes. Either way, an explicit
        # UPTIME_MONITOR_ENABLED always wins, so it can be turned off (or forced on somewhere
        # unusual) without a code change.
        cfg.monitor_enabled = e["UPTIME_MONITOR_ENABLED"] == "true" if "UPTIME_MONITOR_ENABLED" in e else (prod and not vercel)
        cfg.monitor_interval_seconds = int(e.get("UPTIME_MONITOR_INTERVAL_SECONDS", "60"))
        cfg.telegram_bot_token = e.get("TELEGRAM_BOT_TOKEN", "").strip()
        cfg.telegram_chat_id = e.get("TELEGRAM_CHAT_ID", "").strip()
        cfg.smtp_host = e.get("SMTP_HOST", "").strip()
        cfg.smtp_port = int(e.get("SMTP_PORT", "587"))
        cfg.smtp_user = e.get("SMTP_USER", "").strip()
        cfg.smtp_password = e.get("SMTP_PASSWORD", "")
        cfg.alert_email_to = e.get("ALERT_EMAIL_TO", "").strip()
        cfg.payment_receive_number = e.get("PAYMENT_RECEIVE_NUMBER", "").strip()
        cfg.bootstrap_secret = e.get("BOOTSTRAP_SECRET", "").strip()
        return cfg
