import os, re
from dataclasses import dataclass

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
        cfg = cls(e["DATABASE_URL"], prod, origin, e.get("ALLOW_REGISTRATION", "true") == "true",
                   int(e.get("TRUSTED_PROXY_HOPS", "1" if vercel else "0")), e.get("ANTHROPIC_API_KEY", ""),
                   e.get("AI_MODEL", "claude-haiku-5-5"), inline_scans=vercel)
        # Ads stay off unless ADS_ENABLED=true AND both ids are well-formed (they end up in HTML and CSP).
        email = e.get("CONTACT_EMAIL", "").strip()
        cfg.contact_email = email if re.fullmatch(r"[^@\s<>\"']+@[^@\s<>\"']+\.[A-Za-z]{2,}", email) else ""
        client, slot = e.get("ADSENSE_CLIENT", "").strip(), e.get("ADSENSE_SLOT", "").strip()
        if e.get("ADS_ENABLED") == "true" and re.fullmatch(r"ca-pub-\d{10,20}", client) and re.fullmatch(r"\d{6,20}", slot):
            cfg.adsense_client, cfg.adsense_slot = client, slot
        cfg.admin_emails = frozenset(a.strip().lower() for a in e.get("ADMIN_EMAILS", "").split(",") if a.strip())
        return cfg
