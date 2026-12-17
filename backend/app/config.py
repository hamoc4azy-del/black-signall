import os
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

    @classmethod
    def from_env(cls):
        e = os.environ
        if not e.get("DATABASE_URL"):
            raise SystemExit("DATABASE_URL is required")
        prod = e.get("APP_ENV", "production") != "development"
        origin = (e.get("PUBLIC_ORIGIN") or e.get("RENDER_EXTERNAL_URL") or "").rstrip("/")
        if prod and not origin.startswith("https://"):
            raise SystemExit("PUBLIC_ORIGIN must be an https:// URL in production")
        return cls(e["DATABASE_URL"], prod, origin, e.get("ALLOW_REGISTRATION", "true") == "true",
                   int(e.get("TRUSTED_PROXY_HOPS", "0")), e.get("ANTHROPIC_API_KEY", ""),
                   e.get("AI_MODEL", "claude-haiku-5-5"))
