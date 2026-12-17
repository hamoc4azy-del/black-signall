import re
from ..models import finding

def run(ctx):
    r = ctx.page
    out, M = [], "headers"
    def add(key, ev=None, **kw):
        out.append(finding(key, M, ev or f"GET {r.url} returned {r.status} without this header.", **kw))
    if r.url.startswith("https://"):
        h = r.header("strict-transport-security")
        if not h: add("hsts_missing")
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", h, re.I)
            if not m or int(m.group(1)) < 15552000: add("hsts_weak", f"Strict-Transport-Security: {h}")
    csp = r.header("content-security-policy")
    if not csp: add("csp_missing")
    else:
        d = {p.split()[0].lower(): p.split()[1:] for p in csp.split(";") if p.split()}
        src = d.get("script-src", d.get("default-src"))
        strict = src and any(s.startswith(("'nonce-", "'sha")) for s in src)
        if src is None or "*" in src or "'unsafe-eval'" in src or ("'unsafe-inline'" in src and not strict):
            add("csp_weak", f"Content-Security-Policy: {csp}")
    if (r.header("x-content-type-options") or "").strip().lower() != "nosniff": add("xcto_missing")
    if not r.header("x-frame-options") and "frame-ancestors" not in (csp or "").lower(): add("frame_missing")
    if not r.header("referrer-policy"): add("referrer_missing")
    if not r.header("permissions-policy"): add("permissions_missing")
    leaks = [f"{n}: {r.header(n)}" for n in ("server", "x-powered-by", "x-aspnet-version")
             if r.header(n) and re.search(r"\d+\.\d+", r.header(n))]
    if leaks: add("version_disclosure", "; ".join(leaks))
    return out
