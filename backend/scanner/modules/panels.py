"""Passive discovery only: checks whether common admin/login/management paths exist,
by comparing their response to this host's own baseline 404. Never submits credentials,
never guesses passwords, never brute-forces anything."""
import re, secrets
from ..models import finding
from ..net import FetchError

# Common administrative, CMS and management entry points. Detection only; no login attempted.
PATHS = [
    "/admin", "/admin/", "/administrator", "/wp-admin/", "/wp-login.php", "/manager/html",
    "/phpmyadmin/", "/pma/", "/adminer.php", "/cpanel", "/webmail", "/portainer",
    "/.well-known/traffic-advice", "/server-info", "/actuator", "/actuator/health",
    "/console", "/jenkins", "/grafana", "/kibana", "/_profiler", "/debug",
    "/api/admin", "/admin/login", "/login", "/signin", "/user/login",
]

def _baseline(ctx):
    probe = f"/blacksignal-{secrets.token_hex(6)}-missing"
    try:
        r = ctx.fetcher.request(ctx.origin + probe)
        return r.status, len(r.body)
    except FetchError:
        return None

def run(ctx):
    base = _baseline(ctx)
    if base is None:
        ctx.errors.append("Admin-panel discovery skipped: could not establish a baseline response.")
        return []
    base_status, base_len = base
    out, M, seen_titles = [], "panels", set()
    for path in PATHS:
        try:
            r = ctx.fetcher.request(ctx.origin + path)
        except FetchError:
            continue
        # A path "exists" only when it clearly differs from this host's own 404 behaviour.
        differs_status = r.status != base_status and r.status in (200, 201, 301, 302, 303, 307, 308, 401, 403)
        differs_len = r.status == base_status and base_len > 0 and abs(len(r.body) - base_len) > max(40, base_len // 4)
        if not (differs_status or differs_len):
            continue
        title = re.search(rb"<title[^>]*>([^<]{0,120})</title>", r.body, re.I)
        label = title.group(1).decode("utf-8", "replace").strip() if title else ""
        if label.lower() in seen_titles:
            continue  # same page served for several paths (e.g. a catch-all) -> not meaningful
        if label:
            seen_titles.add(label.lower())
        ev = f"GET {ctx.origin}{path} -> {r.status} (baseline 404-equivalent was {base_status}, {base_len} bytes; this response {len(r.body)} bytes)"
        if label:
            ev += f"; page title: {label[:120]}"
        out.append(finding("panel_found", M, ev, name=f"Possible management interface at {path}"))
    return out
