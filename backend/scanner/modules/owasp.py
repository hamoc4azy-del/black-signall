import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from ..models import finding

class _Page(HTMLParser):
    def __init__(self):
        super().__init__(); self.forms, self.res, self._f = [], [], None
    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "form":
            self._f = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "password": False, "token": False}
            self.forms.append(self._f)
        elif tag == "input" and self._f:
            if a.get("type", "").lower() == "password": self._f["password"] = True
            if re.search(r"csrf|token|nonce", a.get("name", ""), re.I): self._f["token"] = True
        elif tag in ("script", "iframe") and a.get("src"):
            self.res.append((tag, a["src"], "integrity" in a))
    def handle_endtag(self, tag):
        if tag == "form": self._f = None

def run(ctx):
    r, out, M = ctx.page, [], "owasp"
    if "html" not in (r.header("content-type") or "html"): return out
    p = _Page(); p.feed(r.text[:300_000])
    https = r.url.startswith("https://")
    seen = set()
    def add(key, ev):
        if key not in seen:
            seen.add(key); out.append(finding(key, M, ev))
    for f in p.forms:
        try: target = urljoin(r.url, f["action"])
        except ValueError: continue
        if f["password"] and (not https or target.startswith("http://")):
            add("password_http", f"Password form on {r.url} submits to {target}.")
        if f["method"] == "post" and not f["token"]:
            add("csrf_token", f"POST form on {r.url} (action '{f['action']}') has no field named like a CSRF token.")
    for tag, src, sri in p.res:
        try:
            u = urljoin(r.url, src); host = urlsplit(u).hostname
        except ValueError: continue
        if https and u.startswith("http://"): add("mixed_content", f"<{tag} src=\"{src}\"> on {r.url}")
        if tag == "script" and host and host != ctx.host and not sri:
            add("sri_missing", f"<script src=\"{src}\"> has no integrity attribute.")
        m = re.search(r"jquery[-./@]v?([12])\.(\d+)\.(\d+)", src, re.I)
        if tag == "script" and m: add("old_library", f"Script URL indicates jQuery {m[1]}.{m[2]}.{m[3]}: {src}")
    return out
