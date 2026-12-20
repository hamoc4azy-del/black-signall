import re
from ..models import finding
from ..net import FetchError

SECRETS = [("AWS access key id", r"\bAKIA[0-9A-Z]{16}\b"), ("private key block", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
           ("live payment secret key", r"\bsk_live_[0-9a-zA-Z]{20,}\b"), ("GitHub token", r"\bghp_[0-9A-Za-z]{36}\b")]
TRACES = r"Traceback \(most recent call last\)|Fatal error</b>:.{0,200}on line <b>|at [\w.$]+\([\w]+\.java:\d+\)"

def _env_keys(text):
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    keys = [m.group(1) for l in lines if (m := re.match(r"^(?:export )?([A-Z][A-Z0-9_]{2,})=", l))]
    return keys if keys and len(keys) >= max(1, len(lines) // 2) else []

# path -> (finding, matcher returning evidence text or None). Content must match; a 200 alone is never enough.
PROBES = [
 ("/.git/HEAD", "git_exposed", lambda t: "body starts with a git ref" if re.match(r"(ref: refs/|[0-9a-f]{40}\s*$)", t) else None),
 ("/.env", "env_exposed", lambda t: ("variable names (values not recorded): " + ", ".join(_env_keys(t)[:8])) if not t.lstrip().startswith("<") and _env_keys(t) else None),
 ("/server-status", "server_status", lambda t: "page contains 'Apache Server Status'" if "Apache Server Status for" in t else None),
 ("/phpinfo.php", "phpinfo", lambda t: "page contains phpinfo() output" if "<title>phpinfo()</title>" in t or "PHP Credits" in t and "PHP Version" in t else None),
]

def run(ctx):
    out, M, r = [], "exposure", ctx.page
    for path, key, match in PROBES:
        try:
            p = ctx.fetcher.request(ctx.origin + path)
        except FetchError as e:
            ctx.errors.append(f"Probe {path} not completed: {e}")
            continue
        if p.status == 200 and (ev := match(p.text)):
            out.append(finding(key, M, f"GET {ctx.origin}{path} returned 200; {ev}."))
    body = r.text
    hits = [n for n, rx in SECRETS if re.search(rx, body)]
    if hits:
        out.append(finding("secret_in_page", M, f"Pattern(s) matched in {r.url}: {', '.join(hits)} (value not recorded)."))
    # Secrets often leak in bundled JS rather than the raw HTML; check a handful of
    # same-origin scripts the home page itself loads.
    checked = 0
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body, re.I)[:12]:
        if checked >= 5:
            break
        url = src if src.startswith("http") else ctx.origin + (src if src.startswith("/") else "/" + src)
        if not url.startswith(ctx.origin):
            continue  # third-party/CDN scripts are out of scope for this check
        try:
            j = ctx.fetcher.request(url)
        except FetchError:
            continue
        checked += 1
        jhits = [n for n, rx in SECRETS if re.search(rx, j.text)]
        if jhits:
            out.append(finding("secret_in_page", M, f"Pattern(s) matched in {url}: {', '.join(jhits)} (value not recorded)."))
    if re.search(TRACES, body, re.S):
        out.append(finding("stack_trace", M, f"A stack-trace signature appears in the response from {r.url}."))
    if "<title>Index of /" in body:
        out.append(finding("dir_listing", M, f"{r.url} shows a generated 'Index of /' listing."))
    try:
        s = ctx.fetcher.request(ctx.origin + "/.well-known/security.txt")
        if s.status == 404:
            out.append(finding("security_txt", M, f"GET {ctx.origin}/.well-known/security.txt returned 404."))
    except FetchError:
        pass
    return out
