from dataclasses import dataclass, field
from . import dnsclient
from .models import finding, clean, SEVERITIES, priority_score, diff_key
from .modules import ALL
from .net import SafeFetcher, FetchError

@dataclass
class Context:
    host: str; fetcher: SafeFetcher; dns_query: object
    page: object = None; chain: list = field(default_factory=list); origin: str = ""
    cert_ok: bool = True; tls_info: dict = field(default_factory=dict); errors: list = field(default_factory=list)

class ScanFailed(Exception): pass

def run_scan(host, progress=lambda pct, label: None, fetcher=None, dns_query=dnsclient.query):
    fetcher = fetcher or SafeFetcher(host, max_requests=55, deadline_s=90)
    ctx = Context(fetcher.host, fetcher, dns_query)
    findings = []
    progress(5, "Resolving and connecting")
    https_resp = http_resp = None
    try:
        https_resp = fetcher.get_following(f"https://{ctx.host}/")
    except FetchError as e:
        ctx.errors.append(str(e))
        try:  # inspect a site with a broken certificate; no credentials are ever sent
            https_resp = fetcher.get_following(f"https://{ctx.host}/", verify=False)
        except FetchError:
            pass
    try:
        http_resp = fetcher.get_following(f"http://{ctx.host}/")
    except FetchError as e:
        ctx.errors.append(str(e))
    if not https_resp and not http_resp:
        raise ScanFailed("The site did not answer on port 443 or 80.")
    ctx.page, ctx.chain = https_resp or http_resp
    ctx.origin = f"{ctx.page.url.split('://')[0]}://{ctx.host}"
    if not https_resp:
        findings.append(finding("no_https", "transport", f"https://{ctx.host}/ could not be reached while http:// responded."))
    elif http_resp:
        final, chain = http_resp
        loc = chain[-1].header("location") or ""
        if not any(c.url.startswith("https://") for c in chain) and not loc.startswith("https://"):
            findings.append(finding("http_no_redirect", "transport", f"GET http://{ctx.host}/ ended with status {final.status} without redirecting to HTTPS."))
    if ctx.page.status in (301, 302, 303, 307, 308):
        ctx.errors.append(f"The site redirects to another host ({ctx.page.header('location')}); add and verify that host to scan its pages.")
    done = []
    for i, (label, mod) in enumerate(ALL):
        progress(10 + i * 85 // len(ALL), label)
        try:
            findings += mod.run(ctx)
            done.append(label)
        except Exception as e:  # one failing module must not lose the others
            ctx.errors.append(f"{label} module failed: {type(e).__name__}")
    findings.sort(key=priority_score, reverse=True)
    progress(100, "Complete")
    out = [f.to_dict() for f in findings]
    for f, d in zip(findings, out):
        d["priority"] = priority_score(f)
    return {"findings": out, "summary": summarize(findings), "tls": ctx.tls_info,
            "modules_completed": done, "notes": [clean(e, 300) for e in ctx.errors], "scanned_url": clean(ctx.page.url)}

def diff_against(result, previous):
    """Tag each current finding 'new' or 'persisting' against a prior scan's result,
    and list findings that were present before but are gone now (resolved)."""
    prev_findings = (previous or {}).get("findings") or []
    prev_keys = {diff_key(f) for f in prev_findings}
    cur_keys = set()
    for f in result["findings"]:
        k = diff_key(f)
        cur_keys.add(k)
        f["status"] = "persisting" if k in prev_keys else "new"
    result["resolved"] = [f for f in prev_findings if diff_key(f) not in cur_keys]
    return result

def summarize(findings):
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
    weight = {"Critical": 40, "High": 20, "Medium": 8, "Low": 3, "Informational": 0}
    penalty = sum(weight[f.severity] * (1 if f.confidence == "confirmed" else 0.5) for f in findings)
    return {"counts": counts, "score": max(0, round(100 - penalty)),
            "confirmed": sum(f.confidence == "confirmed" for f in findings),
            "potential": sum(f.confidence == "potential" for f in findings)}
