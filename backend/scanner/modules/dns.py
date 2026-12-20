from ..dnsclient import DNSError
from ..models import finding

def _parents(host):
    l = host.split(".")
    return [".".join(l[i:]) for i in range(len(l) - 1)]

# CNAME suffix -> a short substring that provider's "nothing claimed here" page contains.
# A dangling CNAME (pointing at one of these services but nothing provisioned
# there any more) lets anyone sign up for that service and claim the subdomain.
TAKEOVER_SIGNATURES = [
 (".github.io", "there isn't a github pages site here"),
 (".herokuapp.com", "no such app"),
 (".s3.amazonaws.com", "nosuchbucket"), (".s3-website", "nosuchbucket"),
 (".azurewebsites.net", "web site not found"),
 (".netlify.app", "not found - request id"),
 (".surge.sh", "project not found"),
 (".wordpress.com", "do you want to register"),
 (".zendesk.com", "help center closed"),
 (".fastly.net", "fastly error: unknown domain"),
]

def _takeover_check(host, cname_lookup, page_text):
    try:
        targets = cname_lookup(host, "CNAME")
    except DNSError:
        return None
    for target in targets:
        t = target.lower().rstrip(".")
        for suffix, sig in TAKEOVER_SIGNATURES:
            if t.endswith(suffix) and sig in (page_text or "").lower():
                return f"{host} CNAME -> {target}; the page body matches the '{sig}' signature a {suffix.lstrip('.')} shows for an unclaimed resource."
    return None

def run(ctx):
    out, M, host = [], "dns", ctx.host
    q = ctx.dns_query
    base = host[4:] if host.startswith("www.") else host
    def first(names, rtype, pred=lambda v: True):
        for n in names:
            v = [x for x in q(n, rtype) if pred(x)]
            if v: return n, v
        return None, []
    try:
        mx = q(base, "MX")
        spf = [t for t in q(base, "TXT") if t.lower().startswith("v=spf1")]
        if spf and "+all" in spf[0].split():
            out.append(finding("spf_permissive", M, f"TXT {base}: {spf[0]}"))
        elif not spf and mx:
            out.append(finding("spf_missing", M, f"{base} has MX records but its TXT records contain no v=spf1 entry."))
        _, dmarc = first([f"_dmarc.{n}" for n in _parents(base)], "TXT", lambda t: t.lower().startswith("v=dmarc1"))
        if not dmarc and mx:
            out.append(finding("dmarc_missing", M, f"{base} has MX records; no DMARC TXT record at _dmarc.{base} or parents."))
        elif dmarc and "p=none" in dmarc[0].replace(" ", "").lower().split(";"):
            out.append(finding("dmarc_none", M, f"DMARC record: {dmarc[0]}"))
        if not first(_parents(base), "CAA")[1]:
            out.append(finding("caa_missing", M, f"CAA queries for {', '.join(_parents(base))} returned no records."))
        if not first(_parents(base), "DS")[1]:
            out.append(finding("dnssec_missing", M, f"DS queries for {', '.join(_parents(base))} returned no records."))
        if (ev := _takeover_check(host, q, ctx.page.text)):
            out.append(finding("subdomain_takeover_risk", M, ev, confidence="potential"))
    except DNSError as e:
        ctx.errors.append(f"DNS checks incomplete: {e}")
    return out
