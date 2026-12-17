from ..dnsclient import DNSError
from ..models import finding

def _parents(host):
    l = host.split(".")
    return [".".join(l[i:]) for i in range(len(l) - 1)]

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
    except DNSError as e:
        ctx.errors.append(f"DNS checks incomplete: {e}")
    return out
