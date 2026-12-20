from ..models import finding
from ..net import FetchError

PROBE = "https://blacksignal-origin-probe.invalid"

def run(ctx):
    out, M = [], "misconfig"
    try:
        r = ctx.fetcher.request(ctx.page.url, headers={"Origin": PROBE})
        acao = r.header("access-control-allow-origin")
        creds = (r.header("access-control-allow-credentials") or "").lower() == "true"
        ev = f"Request with Origin {PROBE} got Access-Control-Allow-Origin: {acao}; credentials={creds}."
        if acao == PROBE and creds:
            out.append(finding("cors_credentials", M, ev))
        elif acao == "*":
            out.append(finding("cors_any", M, ev))
        elif acao == PROBE and "origin" not in (r.header("vary") or "").lower():
            out.append(finding("cors_no_vary", M,
                f"Access-Control-Allow-Origin reflects the request Origin ({PROBE}) with no 'Vary: Origin' header, "
                f"so a caching layer in front of the site could serve one visitor's CORS response to another."))
        rn = ctx.fetcher.request(ctx.page.url, headers={"Origin": "null"})
        if (rn.header("access-control-allow-origin") == "null"
                and (rn.header("access-control-allow-credentials") or "").lower() == "true"):
            out.append(finding("cors_null_origin", M,
                "Request with Origin: null got Access-Control-Allow-Origin: null; credentials=true -- a sandboxed "
                "iframe or a local file can send this Origin and would be treated as a trusted, logged-in caller."))
        o = ctx.fetcher.request(ctx.page.url, method="OPTIONS")
        allow = o.header("allow") or ""
        if "TRACE" in allow.upper(): out.append(finding("trace_allowed", M, f"OPTIONS {ctx.page.url} returned Allow: {allow}"))
    except FetchError as e:
        ctx.errors.append(f"Misconfiguration checks incomplete: {e}")
    return out
