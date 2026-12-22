"""Safe, non-destructive active checks.

Everything else in this scanner is passive: it reads what the site already sends.
This module is the one exception, and it stays deliberately narrow -- a handful of
harmless GET requests to see whether a query parameter is (a) reflected into the page
without HTML-encoding, or (b) able to trigger a database error message. Both are
well-known, non-destructive detection techniques used by mainstream DAST tools
(e.g. Burp's passive/light-active scan, OWASP ZAP). Neither one executes any script,
reads or changes any data, or sends anything beyond a plain GET -- SafeFetcher refuses
every other HTTP method, so there is no path from here to an actual exploit.

Every finding here is reported with confidence="potential": a reflected marker or an
error signature is strong *evidence*, not proof the issue is exploitable, and the
catalog text for both says so explicitly and tells the reader what manual check to run.

Two more checks below (IDOR and SSRF) are pattern-only, over links already on the page --
no probe, no extra request. Properly testing either one needs something this scanner
deliberately does not have: a second real user account to test object ownership across
(IDOR), or an outbound callback listener that would mean routing the target's traffic to a
third party by default (SSRF). So these two only flag a *risk surface* worth a human
looking at, never a claim that the bug is present.
"""
import re, secrets
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ..models import finding
from ..net import FetchError

MAX_PARAMS = 3  # total query parameters probed per scan; keeps this inside the shared request budget

SQL_ERROR_SIGNS = [
    r"SQL syntax.*MySQL", r"Warning.*\Wmysqli?_", r"valid MySQL result",
    r"PostgreSQL.*ERROR", r"pg_query\(\)\s*:", r"pg_exec\(\)\s*:",
    r"Driver.*SQL[\-_ ]*Server", r"OLE DB.*SQL Server", r"Unclosed quotation mark",
    r"SQLite3?::", r"SQLite\.Exception", r"System\.Data\.SQLite\.SQLiteException",
    r"ORA-\d{5}", r"Oracle[- ]error", r"Microsoft OLE DB Provider for ODBC Drivers",
]
_SQL_RE = re.compile("|".join(SQL_ERROR_SIGNS), re.I)

# IDOR and SSRF, unlike the two checks above, need either a second authenticated account or
# an outbound callback listener to actually test -- neither of which this scanner has or
# should build (a listener would mean sending the target's responses to a third party by
# default). So these two are pure pattern matches over links already on the page, with no
# extra requests and no probe: a risk *surface*, reported at confidence="potential" with
# catalog text that says plainly a manual test is needed, never a claim the bug is present.
_IDOR_RE = re.compile(r'[?&](?:id|uid|user_id|account_id|order_id|invoice_id|doc(?:ument)?_id|'
                      r'file_id|customer_id|record_id)=(\d+)\b', re.I)
_SSRF_PARAM_NAMES = {"url", "uri", "link", "target", "dest", "destination", "redirect", "next",
                     "return", "continue", "callback", "webhook", "feed", "src", "path", "image",
                     "img", "file", "download", "proxy", "fetch", "out", "endpoint"}


def _risk_surface_findings(ctx):
    out, idor_ev, ssrf_ev = [], None, None
    for m in re.finditer(r'<a\b[^>]+href=["\']([^"\']+)["\']', ctx.page.text, re.I):
        href = m.group(1)
        if idor_ev is None and _IDOR_RE.search(href):
            idor_ev = href
        if ssrf_ev is None:
            try:
                qs = parse_qsl(urlsplit(urljoin(ctx.page.url, href)).query, keep_blank_values=True)
            except ValueError:
                qs = []
            if any(k.lower() in _SSRF_PARAM_NAMES for k, _ in qs):
                ssrf_ev = href
        if idor_ev and ssrf_ev:
            break
    if idor_ev:
        out.append(finding("idor_risk_surface", "active",
            f"Link with a plain, sequential-looking numeric identifier: {idor_ev}", confidence="potential"))
    if ssrf_ev:
        out.append(finding("ssrf_risk_surface", "active",
            f"Link with a parameter name commonly used to pass a server-fetched URL: {ssrf_ev}", confidence="potential"))
    return out


def _query_links(ctx):
    """A tiny, fixed sample of same-origin URLs that carry a query string: the page's
    own URL if it has one, plus links the homepage itself points to. Not a crawl."""
    urls, seen = [], set()
    if urlsplit(ctx.page.url).query:
        urls.append(ctx.page.url)
        seen.add(ctx.page.url)
    for m in re.finditer(r'<a\b[^>]+href=["\']([^"\']+)["\']', ctx.page.text, re.I):
        try:
            u = urljoin(ctx.page.url, m.group(1))
        except ValueError:
            continue
        if u in seen or not urlsplit(u).query or not u.startswith(ctx.origin):
            continue
        seen.add(u); urls.append(u)
        if len(urls) >= 6:
            break
    return urls


def _with_param(url, name, value):
    p = urlsplit(url)
    q = [(k, value if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), p.fragment))


def run(ctx):
    out, M = [], "active"
    params, seen_names = [], set()
    for url in _query_links(ctx):
        for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if (url, name) in seen_names:
                continue
            seen_names.add((url, name)); params.append((url, name))
            if len(params) >= MAX_PARAMS:
                break
        if len(params) >= MAX_PARAMS:
            break

    baselines, xss_found, sqli_found = {}, False, False
    for url, name in params:
        if xss_found and sqli_found:
            break
        if url not in baselines:
            try:
                baselines[url] = ctx.fetcher.request(url).text
            except FetchError:
                baselines[url] = ""

        if not xss_found:
            marker = "bsx" + secrets.token_hex(4)
            probe = f"\"'><{marker}"
            try:
                r = ctx.fetcher.request(_with_param(url, name, probe))
            except FetchError:
                r = None
            if r is not None and probe in r.text:
                out.append(finding("reflected_input_unescaped", M,
                    f"GET {url} with '{name}' set to a probe value containing <, >, \" and ' came back "
                    f"with that exact text un-encoded in the HTML body.", confidence="potential"))
                xss_found = True

        if not sqli_found:
            try:
                r = ctx.fetcher.request(_with_param(url, name, "'"))
            except FetchError:
                r = None
            if r is not None and _SQL_RE.search(r.text) and not _SQL_RE.search(baselines[url]):
                out.append(finding("sql_error_signature", M,
                    f"GET {url} with '{name}' set to a single quote produced a database error message "
                    f"that the identical request without the quote did not.", confidence="potential"))
                sqli_found = True

    out.extend(_risk_surface_findings(ctx))
    return out
