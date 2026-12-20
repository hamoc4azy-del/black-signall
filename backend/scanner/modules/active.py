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
    return out
