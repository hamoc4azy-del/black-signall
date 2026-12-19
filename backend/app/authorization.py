"""A target can be scanned only after its owner proves control of it."""
import re
from html import unescape
from scanner import dnsclient
from scanner.net import SafeFetcher, FetchError, BlockedTarget

def proof(token): return f"black-signal-verify={token}"

# Matches <meta name="black-signal-verify" content="..."> in either attribute order,
# single or double quotes. This mirrors how Google Search Console / Bing Webmaster
# Tools verification works: it still requires real control of the page's markup,
# it's just faster to add for anyone who can edit their site's <head> (no DNS
# propagation wait, no separate file to host). Two independent patterns (rather
# than one with backreferences across alternation branches) keep the quote
# matching for each attribute unambiguous.
_NAME_THEN_CONTENT = re.compile(
    r'<meta\s+(?:[^>]*?\s)?name\s*=\s*(["\'])black-signal-verify\1[^>]*?\scontent\s*=\s*(["\'])(?P<token>.*?)\2',
    re.IGNORECASE | re.DOTALL,
)
_CONTENT_THEN_NAME = re.compile(
    r'<meta\s+(?:[^>]*?\s)?content\s*=\s*(["\'])(?P<token2>.*?)\1[^>]*?\sname\s*=\s*(["\'])black-signal-verify\3',
    re.IGNORECASE | re.DOTALL,
)

def _meta_tokens(html):
    for pattern, name in ((_NAME_THEN_CONTENT, "token"), (_CONTENT_THEN_NAME, "token2")):
        for m in pattern.finditer(html):
            yield unescape(m.group(name).strip())

def check_ownership(host, token, dns_query=dnsclient.query, fetcher_factory=SafeFetcher):
    want = proof(token)
    try:
        if want in [t.strip() for t in dns_query(f"_blacksignal.{host}", "TXT")]:
            return "dns"
    except dnsclient.DNSError:
        pass
    try:
        r = fetcher_factory(host, max_requests=2, deadline_s=20).request(f"https://{host}/.well-known/black-signal.txt")
        if r.status == 200 and r.text.strip() == want:  # exact body; redirects are not accepted
            return "file"
    except (FetchError, BlockedTarget):
        pass
    try:
        r = fetcher_factory(host, max_requests=2, deadline_s=20).request(f"https://{host}/")
        if r.status == 200 and token in _meta_tokens(r.text):
            return "meta"
    except (FetchError, BlockedTarget):
        pass
    return None
