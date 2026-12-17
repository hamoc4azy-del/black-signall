"""A target can be scanned only after its owner proves control of it."""
from scanner import dnsclient
from scanner.net import SafeFetcher, FetchError, BlockedTarget

def proof(token): return f"black-signal-verify={token}"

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
    return None
