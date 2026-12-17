"""SSRF-safe networking. Every outbound scanner connection goes through here."""
import http.client, ipaddress, socket, ssl, threading, time
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

MAX_BODY = 512 * 1024
CONNECT_TIMEOUT = 6
ALLOWED_PORTS = {"http": 80, "https": 443}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".onion")
_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "192.88.99.0/24", "198.18.0.0/15",
    "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16", "fec0::/10", "::/96",
    "168.63.129.16/32")]

class BlockedTarget(Exception): pass
class FetchError(Exception): pass

def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if getattr(ip, "scope_id", None):
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if any(ip.version == n.version and ip in n for n in _EXTRA_BLOCKED):
        return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved

def normalize_host(host: str) -> str:
    """Accept only public DNS names. IP literals and internal names are refused."""
    host = (host or "").strip().rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise BlockedTarget("Invalid host name")
    labels = host.split(".")
    ok = set("abcdefghijklmnopqrstuvwxyz0123456789-")
    if len(host) > 253 or len(labels) < 2 or not all(
            0 < len(l) <= 63 and set(l) <= ok and l[0] != "-" and l[-1] != "-" for l in labels):
        raise BlockedTarget("Enter a public domain name such as example.com")
    if labels[-1].isdigit() or labels[-1].startswith("0x"):
        raise BlockedTarget("IP addresses are not accepted; use a domain name")
    if host.endswith(BLOCKED_SUFFIXES) or host == "localhost":
        raise BlockedTarget("Internal host names are blocked")
    return host

def system_resolve(host: str, port: int) -> list[str]:
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except OSError as e:
        raise FetchError(f"DNS resolution failed for {host}") from e

@dataclass
class Response:
    url: str
    status: int
    headers: list
    body: bytes
    ip: str
    truncated: bool = False

    def header(self, name):
        vals = [v for k, v in self.headers if k.lower() == name.lower()]
        return ", ".join(vals) if vals else None

    def header_all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

def deadline_guard(sock, seconds):
    """Hard wall-clock limit on a connection. Uses a duplicate handle because TLS wrapping
    detaches the original socket object. Returns a function that cancels the limit."""
    dup = sock.dup()
    def kill():
        try: dup.shutdown(socket.SHUT_RDWR)
        except OSError: pass
    timer = threading.Timer(seconds, kill); timer.daemon = True; timer.start()
    def stop():
        timer.cancel(); dup.close()
    return stop

class SafeFetcher:
    """Pinned to one authorized host. Resolves once, validates every answer, then
    connects to the validated IP only, so a second DNS answer (rebinding) is never used."""

    def __init__(self, host, max_requests=30, deadline_s=60, delay=0.1, resolve=system_resolve, connect=None):
        self.host = normalize_host(host)
        self.requests_left = max_requests
        self.deadline = time.monotonic() + deadline_s
        self.delay = delay
        self._resolve = resolve
        self._connect = connect or (lambda ip, port, timeout: socket.create_connection((ip, port), timeout))
        self._pins = {}

    def pinned_ips(self, port):
        if port not in self._pins:
            ips = self._resolve(self.host, port)
            if not ips or not all(is_public_ip(i) for i in ips):
                raise BlockedTarget(f"{self.host} resolves to a private, reserved or internal address")
            self._pins[port] = sorted(ips, key=lambda i: ":" in i)  # IPv4 first
        return self._pins[port]

    def open_socket(self, port):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or self.requests_left <= 0:
            raise FetchError("Scan time or request budget exhausted")
        self.requests_left -= 1
        time.sleep(self.delay)
        last = None
        for ip in self.pinned_ips(port)[:3]:
            try:
                return self._connect(ip, port, min(CONNECT_TIMEOUT, remaining)), ip
            except OSError as e:
                last = e
        raise FetchError(f"Could not connect to {self.host}:{port}") from last

    def _check_url(self, url):
        try:
            p = urlsplit(url)
            port = p.port
        except ValueError:
            raise BlockedTarget("Invalid URL")
        if p.scheme not in ALLOWED_PORTS or p.username or p.password:
            raise BlockedTarget("Only plain http(s) URLs are allowed")
        if port not in (None, ALLOWED_PORTS[p.scheme]):
            raise BlockedTarget("Only ports 80 and 443 are allowed")
        if normalize_host(p.hostname or "") != self.host:
            raise BlockedTarget("Redirect or URL leaves the authorized host")
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        if any(ord(c) <= 32 or ord(c) > 126 for c in path):
            raise BlockedTarget("Invalid characters in URL")
        return p.scheme, ALLOWED_PORTS[p.scheme], path

    def request(self, url, method="GET", headers=None, verify=True) -> Response:
        if method not in ("GET", "HEAD", "OPTIONS"):
            raise BlockedTarget("Only safe HTTP methods are allowed")
        scheme, port, path = self._check_url(url)
        sock, ip = self.open_socket(port)
        stop = deadline_guard(sock, 12)
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                if not verify:  # only to inspect a site whose certificate already failed validation
                    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=self.host)
            conn = http.client.HTTPConnection(self.host, port, timeout=CONNECT_TIMEOUT)
            conn.sock = sock
            h = {"Host": self.host, "User-Agent": "BlackSignal-VulnScope/1.0 (authorized security scan)",
                 "Accept": "text/html,*/*;q=0.8", "Accept-Encoding": "identity", "Connection": "close"}
            h.update(headers or {})
            conn.request(method, path, headers=h)
            r = conn.getresponse()
            body = r.read(MAX_BODY + 1)
            return Response(url, r.status, r.getheaders(), body[:MAX_BODY], ip, len(body) > MAX_BODY)
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise FetchError(f"Request to {url} failed: {type(e).__name__}") from e
        finally:
            stop()
            sock.close()

    def get_following(self, url, max_redirects=5, **kw):
        chain = []
        for _ in range(max_redirects + 1):
            r = self.request(url, **kw)
            chain.append(r)
            loc = r.header("location")
            if r.status not in (301, 302, 303, 307, 308) or not loc:
                return r, chain
            url = urljoin(url, loc)
            try:
                self._check_url(url)
            except BlockedTarget:
                return r, chain  # off-host redirect is never followed
        raise FetchError("Too many redirects")
