"""TEST ONLY. A deliberately insecure local site with HTTPS from a throwaway CA.
The scanner reaches it through injected resolve/connect functions; production has no such switch."""
import datetime as dt, ipaddress, os, socket, ssl, tempfile, threading
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from scanner.net import SafeFetcher

HOST, PUBLIC_IP = "demo.example.com", "93.184.215.14"
PAGE = b"""<html><body><form method=post action=/login><input type=password name=p></form>
<a href="/search?q=hello">search</a>
<a href="/order?id=42">order</a>
<a href="/fetch?url=https://example.com/x">fetch</a>
<script src="https://cdn.example.net/jquery-1.12.4.min.js"></script><script src="http://cdn.example.net/x.js"></script>
<script src="/app.js"></script></body></html>"""

def _cert(dirpath):
    now = dt.datetime.now(dt.timezone.utc)
    def build(name, key, issuer, issuer_key, ca, days):
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
             .not_valid_after(now + dt.timedelta(days=days))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False))
        if ca:
            b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
        else:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), False)
        return b.sign(issuer_key, hashes.SHA256())
    cak, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = build("Test CA", cak, "Test CA", cak, True, 30)
    leaf = build(HOST, key, "Test CA", cak, False, 20)
    pem = serialization.Encoding.PEM
    paths = {n: os.path.join(dirpath, n) for n in ("ca.pem", "leaf.pem", "key.pem")}
    open(paths["ca.pem"], "wb").write(ca.public_bytes(pem))
    open(paths["leaf.pem"], "wb").write(leaf.public_bytes(pem))
    open(paths["key.pem"], "wb").write(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return paths

class Handler(BaseHTTPRequestHandler):
    token_line = ""
    meta_tag = ""  # TEST ONLY: injected into the homepage <head> to exercise the meta-tag ownership check
    def log_message(self, *a): pass
    def version_string(self): return "Apache/2.4.1"
    def do_OPTIONS(self):
        self.send_response(204); self.send_header("Allow", "GET, TRACE"); self.end_headers()
    def do_GET(self):
        body, status, ctype = PAGE, 200, "text/html"
        if self.path == "/.env": body, ctype = b"DB_PASSWORD=topsecretvalue\nAPI_KEY=abc123\n", "text/plain"
        elif self.path == "/.git/HEAD": body, ctype = b"ref: refs/heads/main\n", "text/plain"
        elif self.path == "/app.js": body, ctype = b"const t='ghp_" + b"a" * 36 + b"';", "application/javascript"
        elif self.path == "/.well-known/black-signal.txt": body = Handler.token_line.encode()
        elif self.path.startswith("/search"):
            # TEST ONLY: deliberately vulnerable, so the active-probe module has something real to find.
            q = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0]
            if "'" in q:
                body = ("<html><body>You have an error in your SQL syntax; check the manual that "
                         "corresponds to your MySQL server version for q=" + q + "</body></html>").encode()
            else:
                body = ("<html><body>Results for: " + q + "</body></html>").encode()
        elif self.path != "/": body, status = b"<html>not found</html>", 404
        if self.path == "/" and Handler.meta_tag:
            body = body.replace(b"<body>", Handler.meta_tag.encode() + b"<body>")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if self.path == "/":
            self.send_header("Set-Cookie", "sid=supersecretsession; Path=/")
            if o := self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", o); self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers(); self.wfile.write(body)

def start():
    d = tempfile.mkdtemp(); p = _cert(d)
    os.environ["SSL_CERT_FILE"] = p["ca.pem"]
    ports = {}
    for scheme, port in (("http", 80), ("https", 443)):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if scheme == "https":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p["leaf.pem"], p["key.pem"])
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        srv.handle_error = lambda *a: None
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        ports[port] = srv.server_address[1]
    def factory(host, **kw):
        kw["delay"] = 0
        return SafeFetcher(host, resolve=lambda h, port: [PUBLIC_IP],
                           connect=lambda ip, port, t: socket.create_connection(("127.0.0.1", ports[port]), t), **kw)
    return factory

def dns_query(name, rtype):
    if rtype == "MX" and name == "demo.example.com": return ["000a00"]
    return []
