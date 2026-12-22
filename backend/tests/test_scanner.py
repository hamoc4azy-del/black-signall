import pytest, socket, struct
from scanner import dnsclient
from scanner.engine import run_scan
from scanner.models import finding
from scanner.net import SafeFetcher, BlockedTarget, is_public_ip, normalize_host
from tests import fakesite

@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.100.100.200",
    "0.0.0.0", "224.0.0.1", "255.255.255.255", "168.63.129.16", "::1", "::", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1",
    "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "not-an-ip"])
def test_internal_addresses_blocked(ip):
    assert not is_public_ip(ip)

@pytest.mark.parametrize("ip", ["93.184.215.14", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_addresses_allowed(ip):
    assert is_public_ip(ip)

@pytest.mark.parametrize("h", ["localhost", "127.0.0.1", "2130706433", "0x7f.0.0.1", "127.1", "[::1]", "metadata.google.internal",
    "printer.local", "intranet", "a b.com", "example.com\r\nX: y", "-a.com", ""])
def test_bad_hosts_rejected(h):
    with pytest.raises(BlockedTarget): normalize_host(h)

def test_private_dns_answer_never_connected():
    called = []
    for answers in (["127.0.0.1"], ["93.184.215.14", "10.0.0.1"]):
        f = SafeFetcher("evil.example.com", resolve=lambda h, p: answers, connect=lambda *a: called.append(a), delay=0)
        with pytest.raises(BlockedTarget): f.request("http://evil.example.com/")
    assert not called

def test_rebinding_is_ignored_because_first_answer_is_pinned():
    answers = iter([["93.184.215.14"], ["127.0.0.1"]])
    f = SafeFetcher("evil.example.com", resolve=lambda h, p: next(answers), delay=0)
    assert f.pinned_ips(80) == ["93.184.215.14"] == f.pinned_ips(80)

@pytest.mark.parametrize("url", ["http://other.com/", "http://evil.example.com:8080/", "file:///etc/passwd",
    "http://u:p@evil.example.com/", "gopher://evil.example.com/", "http://169.254.169.254/", "http://evil.example.com/a b"])
def test_disallowed_urls(url):
    f = SafeFetcher("evil.example.com", resolve=lambda *a: ["93.184.215.14"], delay=0)
    with pytest.raises(BlockedTarget): f.request(url)

def test_unsafe_methods_refused():
    with pytest.raises(BlockedTarget): SafeFetcher("a.example.com").request("https://a.example.com/", method="POST")

def test_off_host_redirect_not_followed():
    f = SafeFetcher("a.example.com", delay=0)
    from scanner.net import Response
    calls = []
    f.request = lambda url, **kw: calls.append(url) or Response(url, 302, [("Location", "http://127.0.0.1/admin")], b"", "x")
    r, chain = f.get_following("http://a.example.com/")
    assert calls == ["http://a.example.com/"] and r.status == 302

def test_no_finding_without_evidence():
    with pytest.raises(ValueError): finding("csp_missing", "x", "  ")

def test_full_scan_against_insecure_site():
    res = run_scan(fakesite.HOST, fetcher=fakesite.start()(fakesite.HOST), dns_query=fakesite.dns_query)
    ids = {f["id"] for f in res["findings"]}
    for expected in ["env_exposed", "git_exposed", "cors_credentials", "cors_null_origin", "cookie_secure", "cookie_httponly",
                     "hsts_missing", "csp_missing", "http_no_redirect", "cert_expiring", "old_library", "mixed_content",
                     "trace_allowed", "spf_missing", "dmarc_missing", "version_disclosure", "secret_in_page",
                     "reflected_input_unescaped", "sql_error_signature", "idor_risk_surface", "ssrf_risk_surface"]:
        assert expected in ids, (expected, res["notes"])
    assert "cert_invalid" not in ids and "phpinfo" not in ids and "server_status" not in ids
    secret_finding = next(f for f in res["findings"] if f["id"] == "secret_in_page" and "app.js" in f["evidence"])
    assert "GitHub token" in secret_finding["evidence"]
    by_id_early = {f["id"]: f for f in res["findings"]}
    assert by_id_early["reflected_input_unescaped"]["confidence"] == "potential"
    assert "/search" in by_id_early["reflected_input_unescaped"]["evidence"]
    assert by_id_early["sql_error_signature"]["confidence"] == "potential"
    assert "/search" in by_id_early["sql_error_signature"]["evidence"]
    assert by_id_early["idor_risk_surface"]["confidence"] == "potential"
    assert "/order?id=42" in by_id_early["idor_risk_surface"]["evidence"]
    assert by_id_early["ssrf_risk_surface"]["confidence"] == "potential"
    assert "/fetch?url=" in by_id_early["ssrf_risk_surface"]["evidence"]
    blob = str(res)
    assert "topsecretvalue" not in blob and "supersecretsession" not in blob and "abc123" not in blob
    assert "ghp_" not in blob
    assert all(f["evidence"] and f["steps"] and f["example"] and f["verification"] for f in res["findings"])
    assert res["findings"][0]["severity"] == "Critical"
    by_id = {f["id"]: f for f in res["findings"]}
    assert "add_header Strict-Transport-Security" in by_id["hsts_missing"]["fixes"]["nginx"]
    assert "helmet" in by_id["hsts_missing"]["fixes"]["express"]
    assert all(f["priority"] >= res["findings"][i + 1]["priority"] for i, f in enumerate(res["findings"][:-1]))

def test_untrusted_certificate_is_reported():
    factory = fakesite.start()
    import os; del os.environ["SSL_CERT_FILE"]
    res = run_scan(fakesite.HOST, fetcher=factory(fakesite.HOST), dns_query=fakesite.dns_query)
    assert "cert_invalid" in {f["id"] for f in res["findings"]}

def test_subdomain_takeover_detection():
    from scanner.modules.dns import _takeover_check
    q = lambda name, rtype: ["old-project.github.io."]
    assert "github.io" in _takeover_check("sub.example.com", q, "<html>There isn't a GitHub Pages site here.</html>")
    assert _takeover_check("sub.example.com", q, "<html>Welcome to my blog!</html>") is None
    assert _takeover_check("sub.example.com", lambda n, r: [], "anything") is None

def test_dns_parser():
    q = dnsclient.build_query(7, "example.com", 16)
    ans = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, 12) + b"\x0bv=spf1 -all"
    reply = struct.pack(">HHHHHH", 7, 0x8180, 1, 1, 0, 0) + q[12:] + ans
    assert dnsclient.parse(reply, 7, 16) == ["v=spf1 -all"]
    with pytest.raises(dnsclient.DNSError): dnsclient.parse(reply, 8, 16)
    with pytest.raises(dnsclient.DNSError): dnsclient.parse(reply[:20], 7, 16)

def test_hostile_response_data_is_sanitised():
    from scanner.net import Response
    from scanner.modules import cookies
    class Ctx:
        chain = [Response("https://a.example.com/", 200, [("Set-Cookie", f"c{i}\x00\x07=v") for i in range(200)], b"", "x")]
    out = cookies.run(Ctx())
    assert len(out) == 30 and not any("\x00" in f.evidence + f.name for f in out)

def test_slow_tls_handshake_is_cut_off():
    import time, ssl
    from scanner.net import deadline_guard
    a, b = socket.socketpair(); a.settimeout(10)
    stop = deadline_guard(a, 0.5); start = time.monotonic()
    with pytest.raises((OSError, ssl.SSLError)):
        ssl._create_unverified_context().wrap_socket(a, server_hostname="x")
    stop(); b.close()
    assert time.monotonic() - start < 3

def test_admin_panel_discovery_against_fakesite():
    res = run_scan(fakesite.HOST, fetcher=fakesite.start()(fakesite.HOST), dns_query=fakesite.dns_query)
    assert "Management interface discovery" in res["modules_completed"]
    assert all(f["confidence"] == "potential" for f in res["findings"] if f["id"] == "panel_found")

def test_panel_discovery_never_sends_credentials(monkeypatch):
    from scanner.modules import panels
    calls = []
    class Ctx:
        origin = "https://a.example.com"; errors = []
        class fetcher:
            @staticmethod
            def request(url, **kw):
                calls.append((url, kw))
                from scanner.net import Response
                return Response(url, 404, [], b"not found", "1.2.3.4")
    panels.run(Ctx())
    assert all(kw.get("method", "GET") == "GET" and "password" not in str(kw).lower() for _, kw in calls)
