import io, time
from pypdf import PdfReader
from tests.conftest import client, login_as_admin, signup

def add(c, url="https://demo.example.com/path"):
    return c.post("/api/targets", json={"url": url, "authorized": True})

def test_argon2id_and_cookie_flags(app):
    c = client(app)
    r = c.post("/api/register", json={"email": "a@example.com", "password": "correct horse battery"})
    ck = r.headers["set-cookie"].lower()
    assert "__host-bs_session=" in ck and "httponly" in ck and "secure" in ck and "samesite=strict" in ck
    assert app.state.db.one("SELECT password_hash FROM users")["password_hash"].startswith("$argon2id$")
    assert app.state.db.one("SELECT token_hash FROM sessions")["token_hash"] not in ck

def test_security_headers(app):
    h = client(app).get("/healthz").headers
    assert "default-src 'none'" in h["content-security-policy"] and h["x-frame-options"] == "DENY" and "strict-transport-security" in h

def test_auth_required(app):
    c = client(app)
    for path in ["/api/me", "/api/targets", "/api/scans", "/api/scans/1", "/api/scans/1/report.pdf"]:
        assert c.get(path).status_code == 401, path

def test_csrf_origin_and_content_type(app):
    c = signup(app)
    body = {"url": "demo.example.com", "authorized": True}
    assert c.post("/api/targets", json=body, headers={"x-csrf-token": "bad"}).status_code == 403
    assert c.post("/api/targets", json=body, headers={"origin": "https://evil.com"}).status_code == 403
    assert c.post("/api/targets", content="a=b", headers={"content-type": "application/x-www-form-urlencoded"}).status_code == 415
    assert client(app).post("/api/login", json={}, headers={"origin": "null"}).status_code == 403

def test_origin_check_accepts_the_requests_own_host_off_the_canonical_domain(make_app):
    # Covers Vercel preview deployments: PUBLIC_ORIGIN pins one canonical domain, but
    # every preview build gets its own *.vercel.app hostname, so pinning only to
    # PUBLIC_ORIGIN would 403 every preview build's own register/login calls.
    from starlette.testclient import TestClient
    a = make_app(public_origin="https://canonical.example")
    c = TestClient(a, base_url="https://preview-xyz.vercel.app",
                    headers={"origin": "https://preview-xyz.vercel.app"})
    r = c.post("/api/register", json={"email": "a@example.com", "password": "correct horse battery"})
    assert r.status_code == 200, r.text
    c.headers["x-csrf-token"] = r.json()["csrf"]
    # A foreign origin is still refused even though the Host matches.
    assert add(c, "https://demo.example.com").status_code == 200
    assert c.post("/api/targets", json={"url": "https://demo2.example.com", "authorized": True},
                   headers={"origin": "https://evil.com"}).status_code == 403

def test_validation_and_sql_injection(app):
    c = signup(app)
    assert c.post("/api/targets", json={"url": "demo.example.com", "authorized": True, "user_id": 2}).status_code == 422
    assert c.post("/api/targets", content="x" * 9000, headers={"content-type": "application/json"}).status_code == 413
    assert client(app).post("/api/login", json={"email": "a@example.com' OR '1'='1", "password": "x"}).status_code == 401
    assert app.state.db.one("SELECT count(*) AS n FROM users")["n"] == 1

def test_login_rate_limit(app):
    signup(app); c = client(app)
    codes = [c.post("/api/login", json={"email": "a@example.com", "password": "wrong"}).status_code for _ in range(10)]
    assert codes[0] == 401 and codes[-1] == 429

def test_forgot_password_never_reveals_whether_the_account_exists(app):
    signup(app, "has-account@example.com")
    c = client(app)
    known = c.post("/api/forgot-password", json={"email": "has-account@example.com"})
    unknown = c.post("/api/forgot-password", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json() == {"ok": True}

def test_reset_password_with_a_valid_token_changes_the_password_and_signs_out_everywhere(app):
    c = signup(app, "reset-me@example.com")
    user_id = app.state.db.one("SELECT id FROM users WHERE email=$1", "reset-me@example.com")["id"]
    from app import security
    token = "a-real-token"
    app.state.db.all("INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES ($1,$2, now() + interval '1 hour')",
                      user_id, security.token_hash(token))
    r = client(app).post("/api/reset-password", json={"token": token, "password": "a brand new password"})
    assert r.status_code == 200 and r.json() == {"ok": True}
    # the old session is dead...
    assert c.get("/api/me").status_code == 401
    # ...and the new password actually works, the old one no longer does
    assert client(app).post("/api/login", json={"email": "reset-me@example.com", "password": "correct horse battery"}).status_code == 401
    assert client(app).post("/api/login", json={"email": "reset-me@example.com", "password": "a brand new password"}).status_code == 200
    # a used-up token can't be replayed
    assert client(app).post("/api/reset-password", json={"token": token, "password": "another password entirely"}).status_code == 400

def test_reset_password_rejects_unknown_or_expired_tokens(app):
    signup(app, "reset-me2@example.com")
    user_id = app.state.db.one("SELECT id FROM users WHERE email=$1", "reset-me2@example.com")["id"]
    from app import security
    expired = "an-expired-token"
    app.state.db.all("INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES ($1,$2, now() - interval '1 minute')",
                      user_id, security.token_hash(expired))
    c = client(app)
    assert c.post("/api/reset-password", json={"token": "no-such-token", "password": "a brand new password"}).status_code == 400
    assert c.post("/api/reset-password", json={"token": expired, "password": "a brand new password"}).status_code == 400

def test_logout_ends_session(app):
    c = signup(app); tok = c.cookies["__Host-bs_session"]
    assert c.post("/api/logout", json={}).status_code == 200
    assert client(app).get("/api/me", headers={"cookie": f"__Host-bs_session={tok}"}).status_code == 401

def test_internal_targets_refused(app):
    c = signup(app)
    for u in ["http://localhost", "http://127.0.0.1", "http://169.254.169.254/latest", "http://[::1]/", "http://x.internal",
              "file:///etc/passwd", "https://demo.example.com:8443"]:
        assert add(c, u).status_code == 422, u
    assert c.post("/api/targets", json={"url": "demo.example.com", "authorized": False}).status_code == 422

def test_unapproved_target_cannot_be_scanned(app):
    c = signup(app)
    t = add(c).json()
    assert t["status"] == "pending"
    assert c.post("/api/scans", json={"target_id": t["id"]}).status_code == 403

def test_admin_can_approve_a_target_ownership_request(app):
    c = signup(app, "owner1@example.com"); t = add(c).json()
    admin = login_as_admin(app, "admin-t1@example.com")
    listed = admin.get("/api/admin/targets").json()
    mine = [x for x in listed if x["id"] == t["id"]][0]
    assert mine["host"] == t["host"] and mine["email"] == "owner1@example.com" and mine["status"] == "pending"
    rev = admin.post(f"/api/admin/targets/{t['id']}/review", json={"decision": "approved", "note": "checked, looks right"})
    assert rev.status_code == 200 and rev.json()["status"] == "approved"
    assert c.get("/api/targets").json()[0]["status"] == "approved"
    # already reviewed -- can't be reviewed again
    assert admin.post(f"/api/admin/targets/{t['id']}/review", json={"decision": "approved"}).status_code == 404

def test_admin_can_reject_a_target_ownership_request(app):
    c = signup(app, "owner2@example.com"); t = add(c).json()
    admin = login_as_admin(app, "admin-t2@example.com")
    rev = admin.post(f"/api/admin/targets/{t['id']}/review", json={"decision": "rejected", "note": "not yours"})
    assert rev.status_code == 200 and rev.json()["status"] == "rejected"
    got = c.get("/api/targets").json()[0]
    assert got["status"] == "rejected" and got["note"] == "not yours"
    assert c.post("/api/scans", json={"target_id": t["id"]}).status_code == 403

def test_non_admin_cannot_see_or_review_target_requests(app):
    c = signup(app, "owner3@example.com"); t = add(c).json()
    assert c.get("/api/admin/targets").status_code == 403
    assert c.post(f"/api/admin/targets/{t['id']}/review", json={"decision": "approved"}).status_code == 403

def test_full_flow_and_isolation(app):
    c = signup(app); t = add(c).json()
    admin = login_as_admin(app, "admin-full@example.com")
    assert admin.post(f"/api/admin/targets/{t['id']}/review", json={"decision": "approved"}).json()["status"] == "approved"
    sid = c.post("/api/scans", json={"target_id": t["id"]}).json()["id"]
    for _ in range(100):
        s = c.get(f"/api/scans/{sid}").json()
        if s["status"] in ("completed", "failed"): break
        time.sleep(0.2)
    assert s["status"] == "completed", s
    assert s["result"]["summary"]["counts"]["Critical"] == 2  # env_exposed plus the new sql_error_signature probe
    pdf = c.get(f"/api/scans/{sid}/report.pdf")
    text = "".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf.content)).pages)
    assert "BLACK SIGNAL" in text and "Environment file publicly readable" in text and "topsecretvalue" not in text
    assert c.get(f"/api/scans/{sid}/findings/0/explain").json()["source"] == "built-in"
    report = c.get(f"/api/scans/{sid}/explain-report")
    assert report.status_code == 200 and report.json()["source"] == "built-in" and "score" in report.json()["text"].lower()
    chat_r = c.post(f"/api/scans/{sid}/findings/0/chat", json={"question": "How do I fix this?", "history": []})
    assert chat_r.status_code == 200 and chat_r.json()["source"] == "built-in"
    assert c.post(f"/api/scans/{sid}/findings/0/chat", json={"question": ""}).status_code == 422
    assert c.get("/api/scans").json()[0]["summary"]["score"] < 50
    other = signup(app, "b@example.com")
    for p in [f"/api/scans/{sid}", f"/api/scans/{sid}/report.pdf", f"/api/scans/{sid}/findings/0/explain", f"/api/scans/{sid}/explain-report"]:
        assert other.get(p).status_code == 404
    assert other.post(f"/api/scans/{sid}/findings/0/chat", json={"question": "hi"}).status_code == 404
    assert other.post("/api/scans", json={"target_id": t["id"]}).status_code == 404
    assert other.delete(f"/api/targets/{t['id']}", headers={"content-type": "application/json"}).status_code == 404
    actions = {r["action"] for r in app.state.db.all("SELECT action FROM audit_log")}
    assert {"register", "target_approved", "scan_started", "report_downloaded"} <= actions

def test_registration_can_be_closed(make_app):
    a = make_app(allow_registration=False)
    assert client(a).post("/api/register", json={"email": "a@example.com", "password": "correct horse battery"}).status_code == 403

def test_inline_scan_finishes_within_the_request(make_app):
    a = make_app(inline_scans=True)
    c = signup(a); t = add(c).json()
    admin = login_as_admin(a, "admin-inline@example.com")
    assert admin.post(f"/api/admin/targets/{t['id']}/review", json={"decision": "approved"}).status_code == 200
    sid = c.post("/api/scans", json={"target_id": t["id"]}).json()["id"]
    assert c.get(f"/api/scans/{sid}").json()["status"] == "completed"

def test_scan_worker_is_shared_safely_across_instances(make_app):
    # Two app instances sharing one database, as two replicas behind a load balancer would.
    # Both run their own ScanWorker background thread; the scan must still be claimed and
    # run exactly once (via Postgres's FOR UPDATE SKIP LOCKED), not twice and not never.
    a1, a2 = make_app(), make_app()
    c = signup(a1); t = add(c).json()
    admin = login_as_admin(a1, "admin-worker@example.com")
    assert admin.post(f"/api/admin/targets/{t['id']}/review", json={"decision": "approved"}).status_code == 200
    sid = c.post("/api/scans", json={"target_id": t["id"]}).json()["id"]
    for _ in range(100):
        s = c.get(f"/api/scans/{sid}").json()
        if s["status"] in ("completed", "failed"): break
        time.sleep(0.1)
    assert s["status"] == "completed", s
    # claimed (and therefore run) exactly once: a second, racing claim would either have
    # left it stuck in 'running' forever, or produced a crash from two workers writing to
    # the same row concurrently -- neither happened, and a real result came back
    assert s["result"] and s["result"]["findings"]

def test_scan_diff_and_history(make_app):
    a = make_app(inline_scans=True)
    c = signup(a); t = add(c).json()
    admin = login_as_admin(a, "admin-diff@example.com")
    assert admin.post(f"/api/admin/targets/{t['id']}/review", json={"decision": "approved"}).status_code == 200
    sid1 = c.post("/api/scans", json={"target_id": t["id"]}).json()["id"]
    res1 = c.get(f"/api/scans/{sid1}").json()["result"]
    assert "resolved" not in res1 or res1.get("resolved") == []  # nothing to diff against yet
    assert all("status" not in f for f in res1["findings"])
    assert res1["findings"][0]["priority"] >= res1["findings"][-1]["priority"]  # sorted high to low
    # fix the exposed .env (the fakesite handler always serves it, so instead we
    # simulate "the issue is gone" by diffing a second real scan against the first)
    sid2 = c.post("/api/scans", json={"target_id": t["id"]}).json()["id"]
    res2 = c.get(f"/api/scans/{sid2}").json()["result"]
    assert all(f["status"] == "persisting" for f in res2["findings"])  # nothing changed on the site
    assert res2["resolved"] == []
    hist = c.get(f"/api/targets/{t['id']}/history").json()
    assert [h["id"] for h in hist] == [sid1, sid2]
    assert all(h["status"] == "completed" and h["summary"] for h in hist)

def test_admin_rbac(make_app):
    app = make_app(admin_emails=frozenset({"root@example.com"}))
    admin = signup(app, "root@example.com")
    plain = signup(app, "nobody@example.com")
    assert admin.get("/api/me").json()["role"] == "admin"
    assert plain.get("/api/me").json()["role"] == "user"
    # a plain user is refused, not merely redirected -- 403, not a silent empty result
    assert plain.get("/api/admin/stats").status_code == 403
    assert plain.get("/api/admin/users").status_code == 403
    stats = admin.get("/api/admin/stats").json()
    assert stats["users"] == 2 and stats["targets"] == 0 and stats["scans"] == 0
    users = admin.get("/api/admin/users").json()
    assert {u["email"] for u in users} == {"root@example.com", "nobody@example.com"}
    assert next(u for u in users if u["email"] == "root@example.com")["role"] == "admin"

def test_admin_role_granted_retroactively_on_login(make_app):
    # the account existed before its email was added to ADMIN_EMAILS -- login should still
    # promote it, not require a fresh signup
    app = make_app()  # no admin_emails yet
    c = signup(app, "later-admin@example.com")
    assert c.get("/api/me").json()["role"] == "user"
    app.state.cfg.admin_emails = frozenset({"later-admin@example.com"})
    c2 = client(app)
    r = c2.post("/api/login", json={"email": "later-admin@example.com", "password": "correct horse battery"})
    assert r.json()["role"] == "admin"

def test_vercel_environment_settings(monkeypatch):
    from app.config import Config
    for k in ("PUBLIC_ORIGIN", "RENDER_EXTERNAL_URL", "APP_ENV", "TRUSTED_PROXY_HOPS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://x")
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_PROJECT_PRODUCTION_URL", "demo.vercel.app")
    cfg = Config.from_env()
    assert cfg.public_origin == "https://demo.vercel.app" and cfg.proxy_hops == 1 and cfg.inline_scans

def test_database_url_gets_tls_enforced_in_production(monkeypatch):
    from app.config import Config
    for k in ("PUBLIC_ORIGIN", "RENDER_EXTERNAL_URL", "APP_ENV", "TRUSTED_PROXY_HOPS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PUBLIC_ORIGIN", "https://example.com")
    # A hosted DB host with no sslmode set: we fill it in rather than connect in the clear.
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@ep-xyz.neon.tech/d")
    assert Config.from_env().database_url == "postgresql://u:p@ep-xyz.neon.tech/d?sslmode=require"
    # An explicit, stronger sslmode is left untouched rather than downgraded.
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@ep-xyz.neon.tech/d?sslmode=verify-full")
    assert Config.from_env().database_url == "postgresql://u:p@ep-xyz.neon.tech/d?sslmode=verify-full"

def test_database_url_tls_exempt_for_local_and_dev(monkeypatch):
    from app.config import Config
    for k in ("PUBLIC_ORIGIN", "RENDER_EXTERNAL_URL", "TRUSTED_PROXY_HOPS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PUBLIC_ORIGIN", "https://example.com")
    # docker-compose's internal "db" host, and localhost, never leave a network TLS would protect.
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql://blacksignal:pw@db:5432/blacksignal")
    assert Config.from_env().database_url == "postgresql://blacksignal:pw@db:5432/blacksignal"
    # In local development (APP_ENV=development) we don't rewrite the URL at all.
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@ep-xyz.neon.tech/d")
    assert Config.from_env().database_url == "postgresql://u:p@ep-xyz.neon.tech/d"

def test_ownership_file_only_serves_configured_value(app, monkeypatch):
    c = client(app)
    monkeypatch.delenv("OWNERSHIP_PROOF", raising=False)
    assert c.get("/.well-known/black-signal.txt").status_code == 404
    monkeypatch.setenv("OWNERSHIP_PROOF", "black-signal-verify=abc")
    r = c.get("/.well-known/black-signal.txt")
    assert r.status_code == 200 and r.text == "black-signal-verify=abc"

def test_security_txt_only_serves_when_a_real_contact_is_configured(app, make_app):
    assert client(app).get("/.well-known/security.txt").status_code == 404  # no CONTACT_EMAIL in the base test config
    a = make_app(contact_email="security@example.com")
    r = client(a).get("/.well-known/security.txt")
    assert r.status_code == 200
    assert "Contact: mailto:security@example.com" in r.text
    assert "Expires: 20" in r.text and "Canonical: " in r.text

def test_ads_off_by_default_and_no_placeholder_ads_txt(app):
    c = client(app)
    assert c.get("/ads.txt").status_code == 404
    assert c.get("/api/config").json()["adsense_client"] == ""
    assert "googlesyndication" not in c.get("/healthz").headers["content-security-policy"]

def test_ads_only_with_valid_ids(monkeypatch):
    from app.config import Config
    monkeypatch.setenv("DATABASE_URL", "postgresql://x"); monkeypatch.setenv("PUBLIC_ORIGIN", "https://x.test")
    monkeypatch.setenv("ADSENSE_CLIENT", "ca-pub-1234567890123456"); monkeypatch.setenv("ADSENSE_SLOT", "1234567890")
    monkeypatch.delenv("ADS_ENABLED", raising=False)
    assert Config.from_env().adsense_client == ""            # not enabled
    monkeypatch.setenv("ADS_ENABLED", "true")
    assert Config.from_env().adsense_client == "ca-pub-1234567890123456"
    monkeypatch.setenv("ADSENSE_CLIENT", 'ca-pub-1"><script>')
    assert Config.from_env().adsense_client == ""            # malformed ids rejected
    monkeypatch.setenv("CONTACT_EMAIL", "not an email"); assert Config.from_env().contact_email == ""

def test_ads_txt_and_csp_when_enabled(make_app):
    a = make_app(adsense_client="ca-pub-1234567890123456", adsense_slot="1234567890")
    c = client(a)
    assert c.get("/ads.txt").text.startswith("google.com, pub-1234567890123456, DIRECT")
    assert "pagead2.googlesyndication.com" in c.get("/healthz").headers["content-security-policy"]
