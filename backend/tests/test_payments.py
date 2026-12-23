"""Manual-transfer payment submissions: a user attaches a screenshot, the phone number they
sent from, and the amount; an admin reviews it. decode_screenshot() is pure logic (no DB, no
network) and runs anywhere; the rest needs the real Postgres test fixture like test_api.py."""
import base64
import pytest
from app import monitor
from app.main import decode_screenshot, effective_plan
from tests.conftest import client, signup

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 40          # real signature; rest of the bytes don't matter to us
JPEG = b"\xff\xd8\xff" + b"0" * 40
WEBP = b"RIFF" + b"\x00\x00\x00\x00" + b"WEBP" + b"0" * 20
GARBAGE = b"not an image, just some bytes" * 3

def data_url(raw, mime="image/png"):
    return f"data:{mime};base64,{base64.b64encode(raw).decode()}"

def test_decode_accepts_png_jpeg_webp_by_sniffing_real_bytes():
    assert decode_screenshot(data_url(PNG))[0] == "image/png"
    assert decode_screenshot(data_url(JPEG, "image/jpeg"))[0] == "image/jpeg"
    assert decode_screenshot(data_url(WEBP, "image/webp"))[0] == "image/webp"

def test_decode_distrusts_the_claimed_mime_and_checks_real_bytes():
    # Claims to be a PNG in the data: URL, but the actual bytes are a JPEG -- we go by the bytes.
    mime, raw = decode_screenshot(data_url(JPEG, "image/png"))
    assert mime == "image/jpeg" and raw == JPEG

def test_decode_rejects_non_image_bytes():
    with pytest.raises(ValueError):
        decode_screenshot(data_url(GARBAGE))

def test_decode_rejects_malformed_data_url():
    with pytest.raises(ValueError):
        decode_screenshot("not-a-data-url-at-all")
    with pytest.raises(ValueError):
        decode_screenshot("data:text/plain;base64," + base64.b64encode(PNG).decode())

def test_decode_rejects_corrupted_base64():
    with pytest.raises(ValueError):
        decode_screenshot("data:image/png;base64,!!!not-base64!!!")

def test_decode_rejects_oversized_image():
    big = b"\x89PNG\r\n\x1a\n" + b"0" * (2 * 1024 * 1024 + 1)
    with pytest.raises(ValueError):
        decode_screenshot(data_url(big))

def test_effective_plan_free_user_stays_free():
    assert effective_plan({"plan": "free", "plan_expires_at": None}) == "free"

def test_effective_plan_active_paid_plan_stays_active():
    # plan_expires_at comes back from Postgres as its own text format (see db.py), not a
    # datetime -- this exercises that exact string shape, not a Python datetime.
    assert effective_plan({"plan": "pro", "plan_expires_at": "2999-01-01 00:00:00.000000+00"}) == "pro"

def test_effective_plan_lapsed_paid_plan_reverts_to_free():
    assert effective_plan({"plan": "pro", "plan_expires_at": "2000-01-01 00:00:00.000000+00"}) == "free"

def screenshot_json(phone="01012345678", amount="99.00", requested_plan="pro", note=""):
    return {"phone_from": phone, "amount": amount, "requested_plan": requested_plan,
            "screenshot_data_url": data_url(PNG), "note": note}

def test_submit_payment_notifies_admin_and_lists_for_owner(make_app, monkeypatch):
    sent = []
    monkeypatch.setattr(monitor.Alerter, "notify", lambda self, subject, body: sent.append((subject, body)) or True)
    app = make_app()
    c = signup(app, "payer@example.com")
    r = c.post("/api/payments", json=screenshot_json())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "pending"
    mine = c.get("/api/payments").json()
    assert len(mine) == 1 and mine[0]["phone_from"] == "01012345678" and float(mine[0]["amount"]) == 99.0
    assert sent and "New payment submitted" in sent[0][0] and "99.00" in sent[0][1] and "payer@example.com" in sent[0][1]

def test_submit_payment_rejects_bad_phone_and_amount(app):
    c = signup(app, "payer2@example.com")
    assert c.post("/api/payments", json=screenshot_json(phone="0000000000")).status_code == 422
    assert c.post("/api/payments", json=screenshot_json(amount="not-a-number")).status_code == 422
    assert c.post("/api/payments", json=screenshot_json(amount="0")).status_code == 422  # DB check: amount > 0

def test_submit_payment_rejects_non_image_screenshot(app):
    c = signup(app, "payer3@example.com")
    bad = screenshot_json()
    bad["screenshot_data_url"] = data_url(GARBAGE)
    assert c.post("/api/payments", json=bad).status_code == 422

def test_submit_payment_rate_limited(app):
    c = signup(app, "payer4@example.com")
    for _ in range(5):
        assert c.post("/api/payments", json=screenshot_json()).status_code == 200
    assert c.post("/api/payments", json=screenshot_json()).status_code == 429

def login_as_admin(app, email):
    admin = signup(app, email)
    app.state.db.all("UPDATE users SET role='admin' WHERE email=$1", email)
    admin.headers["x-csrf-token"] = admin.post("/api/login", json={"email": email, "password": "correct horse battery"}).json()["csrf"]
    return admin

def test_admin_sees_payment_screenshot_and_can_review(app):
    payer = signup(app, "payer5@example.com")
    r = payer.post("/api/payments", json=screenshot_json(amount="199.00", requested_plan="advanced"))
    pay_id = r.json()["id"]

    admin = login_as_admin(app, "admin5@example.com")
    listed = admin.get("/api/admin/payments").json()
    mine = [p for p in listed if p["id"] == pay_id][0]
    assert (mine["email"] == "payer5@example.com" and float(mine["amount"]) == 199.0
            and mine["status"] == "pending" and mine["requested_plan"] == "advanced")

    shot = admin.get(f"/api/admin/payments/{pay_id}/screenshot")
    assert shot.status_code == 200 and shot.headers["content-type"] == "image/png" and shot.content == PNG

    rev = admin.post(f"/api/admin/payments/{pay_id}/review", json={"decision": "approved", "note": "looks right"})
    assert rev.status_code == 200 and rev.json()["status"] == "approved"
    assert admin.post(f"/api/admin/payments/{pay_id}/review", json={"decision": "approved"}).status_code == 404  # already reviewed

def test_non_admin_cannot_see_or_review_payments(app):
    payer = signup(app, "payer6@example.com")
    r = payer.post("/api/payments", json=screenshot_json())
    pay_id = r.json()["id"]
    assert payer.get("/api/admin/payments").status_code == 403
    assert payer.get(f"/api/admin/payments/{pay_id}/screenshot").status_code == 403
    assert payer.post(f"/api/admin/payments/{pay_id}/review", json={"decision": "approved"}).status_code == 403

def test_approving_a_payment_raises_the_users_plan_and_target_limit(app):
    payer = signup(app, "payer7@example.com")
    me_before = payer.get("/api/me").json()
    assert me_before["plan"] == "free" and me_before["targets_limit"] == 3

    pay_id = payer.post("/api/payments", json=screenshot_json(amount="399.00", requested_plan="business")).json()["id"]
    admin = login_as_admin(app, "admin7@example.com")
    assert admin.post(f"/api/admin/payments/{pay_id}/review", json={"decision": "approved"}).status_code == 200

    me_after = payer.get("/api/me").json()
    assert me_after["plan"] == "business" and me_after["targets_limit"] == 100 and me_after["plan_expires_at"]

def test_rejecting_a_payment_does_not_change_the_plan(app):
    payer = signup(app, "payer8@example.com")
    pay_id = payer.post("/api/payments", json=screenshot_json()).json()["id"]
    admin = login_as_admin(app, "admin8@example.com")
    assert admin.post(f"/api/admin/payments/{pay_id}/review", json={"decision": "rejected"}).status_code == 200
    assert payer.get("/api/me").json()["plan"] == "free"

def test_free_plan_is_capped_at_three_targets(app):
    c = signup(app, "payer9@example.com")
    for i in range(3):
        assert c.post("/api/targets", json={"url": f"https://site{i}.example", "authorized": True}).status_code == 200
    r = c.post("/api/targets", json={"url": "https://site4.example", "authorized": True})
    assert r.status_code == 409 and "plan" in r.json()["error"].lower()
