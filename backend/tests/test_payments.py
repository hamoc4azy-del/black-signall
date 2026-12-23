"""Manual-transfer payment submissions: a user attaches a screenshot, the phone number they
sent from, and the amount; an admin reviews it. decode_screenshot() is pure logic (no DB, no
network) and runs anywhere; the rest needs the real Postgres test fixture like test_api.py."""
import base64
import pytest
from app import monitor
from app.main import decode_screenshot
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

def screenshot_json(phone="01012345678", amount="99.00", note=""):
    return {"phone_from": phone, "amount": amount, "screenshot_data_url": data_url(PNG), "note": note}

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

def test_admin_sees_payment_screenshot_and_can_review(app):
    payer = signup(app, "payer5@example.com")
    r = payer.post("/api/payments", json=screenshot_json(amount="199.00"))
    pay_id = r.json()["id"]

    admin = signup(app, "admin5@example.com")
    app.state.db.all("UPDATE users SET role='admin' WHERE email='admin5@example.com'")
    admin.headers["x-csrf-token"] = admin.post("/api/login", json={"email": "admin5@example.com", "password": "correct horse battery"}).json()["csrf"]

    listed = admin.get("/api/admin/payments").json()
    mine = [p for p in listed if p["id"] == pay_id][0]
    assert mine["email"] == "payer5@example.com" and float(mine["amount"]) == 199.0 and mine["status"] == "pending"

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
