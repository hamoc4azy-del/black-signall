"""Pure logic tests for the 24/7 uptime monitor: no real Postgres or network needed, so
these run anywhere (unlike test_api.py)."""
import smtplib
import pytest
from app import monitor
from app.config import Config

class FakeDB:
    def __init__(self):
        self.rows = []
    def all(self, sql, *params):
        self.rows.append(params)
        return []

class FakeAlerter:
    def __init__(self):
        self.sent = []
    def notify(self, subject, body):
        self.sent.append((subject, body))
        return True

def make_check(sequence):
    """Returns a check() callable that yields each (healthy, detail) pair in turn, then
    repeats the last one."""
    it = iter(sequence)
    state = {"last": sequence[0]}
    def check():
        try:
            state["last"] = next(it)
        except StopIteration:
            pass
        return state["last"]
    return check

def test_stays_up_sends_no_alert_and_records_nothing():
    db, alerter = FakeDB(), FakeAlerter()
    m = monitor.UptimeMonitor.__new__(monitor.UptimeMonitor)
    m.db, m.check, m.alerter = db, make_check([(True, "ok")] * 5), alerter
    m.interval, m.fail_threshold = 60, 2
    m.consecutive_failures, m.up = 0, True
    for _ in range(5): m.check_once()
    assert alerter.sent == [] and db.rows == []

def test_single_blip_does_not_alert_below_threshold():
    db, alerter = FakeDB(), FakeAlerter()
    m = monitor.UptimeMonitor.__new__(monitor.UptimeMonitor)
    m.db, m.check, m.alerter = db, make_check([(True, "ok"), (False, "timeout"), (True, "ok")]), alerter
    m.interval, m.fail_threshold = 60, 2
    m.consecutive_failures, m.up = 0, True
    m.check_once(); m.check_once(); m.check_once()
    assert alerter.sent == [] and db.rows == []  # never reached fail_threshold=2 in a row

def test_down_then_recovered_alerts_both_transitions_once():
    db, alerter = FakeDB(), FakeAlerter()
    m = monitor.UptimeMonitor.__new__(monitor.UptimeMonitor)
    seq = [(True, "ok"), (False, "refused"), (False, "refused"), (False, "refused"), (True, "ok"), (True, "ok")]
    m.db, m.check, m.alerter = db, make_check(seq), alerter
    m.interval, m.fail_threshold = 60, 2
    m.consecutive_failures, m.up = 0, True
    for _ in seq: m.check_once()
    kinds = [row[0] for row in db.rows]
    assert kinds == ["site_down", "site_up"]  # exactly one of each, not one per failed/ok check
    subjects = [s for s, _ in alerter.sent]
    assert subjects == ["BLACK SIGNAL: site DOWN", "BLACK SIGNAL: site recovered"]

def test_check_raising_counts_as_a_failure_not_a_crash():
    db, alerter = FakeDB(), FakeAlerter()
    def boom(): raise RuntimeError("DNS resolution failed")
    m = monitor.UptimeMonitor.__new__(monitor.UptimeMonitor)
    m.db, m.check, m.alerter = db, boom, alerter
    m.interval, m.fail_threshold = 60, 1
    m.consecutive_failures, m.up = 0, True
    m.check_once()  # must not raise
    assert db.rows and db.rows[0][0] == "site_down"

def test_db_failure_while_recording_does_not_crash():
    class BrokenDB:
        def all(self, *a, **k): raise RuntimeError("db unreachable")
    alerter = FakeAlerter()
    m = monitor.UptimeMonitor.__new__(monitor.UptimeMonitor)
    m.db, m.check, m.alerter = BrokenDB(), make_check([(False, "down")]), alerter
    m.interval, m.fail_threshold = 60, 1
    m.consecutive_failures, m.up = 0, True
    m.check_once()  # must not raise even though the incident insert fails
    assert alerter.sent  # the alert itself still goes out

def _cfg(**over):
    return Config("postgresql://x", True, "https://example.com", **over)

def test_alerter_with_nothing_configured_only_logs(caplog):
    a = monitor.Alerter(_cfg())
    with caplog.at_level("WARNING"):
        assert a.notify("subject", "body") is False
    assert any("ALERT" in r.message for r in caplog.records)

def test_alerter_telegram_sends_when_configured(monkeypatch):
    calls = []
    class FakeResp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
    def fake_urlopen(req, timeout=10):
        calls.append(req.full_url)
        return FakeResp()
    monkeypatch.setattr(monitor, "urlopen", fake_urlopen)
    a = monitor.Alerter(_cfg(telegram_bot_token="t0k3n", telegram_chat_id="123"))
    assert a.notify("subject", "body") is True
    assert calls and "api.telegram.org/bot" in calls[0]

def test_alerter_telegram_failure_is_swallowed(monkeypatch):
    def fake_urlopen(req, timeout=10): raise OSError("network down")
    monkeypatch.setattr(monitor, "urlopen", fake_urlopen)
    a = monitor.Alerter(_cfg(telegram_bot_token="t0k3n", telegram_chat_id="123"))
    assert a.notify("subject", "body") is False  # no channel succeeded, but nothing raised

def test_alerter_email_sends_when_configured(monkeypatch):
    sent = []
    class FakeSMTP:
        def __init__(self, host, port, timeout=10): sent.append((host, port))
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self): pass
        def login(self, user, pw): sent.append(("login", user))
        def send_message(self, msg): sent.append(("sent", msg["Subject"]))
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    a = monitor.Alerter(_cfg(smtp_host="smtp.example.com", smtp_user="bot@example.com",
                             smtp_password="pw", alert_email_to="admin@example.com"))
    assert a.notify("subject", "body") is True
    assert ("smtp.example.com", 587) in sent and ("sent", "subject") in sent

def test_alerter_email_failure_is_swallowed(monkeypatch):
    class FakeSMTP:
        def __init__(self, *a, **k): raise OSError("refused")
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    a = monitor.Alerter(_cfg(smtp_host="smtp.example.com", alert_email_to="admin@example.com"))
    assert a.notify("subject", "body") is False

def test_check_url_reports_failure_without_raising():
    healthy, detail = monitor.check_url("https://127.0.0.1.invalid/healthz", timeout=1)
    assert healthy is False and detail
