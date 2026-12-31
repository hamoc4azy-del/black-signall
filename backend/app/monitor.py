"""24/7 uptime monitoring of this deployment itself -- not the third-party sites customers
scan. A background thread periodically checks this app's own health endpoint; on a real
status change (healthy -> down, or down -> healthy again) it records an incident and sends
an alert over whichever channels are configured. Meaningful only where the process stays
alive between requests (Render, a VPS, Docker Compose); on Vercel a thread started inside a
request handler is killed the instant the response is sent, same reasoning as
ScanWorker/_NoopWorker in main.py, so this is opt-in via Config.monitor_enabled rather than
something main.py starts unconditionally."""
import json, logging, smtplib, threading
from email.message import EmailMessage
from urllib.error import URLError
from urllib.request import Request, urlopen

log = logging.getLogger("blacksignal")

def send_email(cfg, to, subject, body):
    """Plain SMTP send to an arbitrary recipient (unlike Alerter._email below, which only
    ever sends to the site owner's own fixed alert address). Used for account-facing mail
    such as password-reset links. Best-effort: never raises, so a mail outage never breaks
    the request that triggered it -- the caller decides what, if anything, to tell the user."""
    if not cfg.smtp_host: return False
    try:
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, cfg.smtp_user or "no-reply@localhost", to
        msg.set_content(body)
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=10) as s:
            s.starttls()
            if cfg.smtp_user: s.login(cfg.smtp_user, cfg.smtp_password)
            s.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError):
        log.exception("email send failed")
        return False

def check_url(url, timeout=10):
    """A plain HTTPS GET against our own health endpoint -- not SafeFetcher, which exists to
    guard against SSRF when fetching a URL *supplied by a user*; this URL is our own
    deployment's fixed public origin, configured by whoever runs this, not user input. Still
    checked here rather than trusted blindly, so only http(s) is ever actually opened."""
    if not url.startswith(("https://", "http://")):
        return False, "refusing non-http(s) URL"
    try:
        with urlopen(url, timeout=timeout) as r:  # nosec B310 -- scheme checked just above
            return 200 <= r.status < 300, f"status {r.status}"
    except (URLError, OSError, ValueError) as e:
        return False, str(e)

class Alerter:
    """Sends one alert over every channel that is configured. Each channel is independent
    and best-effort: a failed or unconfigured channel never raises and never blocks the
    others. With nothing configured, the alert is only logged (and still visible in the
    incidents table / admin panel via UptimeMonitor, just not pushed anywhere)."""
    def __init__(self, cfg):
        self.cfg = cfg

    def notify(self, subject, body):
        sent = False
        if self.cfg.telegram_bot_token and self.cfg.telegram_chat_id:
            sent = self._telegram(subject, body) or sent
        if self.cfg.smtp_host and self.cfg.alert_email_to:
            sent = send_email(self.cfg, self.cfg.alert_email_to, subject, body) or sent
        if not sent:
            log.warning("ALERT (no channel configured or all failed): %s - %s", subject, body)
        return sent

    def _telegram(self, subject, body):
        try:
            url = f"https://api.telegram.org/bot{self.cfg.telegram_bot_token}/sendMessage"
            payload = json.dumps({"chat_id": self.cfg.telegram_chat_id, "text": f"{subject}\n\n{body}"[:4000]}).encode()
            req = Request(url, data=payload, headers={"Content-Type": "application/json"})
            # URL is the fixed https Telegram API constant above with our own bot token
            # interpolated, so no file: or custom scheme is possible.
            with urlopen(req, timeout=10) as r:  # nosec B310
                return 200 <= r.status < 300
        except (URLError, OSError, ValueError):
            log.exception("telegram alert failed")
            return False


class UptimeMonitor:
    """Polls `check()` every `interval` seconds. Only alerts (and records an incident) on a
    real transition, after `fail_threshold` consecutive failures -- not on every failed
    check -- so one slow response or a single dropped packet doesn't page anyone; it has to
    stay down across more than one check first."""
    def __init__(self, db, check, alerter, interval=60, fail_threshold=2):
        self.db, self.check, self.alerter = db, check, alerter
        self.interval, self.fail_threshold = interval, fail_threshold
        self.stop = threading.Event()
        self.consecutive_failures = 0
        self.up = True  # assume healthy at boot; only a real failure run flips this
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while not self.stop.is_set():
            self.check_once()
            self.stop.wait(self.interval)

    def check_once(self):
        try:
            healthy, detail = self.check()
        except Exception as e:
            healthy, detail = False, f"health check raised: {e!r}"
        if healthy:
            if not self.up and self.consecutive_failures >= self.fail_threshold:
                self._record("site_up", "Recovered: health check is passing again.")
                self.alerter.notify("BLACK SIGNAL: site recovered", "The health check is passing again.")
            self.consecutive_failures = 0
            self.up = True
        else:
            self.consecutive_failures += 1
            if self.up and self.consecutive_failures >= self.fail_threshold:
                self.up = False
                detail = f"Health check failed {self.consecutive_failures} times in a row. {detail}"
                self._record("site_down", detail)
                self.alerter.notify("BLACK SIGNAL: site DOWN", detail)

    def _record(self, kind, detail):
        try:
            self.db.all("INSERT INTO incidents (kind, detail) VALUES ($1,$2)", kind, detail[:2000])
        except Exception:
            log.exception("could not record incident")

    def shutdown(self, wait=True):
        self.stop.set()
        if wait:
            self.thread.join(timeout=5)

class _NoopMonitor:
    """Placeholder when monitoring is disabled (serverless, or explicitly turned off)."""
    def shutdown(self, wait=True): pass
