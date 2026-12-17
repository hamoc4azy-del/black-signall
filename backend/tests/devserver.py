"""TEST ONLY: local server whose scanner is wired to the fake insecure site."""
import uvicorn
from app.config import Config
from app.main import create_app
from tests import fakesite
factory = fakesite.start()
app = create_app(Config("postgresql://bs@127.0.0.1:55432/bs_dev", False, "http://127.0.0.1:8000"), fetcher_factory=factory, dns_query=fakesite.dns_query)
import threading, time
def follow_token():  # publish the newest target's proof on the fake site
    while True:
        t = app.state.db.one("SELECT token FROM targets ORDER BY id DESC LIMIT 1")
        fakesite.Handler.token_line = f"black-signal-verify={t['token']}" if t else ""
        time.sleep(0.3)
threading.Thread(target=follow_token, daemon=True).start()
uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
