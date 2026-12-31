import os, pytest
from starlette.testclient import TestClient
from app.config import Config
from app.db import Database
from app.main import create_app
from tests import fakesite

DB_URL = os.environ.get("TEST_DATABASE_URL", "postgresql://bs@127.0.0.1:55432/bs_test")
ORIGIN = "https://blacksignal.test"

@pytest.fixture
def make_app():
    d = Database(DB_URL, 1)
    d.all("DROP TABLE IF EXISTS audit_log, scans, targets, sessions, users, rate_limits, incidents, payments, password_resets CASCADE"); d.close()
    factory = fakesite.start()
    apps = []
    def make(**over):
        origin = over.pop("public_origin", ORIGIN)
        app = create_app(Config(DB_URL, True, origin, **over), fetcher_factory=factory, dns_query=fakesite.dns_query)
        apps.append(app); return app
    yield make
    for a in apps:
        a.state.pool.shutdown(wait=True); a.state.monitor.shutdown(wait=True); a.state.db.close()

@pytest.fixture
def app(make_app): return make_app()

def client(app): return TestClient(app, base_url=ORIGIN, headers={"origin": ORIGIN})

def signup(app, email="a@example.com"):
    c = client(app)
    r = c.post("/api/register", json={"email": email, "password": "correct horse battery"})
    assert r.status_code == 200, r.text
    c.headers["x-csrf-token"] = r.json()["csrf"]
    return c

def login_as_admin(app, email):
    admin = signup(app, email)
    app.state.db.all("UPDATE users SET role='admin' WHERE email=$1", email)
    admin.headers["x-csrf-token"] = admin.post("/api/login", json={"email": email, "password": "correct horse battery"}).json()["csrf"]
    return admin
