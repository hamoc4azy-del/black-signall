import base64, hashlib, random, secrets, threading, time
from collections import defaultdict, deque
from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

_hash_slots = threading.Semaphore(2)  # bounds memory used by concurrent hashing

def hash_password(pw: str) -> str:
    with _hash_slots:
        return Argon2id(salt=secrets.token_bytes(16), length=32, iterations=2, lanes=1, memory_cost=19456).derive_phc_encoded(pw.encode())

_DUMMY = hash_password(secrets.token_hex(16))

def verify_password(pw: str, encoded: str | None) -> bool:
    """Spends the same effort when the account does not exist."""
    with _hash_slots:
        try:
            Argon2id.verify_phc_encoded(pw.encode(), encoded or _DUMMY)
            return encoded is not None
        except InvalidKey:
            return False

def new_token(): return secrets.token_urlsafe(32)
def token_hash(t): return hashlib.sha256(t.encode()).hexdigest()

class RateLimiter:
    """In-process sliding window. Only correct with a single app instance; kept for tests
    and for anyone running one instance. DbRateLimiter below is what production should use."""
    def __init__(self): self.hits, self.lock = defaultdict(deque), threading.Lock()
    def allow(self, key, limit, window):
        now = time.monotonic()
        with self.lock:
            if len(self.hits) > 20000: self.hits.clear()
            q = self.hits[key]
            while q and q[0] <= now - window: q.popleft()
            if len(q) >= limit: return False
            q.append(now); return True

class DbRateLimiter:
    """Fixed-window counter stored in Postgres, so every app instance behind the load
    balancer shares the same counts -- unlike RateLimiter, this is safe to run with more
    than one process or server. A fixed window is slightly less precise than a sliding one
    (a burst can land across a window boundary), which is an acceptable trade for limits
    that actually hold once this runs as more than one instance."""
    def __init__(self, db): self.db = db
    def allow(self, key, limit, window):
        window_start = int(time.time() // window) * window
        row = self.db.one(
            """INSERT INTO rate_limits (key, window_start, count) VALUES ($1, $2, 1)
               ON CONFLICT (key, window_start) DO UPDATE SET count = rate_limits.count + 1
               RETURNING count""", key, window_start)
        if random.random() < 0.002:  # cheap, unsynchronised janitor; no harm if several run at once
            self.db.all("DELETE FROM rate_limits WHERE window_start < $1", window_start - 90000)
        return row["count"] <= limit
