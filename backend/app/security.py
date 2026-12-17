import base64, hashlib, secrets, threading, time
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
    """In-process sliding window. Run a single app instance, or move this to shared storage."""
    def __init__(self): self.hits, self.lock = defaultdict(deque), threading.Lock()
    def allow(self, key, limit, window):
        now = time.monotonic()
        with self.lock:
            if len(self.hits) > 20000: self.hits.clear()
            q = self.hits[key]
            while q and q[0] <= now - window: q.popleft()
            if len(q) >= limit: return False
            q.append(now); return True
