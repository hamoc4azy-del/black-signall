"""PostgreSQL access through psycopg. Values are always sent as server-side bound
parameters ($1, $2, ...), never formatted into SQL."""
import queue, time
from contextlib import contextmanager
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg.types.string import TextLoader

UniqueViolation = psycopg.errors.UniqueViolation

def _connect(url):
    c = psycopg.connect(url, autocommit=True, row_factory=dict_row, prepare_threshold=None, connect_timeout=10)
    for t in ("timestamptz", "timestamp", "date"):
        c.adapters.register_loader(t, TextLoader)  # keep timestamps JSON friendly
    # Defense in depth at the connection level, in case a bug or an unusual input ever
    # produces a pathological query: no single statement runs more than 15s, and no
    # connection sits inside an open transaction doing nothing (which would otherwise
    # hold locks and a pool slot indefinitely).
    c.execute("SET statement_timeout = 15000; SET idle_in_transaction_session_timeout = 15000")
    return c

class Database:
    def __init__(self, url, size=5):
        self.url, self.pool = url, queue.Queue()
        for _ in range(size): self.pool.put((None, 0.0))

    @contextmanager
    def conn(self):
        c, used = self.pool.get(timeout=15)
        try:
            if c and not c.closed and time.monotonic() - used > 30:
                try: c.execute("SELECT 1")  # hosted databases drop idle connections
                except psycopg.OperationalError: c.close()
            if not c or c.closed: c = _connect(self.url)
            yield c
        finally:
            self.pool.put((c, time.monotonic()))

    def all(self, sql, *params):
        values = [Jsonb(p) if isinstance(p, (dict, list)) else p for p in params]
        with self.conn() as c, psycopg.RawCursor(c, row_factory=dict_row) as cur:
            cur.execute(sql, values or None)
            return cur.fetchall() if cur.description else []

    def one(self, sql, *params):
        rows = self.all(sql, *params)
        return rows[0] if rows else None

    def migrate(self, path):  # trusted static file; the lock serialises concurrent cold starts
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(815001);\n" + path.read_text())

    def close(self):
        while not self.pool.empty():
            c, _ = self.pool.get()
            if c: c.close()
