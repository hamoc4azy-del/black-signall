"""Minimal PostgreSQL access through libpq. Values are ALWAYS sent as bound parameters
(PQexecParams), never formatted into SQL."""
import ctypes, ctypes.util, json, queue
from contextlib import contextmanager
from ctypes import c_char_p, c_int, c_void_p

_pq = ctypes.CDLL(ctypes.util.find_library("pq") or "libpq.so.5")
def _sig(name, res, *args):
    f = getattr(_pq, name); f.restype, f.argtypes = res, list(args)
for n, r, a in [("PQconnectdb", c_void_p, [c_char_p]), ("PQstatus", c_int, [c_void_p]), ("PQfinish", None, [c_void_p]),
                ("PQerrorMessage", c_char_p, [c_void_p]), ("PQexec", c_void_p, [c_void_p, c_char_p]),
                ("PQexecParams", c_void_p, [c_void_p, c_char_p, c_int, c_void_p, ctypes.POINTER(c_char_p), c_void_p, c_void_p, c_int]),
                ("PQresultStatus", c_int, [c_void_p]), ("PQresultErrorField", c_char_p, [c_void_p, c_int]), ("PQclear", None, [c_void_p]),
                ("PQntuples", c_int, [c_void_p]), ("PQnfields", c_int, [c_void_p]), ("PQfname", c_char_p, [c_void_p, c_int]),
                ("PQftype", ctypes.c_uint, [c_void_p, c_int]), ("PQgetvalue", c_char_p, [c_void_p, c_int, c_int]),
                ("PQgetisnull", c_int, [c_void_p, c_int, c_int])]:
    _sig(n, r, *a)

class DBError(Exception):
    def __init__(self, msg, sqlstate=None): super().__init__(msg); self.sqlstate = sqlstate
class UniqueViolation(DBError): pass

_CONV = {16: lambda v: v == "t", 20: int, 21: int, 23: int, 114: json.loads, 3802: json.loads}

class Connection:
    def __init__(self, url):
        self.url = url; self._open()
    def _open(self):
        self.c = _pq.PQconnectdb(self.url.encode())
        if _pq.PQstatus(self.c) != 0:
            _pq.PQfinish(self.c); self.c = None
            raise DBError("Database connection failed")  # never echo the URL or password
    def close(self):
        if self.c: _pq.PQfinish(self.c); self.c = None
    def _result(self, res):
        try:
            st = _pq.PQresultStatus(res)
            if st not in (1, 2):
                state = (_pq.PQresultErrorField(res, ord("C")) or b"").decode()
                msg = (_pq.PQresultErrorField(res, ord("M")) or _pq.PQerrorMessage(self.c) or b"query failed").decode()
                raise (UniqueViolation if state == "23505" else DBError)(msg, state)
            cols = [(_pq.PQfname(res, i).decode(), _CONV.get(_pq.PQftype(res, i), str)) for i in range(_pq.PQnfields(res))]
            return [{n: None if _pq.PQgetisnull(res, r, i) else conv(_pq.PQgetvalue(res, r, i).decode())
                     for i, (n, conv) in enumerate(cols)} for r in range(_pq.PQntuples(res))]
        finally:
            _pq.PQclear(res)
    def execute(self, sql, params=()):
        if not self.c or _pq.PQstatus(self.c) != 0:
            self.close(); self._open()
        vals = []
        for p in params:
            if p is None: vals.append(None); continue
            if isinstance(p, bool): p = "true" if p else "false"
            elif isinstance(p, (dict, list)): p = json.dumps(p)
            s = str(p)
            if "\0" in s: raise DBError("NUL byte in parameter")
            vals.append(s.encode())
        arr = (c_char_p * max(1, len(vals)))(*vals)
        return self._result(_pq.PQexecParams(self.c, sql.encode(), len(vals), None, arr, None, None, 0))
    def script(self, sql):  # trusted, static migration files only
        self._result(_pq.PQexec(self.c, sql.encode()))

class Database:
    def __init__(self, url, size=5):
        self.url, self.pool = url, queue.Queue()
        for _ in range(size): self.pool.put(None)
    @contextmanager
    def conn(self):
        c = self.pool.get(timeout=15)
        try:
            c = c or Connection(self.url); yield c
        finally:
            self.pool.put(c)
    def all(self, sql, *p):
        with self.conn() as c: return c.execute(sql, p)
    def one(self, sql, *p):
        r = self.all(sql, *p); return r[0] if r else None
    def migrate(self, path):
        with self.conn() as c: c.script(path.read_text())
    def close(self):
        while not self.pool.empty():
            c = self.pool.get()
            if c: c.close()
