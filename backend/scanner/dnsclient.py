"""Small stdlib DNS client (A is left to the OS; this reads TXT, MX, CAA, DS, CNAME)."""
import os, secrets, socket, struct

TYPES = {"TXT": 16, "MX": 15, "CAA": 257, "DS": 43, "CNAME": 5}

class DNSError(Exception): pass

def _skip_name(buf, i):
    while True:
        n = buf[i]
        if n & 0xC0 == 0xC0: return i + 2
        if n == 0: return i + 1
        i += n + 1

def _read_name(buf, i):
    """Read a (possibly compressed) domain name starting at i; follows pointers
    into the rest of the message. Returns (labels, offset right after this name)."""
    labels = []
    while True:
        n = buf[i]
        if n & 0xC0 == 0xC0:
            target = ((n & 0x3F) << 8) | buf[i + 1]
            more, _ = _read_name(buf, target)
            return labels + more, i + 2
        if n == 0:
            return labels, i + 1
        labels.append(buf[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += n + 1

def build_query(qid, name, qtype):
    q = b"".join(bytes([len(l)]) + l.encode("ascii") for l in name.rstrip(".").split(".")) + b"\0"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", qtype, 1)

def parse(buf, qid, qtype):
    try:
        rid, flags, qd, an = struct.unpack(">HHHH", buf[:8])
        if rid != qid or not flags & 0x8000: raise DNSError("mismatched reply")
        rcode = flags & 0xF
        if rcode == 3: return []
        if rcode: raise DNSError(f"rcode {rcode}")
        i = 12
        for _ in range(qd): i = _skip_name(buf, i) + 4
        out = []
        for _ in range(an):
            i = _skip_name(buf, i)
            t, _c, _ttl, ln = struct.unpack(">HHIH", buf[i:i + 10]); i += 10
            data = buf[i:i + ln]; i += ln
            if t != qtype: continue
            if t == 16:
                j, parts = 0, []
                while j < len(data):
                    parts.append(data[j + 1:j + 1 + data[j]]); j += data[j] + 1
                out.append(b"".join(parts).decode("utf-8", "replace"))
            elif t == 257:
                n = data[1]
                out.append(f"{data[2:2+n].decode('ascii','replace')} {data[2+n:].decode('ascii','replace')}")
            elif t == 5:
                labels, _ = _read_name(buf, i - ln)
                out.append(".".join(labels))
            else:
                out.append(data.hex())
        return out
    except (struct.error, IndexError) as e:
        raise DNSError("malformed reply") from e

def query(name, rtype, server=None, timeout=4):
    server = server or os.environ.get("DNS_RESOLVER", "1.1.1.1")
    qtype, qid = TYPES[rtype], secrets.randbits(16)
    msg = build_query(qid, name, qtype)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout); s.connect((server, 53)); s.send(msg)
            reply = s.recv(4096)
        if len(reply) > 3 and reply[2] & 0x02:  # truncated: retry over TCP
            with socket.create_connection((server, 53), timeout) as t:
                t.sendall(struct.pack(">H", len(msg)) + msg)
                f = t.makefile("rb")
                reply = f.read(struct.unpack(">H", f.read(2))[0])
        return parse(reply, qid, qtype)
    except (OSError, struct.error) as e:
        raise DNSError(f"DNS query failed: {type(e).__name__}") from e
