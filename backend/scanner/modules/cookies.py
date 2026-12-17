from ..models import finding, clean

def run(ctx):
    out, seen = [], set()
    for resp in ctx.chain:
        for raw in resp.header_all("set-cookie"):
            parts = [p.strip() for p in raw.split(";")]
            name = parts[0].split("=", 1)[0][:80]
            if name in seen or len(seen) >= 10: continue
            seen.add(name)
            attrs = {p.split("=", 1)[0].lower() for p in parts[1:]}
            ev = f"Set-Cookie from {resp.url}: {name}=<redacted>; " + "; ".join(parts[1:])
            for key, attr in (("cookie_secure", "secure"), ("cookie_httponly", "httponly"), ("cookie_samesite", "samesite")):
                if attr not in attrs:
                    out.append(finding(key, "cookies", ev, name=None))
                    out[-1].name += f" ({clean(name, 80)})"
    return out
