import ssl, time, warnings
from ..models import finding
from ..net import FetchError, deadline_guard

def _handshake(ctx, sslctx):
    sock, ip = ctx.fetcher.open_socket(443)
    sock.settimeout(8)
    stop = deadline_guard(sock, 12)
    try:
        with sslctx.wrap_socket(sock, server_hostname=ctx.host) as s:
            return s.getpeercert(), s.version(), ip
    finally:
        stop()
        sock.close()

def run(ctx):
    out, M = [], "tls"
    try:
        cert, version, ip = _handshake(ctx, ssl.create_default_context())
    except ssl.SSLCertVerificationError as e:
        ctx.cert_ok = False
        return [finding("cert_invalid", M, f"Verified handshake with {ctx.host}:443 failed: {e.verify_message}")]
    except (OSError, FetchError):
        return out  # reachability is reported by the engine
    ctx.tls_info = {"protocol": version, "expires": cert.get("notAfter"), "ip": ip,
                    "issuer": ", ".join(v for rdn in cert.get("issuer", ()) for k, v in rdn if k in ("organizationName", "commonName"))}
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    ctx.tls_info["days_left"] = days
    if days < 30:
        out.append(finding("cert_expiring", M, f"Certificate notAfter={cert['notAfter']} ({days} days left).",
                           severity="High" if days < 7 else "Medium"))
    accepted = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        for v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            try:
                c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
                c.set_ciphers("DEFAULT:@SECLEVEL=0")
                c.minimum_version = c.maximum_version = v
                accepted.append(_handshake(ctx, c)[1])
            except (OSError, ValueError, FetchError):
                pass
    if accepted:
        out.append(finding("tls_legacy", M, f"Server completed a handshake using {', '.join(accepted)}."))
    return out
