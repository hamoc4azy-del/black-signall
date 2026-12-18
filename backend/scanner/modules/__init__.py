from . import headers, cookies, tls, dns, exposure, misconfig, owasp, panels
# (label shown in progress, module). Each module exposes run(ctx) -> list[Finding].
ALL = [("SSL/TLS certificate", tls), ("HTTP security headers", headers), ("Cookie security", cookies),
       ("DNS configuration", dns), ("Exposed information", exposure), ("Misconfiguration", misconfig),
       ("OWASP page checks", owasp), ("Management interface discovery", panels)]
