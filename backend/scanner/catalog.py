"""Explanations and remediation for every check. OWASP ids follow the Top 10:2025."""
OWASP = {
 "A01": "Broken Access Control", "A02": "Security Misconfiguration", "A03": "Software Supply Chain Failures",
 "A04": "Cryptographic Failures", "A05": "Injection", "A06": "Insecure Design", "A07": "Authentication Failures",
 "A08": "Software or Data Integrity Failures", "A09": "Security Logging and Alerting Failures",
 "A10": "Mishandling of Exceptional Conditions"}

def _e(name, severity, owasp, impact, why, steps, example, verification, confidence="confirmed"):
    return dict(name=name, severity=severity, owasp=owasp, impact=impact, why=why, steps=steps,
                example=example, verification=verification, confidence=confidence)

_H = "curl -sI https://YOUR-DOMAIN | grep -i "
CATALOG = {
 "hsts_missing": _e("Strict-Transport-Security header missing", "Medium", "A04",
   "A network attacker can try to downgrade a visitor to plain HTTP and read or alter traffic.",
   "Without HSTS the browser will still attempt insecure connections.",
   ["Confirm every subdomain you include works over HTTPS.", "Add the header to all HTTPS responses.", "Start with a short max-age, then raise it."],
   "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;", _H + "strict-transport-security"),
 "hsts_weak": _e("HSTS max-age is too short", "Low", "A04", "Protection lapses quickly between visits.",
   "Browsers forget the HTTPS-only rule after max-age.", ["Raise max-age to at least 15552000."],
   "Strict-Transport-Security: max-age=31536000", _H + "strict-transport-security"),
 "csp_missing": _e("Content-Security-Policy missing", "Medium", "A02",
   "If an injection flaw exists, injected script runs with no second line of defence.",
   "CSP limits which scripts and resources a page may load. Its absence is not itself an XSS flaw.",
   ["Start with Content-Security-Policy-Report-Only.", "Review reports, then enforce."],
   "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'", _H + "content-security-policy"),
 "csp_weak": _e("Content-Security-Policy allows unsafe script sources", "Low", "A02",
   "The policy gives little protection against injected script.", "'unsafe-inline', 'unsafe-eval' or * permit attacker script.",
   ["Move inline scripts to files or use nonces.", "Remove unsafe keywords and wildcards."],
   "script-src 'self' 'nonce-{random}'", _H + "content-security-policy"),
 "xcto_missing": _e("X-Content-Type-Options missing", "Low", "A02", "Browsers may MIME-sniff a response into executable content.",
   "nosniff stops the browser guessing content types.", ["Send the header on all responses."],
   "X-Content-Type-Options: nosniff", _H + "x-content-type-options"),
 "frame_missing": _e("No clickjacking protection", "Medium", "A02", "The page can be framed by another site to trick users into clicks.",
   "Neither frame-ancestors nor X-Frame-Options is set.", ["Add CSP frame-ancestors.", "Add X-Frame-Options for old browsers."],
   "Content-Security-Policy: frame-ancestors 'none'\nX-Frame-Options: DENY", _H + "-E 'x-frame-options|content-security-policy'"),
 "referrer_missing": _e("Referrer-Policy not set", "Informational", "A02", "URLs may be shared with third parties according to browser defaults.",
   "An explicit policy removes reliance on defaults.", ["Set a strict policy."], "Referrer-Policy: strict-origin-when-cross-origin", _H + "referrer-policy"),
 "permissions_missing": _e("Permissions-Policy not set", "Informational", "A02", "Embedded content may request powerful browser features.",
   "Least privilege for camera, microphone and location.", ["Disable features you do not use."],
   "Permissions-Policy: camera=(), microphone=(), geolocation=()", _H + "permissions-policy"),
 "version_disclosure": _e("Server software version disclosed", "Low", "A02", "Attackers can match the version against known flaws.",
   "Version strings speed up reconnaissance. This alone does not prove the software is vulnerable.",
   ["Hide version tokens.", "Keep the software patched."], "server_tokens off;   # nginx\nServerTokens Prod    # Apache", _H + "-E 'server|x-powered-by'"),
 "cookie_secure": _e("Cookie without Secure flag", "Medium", "A04", "The cookie can be sent over unencrypted HTTP.",
   "Intercepted session cookies allow account takeover.", ["Add Secure to the cookie."],
   "Set-Cookie: id=...; Secure; HttpOnly; SameSite=Lax; Path=/", _H + "set-cookie"),
 "cookie_httponly": _e("Cookie without HttpOnly flag", "Low", "A07", "Injected script could read the cookie.",
   "HttpOnly keeps cookies out of JavaScript. Some cookies are meant to be script-readable.",
   ["Add HttpOnly unless your own script must read it."], "response.set_cookie('id', v, httponly=True, secure=True, samesite='Lax')", _H + "set-cookie"),
 "cookie_samesite": _e("Cookie without SameSite attribute", "Low", "A01", "Cross-site requests may carry the cookie in some browsers.",
   "SameSite reduces CSRF exposure.", ["Set SameSite=Lax or Strict.", "Use None only with Secure."], "Set-Cookie: id=...; SameSite=Lax; Secure", _H + "set-cookie"),
 "cert_invalid": _e("TLS certificate fails validation", "High", "A04", "Visitors see warnings and cannot tell your site from an impostor.",
   "Trust in HTTPS depends on a valid chain and matching name.", ["Install a certificate from a trusted CA covering this host.", "Serve the full chain."],
   "certbot --nginx -d example.com", "openssl s_client -connect example.com:443 -servername example.com -verify_return_error"),
 "cert_expiring": _e("TLS certificate close to expiry", "Medium", "A04", "The site will start failing for all visitors.",
   "Expired certificates cause outages.", ["Renew now.", "Automate renewal."], "certbot renew --deploy-hook 'systemctl reload nginx'",
   "openssl s_client -connect example.com:443 | openssl x509 -noout -enddate"),
 "tls_legacy": _e("Legacy TLS protocol accepted", "Medium", "A04", "Weak protocol versions can be negotiated.", "TLS 1.0 and 1.1 are deprecated (RFC 8996).",
   ["Allow TLS 1.2 and 1.3 only."], "ssl_protocols TLSv1.2 TLSv1.3;", "openssl s_client -connect example.com:443 -tls1_1 should fail"),
 "no_https": _e("HTTPS not available", "High", "A04", "All traffic can be read and modified in transit.", "HTTPS is the baseline for any website.",
   ["Obtain a certificate.", "Listen on 443.", "Redirect HTTP to HTTPS."], "return 301 https://$host$request_uri;", "curl -I https://example.com"),
 "http_no_redirect": _e("HTTP does not redirect to HTTPS", "Medium", "A04", "Visitors may stay on an unencrypted connection.",
   "First visits often start on HTTP.", ["Redirect all HTTP requests permanently."], "return 301 https://$host$request_uri;", "curl -I http://example.com"),
 "git_exposed": _e("Git repository metadata publicly readable", "High", "A02", "Source code and any committed secrets may be reconstructable.",
   "The .git directory should never be served.", ["Remove .git from the web root.", "Block dot-paths.", "Rotate any committed secrets."],
   "location ~ /\\.(?!well-known) { deny all; }", "curl -I https://example.com/.git/HEAD should return 403 or 404"),
 "env_exposed": _e("Environment file publicly readable", "Critical", "A02", "Database passwords and API keys may be disclosed.",
   "These files usually hold production secrets.", ["Block the file immediately.", "Rotate every secret in it.", "Check access logs."],
   "location ~ /\\.env { deny all; }", "curl -I https://example.com/.env should return 403 or 404"),
 "server_status": _e("Server status page publicly readable", "Medium", "A02", "Reveals client addresses and requested URLs.",
   "Operational pages belong on internal access only.", ["Restrict or disable mod_status."], "Require local", "curl -I https://example.com/server-status"),
 "phpinfo": _e("phpinfo() page publicly readable", "Medium", "A02", "Reveals configuration, paths and possibly environment secrets.",
   "Diagnostic pages help attackers.", ["Delete the file."], "rm phpinfo.php", "curl -I https://example.com/phpinfo.php"),
 "dir_listing": _e("Directory listing enabled", "Low", "A01", "Files never meant to be linked become discoverable.", "Listings expose structure.",
   ["Disable autoindex."], "autoindex off;   # nginx\nOptions -Indexes   # Apache", "Open the URL; a 403 or your own page is expected."),
 "secret_in_page": _e("Possible secret in page source", "High", "A07", "Anyone can read and use a key shipped to the browser.",
   "Matched by pattern; confirm whether the value is real.", ["Revoke and rotate the key.", "Keep secrets server-side."],
   "const data = await fetch('/api/proxy')  // server adds the key", "Search page source for the pattern.", "potential"),
 "stack_trace": _e("Error details exposed in response", "Low", "A10", "Internal paths and versions are disclosed.",
   "Errors should be logged, not shown.", ["Disable debug mode.", "Return generic error pages."], "DEBUG = False", "Reload the page and check no trace appears.", "potential"),
 "security_txt": _e("No security.txt contact", "Informational", "A09", "Researchers may not know how to report problems.", "RFC 9116 defines a standard contact file.",
   ["Publish /.well-known/security.txt."], "Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z", "curl https://example.com/.well-known/security.txt"),
 "cors_credentials": _e("CORS reflects any origin with credentials", "High", "A01", "A malicious site could read this URL's responses as a logged-in visitor.",
   "Origin reflection with credentials removes same-origin protection.", ["Use an explicit allow-list of origins."],
   "ALLOWED = {'https://app.example.com'}\nif origin in ALLOWED: headers['Access-Control-Allow-Origin'] = origin",
   "curl -sI -H 'Origin: https://evil.invalid' https://example.com | grep -i access-control"),
 "cors_any": _e("CORS allows any origin", "Informational", "A02", "Any website may read non-credentialed responses.",
   "Fine for public data, risky for internal data.", ["Confirm this content is meant to be public."], "Access-Control-Allow-Origin: https://app.example.com",
   _H + "access-control", "potential"),
 "cors_null_origin": _e("CORS trusts the null origin with credentials", "High", "A01",
   "A sandboxed iframe, a redirect through a data: URL, or a local file can all send Origin: null and would be treated as a trusted, already-authenticated caller, letting it read private, cookie-scoped responses.",
   "Reflecting the literal string 'null' back with Access-Control-Allow-Credentials: true removes the same-origin protection for several common attacker-controlled contexts.",
   ["Remove 'null' from your CORS allow-list.", "Use an explicit list of real origins instead."],
   "ALLOWED = {'https://app.example.com'}\nif origin in ALLOWED: headers['Access-Control-Allow-Origin'] = origin",
   "curl -sI -H 'Origin: null' https://example.com | grep -i access-control"),
 "cors_no_vary": _e("CORS reflects the Origin without Vary: Origin", "Low", "A02",
   "A shared cache sitting in front of the site could serve one visitor's CORS-enabled response to a different visitor from a different origin.",
   "Vary: Origin tells caches that the response depends on the request's Origin header and must not be reused across origins.",
   ["Add 'Vary: Origin' (or 'Vary: *') whenever Access-Control-Allow-Origin reflects the request's Origin."],
   "Vary: Origin", _H + "vary", "potential"),
 "reflected_input_unescaped": _e("Possible reflected cross-site scripting (XSS)", "High", "A05",
   "If this is exploitable, an attacker can craft a link that runs script in a visitor's browser -- stealing "
   "session cookies or acting as the visitor.",
   "A harmless probe value containing <, >, \" and ' was placed in this parameter and came back in the page "
   "without being HTML-encoded. That alone is not proof of a working exploit -- only that the server is not "
   "encoding this value, which is the precondition for one.",
   ["Open the same URL in a browser with the parameter set to a real test payload and confirm script actually runs "
    "before treating this as certain.",
    "HTML-encode all output by default; use your framework's auto-escaping templates rather than building HTML by hand.",
    "Add a strict Content-Security-Policy as defense in depth."],
   "Let your templating engine escape by default (Jinja2/Django autoescape, React's JSX, Vue's {{ }}, "
   "PHP's htmlspecialchars()) instead of concatenating request values into HTML.",
   "Manual check required -- no header or single request proves exploitability by itself.", "potential"),
 "sql_error_signature": _e("Possible SQL injection (database error signature)", "Critical", "A05",
   "If this is exploitable, an attacker can read, modify or delete data in the database behind this parameter.",
   "A single quote placed in this parameter produced a database error message that the identical request without "
   "the quote did not -- a classic sign the value reaches a SQL query without being escaped or parameterized.",
   ["Confirm by hand in a test environment; an error message alone is not proof of full exploitability.",
    "Use parameterized queries or prepared statements everywhere -- never build SQL by string concatenation.",
    "Turn off detailed database error pages in production."],
   "Use your database driver's parameterized query API (e.g. psycopg's %s placeholders, or an ORM) instead of "
   "formatting values into SQL text.",
   "Manual check required -- an error signature alone is not proof of exploitability.", "potential"),
 "idor_risk_surface": _e("Possible insecure direct object reference (IDOR) risk surface", "Low", "A01",
   "If object-level access control is missing behind this parameter, one user could view or modify another "
   "user's data just by changing a number in the URL -- no injection or script execution needed.",
   "A link on this page uses a plain, sequential-looking numeric identifier (e.g. ?id=123) rather than an opaque "
   "or per-user token. That is only a pattern that makes the bug possible, not proof the bug exists -- the server "
   "may well check that the logged-in user is allowed to access that particular id.",
   ["Manually test by logging in as two different accounts and trying each one's id while authenticated as the other.",
    "Enforce object-level authorization on the server for every request that takes an id, not just authentication.",
    "Consider opaque identifiers (UUIDs) instead of sequential integers where feasible, as defense in depth."],
   "Check that the object's owner matches the logged-in user (e.g. `resource.owner_id == current_user.id`) before "
   "returning or modifying anything looked up by this parameter -- in every handler, not just the obvious ones.",
   "Manual check required with two real accounts -- a URL pattern alone is not proof of a vulnerability.", "potential"),
 "ssrf_risk_surface": _e("Possible server-side request forgery (SSRF) risk surface", "Low", "A01",
   "If this parameter is used server-side to fetch the given value as a URL, an attacker could make the server "
   "reach internal services, cloud metadata endpoints, or other hosts it was never meant to contact.",
   "A link on this page has a parameter named like one commonly used to pass a URL for the server itself to fetch "
   "(e.g. url=, callback=, webhook=). That is only a naming pattern -- it is not proof the server actually fetches it.",
   ["Manually verify whether the server makes an outbound request using this value before treating it as confirmed.",
    "Validate and allowlist destination hosts server-side; never trust a client-supplied URL as-is.",
    "Block requests to private, loopback and link-local IP ranges and cloud metadata addresses (e.g. 169.254.169.254) "
    "from any server-side fetch -- the same protection this scanner applies to its own requests."],
   "Resolve the hostname first and reject private/loopback/link-local/metadata-service IP ranges before the server "
   "makes the request, instead of fetching whatever address the client supplied.",
   "Manual check required -- a parameter name alone is not proof the server fetches it.", "potential"),
 "trace_allowed": _e("TRACE method advertised", "Low", "A02", "Request headers may be echoed back.", "TRACE is rarely needed.",
   ["Disable TRACE."], "TraceEnable off", "curl -X OPTIONS -i https://example.com", "potential"),
 "password_http": _e("Password form served or submitted over HTTP", "High", "A04", "Passwords can be intercepted.", "Credentials must only travel encrypted.",
   ["Serve and submit the form over HTTPS."], "<form action=\"https://example.com/login\" method=\"post\">", "Inspect the form action."),
 "mixed_content": _e("HTTPS page loads scripts or frames over HTTP", "Medium", "A04", "An attacker can alter the loaded content.",
   "Mixed active content undermines HTTPS.", ["Use https:// URLs."], "<script src=\"https://cdn.example.com/a.js\"></script>", "Check the browser console."),
 "sri_missing": _e("Third-party script without integrity check", "Low", "A08", "A compromised CDN can run code on your site.",
   "Subresource Integrity pins the exact file.", ["Add integrity and crossorigin attributes."],
   "<script src=\"https://cdn.example.com/a.js\" integrity=\"sha384-...\" crossorigin=\"anonymous\"></script>", "View page source.", "potential"),
 "csrf_token": _e("POST form without a visible CSRF token", "Low", "A01", "Actions might be triggered from another site.",
   "No token field was seen; SameSite cookies or header tokens may still protect it.", ["Confirm server-side CSRF protection."],
   "<input type=\"hidden\" name=\"csrf_token\" value=\"{{ token }}\">", "Replay the request without a token in a test environment.", "potential"),
 "old_library": _e("Outdated JavaScript library referenced", "Medium", "A03", "Known flaws in old versions may apply.",
   "Version read from the file name; backported fixes are possible.", ["Upgrade to a supported release."], "npm install jquery@latest", "Check the served file version.", "potential"),
 "spf_missing": _e("No SPF record", "Low", "A02", "Others can more easily send mail as your domain.", "SPF lists permitted senders.",
   ["Publish one SPF TXT record."], "v=spf1 include:_spf.provider.example -all", "dig +short TXT example.com"),
 "spf_permissive": _e("SPF record permits any sender", "Medium", "A02", "SPF offers no protection.", "+all authorizes the whole internet.",
   ["Replace +all with -all or ~all."], "v=spf1 mx -all", "dig +short TXT example.com"),
 "dmarc_missing": _e("No DMARC record", "Low", "A02", "Spoofed mail is not rejected by policy.", "DMARC tells receivers what to do with failures.",
   ["Publish DMARC with p=none, review reports, then enforce."], "_dmarc TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com\"", "dig +short TXT _dmarc.example.com"),
 "dmarc_none": _e("DMARC is monitor-only", "Informational", "A02", "Spoofed mail is still delivered.", "p=none does not enforce.",
   ["Move to quarantine or reject."], "v=DMARC1; p=reject", "dig +short TXT _dmarc.example.com"),
 "caa_missing": _e("No CAA record", "Informational", "A02", "Any public CA may issue certificates for the domain.", "CAA restricts issuers.",
   ["Add a CAA record for your CA."], "example.com. CAA 0 issue \"letsencrypt.org\"", "dig +short CAA example.com"),
 "subdomain_takeover_risk": _e("Possible subdomain takeover (dangling CNAME)", "Critical", "A02",
   "Anyone who notices the dangling record can sign up for that external service and serve their own content from your subdomain -- including stealing cookies scoped to your parent domain, hosting phishing pages on a trusted hostname, or bypassing CSP rules that trust your domain.",
   "The DNS CNAME still points at a third-party service, but the matching page body indicates nothing is provisioned there any more.",
   ["Remove the dangling CNAME record if the service is no longer used.", "If it is still used, re-provision the resource at that provider (recreate the S3 bucket, GitHub Pages site, etc.) under your account.", "Audit all DNS records for other dangling CNAMEs."],
   "# remove the record, e.g. in your DNS zone:\n; delete:  old-service  CNAME  something.herokuapp.com.",
   "Visit the subdomain yourself and look for the provider's unclaimed-resource page; then try to claim the name at that provider to confirm.", "potential"),
 "panel_found": _e("Possible management interface exposed", "Informational", "A01",
   "An administrative or management interface may be reachable from the public internet, which widens what an attacker without credentials can see or attempt.",
   "This is detected only by comparing the response to this site's own 404 behaviour; it is never confirmed by signing in, and a differing response does not by itself mean the interface is insecure.",
   ["Confirm whether this interface is meant to be public.", "If not, restrict it to a VPN, allow-listed IPs, or an internal network.", "Make sure it uses a strong, unique password and, where supported, multi-factor authentication.", "Keep the underlying software patched."],
   "# nginx example: restrict by IP\nlocation /admin { allow 10.0.0.0/8; deny all; }",
   "Open the path yourself in a browser and judge whether it should be public.", "potential"),
"dnssec_missing": _e("DNSSEC not detected", "Informational", "A02", "DNS answers are not cryptographically authenticated.", "No DS record was returned.",
   ["Enable DNSSEC at your DNS provider and registrar."], "Publish the DS record at the registrar.", "dig +short DS example.com", "potential"),
}

def _headers(nginx=None, apache=None, vercel=None, express=None):
    """Only include the platforms that actually apply to this particular finding."""
    out = {}
    if nginx: out["nginx"] = nginx
    if apache: out["apache"] = apache
    if vercel: out["vercel"] = vercel
    if express: out["express"] = express
    return out

def _vercel_header(key, value):
    return ('// vercel.json\n{"headers": [{"source": "/(.*)", "headers": '
            f'[{{"key": "{key}", "value": "{value}"}}]}}]}}')

# Ready-to-paste, platform-specific remediation for the findings where the fix is a
# config/header/DNS change rather than an application-logic rewrite. Not every
# finding has one -- e.g. "fix your exception handling" has no universal snippet,
# so those just keep the generic example from CATALOG above.
FIXES = {
 "hsts_missing": _headers(
   nginx='add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
   apache='Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
   vercel=_vercel_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
   express="app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));"),
 "csp_missing": _headers(
   nginx='add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'" always;',
   apache='Header always set Content-Security-Policy "default-src \'self\'; object-src \'none\'; base-uri \'none\'; frame-ancestors \'none\'"',
   vercel=_vercel_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
   express="app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"] } }));"),
 "csp_weak": _headers(
   nginx="add_header Content-Security-Policy \"script-src 'self' 'nonce-{random}'\" always;",
   express="// generate a per-request nonce and pass it to helmet.contentSecurityPolicy({ directives: { scriptSrc: [\"'self'\", (req,res)=>`'nonce-${res.locals.nonce}'`] } })"),
 "xcto_missing": _headers(
   nginx='add_header X-Content-Type-Options "nosniff" always;', apache='Header always set X-Content-Type-Options "nosniff"',
   vercel=_vercel_header("X-Content-Type-Options", "nosniff"), express="app.use(helmet.noSniff());"),
 "frame_missing": _headers(
   nginx='add_header X-Frame-Options "DENY" always;\nadd_header Content-Security-Policy "frame-ancestors \'none\'" always;',
   apache='Header always set X-Frame-Options "DENY"', vercel=_vercel_header("X-Frame-Options", "DENY"),
   express="app.use(helmet.frameguard({ action: 'deny' }));"),
 "referrer_missing": _headers(
   nginx='add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
   vercel=_vercel_header("Referrer-Policy", "strict-origin-when-cross-origin"),
   express="app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));"),
 "permissions_missing": _headers(
   nginx='add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
   vercel=_vercel_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")),
 "version_disclosure": _headers(nginx="server_tokens off;", apache="ServerTokens Prod\nServerSignature Off",
   express="app.disable('x-powered-by');"),
 "tls_legacy": _headers(nginx="ssl_protocols TLSv1.2 TLSv1.3;", apache="SSLProtocol -all +TLSv1.2 +TLSv1.3"),
 "cookie_secure": _headers(express="res.cookie('id', v, { secure: true, httpOnly: true, sameSite: 'lax' });"),
 "cookie_httponly": _headers(express="res.cookie('id', v, { httpOnly: true, secure: true, sameSite: 'lax' });"),
 "cookie_samesite": _headers(express="res.cookie('id', v, { sameSite: 'lax', secure: true });"),
 "cors_any": _headers(
   nginx='add_header Access-Control-Allow-Origin "https://app.example.com" always;',
   express="app.use(cors({ origin: ['https://app.example.com'] }));"),
 "cors_credentials": _headers(
   express="app.use(cors({ origin: ['https://app.example.com'], credentials: true }));"),
 "cors_null_origin": _headers(
   nginx='if ($http_origin = "null") { return 403; }',
   express="app.use(cors({ origin: ['https://app.example.com'], credentials: true })); // never include 'null'"),
 "cors_no_vary": _headers(nginx='add_header Vary "Origin" always;', express="res.vary('Origin');"),
 "trace_allowed": _headers(nginx="if ($request_method = TRACE) { return 405; }", apache="TraceEnable off"),
 "security_txt": _headers(nginx="# serve a static file at /.well-known/security.txt",
   apache="# place a static file at /.well-known/security.txt"),
 "spf_missing": {"dns": 'example.com.  IN TXT  "v=spf1 include:_spf.provider.example -all"'},
 "spf_permissive": {"dns": 'example.com.  IN TXT  "v=spf1 mx -all"'},
 "dmarc_missing": {"dns": '_dmarc.example.com.  IN TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"'},
 "dmarc_none": {"dns": '_dmarc.example.com.  IN TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'},
 "caa_missing": {"dns": 'example.com.  IN CAA  0 issue "letsencrypt.org"'},
 "dnssec_missing": {"dns": "# enable DNSSEC signing in your DNS provider's dashboard, then add the DS record at your domain registrar"},
}
