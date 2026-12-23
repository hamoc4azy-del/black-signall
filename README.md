# BLACK SIGNAL — VULN SCOPE
Discover. Analyze. Secure.

Passive vulnerability assessment for websites you own or are authorized to test.

## Layout
- `backend/scanner/` scan engine; `modules/` holds one independent file per check group
- `backend/app/` API, auth, PostgreSQL access, PDF reports, built frontend (`static/`)
- `frontend/` React + TypeScript source (`npm run build` writes into `backend/app/static`)

## Deploy on Vercel with Neon (free plans)
1. vercel.com: sign up with GitHub (Hobby plan), then Add New > Project > import this repository > Deploy.
   The first deployment fails until a database is attached.
2. In the project: Storage > Create Database > Neon (free). It adds `DATABASE_URL` for you.
3. Deployments > latest > Redeploy. Then open `/healthz`.
4. Register, then add `ALLOW_REGISTRATION=false` in Settings > Environment Variables and redeploy.

On Vercel a scan runs inside the request, so the page waits for it (a serverless function has
nowhere to keep running work once the response is sent). **Vercel's Hobby plan is for
non-commercial use only** -- its own Terms of Service prohibit using it for a paid product or a
business. If this is going to be sold, run it on Render or your own server instead (below), both
of which are fine for commercial use and also get the real background queue described there.

## Deploy on Render (public HTTPS URL) -- recommended for commercial use
1. Put this folder's contents in a GitHub repository.
2. In Render: New > Blueprint > choose the repository. It creates the web service and database together.
3. The free database expires after 30 days. Upgrade it in the dashboard to keep your data.
4. When live, open `/healthz` (expect `{"status":"ok"}`), register, then set `ALLOW_REGISTRATION=false`.
5. Check the `audit_log.ip` column shows your real address. If it shows a proxy address, raise `TRUSTED_PROXY_HOPS`.

Free web services sleep when idle, so the first request after a pause is slow. A paid instance avoids that.

Here (and on your own server below), scans run on a real background queue instead of inside the
request: a scan is inserted as `status='queued'` and a worker thread already running inside the
same process claims it with `UPDATE ... WHERE id = (SELECT ... FOR UPDATE SKIP LOCKED)` -- an
atomic, Postgres-native dequeue. Running more than one instance is safe: each claims a different
row, never the same one twice, with no separate queue service to run or pay for.

## Deploy on your own server (Docker Compose, automatic HTTPS)
Point a domain at the server, `cp .env.example .env`, fill it in (long random database password,
letters and digits only), then `docker compose up -d --build`.

## 24/7 uptime monitoring and alerts
A background thread checks this deployment's own `/healthz` endpoint every 60 seconds (configurable)
and, after two checks in a row fail, records an incident and sends an alert; it alerts again once
the site recovers. This only works where the process stays running between requests -- Render,
your own server, or Docker Compose -- so it's on by default there, and always off on Vercel (a
serverless function is killed right after it responds, so nothing could keep checking in the
background). You can force it off anywhere with `UPTIME_MONITOR_ENABLED=false`, or on with `=true`.

No alert channel is required to use this -- with nothing configured, incidents are still recorded
and visible to admins (see below), just not pushed anywhere. To get a push notification, set one or
both of:
- **Telegram** (free): message [@BotFather](https://t.me/BotFather) to create a bot and get a
  token, set `TELEGRAM_BOT_TOKEN`; message your new bot once, then open
  `https://api.telegram.org/bot<token>/getUpdates` to find your `chat.id`, set `TELEGRAM_CHAT_ID`.
- **Email**: set `SMTP_HOST`, `SMTP_PORT` (default 587), `SMTP_USER`, `SMTP_PASSWORD` for an email
  account you already have (e.g. an app password for Gmail or Outlook -- no new paid service
  needed), and `ALERT_EMAIL_TO` for where alerts should land.

Admins can see monitoring status and incident history in the Admin page of the app itself
(`/api/admin/incidents`), without needing either channel configured.

## Manual payments and plans (bank/mobile-wallet transfer)
A logged-in user can go to the Payment page, pick a plan, see the receiving number, and submit a
screenshot of their transfer plus the number they sent from and the amount. Nothing is charged
automatically -- this just records the submission and pings an admin (reusing the same
Telegram/email channels as the uptime alerts above, if configured) so they can check it against
their real bank/wallet statement and approve or reject it from the Admin page. Set
`PAYMENT_RECEIVE_NUMBER` to the number you want shown to users; leave it unset and the page tells
users to contact you instead.

Approving a payment raises that user's plan for 30 days and raises how many targets they can add:

| Plan     | Price (EGP) | Targets |
|----------|-------------|---------|
| Free     | --          | 3       |
| Pro      | 99          | 10      |
| Advanced | 199         | 25      |
| Business | 399         | 100     |

The plan lapses back to Free automatically once it expires (checked when needed, no background job
required). These limits and prices are plain constants in `backend/app/main.py`
(`PLAN_TARGET_LIMITS`, `PLAN_PRICES_EGP`, `PLAN_DURATION_DAYS`) -- change them there if you want
different tiers, limits, or a longer/shorter billing period. There is still no automated
billing/renewal reminder system; a lapsed plan is only caught the next time it's used, and renewal
is the same manual-transfer flow as the first purchase.

## Database hardening
- **TLS in transit**: in production, `DATABASE_URL` is rewritten to add `?sslmode=require` if it
  isn't already set, so the app never connects to Postgres in the clear even if whoever set the
  variable forgot it. Hosted providers (Neon, Render) already default to this; it matters most for
  a self-hosted database reachable over a real network. Skipped for the Docker Compose `db` service
  and `localhost`, since that traffic never leaves the container's own internal network.
- **Runaway queries and stuck connections**: every connection sets a 15-second `statement_timeout`
  and a 15-second `idle_in_transaction_session_timeout`, so a pathological query or a connection
  stuck mid-transaction can't hold a pool slot (or locks) forever.
- **Container-level**: the Docker Compose `db` service now also drops all Linux capabilities except
  the handful Postgres' own startup needs (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`),
  sets `no-new-privileges`, and caps memory/process count -- matching the hardening the `app`
  service already had.
- **Least privilege (recommended, not automated)**: for a self-managed Postgres instance, create a
  dedicated role for this app with privileges only on its own schema (no `SUPERUSER`, no access to
  other databases) rather than using the server's admin account.

## Test locally
`pip install -r backend/requirements-dev.txt`, provide PostgreSQL at `TEST_DATABASE_URL`,
then `cd backend && python -m pytest`. Frontend: `cd frontend && npm install && npm test`.
Tests drop and recreate tables: never point them at a real database.

## Security test results (development sandbox)
- 63 backend tests and 5 frontend tests passed, against PostgreSQL 16.
- Browser run of register, verify, scan, report, PDF download, sign-out passed (desktop and 390px).
- The app scanned itself over TLS: no header, cookie, CORS or exposed-file findings. Remaining findings
  came from the test setup (short-lived test certificate, stub DNS) plus no `security.txt`.
- Hostile requests (traversal, anonymous access, forged cookie, cross-origin, SQL injection, oversize) refused.
- Fixed during review: TLS handshake had no hard time limit; control characters or many cookies from a
  scanned site could break a scan.
- mypy reports 3 type-annotation errors (not fixed).

## Not verified
- Docker Compose and the Render deployment have not been run.
- `pip-audit`, `npm audit`, `bandit` and the Docker build run in GitHub Actions; see the Actions tab for results.
- TypeScript type check not run (React type packages unavailable); esbuild only strips types.
- The DNS client was tested on crafted replies, not a live resolver. Legacy-TLS detection has no positive test.
- AI explanations were never called against the live API.

## Known limitations
- Uses Starlette (FastAPI's foundation) instead of FastAPI, and a small libpq wrapper instead of a
  database library, because those packages could not be installed where this was built.
- Passive checks only: home page and a few fixed paths; no crawling, login or injection testing.
  OWASP Top 10 coverage is partial: nothing tests injection (A05) or insecure design (A06).
- Domain verification proves control of DNS or web content, not ownership of the server behind it.
- No email verification, password reset or MFA. Registration reveals whether an email is taken.
- Repeated wrong passwords can temporarily lock a known account.
- Rate limits and the scan queue live in memory. On serverless hosting they apply per instance only.
- SSRF protection is in the application; add an egress firewall for a second layer.
- No database migration tool; `schema.sql` only creates missing tables.
