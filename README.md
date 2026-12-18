# ScamWatcher MVP

A lightweight MVP that reviews an email submission, assigns a simple scam risk score, and generates a reply draft.

## What it does
- accepts an email submission in a web form or JSON API
- checks for common scam indicators using a rule-based engine
- returns a risk rating, findings, recommended actions, and a reply email draft
- includes a generic inbound webhook endpoint you can connect to an email forwarding provider later

## How an email is reviewed
Every submission gets four checks (in `review_checks.py`), each marked OK, Caution or Warning:

1. **Sender & domain**: does the sender's domain belong to the organisation it claims to be (display name, lookalike domains such as `paypa1.com` or `auspost-redelivery.top`, free email accounts, Reply-To, and SPF/DKIM/DMARC when available)?
2. **Content**: what is it asking for (payment, sign-in, personal details, gift cards or crypto, changed bank details) and does it use pressure (urgency, threats, secrecy)?
3. **Links**: where links really go, including hidden "Click here" buttons, Outlook Safe Links, shorteners, IP addresses, lookalike or free-hosting sites, and file downloads.
4. **Known scams**: matches against common Australian scam campaigns (tolls, parcels, ATO/myGov, bank alerts, invoice redirection, subscriptions and more), and names the likely scam type.

A Warning in any check sets a minimum risk level. If all four pass, the email cannot be rated High Risk by keyword scoring alone.

**Keeping it current:** add new brands and their official domains to `BRANDS`, and new scam campaigns to `SCAM_PATTERNS`, in `review_checks.py`. Add confirmed scam domains to `BLOCKED_DOMAINS` in `trust_lists.py`.

## Intended use
This is a **validation MVP**, not a production-grade detection engine. It is designed to help you test:
- whether people will forward suspicious emails
- which scam types appear most often
- whether the response format feels useful
- how much manual review is still required

## Quick start
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
FLASK_DEBUG=1 python app.py
```

Then open `http://127.0.0.1:5000` and sign in. In production run `gunicorn app:app`.

## Settings (environment variables)
| Variable | Required | What it does |
|---|---|---|
| `ADMIN_PASSWORD` | **Yes** | Password for the dashboard. Login is disabled until it is set. |
| `ADMIN_USERNAME` | No | Dashboard username (default `admin`). |
| `SECRET_KEY` | **Yes** | Long random string used to sign login sessions. Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `EMAIL_ADDRESS` / `EMAIL_PASSWORD` | Yes | Mailbox the inbox worker reads and replies from (use a Gmail app password). |
| `AUTO_SEND_ENABLED` | No | `false` by default, so every reply waits for "Approve & send". Set `true` only once you trust the scoring. |
| `MAX_SEND_ATTEMPTS` | No | How many times a failed reply is retried automatically (default `3`). |
| `SESSION_COOKIE_SECURE` | No | `true` by default (login cookie only sent over HTTPS). Set `false` only for local testing over plain HTTP if sign-in will not stick. |
| `DB_PATH` | No | SQLite database location (default `/var/data/scamwatcher.db`). |
| `ADMIN_TOTP_SECRET` | Recommended | Turns on two-step sign-in: the login also asks for the 6-digit code from an authenticator app. Generate a secret with `python -c "import base64,secrets; print(base64.b32encode(secrets.token_bytes(20)).decode())"`, add it to the app as a time-based key, then set it here. |
| `AUDIT_BCC_EMAIL` | No | Address that gets a copy of every reply. Empty means no copies. Kept here rather than in the code because the code is public. |
| `AUTO_SEND_PER_RECIPIENT_PER_DAY` | No | Most automatic replies one address can get in a day (default `3`); more wait for a person. |
| `AUTO_SEND_UNLIMITED` | No | Comma-separated test addresses that skip the daily per-address limit (the hourly limit still applies). |
| `AUTO_SEND_PER_HOUR` | No | Most automatic replies in any hour (default `60`); more wait for a person. |
| `SESSION_HOURS` | No | Hours before a dashboard sign-in expires (default `12`). |

## Safeguards on automatic replies
- A reply that mentions a link, website or phone number waits for a person (government sites and the IDCARE helpline are allowed), so text planted in a screenshot can't get a scam link into our email.
- A forwarded email is only answered automatically if our mail server verified the sender's address (DMARC, or SPF or DKIM for the From domain). Otherwise it's held as "Check sender", so a forged From can't send our reply to someone else.
- Per-address and hourly limits above.
- Rate limits and the login lockout use the visitor's real address (Cloudflare's CF-Connecting-IP), not the first X-Forwarded-For entry, which visitors can fake.

## Suggested next steps
1. connect `check@scamwatcher.com.au` to an email forwarding service
2. store submissions in a database or spreadsheet
3. add a manual review queue before any user-facing auto-send
4. add domain reputation, attachment analysis, and lookalike-domain checks
5. tag submissions so you can build the pattern recognition feature later

## Important
Do not auto-send responses without a manual review step in the early MVP. False positives and false negatives matter in this category.
