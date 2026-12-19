import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import sys
import threading
import time
import uuid
from datetime import datetime
from urllib.parse import urlparse
from email.message import EmailMessage

from flask import Flask, render_template, request, redirect, url_for, abort, flash, session, send_file
from dotenv import load_dotenv

load_dotenv()

import auto_review  # noqa: E402  (reads settings loaded above)
import database  # noqa: E402
import uploads  # noqa: E402

# Write log lines immediately. Without this, output from background threads can
# sit in a buffer and never appear in the hosting provider's logs.
try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass

DB_NAME = os.getenv("DB_PATH", "/var/data/scamwatcher.db")
# Every reply is copied to this address for the audit trail. Set it in the
# server's environment (not here: this code is public). Empty means no copies.
AUDIT_BCC_EMAIL = os.getenv("AUDIT_BCC_EMAIL", "").strip()

# Limits on automatic replies, so the form can't be used to send our emails to
# someone over and over, or to send a flood of them. Anything over a limit waits
# in the dashboard for a person to approve.
AUTO_SEND_PER_RECIPIENT_PER_DAY = int(os.getenv("AUTO_SEND_PER_RECIPIENT_PER_DAY", "3"))
AUTO_SEND_PER_HOUR = int(os.getenv("AUTO_SEND_PER_HOUR", "60"))
# Our own test addresses (comma-separated) skip the per-address daily limit.
# The hourly limit still applies to them.
AUTO_SEND_UNLIMITED = {
    a.strip().lower() for a in os.getenv("AUTO_SEND_UNLIMITED", "").split(",") if a.strip()
}

# Off by default: replies wait in the dashboard until an admin clicks
# "Approve & send". Set AUTO_SEND_ENABLED=true only once you trust the scoring.
AUTO_SEND_ENABLED = os.getenv("AUTO_SEND_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}
AUTO_SEND_INTERVAL_SECONDS = int(os.getenv("AUTO_SEND_INTERVAL_SECONDS", "15"))
MAX_SEND_ATTEMPTS = int(os.getenv("MAX_SEND_ATTEMPTS", "3"))

# Website-form screenshots are replied to automatically only when the automatic
# review read them with HIGH confidence, and only for submissions received at or
# after SCREENSHOT_AUTO_SEND_AFTER (UTC), so older drafts are never mailed.
# Set AUTO_SEND_SCREENSHOTS=false to approve every screenshot reply by hand.
AUTO_SEND_SCREENSHOTS = os.getenv("AUTO_SEND_SCREENSHOTS", "true").strip().lower() in {"1", "true", "yes", "on"}
SCREENSHOT_AUTO_SEND_AFTER = os.getenv("SCREENSHOT_AUTO_SEND_AFTER", "2026-12-15 11:05:00").strip()

# Public website: after the "Get it checked" form is sent, people are taken
# back to the copy of the site they came from (see _website_base).
WEBSITE_URL = os.getenv("WEBSITE_URL", "https://scamwatcher.com.au").strip().rstrip("/")
WEBSITE_ORIGINS = {
    WEBSITE_URL.lower(),
    "https://scamwatcher.com.au",
    "https://www.scamwatcher.com.au",
    "https://scamwatcher-site.onrender.com",
}

# Screenshots sent through the website form.
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "10"))
MAX_SCREENSHOTS = int(os.getenv("MAX_SCREENSHOTS", "5"))
# A submission left in "sending" this long (e.g. the server restarted mid-send)
# is treated as failed so it can be retried or reviewed.
STUCK_SENDING_MINUTES = int(os.getenv("STUCK_SENDING_MINUTES", "10"))

INBOX_WORKER_ENABLED = os.getenv("INBOX_WORKER_ENABLED", "true").strip().lower() in {"1", "true", "yes", "on"}

# Dashboard login. Set ADMIN_PASSWORD (and optionally ADMIN_USERNAME) in your
# environment. If ADMIN_PASSWORD is missing the dashboard refuses all logins.
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

app = Flask(__name__)

_secret_key = os.getenv("SECRET_KEY", "").strip()
if not _secret_key:
    # A random key keeps sessions secure, but everyone is logged out whenever the
    # server restarts. Set SECRET_KEY in your environment to avoid that.
    _secret_key = secrets.token_hex(32)
    print("[Security] SECRET_KEY is not set; using a temporary random key.")
app.secret_key = _secret_key

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE", "true").strip().lower() in {"1", "true", "yes", "on"},
    # Dashboard sign-ins expire after this many hours, even if the browser stays open.
    PERMANENT_SESSION_LIFETIME=int(os.getenv("SESSION_HOURS", "12")) * 3600,
)
# Hard cap on any request body: up to MAX_SCREENSHOTS images, each up to MAX_UPLOAD_MB.
app.config["MAX_CONTENT_LENGTH"] = (MAX_SCREENSHOTS * MAX_UPLOAD_MB + 1) * 1024 * 1024

_auto_send_thread_started = False
_inbox_worker_thread_started = False

# In-memory admin review flags for MVP only.
# Values: "unreviewed", "correct", "review_required"
_review_flags = {}
_review_lock = threading.Lock()


def get_connection():
    db_dir = os.path.dirname(DB_NAME)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(DB_NAME, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def get_review_status(submission_id):
    with _review_lock:
        return _review_flags.get(int(submission_id), "unreviewed")


def set_review_status(submission_id, status):
    submission_id = int(submission_id)
    normalized = (status or "").strip().lower()

    if normalized not in {"unreviewed", "correct", "review_required"}:
        normalized = "unreviewed"

    with _review_lock:
        if normalized == "unreviewed":
            _review_flags.pop(submission_id, None)
        else:
            _review_flags[submission_id] = normalized


def review_status_label(status):
    status = (status or "unreviewed").strip().lower()
    if status == "correct":
        return "Appears Correct"
    if status == "review_required":
        return "Review Required"
    return "Unreviewed"


def parse_findings(value):
    if not value:
        return []

    if isinstance(value, list):
        return value

    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, list) else [value]
    except Exception:
        return [value]


def clean_finding_text(text):
    if text is None:
        return ""

    cleaned = str(text).strip()
    cleaned = cleaned.strip("[]").strip()
    cleaned = cleaned.strip("'").strip('"')
    return cleaned


def split_combined_finding_text(text):
    text = clean_finding_text(text)
    if not text:
        return []

    if "', '" in text or '", "' in text:
        parts = re.split(r"""['"]\s*,\s*['"]""", text)
        cleaned_parts = []
        for part in parts:
            item = clean_finding_text(part)
            if item:
                cleaned_parts.append(item)
        if cleaned_parts:
            return cleaned_parts

    sentence_splits = re.split(r"\.\s+(?=[A-Z])", text)
    if len(sentence_splits) > 1:
        cleaned_parts = []
        for part in sentence_splits:
            item = part.strip()
            if not item:
                continue
            if not item.endswith("."):
                item += "."
            cleaned_parts.append(item)
        if cleaned_parts:
            return cleaned_parts

    return [text]


def normalize_findings(value):
    raw_findings = parse_findings(value)
    cleaned_findings = []

    for item in raw_findings:
        parts = split_combined_finding_text(item)
        for part in parts:
            if part:
                cleaned_findings.append(part)

    seen = set()
    deduped = []
    for item in cleaned_findings:
        key = item.strip().lower()
        if key and key not in seen:
            seen.add(key)
            deduped.append(item)

    return deduped


def parse_json_list(value):
    if not value:
        return []

    if isinstance(value, list):
        return value

    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                return parsed
            if parsed:
                return [parsed]
        except Exception:
            pass

        cleaned = [item.strip() for item in value.split(",") if item.strip()]
        return cleaned

    return []


def parse_json_dict(value):
    if not value:
        return {}

    if isinstance(value, dict):
        return value

    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    return {}


def normalize_attachment_names(value):
    names = parse_json_list(value)
    cleaned = []

    for name in names:
        if name:
            cleaned.append(str(name).strip())

    seen = set()
    deduped = []
    for name in cleaned:
        key = name.lower()
        if key not in seen:
            seen.add(key)
            deduped.append(name)

    return deduped


def normalize_attachment_signals(value):
    signals = parse_json_dict(value)

    if not isinstance(signals, dict):
        return {}

    findings = signals.get("attachment_findings", [])
    if isinstance(findings, str):
        findings = [findings]
    elif not isinstance(findings, list):
        findings = []

    cleaned_findings = []
    seen = set()
    for item in findings:
        if not item:
            continue
        text = str(item).strip()
        key = text.lower()
        if key not in seen:
            seen.add(key)
            cleaned_findings.append(text)

    signals["attachment_findings"] = cleaned_findings
    return signals


def extract_email(from_header):
    if not from_header:
        return ""
    match = re.search(r"<([^>]+)>", from_header)
    if match:
        return match.group(1).strip()
    match = re.search(r"([A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,})", from_header, re.I)
    return match.group(1).strip() if match else ""


def column_exists(conn, table_name, column_name):
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return any(row["name"] == column_name for row in rows)


def ensure_schema():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT UNIQUE,
            received_at TEXT,
            from_header TEXT,
            subject TEXT,
            body TEXT,
            risk_score INTEGER,
            risk_rating TEXT,
            summary TEXT,
            human_summary TEXT,
            findings TEXT,
            findings_count INTEGER,
            recommended_action TEXT,
            proposed_response TEXT,
            should_reply INTEGER,
            confidence_label TEXT,
            confidence_reason TEXT
        )
    """)

    required_columns = {
        "response_status": "TEXT DEFAULT 'draft'",
        "sent_at": "TEXT",
        "sent_to_email": "TEXT",
        "is_internal": "INTEGER DEFAULT 0",
        "exclude_from_calibration": "INTEGER DEFAULT 0",
        "submitter_name": "TEXT",
        "submitter_email": "TEXT",
        "submitter_from_header": "TEXT",
        "has_attachments": "INTEGER DEFAULT 0",
        "attachment_names": "TEXT",
        "attachment_signals": "TEXT",
        "response_error": "TEXT",
        "last_send_attempt_at": "TEXT",
        "send_attempts": "INTEGER DEFAULT 0",
        "submission_type": "TEXT",
        "forward_method": "TEXT",
        "review_checks": "TEXT",
        "scam_type": "TEXT",
        "scam_category": "TEXT",
        "country": "TEXT",
        "channel": "TEXT",
        "screenshot_files": "TEXT",
        "created_at": "TEXT",
        "screenshot_text": "TEXT",
        "auto_review": "TEXT",
        "auto_review_error": "TEXT",
        "brand": "TEXT",
    }

    for column_name, column_type in required_columns.items():
        if not column_exists(conn, "submissions", column_name):
            conn.execute(f"ALTER TABLE submissions ADD COLUMN {column_name} {column_type}")

    conn.commit()
    conn.close()


def prepare_submission_record(data):
    if not data:
        return None

    data["findings"] = normalize_findings(data.get("findings"))
    data["is_internal"] = int(data.get("is_internal") or 0)
    data["exclude_from_calibration"] = int(data.get("exclude_from_calibration") or 0)
    data["has_attachments"] = int(data.get("has_attachments") or 0)
    data["attachment_names"] = normalize_attachment_names(data.get("attachment_names"))
    data["attachment_signals"] = normalize_attachment_signals(data.get("attachment_signals"))

    try:
        checks = json.loads(data.get("review_checks") or "[]")
        data["review_checks"] = checks if isinstance(checks, list) else []
    except Exception:
        data["review_checks"] = []

    if data["attachment_names"]:
        data["has_attachments"] = 1

    try:
        shots = json.loads(data.get("screenshot_files") or "[]")
        data["screenshot_files"] = [str(n) for n in shots if n] if isinstance(shots, list) else []
    except Exception:
        data["screenshot_files"] = []
    try:
        review = json.loads(data.get("auto_review") or "{}")
        data["auto_review"] = review if isinstance(review, dict) else {}
    except Exception:
        data["auto_review"] = {}

    return data


def get_submission(submission_id):
    conn = get_connection()
    row = conn.execute("SELECT * FROM submissions WHERE id = ?", (submission_id,)).fetchone()
    conn.close()

    if not row:
        return None

    submission = prepare_submission_record(dict(row))
    submission["review_status"] = get_review_status(submission_id)
    submission["review_status_label"] = review_status_label(submission["review_status"])
    return submission


def get_mail_config():
    username = (
        os.getenv("EMAIL_ADDRESS")
        or os.getenv("EMAIL_ACCOUNT")
        or os.getenv("SMTP_USERNAME")
    )

    password = (
        os.getenv("EMAIL_PASSWORD")
        or os.getenv("APP_PASSWORD")
        or os.getenv("SMTP_PASSWORD")
    )

    return username, password


def html_escape(text):
    if text is None:
        return ""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def make_reference_code(submission_id):
    try:
        return f"SW-{int(submission_id):05d}"
    except Exception:
        return f"SW-{submission_id}"


def sanitize_preview(text, max_length=700):
    if not text:
        return "No message excerpt available."

    preview = str(text)
    preview = re.sub(r"https?://\S+", "[link removed]", preview, flags=re.I)
    preview = re.sub(r"www\.\S+", "[link removed]", preview, flags=re.I)
    preview = re.sub(r"\s+", " ", preview).strip()

    if not preview:
        return "No message excerpt available."

    if len(preview) > max_length:
        preview = preview[: max_length - 3].rstrip() + "..."

    return preview


def build_attachment_insight_lines(submission):
    attachment_names = submission.get("attachment_names") or []
    attachment_signals = submission.get("attachment_signals") or {}
    has_attachments = bool(submission.get("has_attachments")) or bool(attachment_names)

    if not has_attachments:
        return []

    lines = []

    if attachment_names:
        lines.append(f"Attachment(s) detected: {', '.join(attachment_names[:3])}.")
    else:
        lines.append("One or more attachments were detected in this email.")

    if attachment_signals.get("pdf_present"):
        lines.append("The attachment is the primary risk area in this email.")

    if attachment_signals.get("updated_payment_details_present"):
        lines.append("The attachment appears to request updated or changed banking details.")
    elif attachment_signals.get("payment_instructions_present"):
        lines.append("The attachment appears to request payment or transfer of funds.")
    elif attachment_signals.get("sensitive_info_request_present"):
        lines.append("The attachment appears to request personal or identity information.")
    elif attachment_signals.get("invoice_like_document"):
        lines.append("The attachment appears to be an invoice or payment request.")
    elif attachment_signals.get("receipt_like_document"):
        lines.append("The attachment appears to be a receipt or remittance notice.")

    if attachment_signals.get("bank_details_present") and not attachment_signals.get("payment_instructions_present"):
        lines.append("The attachment includes bank or account details.")

    if attachment_signals.get("attachment_identity_mismatch"):
        lines.append("The business identity in the attachment does not clearly match the sender.")

    if attachment_signals.get("urgency_in_attachment"):
        lines.append("The attachment uses urgency or pressure language.")

    if attachment_signals.get("attachment_only_action_pattern"):
        lines.append("The main request appears to be inside the attachment rather than the email body.")

    if len(lines) <= 2:
        lines.append("The attachment did not show strong standalone warning signs based on the available review.")

    seen = set()
    deduped = []
    for line in lines:
        key = line.lower().strip()
        if key not in seen:
            seen.add(key)
            deduped.append(line)

    return deduped


def _email_date(value):
    """'2026-12-15 10:47:12' (UTC) -> '15 Dec 2026'. Falls back to the raw text."""
    text = str(value or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text[:19], fmt).strftime("%d %b %Y").lstrip("0")
        except Exception:
            continue
    return text or "Unknown"


# Wording and colours for each assessment in the reply email.
EMAIL_VERDICTS = {
    "high": ("High risk", "This looks like a scam.", "#B42318", "#FEF3F2", "#FECDCA"),
    "attention": ("Be cautious", "Some details could point to a scam. Don't act on it until you've confirmed it yourself.", "#B54708", "#FFFAEB", "#FEDF89"),
    # Never "safe": we can't confirm any message is genuine. Neutral blue, not green.
    # People send us a message because something about it worried them, so even
    # with no warning signs we lean towards checking, and say why.
    "low": ("No obvious warning signs", "We didn't find any obvious signs of a scam, but scams change all the time and some look exactly like the real thing. We recommend you check these yourself before you act.", "#1D4E89", "#EFF4FB", "#C9D7EA"),
}
EMAIL_LOGO_URL = os.getenv("SCAMWATCHER_LOGO_URL", "").strip() or "https://scamwatcher.onrender.com/static/logo.png"


# How to confirm a message yourself. Shown in every reply, whatever the verdict.
CONFIRM_STEPS = [
    ("From someone you don't know or weren't expecting", "You don't need to act on it. Don't call numbers or open links in it, however genuine it looks."),
    ("About an account (bank, myGov, telco, tolls)", "Open the official app, or type the website address yourself, and sign in there. Don't use links or numbers from the message."),
    ("About an order or delivery", "Check the order in the store's own app or website, or track it in the Australia Post or courier app."),
    ("An invoice or changed bank details", "Call the supplier on a phone number you already have before you pay anything."),
    ("From someone you know", "Contact them another way, such as calling the number already saved in your phone."),
]

# Wording a reply must never use: we can't promise a message is safe or genuine.
UNSAFE_PROMISE_PATTERNS = [
    r"\b(is|it's|looks|appears|seems)\s+(to\s+be\s+)?(completely\s+|totally\s+|perfectly\s+)?(safe|legitimate|legit|genuine|authentic|trustworthy)\b",
    r"\bsafe\s+to\s+(open|click|reply|pay|use|proceed|ignore)\b",
    r"\b100\s?%",
    r"\bnot\s+a\s+scam\b",
    r"\bno\s+risk\b",
    r"\b(definitely|certainly|guaranteed?)\b",
]


def unsafe_promise_phrases(submission):
    """Phrases in the customer-facing text that promise a message is safe.
    Any hit keeps the reply from being sent automatically."""
    texts = [submission.get("recommended_action") or ""] + [str(f) for f in (submission.get("findings") or [])]
    negation = re.compile(r"(\b(not|never|no|cannot|without)\b|n't\b)", re.IGNORECASE)
    hits = []
    for text in texts:
        for pattern in UNSAFE_PROMISE_PATTERNS:
            for match in re.finditer(pattern, text, flags=re.IGNORECASE):
                # "doesn't guarantee it's genuine", "can't confirm it is safe" are fine:
                # only a promise counts, so skip phrases negated just before them.
                before = text[max(0, match.start() - 40):match.start()]
                before = re.split(r"[.,;:!?]", before)[-1]  # same clause only
                if negation.search(before):
                    continue
                hits.append(match.group(0))
    return hits


# The checks we recommend when we found no obvious signs. The reviewer's own,
# message-specific checks come first; these fill any gaps up to three.
LOW_RISK_DEFAULT_CHECKS = [
    "If you don't know the sender, haven't dealt with them, or weren't expecting to hear from them, you don't need to act on it.",
    "Confirm the details by opening the official app or typing the website address yourself, not through links in the message.",
    "If it asks you to do anything, such as pay, sign in or call, contact the organisation on a number you already have first.",
]


def low_risk_checks(steps):
    generic = re.compile(r"(didn'?t find|no (obvious )?warning signs|doesn'?t guarantee|scams change)", re.IGNORECASE)
    picked = [s for s in steps if not generic.search(s)][:3]
    for default in LOW_RISK_DEFAULT_CHECKS:
        if len(picked) >= 3:
            break
        picked.append(default)
    return picked


def _verdict_key(risk):
    risk = (risk or "").lower()
    if "high" in risk:
        return "high"
    if "attention" in risk or "medium" in risk:
        return "attention"
    return "low"


def build_html_email(submission):
    risk = submission.get("risk_rating") or "Needs Attention"
    vkey = _verdict_key(risk)
    v_label, v_line, v_fg, v_bg, v_border = EMAIL_VERDICTS[vkey]
    action = submission.get("recommended_action") or ""
    findings = normalize_findings(submission.get("findings") or [])
    reference_code = make_reference_code(submission.get("id"))
    attachment_lines = build_attachment_insight_lines(submission)
    is_web_form = (submission.get("submission_type") or "") == "web_form"
    scam_type = submission.get("scam_type") or ""

    if vkey == "high":
        if attachment_lines and not is_web_form:
            next_step = "Don't open the attachment, click any links or reply until you have checked it independently."
        else:
            next_step = "Don't click any links, reply or make a payment until you have checked it independently."
    elif vkey == "attention":
        next_step = "Hold off acting on it until you have checked the request independently."
    else:
        next_step = "If you weren't expecting it, you can ignore it. If you were, confirm it through the official app or website before you act."

    # Break the advice into short numbered steps: far easier to read than one
    # long paragraph. Falls back to the general next step if there is no advice.
    steps = [s.strip() for s in re.split(r"(?<=[.!?])\s+", action.strip()) if s.strip()] or [next_step]
    steps_title = "What to do now"
    markers = [str(i) for i in range(1, 7)]
    if vkey == "low":
        # No obvious signs: we still recommend three checks, lettered a) b) c).
        steps = low_risk_checks(steps)
        steps_title = "We recommend you check"
        markers = ["a", "b", "c"]
    steps_html = "".join(
        f'<tr><td valign="top" style="width:34px; padding:0 0 14px 0;">'
        f'<div style="width:24px; height:24px; border-radius:12px; background:#0F1E45; color:#FFFFFF; font-size:13px; font-weight:700; line-height:24px; text-align:center;">{m}</div></td>'
        f'<td valign="top" style="padding:1px 0 14px 0; font-size:16px; line-height:1.5; color:#1F2937;">{html_escape(s)}</td></tr>'
        for m, s in zip(markers, steps[:6])
    )

    confirm_html = "".join(
        f'<tr><td style="padding:12px 16px; border-top:{"0" if i == 0 else "1px solid #E5E7EB"}; font-size:14px; line-height:1.55; color:#1F2937;">'
        f'<strong>{html_escape(title)}:</strong> {html_escape(text)}</td></tr>'
        for i, (title, text) in enumerate(CONFIRM_STEPS)
    )

    font = "-apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
    navy = "#0F1E45"
    ink = "#1F2937"
    muted = "#6B7280"
    line = "#E5E7EB"

    def section_title(text):
        return (f'<div style="font-size:12px; font-weight:700; letter-spacing:0.08em; text-transform:uppercase; '
                f'color:{muted}; margin:0 0 10px 0;">{html_escape(text)}</div>')

    findings_html = ""
    if findings:
        rows = "".join(
            f'<tr><td valign="top" style="width:18px; padding:0 8px 10px 0; color:{v_fg}; font-size:15px; line-height:1.5;">&#9679;</td>'
            f'<td valign="top" style="padding:0 0 10px 0; color:{ink}; font-size:15px; line-height:1.5;">{html_escape(f)}</td></tr>'
            for f in findings[:5]
        )
        findings_html = f"""
            <tr><td style="padding:28px 32px 4px 32px;">
                {section_title("Why we think this")}
                <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">{rows}</table>
            </td></tr>"""

    # The four-part check runs on email headers and wording. For screenshots it
    # has little to go on, so its "OK" rows would only confuse people.
    checks_html = ""
    if not is_web_form and submission.get("review_checks"):
        styles = {
            "fail": ("Warning", "#B42318", "#FEF3F2"),
            "caution": ("Caution", "#B54708", "#FFFAEB"),
            "pass": ("Passed", "#067647", "#ECFDF3"),
            "info": ("Info", "#1D4E89", "#EFF4FB"),
        }
        rows = ""
        table_checks = list(submission.get("review_checks") or [])
        # When our reviewer rated it more serious than the automatic checks did
        # (it spotted something they can't), show that too, so a column of
        # "Passed" doesn't read as "nothing wrong".
        review_meta = submission.get("auto_review")
        if isinstance(review_meta, str):
            try:
                review_meta = json.loads(review_meta)
            except Exception:
                review_meta = {}
        review_meta = review_meta if isinstance(review_meta, dict) else {}
        order = {"Low Risk": 0, "Needs Attention": 1, "High Risk": 2}
        ai_rating, rules_rating = review_meta.get("ai_rating"), review_meta.get("rules_rating")
        if ai_rating in order and rules_rating in order and order[ai_rating] > order[rules_rating]:
            table_checks.append({
                "title": "Our reviewer",
                "status": "fail" if ai_rating == "High Risk" else "caution",
                "headline": "Found warning signs the automatic checks can't see. See \"Why we think this\" above.",
            })
        for check in table_checks:
            label, fg, bg = styles.get(check.get("status"), styles["info"])
            rows += f"""
                <tr>
                    <td valign="top" style="padding:12px 12px 12px 0; border-top:1px solid {line}; font-size:14px; font-weight:600; color:{ink}; width:34%;">{html_escape(check.get("title"))}</td>
                    <td valign="top" style="padding:12px 12px 12px 0; border-top:1px solid {line}; width:84px;"><span style="display:inline-block; padding:3px 10px; border-radius:4px; font-size:12px; font-weight:700; color:{fg}; background:{bg};">{label}</span></td>
                    <td valign="top" style="padding:12px 0; border-top:1px solid {line}; font-size:14px; line-height:1.5; color:{ink};">{html_escape(check.get("headline"))}</td>
                </tr>"""
        checks_html = f"""
            <tr><td style="padding:24px 32px 4px 32px;">
                {section_title("How we checked it")}
                <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="border-collapse:collapse; border-bottom:1px solid {line};">{rows}</table>
            </td></tr>"""

    attachment_html = ""
    if attachment_lines and not is_web_form:
        items = "".join(f'<div style="margin:0 0 6px 0;">{html_escape(l)}</div>' for l in attachment_lines[:5])
        attachment_html = f"""
            <tr><td style="padding:24px 32px 4px 32px;">
                {section_title("About the attachment")}
                <div style="font-size:14px; line-height:1.55; color:{ink};">{items}</div>
            </td></tr>"""

    tip_html = ""
    for check in submission.get("review_checks") or []:
        tip_text = (check.get("details") or [""])[-1] if check.get("key") == "known_scams" else ""
        # Notes written for reviewers (not for the person) never go in the email.
        if tip_text and ("reviewer" in tip_text.lower() or "keyword library" in tip_text.lower()):
            tip_text = ""
        if tip_text and check.get("status") in ("fail", "caution"):
            tip_html = f"""
            <tr><td style="padding:20px 32px 0 32px;">
                <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:#F5F7FA; border-radius:6px;">
                    <tr><td style="padding:14px 18px; font-size:14px; line-height:1.55; color:{ink};"><strong style="color:{navy};">Good to know:</strong> {html_escape(tip_text)}</td></tr>
                </table>
            </td></tr>"""

    if is_web_form:
        channel = submission.get("channel") or ""
        shots = len(submission.get("screenshot_files") or [])
        sent_rows = [
            ("Sent through", "Website submission"),
            ("Received by", channel if channel and channel != "Not stated" else ""),
            ("Screenshots", str(shots) if shots else ""),
            ("Your notes", sanitize_preview(submission.get("body") or "", 400) if submission.get("body") else ""),
        ]
    else:
        sent_rows = [
            ("From", submission.get("from_header") or "Unknown sender"),
            ("Subject", submission.get("subject") or "(No subject)"),
            ("Attachments", ", ".join((submission.get("attachment_names") or [])[:5])),
            ("Excerpt", sanitize_preview(submission.get("body") or "", 400)),
        ]
    sent_rows = [("Reference", reference_code), ("Received", _email_date(submission.get("received_at")))] + sent_rows
    sent_html = "".join(
        f'<tr><td valign="top" style="padding:4px 14px 4px 0; font-size:13px; color:{muted}; white-space:nowrap; width:110px;">{html_escape(k)}</td>'
        f'<td valign="top" style="padding:4px 0; font-size:13px; line-height:1.5; color:{ink}; word-break:break-word;">{html_escape(v)}</td></tr>'
        for k, v in sent_rows if v
    )

    scam_type_html = (
        f'<div style="font-size:15px; color:{ink}; margin-top:6px;"><span style="color:{muted};">Likely type:</span> '
        f'<strong>{html_escape(scam_type)}</strong></div>'
    ) if scam_type else ""

    return f"""<!DOCTYPE html>
<html lang="en-AU">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Your ScamWatcher assessment</title></head>
<body style="margin:0; padding:0; background:#F3F5F8; font-family:{font}; color:{ink}; -webkit-font-smoothing:antialiased;">
<div style="display:none; max-height:0; overflow:hidden; opacity:0;">{html_escape(v_label)}: {html_escape(v_line)} Reference {html_escape(reference_code)}.</div>
<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:#F3F5F8;">
<tr><td align="center" style="padding:32px 16px;">
<!--[if mso]><table role="presentation" cellpadding="0" cellspacing="0" border="0" width="760" align="center"><tr><td><![endif]-->
<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="width:100%; max-width:760px; background:#FFFFFF; border:1px solid {line}; border-radius:8px; overflow:hidden;">

    <tr><td style="background:{navy}; padding:20px 32px;">
        <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%"><tr>
            <td valign="middle" style="width:40px; padding-right:12px;"><img src="{html_escape(EMAIL_LOGO_URL)}" width="36" height="36" alt="" style="display:block; border:0; border-radius:6px; background:#FFFFFF;"></td>
            <td valign="middle" style="font-size:19px; font-weight:700; color:#FFFFFF; letter-spacing:-0.01em;">ScamWatcher</td>
            <td valign="middle" align="right" style="font-size:12px; color:#C9D3E3; line-height:1.4;">Scam assessment<br><span style="color:#FFFFFF; font-weight:600;">{html_escape(reference_code)}</span></td>
        </tr></table>
    </td></tr>
    <tr><td style="height:4px; background:#E2B84B; line-height:4px; font-size:0;">&nbsp;</td></tr>

    <tr><td style="padding:32px 32px 8px 32px; font-size:15px; line-height:1.6; color:{ink};">
        Hello,<br><br>
        Thank you for sending us this message to check. Here is our assessment and what we recommend you do.
    </td></tr>

    <tr><td style="padding:20px 32px 0 32px;">
        <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:{v_bg}; border:1px solid {v_border}; border-left:5px solid {v_fg}; border-radius:6px;">
            <tr><td style="padding:18px 22px;">
                <div style="font-size:12px; font-weight:700; letter-spacing:0.08em; text-transform:uppercase; color:{v_fg};">Our assessment</div>
                <div style="font-size:22px; font-weight:700; color:{v_fg}; margin-top:4px; line-height:1.25;">{html_escape(v_label)}</div>
                <div style="font-size:15px; color:{ink}; margin-top:4px;">{html_escape(v_line)}</div>
                {scam_type_html}
            </td></tr>
        </table>
    </td></tr>

    <tr><td style="padding:28px 32px 0 32px;">
        {section_title(steps_title)}
        <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">{steps_html}</table>
    </td></tr>

    <tr><td style="padding:24px 32px 0 32px;">
        {section_title("How to confirm it yourself")}
        <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="border:1px solid {line}; border-radius:6px;">{confirm_html}</table>
    </td></tr>

    {tip_html}
    {findings_html}
    {checks_html}
    {attachment_html}

    <tr><td style="padding:28px 32px 0 32px;">
        <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="border-top:1px solid {line};">
            <tr><td style="padding:20px 0 0 0; font-size:14px; line-height:1.6; color:{ink};">
                <strong>Already clicked, paid or shared details?</strong> Contact your bank straight away, change any passwords you entered, and call IDCARE on 1800 595 160 for free support.
            </td></tr>
        </table>
    </td></tr>

    <tr><td style="padding:28px 32px 32px 32px; font-size:15px; line-height:1.6; color:{ink};">
        Kind regards,<br>
        <strong style="color:{navy};">The ScamWatcher team</strong>
    </td></tr>

    <tr><td style="background:#F8FAFC; border-top:1px solid {line}; padding:22px 32px;">
        {section_title("What you sent us")}
        <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">{sent_html}</table>
        <div style="font-size:12px; color:{muted}; margin-top:10px;">Links have been removed from this copy for your safety.</div>
    </td></tr>

</table>

<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="width:100%; max-width:760px;">
    <tr><td style="padding:20px 32px; font-size:12px; line-height:1.6; color:{muted}; text-align:center;">
        ScamWatcher is an independent advisory service. We are not a government agency, bank, telco or police service, and we are not affiliated with the Australian Government's Scamwatch. We will never ask for your passwords, PINs or payment.<br><br>
        We can't confirm that any message is genuine or safe. Our assessment is general guidance based on what you sent us, not a guarantee, so always confirm a message yourself before you act. To ask us to delete what you sent, email privacy@scamwatcher.com.au.<br>
        Reference {html_escape(reference_code)}
    </td></tr>
</table>
<!--[if mso]></td></tr></table><![endif]-->

</td></tr>
</table>
</body>
</html>
"""


def build_plain_text_email(submission):
    """Plain-text version for mail apps that don't show HTML."""
    vkey = _verdict_key(submission.get("risk_rating"))
    v_label, v_line = EMAIL_VERDICTS[vkey][:2]
    findings = normalize_findings(submission.get("findings") or [])
    lines = [
        "Hello,",
        "",
        "Thank you for sending us this message to check. Here is our assessment and what we recommend you do.",
        "",
        f"OUR ASSESSMENT: {v_label}. {v_line}",
    ]
    if submission.get("scam_type"):
        lines.append(f"Likely type: {submission.get('scam_type')}")
    if vkey == "low":
        steps = [s.strip() for s in re.split(r"(?<=[.!?])\s+", (submission.get("recommended_action") or "").strip()) if s.strip()]
        lines += ["", "WE RECOMMEND YOU CHECK"] + [f"{m}) {s}" for m, s in zip("abc", low_risk_checks(steps))]
    else:
        lines += ["", "WHAT TO DO NOW", submission.get("recommended_action") or ""]
    lines += ["", "HOW TO CONFIRM IT YOURSELF"] + [f"- {t}: {d}" for t, d in CONFIRM_STEPS]
    if findings:
        lines += ["", "WHY WE THINK THIS"] + [f"- {f}" for f in findings[:5]]
    lines += [
        "",
        "Already clicked, paid or shared details? Contact your bank straight away, change any passwords you entered, and call IDCARE on 1800 595 160 for free support.",
        "",
        "Kind regards,",
        "The ScamWatcher team",
        "",
        f"Reference: {make_reference_code(submission.get('id'))}",
        "We can't confirm that any message is genuine or safe. Our assessment is general guidance, not a guarantee.",
        "ScamWatcher is an independent advisory service, not affiliated with the Australian Government's Scamwatch. We will never ask for your passwords, PINs or payment.",
    ]
    return "\n".join(lines)


def send_email(to, subject, body, html_body=None, bcc=None, reply_to=None):
    username, password = get_mail_config()

    if not username or not password:
        raise RuntimeError("Email credentials not configured.")

    msg = EmailMessage()
    msg["From"] = username
    msg["To"] = to
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to

    recipients = [to]

    if bcc:
        if isinstance(bcc, (list, tuple, set)):
            bcc_list = [email.strip() for email in bcc if email and str(email).strip()]
        else:
            bcc_list = [email.strip() for email in str(bcc).split(",") if email.strip()]
        recipients.extend(bcc_list)

    msg.set_content(body or "ScamWatcher review attached.")

    if html_body:
        msg.add_alternative(html_body, subtype="html")

    with smtplib.SMTP("smtp.gmail.com", 587) as server:
        server.starttls()
        server.login(username, password)
        server.send_message(msg, to_addrs=recipients)


def is_excluded_submission(submission):
    if not submission:
        return False
    return bool(
        int(submission.get("is_internal") or 0)
        or int(submission.get("exclude_from_calibration") or 0)
    )


def resolve_submission_recipient(submission):
    return (
        submission.get("submitter_email")
        or extract_email(submission.get("submitter_from_header", ""))
        or extract_email(submission.get("from_header", ""))
    )


def can_auto_send_submission(submission, manual=False):
    if not submission:
        return False, "Submission not found."

    if is_excluded_submission(submission):
        return False, "Submission is marked internal/excluded."

    if not submission.get("proposed_response"):
        return False, "No proposed response available."

    if not resolve_submission_recipient(submission):
        return False, "No recipient email address found."

    status = (submission.get("response_status") or "draft").strip().lower()
    if status == "sent":
        return False, "Already sent."

    if status == "manual":
        return False, "Write the reply first: this submission needs a person to review the screenshot."

    if not manual and unsafe_promise_phrases(submission):
        return False, "Held for review: the wording may promise the message is safe."

    if not manual:
        contacts = contact_details_in_reply(submission)
        if contacts:
            return False, "Held for review: the advice points to a website or phone number (" + ", ".join(contacts[:3]) + ")."
        limited = auto_send_limit_reached(resolve_submission_recipient(submission))
        if limited:
            return False, limited

    return True, ""


# Web addresses and phone numbers in the advice we give the person (what to do
# next). A screenshot could carry text meant to steer the automatic review into
# telling people to visit a scammer's site or call their number, so advice that
# names one waits for a person. Government sites and the IDCARE helpline are
# allowed. Links quoted in the findings (describing the scam message) are
# fine: they're made unclickable before sending, by defang_links below.
_CONTACT_PATTERNS = [
    re.compile(r"https?://\S+", re.IGNORECASE),
    re.compile(r"\bwww\.\S+", re.IGNORECASE),
    re.compile(r"(?<![\w@.-])(?:[a-z0-9-]+\.)+(?!(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|zip|exe|txt|csv|html?|ics)\b)[a-z]{2,24}\b(?:/\S*)?", re.IGNORECASE),
    re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)"),
]
_ALLOWED_CONTACTS = re.compile(r"(\.gov\.au\b|^1800\s?595\s?160$|^000$)", re.IGNORECASE)
# "Don't visit grs0.blogspot.dk": naming the scam's own website or number in
# order to warn against it is fine, as long as the address really is in the
# message they sent us. Anything else still waits for a person.
_WARNING_BEFORE = re.compile(
    r"\b(?:don'?t|do not|never|avoid)\s+(?:visit|open|go to|call|ring|click|tap|type|use|reply to|contact|text)\b[^.!?]{0,60}$",
    re.IGNORECASE,
)


def _is_known_official_site(value):
    """True for a website on our own checked lists of genuine organisations
    (banks, government, couriers, Zoho, PayPal...), so advice like "type
    zoho.com into your browser yourself" can go out. A site taken from the
    message itself is never trusted this way: only these fixed lists count."""
    if value[:1].isdigit() or value.startswith("+"):
        return False
    try:
        import review_checks
        host = re.sub(r"^(https?://)?(www\.)?", "", value.lower()).split("/")[0]
        rd = review_checks.registrable_domain(host)
        if rd in review_checks.SENDING_SERVICES:
            return True
        return any(rd == d or host == d or host.endswith("." + d)
                   for brand in review_checks.BRANDS.values() for d in brand.get("domains", []))
    except Exception:
        return False


def _in_original(value, submission):
    original = " ".join(str(submission.get(k) or "") for k in ("body", "subject", "screenshot_text")).lower()
    plain = re.sub(r"[\s().-]", "", value.lower())
    return value.lower() in original or (plain.isdigit() and plain in re.sub(r"[\s().-]", "", original))


def contact_details_in_reply(submission):
    texts = [submission.get("recommended_action") or ""]
    found = []
    for text in texts:
        for pattern in _CONTACT_PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(0).strip(" .,;:)(")
                if not value or _ALLOWED_CONTACTS.search(value) or value in found:
                    continue
                if _is_known_official_site(value):
                    continue
                before = re.split(r"(?<=[.!?])\s+", text[:match.start()])[-1]
                if _WARNING_BEFORE.search(before) and _in_original(value, submission):
                    continue
                found.append(value)
    return found


# Web addresses in a reply, such as the scam's own links quoted in the
# findings, are written so email apps can't turn them into clickable links:
# "e.wu.com/abc" becomes "e.wu[.]com/abc" and "https://" becomes "hxxps://".
# Email addresses and government (.gov.au) sites are left alone.
_DEFANG_URL = re.compile(
    # Any web address ending (.dk, .in, .store...), not just common ones, but not
    # file names such as "invoice.pdf".
    r"(?<![\w@.-])((?:https?://)?(?:[a-z0-9-]+\.)+(?!(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|zip|exe|txt|csv|html?|ics)\b)[a-z]{2,24}\b(?:/[^\s<>\"')]*)?)",
    re.IGNORECASE,
)


def defang_links(text):
    if not isinstance(text, str) or "." not in text:
        return text

    def _fix(match):
        value = match.group(1)
        host = re.sub(r"^https?://", "", value, flags=re.IGNORECASE).split("/")[0]
        if host.lower().endswith((".gov.au", "scamwatcher.com.au", "idcare.org")):
            return value
        value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
        return value.replace(host, host[: host.rfind(".")] + "[.]" + host[host.rfind(".") + 1:], 1)

    return _DEFANG_URL.sub(_fix, text)


# Everything from the submission that the reply can show, including the
# quoted original message (body, subject) and the text read from a screenshot.
_EMAIL_TEXT_FIELDS = (
    "recommended_action", "findings", "observations", "scam_type", "summary", "reason",
    "risk_summary", "headline", "human_summary", "proposed_response", "body", "subject",
    "screenshot_text", "from_header",
)


def defanged_for_email(submission):
    """A copy of the submission with links in its reply text made unclickable."""
    copy = dict(submission)
    for key in _EMAIL_TEXT_FIELDS:
        value = copy.get(key)
        if isinstance(value, str):
            copy[key] = defang_links(value)
        elif isinstance(value, (list, tuple)):
            copy[key] = [defang_links(v) if isinstance(v, str) else v for v in value]
    return copy


_hold_logged = set()


def auto_send_limit_reached(to_email):
    """A reason to hold an automatic reply, or '' if it can go."""
    conn = get_connection()
    try:
        to_recipient = conn.execute(
            "SELECT COUNT(*) FROM submissions WHERE LOWER(COALESCE(sent_to_email, '')) = LOWER(?) "
            "AND response_status = 'sent' AND datetime(sent_at) >= datetime('now', '-1 day')",
            (to_email or "",),
        ).fetchone()[0]
        last_hour = conn.execute(
            "SELECT COUNT(*) FROM submissions WHERE response_status = 'sent' "
            "AND datetime(sent_at) >= datetime('now', '-1 hour')"
        ).fetchone()[0]
    finally:
        conn.close()
    if to_recipient >= AUTO_SEND_PER_RECIPIENT_PER_DAY and \
            (to_email or "").strip().lower() not in AUTO_SEND_UNLIMITED:
        return f"Held for review: this address has already had {to_recipient} replies in the last day."
    if last_hour >= AUTO_SEND_PER_HOUR:
        return "Held for review: the hourly limit on automatic replies has been reached."
    return ""


def mark_sent(submission_id, sent_to_email):
    conn = get_connection()
    conn.execute(
        """
        UPDATE submissions
        SET response_status = ?,
            sent_at = ?,
            sent_to_email = ?,
            response_error = NULL
        WHERE id = ?
        """,
        ("sent", now(), sent_to_email, submission_id),
    )
    conn.commit()
    conn.close()


def mark_failed(submission_id, error_message):
    conn = get_connection()
    conn.execute(
        """
        UPDATE submissions
        SET response_status = ?,
            response_error = ?
        WHERE id = ?
        """,
        ("failed", str(error_message)[:1000], submission_id),
    )
    conn.commit()
    conn.close()


def try_claim_submission_for_sending(submission_id):
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute(
            """
            SELECT id, response_status
            FROM submissions
            WHERE id = ?
            """,
            (submission_id,),
        ).fetchone()

        if not row:
            conn.rollback()
            return False

        status = (row["response_status"] or "draft").strip().lower()
        if status in {"sent", "sending", "manual"}:
            conn.rollback()
            return False

        updated = conn.execute(
            """
            UPDATE submissions
            SET response_status = ?,
                last_send_attempt_at = ?,
                send_attempts = COALESCE(send_attempts, 0) + 1
            WHERE id = ?
              AND COALESCE(response_status, 'draft') NOT IN ('sent', 'sending')
            """,
            ("sending", now(), submission_id),
        )

        if updated.rowcount != 1:
            conn.rollback()
            return False

        conn.commit()
        return True
    except Exception:
        conn.rollback()
        return False
    finally:
        conn.close()


def send_submission_response(submission_id, manual=False):
    submission = get_submission(submission_id)
    allowed, reason = can_auto_send_submission(submission, manual=manual)

    if not allowed:
        # Say once in the logs why an automatic reply is waiting for a person.
        if not manual and reason.startswith("Held") and submission_id not in _hold_logged:
            _hold_logged.add(submission_id)
            print(f"[AutoSend] Submission #{submission_id} waiting for a person. {reason}", flush=True)
        return False, reason

    if not try_claim_submission_for_sending(submission_id):
        return False, "Submission already being processed or already sent."

    submission = get_submission(submission_id)
    to_email = resolve_submission_recipient(submission)
    submission = defanged_for_email(submission)

    try:
        html_body = build_html_email(submission)
        reference_code = make_reference_code(submission.get("id"))
        original_subject = submission.get("subject") or "Submitted Email"

        send_email(
            to=to_email,
            subject=f"Your ScamWatcher assessment: {EMAIL_VERDICTS[_verdict_key(submission.get('risk_rating'))][0]} ({reference_code})",
            body=build_plain_text_email(submission),
            html_body=html_body,
            bcc=AUDIT_BCC_EMAIL,
        )

        mark_sent(submission_id, to_email)
        return True, f"Reply sent to {to_email}."

    except Exception as exc:
        mark_failed(submission_id, exc)
        return False, f"Failed to send response: {str(exc)}"


def _email_ai_on():
    try:
        import auto_review
        return auto_review.is_enabled()
    except Exception:
        return False


def get_pending_auto_send_ids(limit=25):
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT id
        FROM submissions
        WHERE COALESCE(is_internal, 0) = 0
          AND COALESCE(exclude_from_calibration, 0) = 0
          AND COALESCE(response_status, 'draft') IN ('draft', 'failed')
          AND COALESCE(proposed_response, '') <> ''
          AND COALESCE(send_attempts, 0) < ?
          AND (
            -- Emails forwarded to us by a person. Direct emails (the "sender"
            -- is usually the scammer) and older records always wait for a person.
            -- Each waits for Claude's assessment (or its failure) so the
            -- better reply goes out; after 10 minutes, or with Claude off,
            -- the rule-based reply is sent instead.
            (submission_type = 'forwarded'
             AND (AI_ON = 0
                  OR COALESCE(auto_review, '') <> ''
                  OR COALESCE(auto_review_error, '') <> ''
                  OR created_at IS NULL
                  OR datetime(created_at) < datetime('now', '-10 minutes')))
            OR
            -- Website-form screenshots, once the automatic review has read them
            -- with HIGH confidence. Medium/low confidence, unreadable images,
            -- failed reviews and older submissions wait for a person.
            (submission_type = 'web_form'
             AND SCREENSHOTS_OK = 1
             AND COALESCE(screenshot_files, '[]') <> '[]'
             AND LOWER(COALESCE(confidence_label, '')) = 'high'
             AND COALESCE(auto_review, '') <> ''
             AND COALESCE(auto_review, '') NOT LIKE '%"readable": false%'
             AND COALESCE(auto_review_error, '') = ''
             AND created_at IS NOT NULL
             AND datetime(created_at) >= datetime(?))
          )
        ORDER BY datetime(received_at) ASC, id ASC
        LIMIT ?
        """.replace("SCREENSHOTS_OK", "1" if AUTO_SEND_SCREENSHOTS else "0")
           .replace("AI_ON", "1" if _email_ai_on() else "0"),
        (MAX_SEND_ATTEMPTS, SCREENSHOT_AUTO_SEND_AFTER, limit),
    ).fetchall()
    conn.close()
    return [row["id"] for row in rows]


def release_stuck_sending():
    conn = get_connection()
    conn.execute(
        """
        UPDATE submissions
        SET response_status = 'failed',
            response_error = 'Send was interrupted (server restart or crash). Check before resending.'
        WHERE response_status = 'sending'
          AND datetime(last_send_attempt_at) < datetime('now', ?)
        """,
        (f"-{STUCK_SENDING_MINUTES} minutes",),
    )
    conn.commit()
    conn.close()


def auto_send_pending_submissions():
    if not AUTO_SEND_ENABLED:
        return

    release_stuck_sending()

    pending_ids = get_pending_auto_send_ids(limit=25)
    for submission_id in pending_ids:
        send_submission_response(submission_id, manual=False)


def auto_send_worker_loop():
    while True:
        try:
            auto_send_pending_submissions()
        except Exception as exc:
            print(f"[AutoSend] Error: {exc}")
        time.sleep(max(5, AUTO_SEND_INTERVAL_SECONDS))


def start_auto_send_thread():
    global _auto_send_thread_started

    if _auto_send_thread_started or not AUTO_SEND_ENABLED:
        return

    thread = threading.Thread(target=auto_send_worker_loop, daemon=True)
    thread.start()
    _auto_send_thread_started = True
    print(f"[AutoSend] Started. Interval: {AUTO_SEND_INTERVAL_SECONDS}s")


def start_inbox_worker_thread():
    global _inbox_worker_thread_started

    if _inbox_worker_thread_started:
        return

    if not INBOX_WORKER_ENABLED:
        print("[InboxWorker] Not started: INBOX_WORKER_ENABLED is set to false, so this service will not check the inbox.", flush=True)
        _inbox_worker_thread_started = True  # only log once
        return

    try:
        import inbox_worker
    except Exception as exc:
        print(f"[InboxWorker] Import failed: {exc}")
        return

    def _run_worker():
        try:
            print("[InboxWorker] Starting embedded inbox worker thread...")
            inbox_worker.main()
        except Exception as exc:
            print(f"[InboxWorker] Worker stopped due to error: {exc}")

    thread = threading.Thread(target=_run_worker, daemon=True)
    thread.start()
    _inbox_worker_thread_started = True
    print("[InboxWorker] Embedded worker thread started.")


_catch_up_started = False


def start_auto_review_catch_up():
    """Review screenshots that arrived before automatic review was switched on."""
    global _catch_up_started
    if _catch_up_started:
        return
    _catch_up_started = True
    if not auto_review.is_enabled():
        print("[AutoReview] ANTHROPIC_API_KEY is not set, so website screenshots wait for a manual review.", flush=True)
        return
    print(f"[AutoReview] On, using {auto_review.CLAUDE_MODEL}.", flush=True)
    threading.Thread(target=auto_review.review_pending, daemon=True).start()


_background_start_lock = threading.Lock()


def start_background_threads():
    # Requests run on several threads (gunicorn.conf.py), so two first
    # requests could arrive together: the lock makes sure each background
    # worker starts only once.
    with _background_start_lock:
        start_auto_send_thread()
        start_inbox_worker_thread()
        start_auto_review_catch_up()
        try:
            import push_alerts
            push_alerts.start(submissions_waiting_for_person)
        except Exception as exc:
            print(f"[Alerts] Not started: {exc}", flush=True)


def _minutes_since(value):
    try:
        import calendar
        created = datetime.strptime(str(value)[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")
        return (time.time() - calendar.timegm(created.timetuple())) / 60  # created_at is UTC
    except (TypeError, ValueError):
        return 10_000


def submissions_waiting_for_person(since_utc):
    """Submissions that arrived since since_utc (UTC) and now need a person:
    'approval' = the reply is drafted but won't be sent automatically;
    'manual' = the reply still has to be written. Used for phone alerts.

    Items still being worked on automatically are left out until that
    finishes: a forwarded email waits up to 10 minutes for Claude, and a
    screenshot's review usually takes under a minute (allowed 5)."""
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT id FROM submissions
        WHERE COALESCE(is_internal, 0) = 0
          AND COALESCE(exclude_from_calibration, 0) = 0
          AND COALESCE(submission_type, '') <> 'direct'
          AND LOWER(COALESCE(response_status, 'draft')) IN ('draft', 'manual')
          AND created_at IS NOT NULL
          AND datetime(created_at) >= datetime(?)
        ORDER BY id
        LIMIT 200
        """,
        (since_utc,),
    ).fetchall()
    conn.close()
    if not rows:
        return []

    ai_on = _email_ai_on()
    auto_ids = set(get_pending_auto_send_ids(limit=1000)) if AUTO_SEND_ENABLED else set()
    waiting = []
    for row in rows:
        submission = get_submission(row["id"])
        if not submission:
            continue
        status = (submission.get("response_status") or "draft").strip().lower()
        age = _minutes_since(submission.get("created_at"))
        reviewed = bool(submission.get("auto_review") or submission.get("auto_review_error"))

        if status == "manual":
            if ai_on and not submission.get("auto_review_error") and age < 5:
                continue  # the automatic review is probably still reading it
            waiting.append((row["id"], "manual"))
            continue

        if not AUTO_SEND_ENABLED:
            waiting.append((row["id"], "approval"))
            continue
        if submission.get("submission_type") == "forwarded" and ai_on and not reviewed and age < 10:
            continue  # still waiting for Claude's assessment
        if row["id"] in auto_ids:
            allowed, _reason = can_auto_send_submission(submission, manual=False)
            if allowed:
                continue  # will be sent automatically
        waiting.append((row["id"], "approval"))
    return waiting


def get_filter_counts():
    """Number of submissions in each dashboard view, for the sidebar."""
    conn = get_connection()
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS all_count,
            SUM(CASE WHEN LOWER(COALESCE(response_status, 'draft')) IN ('draft', 'sending') THEN 1 ELSE 0 END) AS pending,
            SUM(CASE WHEN LOWER(COALESCE(response_status, '')) = 'sent' THEN 1 ELSE 0 END) AS sent,
            SUM(CASE WHEN submission_type = 'direct' OR LOWER(COALESCE(response_status, '')) = 'held' THEN 1 ELSE 0 END) AS direct,
            SUM(CASE WHEN LOWER(COALESCE(response_status, '')) = 'failed' THEN 1 ELSE 0 END) AS failed,
            SUM(CASE WHEN LOWER(COALESCE(response_status, '')) = 'manual' THEN 1 ELSE 0 END) AS manual,
            SUM(CASE WHEN submission_type = 'web_form' THEN 1 ELSE 0 END) AS web_form,
            SUM(CASE WHEN LOWER(risk_rating) = 'high risk' THEN 1 ELSE 0 END) AS high,
            SUM(CASE WHEN LOWER(risk_rating) = 'needs attention' THEN 1 ELSE 0 END) AS attention,
            SUM(CASE WHEN LOWER(risk_rating) = 'low risk' THEN 1 ELSE 0 END) AS low
        FROM submissions
        WHERE COALESCE(is_internal, 0) = 0
          AND COALESCE(exclude_from_calibration, 0) = 0
        """
    ).fetchone()
    conn.close()
    return {
        "all": row["all_count"] or 0,
        "pending": row["pending"] or 0,
        "sent": row["sent"] or 0,
        "direct": row["direct"] or 0,
        "failed": row["failed"] or 0,
        "manual": row["manual"] or 0,
        "web_form": row["web_form"] or 0,
        "high": row["high"] or 0,
        "attention": row["attention"] or 0,
        "low": row["low"] or 0,
    }


def get_submissions(filter_value):
    conn = get_connection()

    query = """
        SELECT *
        FROM submissions
        WHERE COALESCE(is_internal, 0) = 0
          AND COALESCE(exclude_from_calibration, 0) = 0
    """

    if filter_value == "high":
        query += " AND LOWER(risk_rating)='high risk'"
    elif filter_value == "attention":
        query += " AND LOWER(risk_rating)='needs attention'"
    elif filter_value == "low":
        query += " AND LOWER(risk_rating)='low risk'"
    elif filter_value == "sent":
        query += " AND LOWER(COALESCE(response_status, 'draft'))='sent'"
    elif filter_value == "failed":
        query += " AND LOWER(COALESCE(response_status, 'draft'))='failed'"
    elif filter_value == "pending":
        query += " AND LOWER(COALESCE(response_status, 'draft')) IN ('draft', 'sending')"
    elif filter_value == "direct":
        query += " AND (submission_type = 'direct' OR LOWER(COALESCE(response_status, '')) = 'held')"
    elif filter_value == "manual":
        query += " AND LOWER(COALESCE(response_status, ''))='manual'"
    elif filter_value == "web_form":
        query += " AND submission_type = 'web_form'"

    query += " ORDER BY datetime(received_at) DESC, id DESC"

    rows = conn.execute(query).fetchall()
    conn.close()

    results = []
    for row in rows:
        item = prepare_submission_record(dict(row))
        item["review_status"] = get_review_status(item.get("id"))
        item["review_status_label"] = review_status_label(item["review_status"])
        results.append(item)

    return results


ensure_schema()

# Start the inbox checker and auto-sender as soon as the app loads, so emails
# are processed even if nobody has opened the dashboard since the last deploy.
# (Under the Flask debug reloader, only the child process starts them.)
# Under gunicorn, gunicorn.conf.py starts them inside the worker after the
# fork instead (see the note there), so they never run before a fork.
if os.environ.get("SW_START_THREADS_AFTER_FORK") != "1" and (
        os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not os.environ.get("FLASK_DEBUG")):
    start_background_threads()


# ------------------------------------------------------------------
# Login and CSRF protection
# ------------------------------------------------------------------

PUBLIC_ENDPOINTS = {"login", "static", "intake", "enquiry", "health", "api_chat", "api_hit", "api_social_stats",
                    "app_manifest", "service_worker", "report_scam"}
# Posted from the public website, which cannot hold a dashboard session token.
# The two API endpoints take JSON (no cookies) and check the website's origin.
CSRF_EXEMPT_ENDPOINTS = {"intake", "enquiry", "api_chat", "api_hit", "api_social_stats", "report_scam"}


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = get_csrf_token


def _new_reports_count():
    import scam_reports
    return scam_reports.new_count()


app.jinja_env.globals["new_reports_count"] = _new_reports_count
app.jinja_env.globals["auto_send_enabled"] = AUTO_SEND_ENABLED
app.jinja_env.globals["auto_review_enabled"] = auto_review.is_enabled()
app.jinja_env.globals["auto_send_screenshots"] = AUTO_SEND_ENABLED and AUTO_SEND_SCREENSHOTS
app.jinja_env.globals["screenshot_auto_send_after"] = SCREENSHOT_AUTO_SEND_AFTER


@app.template_filter("clean_sender")
def clean_sender(value):
    """'"Linkt" <a@b.com>' -> 'Linkt <a@b.com>' for display."""
    return re.sub(r'\s+', ' ', str(value or "").replace('"', "")).strip()


def _credentials_valid(username, password):
    if not ADMIN_PASSWORD:
        return False
    user_ok = hmac.compare_digest((username or "").encode(), ADMIN_USERNAME.encode())
    pass_ok = hmac.compare_digest((password or "").encode(), ADMIN_PASSWORD.encode())
    return user_ok and pass_ok


# Two-step sign-in. Set ADMIN_TOTP_SECRET (a base32 secret, the kind an
# authenticator app such as Google or Microsoft Authenticator scans) and the
# login also asks for the app's 6-digit code. Leave it unset to sign in with
# the password alone.
ADMIN_TOTP_SECRET = re.sub(r"[\s=]", "", os.getenv("ADMIN_TOTP_SECRET", "")).upper()
_totp_last_step = {"value": -1}
_totp_lock = threading.Lock()


def _totp_code(secret_bytes, step):
    import base64 as _b64
    import hashlib as _hl
    import struct as _st
    digest = hmac.new(secret_bytes, _st.pack(">Q", step), _hl.sha1).digest()
    offset = digest[-1] & 0x0F
    number = (_st.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{number:06d}"


def _totp_valid(code):
    """Check a 6-digit authenticator code (RFC 6238, 30-second steps, one step
    of clock drift either way). Each code works once."""
    import base64 as _b64
    code = re.sub(r"\D", "", code or "")
    if not ADMIN_TOTP_SECRET or len(code) != 6:
        return False
    try:
        secret = _b64.b32decode(ADMIN_TOTP_SECRET + "=" * (-len(ADMIN_TOTP_SECRET) % 8))
    except Exception:
        print("[Security] ADMIN_TOTP_SECRET is not valid base32.", flush=True)
        return False
    current = int(time.time()) // 30
    for step in (current - 1, current, current + 1):
        if hmac.compare_digest(_totp_code(secret, step), code):
            with _totp_lock:
                if step <= _totp_last_step["value"]:
                    return False  # already used
                _totp_last_step["value"] = step
            return True
    return False


@app.before_request
def require_login_and_csrf():
    # Start the inbox/send workers on the first request of any kind, including
    # logged-out visits and health checks, before any redirect can skip it.
    warm_background_threads()

    if request.method == "POST" and request.endpoint not in CSRF_EXEMPT_ENDPOINTS:
        sent_token = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not hmac.compare_digest(sent_token, expected):
            abort(400, "Your session expired or the form was invalid. Please go back and try again.")

    if request.endpoint in PUBLIC_ENDPOINTS:
        return None

    if not session.get("logged_in"):
        return redirect(url_for("login", next=request.path))

    return None


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    # Blocks framing, plugins, <base> tricks and forms posting to other sites.
    # Inline styles and scripts in the dashboard templates still work.
    response.headers.setdefault(
        "Content-Security-Policy",
        "frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'",
    )
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response


_failed_logins = {}
_failed_logins_lock = threading.Lock()
MAX_LOGIN_FAILURES = 5
LOGIN_LOCKOUT_SECONDS = 15 * 60


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    client = _client_address()

    if not ADMIN_PASSWORD:
        error = "Login is disabled because ADMIN_PASSWORD is not set on the server."

    elif request.method == "POST":
        with _failed_logins_lock:
            count, first = _failed_logins.get(client, (0, time.time()))
            if time.time() - first > LOGIN_LOCKOUT_SECONDS:
                count, first = 0, time.time()

        if count >= MAX_LOGIN_FAILURES:
            error = "Too many failed attempts. Please wait 15 minutes and try again."
        elif _credentials_valid(request.form.get("username"), request.form.get("password")) and (
            not ADMIN_TOTP_SECRET or _totp_valid(request.form.get("code"))
        ):
            with _failed_logins_lock:
                _failed_logins.pop(client, None)
            session.clear()
            session.permanent = True  # expires after SESSION_HOURS
            session["logged_in"] = True
            get_csrf_token()
            next_path = request.args.get("next") or ""
            if not next_path.startswith("/") or next_path.startswith("//"):
                next_path = url_for("dashboard")
            return redirect(next_path)
        else:
            with _failed_logins_lock:
                _failed_logins[client] = (count + 1, first)
            error = ("Incorrect username, password or code." if ADMIN_TOTP_SECRET
                     else "Incorrect username or password.")

    return render_template(
        "login.html",
        error=error,
        admin_password_set=bool(ADMIN_PASSWORD),
        totp_required=bool(ADMIN_TOTP_SECRET),
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def warm_background_threads():
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not app.debug:
        start_background_threads()


@app.route("/")
def dashboard():
    filter_value = (request.args.get("filter") or "all").lower()
    submissions = get_submissions(filter_value)
    return render_template(
        "index.html",
        submissions=submissions,
        active_filter=filter_value,
        counts=get_filter_counts(),
    )


@app.route("/submission/<int:submission_id>", methods=["GET", "POST"])
def submission_detail(submission_id):
    submission = get_submission(submission_id)
    if not submission:
        abort(404)

    if request.method == "POST":
        action = (request.form.get("action") or "").strip().lower()

        if action == "approve_send":
            is_held = (submission.get("response_status") or "").lower() == "held"
            if is_held and request.form.get("confirm_direct") != "yes":
                flash("This email was sent directly to ScamWatcher. Confirm before replying.", "error")
                return redirect(url_for("submission_detail", submission_id=submission_id))
            success, message = send_submission_response(submission_id, manual=True)
            flash(message, "success" if success else "error")
            return redirect(url_for("submission_detail", submission_id=submission_id))

        if action == "resend":
            if (submission.get("response_status") or "").lower() != "sent":
                flash("Only a reply that has already been sent can be sent again.", "error")
                return redirect(url_for("submission_detail", submission_id=submission_id))
            conn = get_connection()
            conn.execute(
                "UPDATE submissions SET response_status = 'draft', send_attempts = 0 WHERE id = ? AND LOWER(COALESCE(response_status, '')) = 'sent'",
                (submission_id,),
            )
            conn.commit()
            conn.close()
            success, message = send_submission_response(submission_id, manual=True)
            flash(message, "success" if success else "error")
            return redirect(url_for("submission_detail", submission_id=submission_id))

        if action == "auto_review":
            success, message = auto_review.review_submission(submission_id, force=True)
            flash(message, "success" if success else "error")
            return redirect(url_for("submission_detail", submission_id=submission_id))

        if action == "save_reply":
            success, message = save_manual_reply(submission_id, request.form)
            flash(message, "success" if success else "error")
            return redirect(url_for("submission_detail", submission_id=submission_id))

        if action == "mark_correct":
            set_review_status(submission_id, "correct")
            flash("Saved: verdict is correct.", "success")
            return redirect(url_for("submission_detail", submission_id=submission_id))

        if action == "mark_review_required":
            set_review_status(submission_id, "review_required")
            flash("Saved: verdict needs review.", "success")
            return redirect(url_for("submission_detail", submission_id=submission_id))

        if action == "clear_review":
            set_review_status(submission_id, "unreviewed")
            flash("Assessment cleared.", "success")
            return redirect(url_for("submission_detail", submission_id=submission_id))

        return redirect(url_for("submission_detail", submission_id=submission_id))

    try:
        reply_html = build_html_email(submission)
    except Exception as exc:
        reply_html = f"<p style='font-family:sans-serif'>Preview unavailable: {html_escape(exc)}</p>"

    unsafe_words = unsafe_promise_phrases(submission)
    return render_template(
        "detail.html",
        unsafe_words=unsafe_words,
        submission=submission,
        reply_html=reply_html,
        counts=get_filter_counts(),
        active_filter="",
    )


# ------------------------------------------------------------------
# Public web-form intake (the website's "Get it checked" form posts here)
# ------------------------------------------------------------------

INTAKE_CHANNELS = [
    "Text message (SMS)",
    "Email",
    "Facebook or Messenger",
    "WhatsApp",
    "Phone call",
    "Other",
]
INTAKE_RATE_LIMIT = int(os.getenv("INTAKE_RATE_LIMIT", "5"))  # per address, per hour
_intake_hits = {}
_intake_lock = threading.Lock()
EMAIL_PATTERN = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


def _client_address():
    """The visitor's real address, for rate limits and the login lockout.

    The first entry of X-Forwarded-For is whatever the visitor's browser sent,
    so anyone could put a new fake address there on every request and dodge
    the limits. Render sits behind Cloudflare, which sets CF-Connecting-IP
    (and True-Client-IP) itself and overwrites any value the visitor sent, so
    those come first. Failing that, the last X-Forwarded-For entry is the one
    added by the nearest proxy, not by the visitor.
    """
    for header in ("CF-Connecting-IP", "True-Client-IP"):
        value = (request.headers.get(header) or "").strip()
        if value:
            return value
    forwarded = [p.strip() for p in (request.headers.get("X-Forwarded-For") or "").split(",") if p.strip()]
    if forwarded:
        return forwarded[-1]
    return request.remote_addr or ""


def _intake_allowed(client):
    """Simple in-memory limit so one address can't flood the review queue."""
    now_ts = time.time()
    with _intake_lock:
        hits = [t for t in _intake_hits.get(client, []) if now_ts - t < 3600]
        if len(hits) >= INTAKE_RATE_LIMIT:
            _intake_hits[client] = hits
            return False
        hits.append(now_ts)
        _intake_hits[client] = hits
        return True


def _website_base():
    """Send people back to the copy of the website they came from (the
    onrender address or scamwatcher.com.au), never to anywhere else."""
    referer = request.headers.get("Referer") or ""
    try:
        parsed = urlparse(referer)
        origin = f"{parsed.scheme}://{parsed.netloc}".lower()
    except Exception:
        origin = ""
    if origin in WEBSITE_ORIGINS:
        return origin
    return WEBSITE_URL


def _back_to_site(state):
    # The website reads ?submitted=... and shows a matching message.
    return redirect(f"{_website_base()}/?submitted={state}#check", code=303)


@app.route("/intake", methods=["POST"])
def intake():
    # Honeypot: real people never see or fill the "website" field.
    if request.form.get("website"):
        return _back_to_site("ok")

    if not _intake_allowed(_client_address()):
        return _back_to_site("busy")

    email_address = (request.form.get("email") or "").strip()
    if len(email_address) > 254 or not EMAIL_PATTERN.match(email_address):
        return _back_to_site("email")

    country = re.sub(r"\s+", " ", (request.form.get("country") or "")).strip()[:80] or "Australia"
    channel = (request.form.get("channel") or "").strip()
    if not channel:
        channel = "Not stated"
    elif channel not in INTAKE_CHANNELS:
        channel = "Other"
    notes = (request.form.get("notes") or "").strip()[:4000]

    chosen = [f for f in request.files.getlist("screenshot") if f and f.filename]
    if len(chosen) > MAX_SCREENSHOTS:
        return _back_to_site("toomany")

    stored_files = []
    for upload in chosen:
        data = upload.read(MAX_UPLOAD_MB * 1024 * 1024 + 1)
        saved_name = uploads.save_image(data)
        if not saved_name:
            # Don't keep half a submission: remove any already saved.
            uploads.delete_files(stored_files)
            return _back_to_site("file")
        stored_files.append(saved_name)
    stored = bool(stored_files)

    if not stored and not notes:
        return _back_to_site("empty")

    subject = " · ".join(["Website form"] + ([channel] if channel != "Not stated" else []))
    message_id = f"web-{uuid.uuid4()}"
    database.insert_submission(
        message_id=message_id,
        received_at=now(),
        from_header="",
        subject=subject,
        body=notes,
        risk_score=0,
        risk_rating="Manual review",
        summary="Submitted through the website form.",
        human_summary="Submitted through the website form. A reviewer needs to look at the screenshot and write the reply.",
        findings=[],
        recommended_action="",
        proposed_response="",
        should_reply=True,
        submitter_email=email_address,
        submitter_from_header=email_address,
        has_attachments=1 if stored else 0,
        attachment_names=(
            ["Screenshot"] if len(stored_files) == 1
            else [f"Screenshot {i}" for i in range(1, len(stored_files) + 1)]
        ),
        submission_type="web_form",
        forward_method="form",
        review_checks=[],
        country=country,
        channel=channel,
        screenshot_files=stored_files,
        needs_manual_review=True,
    )
    print(f"[Intake] Website submission received ({channel}, {len(stored_files)} screenshot(s)).", flush=True)

    if stored:
        saved = database.get_submission_by_message_id(message_id)
        if saved:
            auto_review.review_in_background(saved["id"])
    return _back_to_site("ok")


# ------------------------------------------------------------------
# Organisation enquiries (the website's "Send an enquiry" form)
# ------------------------------------------------------------------

ENQUIRY_TO = os.getenv("ENQUIRY_TO", "info@scamwatcher.com.au").strip()
ENQUIRY_TYPES = [
    "Local Government / Council",
    "Business / Corporate",
    "Not-for-profit",
    "Community group or club",
    "Pilot program",
    "Partnership",
    "General enquiry",
]


def _back_to_enquiry(state):
    return redirect(f"{_website_base()}/?enquiry={state}#enquire", code=303)


@app.route("/enquiry", methods=["POST"])
def enquiry():
    if request.form.get("website"):  # honeypot
        return _back_to_enquiry("ok")
    if not _intake_allowed("enquiry:" + _client_address()):
        return _back_to_enquiry("busy")

    def field(name, limit):
        return re.sub(r"[\r\n]+", " ", (request.form.get(name) or "")).strip()[:limit]

    enquiry_type = field("enquiry_type", 60)
    if enquiry_type not in ENQUIRY_TYPES:
        enquiry_type = "General enquiry"
    name = field("name", 120)
    organisation = field("organisation", 160)
    email_address = field("email", 254)
    phone = field("phone", 40)
    message = (request.form.get("message") or "").strip()[:4000]

    if not name or not message or not EMAIL_PATTERN.match(email_address):
        return _back_to_enquiry("invalid")

    lines = [
        f"New enquiry from the ScamWatcher website ({enquiry_type})",
        "",
        f"Name: {name}",
        f"Organisation: {organisation or '-'}",
        f"Email: {email_address}",
        f"Phone: {phone or '-'}",
        "",
        message,
        "",
        "Reply to this email to answer them directly.",
    ]
    rows = "".join(
        f'<tr><td style="padding:6px 16px 6px 0; color:#6B7280; white-space:nowrap; vertical-align:top;">{html_escape(k)}</td>'
        f'<td style="padding:6px 0; color:#1F2937;">{html_escape(v)}</td></tr>'
        for k, v in [("Enquiry type", enquiry_type), ("Name", name), ("Organisation", organisation or "-"),
                     ("Email", email_address), ("Phone", phone or "-")]
    )
    html_body = f"""<div style="font-family:-apple-system,'Segoe UI',Roboto,Arial,sans-serif; font-size:15px; color:#1F2937; max-width:640px;">
<div style="background:#0F1E45; color:#fff; padding:16px 20px; border-radius:6px 6px 0 0; font-weight:700;">New website enquiry: {html_escape(enquiry_type)}</div>
<div style="border:1px solid #E5E7EB; border-top:0; padding:20px; border-radius:0 0 6px 6px;">
<table cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse; font-size:15px;">{rows}</table>
<div style="margin-top:16px; padding-top:16px; border-top:1px solid #E5E7EB; white-space:pre-wrap; line-height:1.55;">{html_escape(message)}</div>
<div style="margin-top:16px; font-size:13px; color:#6B7280;">Reply to this email to answer {html_escape(name)} directly.</div>
</div></div>"""

    try:
        send_email(
            to=ENQUIRY_TO,
            subject=f"Website enquiry: {enquiry_type} – {organisation or name}",
            body="\n".join(lines),
            html_body=html_body,
            reply_to=email_address,
        )
    except Exception as exc:
        print(f"[Enquiry] Could not send: {exc}", flush=True)
        return _back_to_enquiry("error")

    print(f"[Enquiry] Website enquiry sent to {ENQUIRY_TO} ({enquiry_type}).", flush=True)
    return _back_to_enquiry("ok")


# ------------------------------------------------------------------
# Community scam reports (the website's "Report a scam" page)
# ------------------------------------------------------------------

def _back_to_report(state):
    return redirect(f"{_website_base()}/report/?reported={state}#report", code=303)


@app.route("/report-scam", methods=["POST"])
def report_scam():
    import scam_reports
    if request.form.get("website"):  # honeypot
        return _back_to_report("ok")
    if not _intake_allowed("report:" + _client_address()):
        return _back_to_report("busy")

    def field(name, limit):
        return re.sub(r"\s+", " ", (request.form.get(name) or "")).strip()[:limit]

    channel = field("channel", 60)
    channel = channel if channel in scam_reports.CHANNELS else ("Other" if channel else "")
    happened = field("happened", 40)
    happened = happened if happened in scam_reports.WHEN else ""
    outcome = field("outcome", 20)
    outcome = outcome if outcome in scam_reports.OUTCOMES else ""
    pretended = field("pretended", 120)
    contact_used = field("contact_used", 300)
    details = (request.form.get("details") or "").strip()[:4000]
    email_address = field("email", 254)
    if email_address and not EMAIL_PATTERN.match(email_address):
        return _back_to_report("email")

    chosen = [f for f in request.files.getlist("screenshot") if f and f.filename]
    if len(chosen) > MAX_SCREENSHOTS:
        return _back_to_report("toomany")
    stored_files = []
    for upload in chosen:
        saved_name = uploads.save_image(upload.read(MAX_UPLOAD_MB * 1024 * 1024 + 1))
        if not saved_name:
            uploads.delete_files(stored_files)
            return _back_to_report("file")
        stored_files.append(saved_name)

    if not details and not stored_files:
        return _back_to_report("empty")

    scam_reports.save(channel, pretended, happened, details, contact_used, outcome, email_address, stored_files)
    print(f"[Reports] Scam report received ({channel or 'channel not stated'}, {len(stored_files)} screenshot(s)).", flush=True)
    # People who lost money or shared details see the urgent steps first.
    return _back_to_report("urgent" if outcome in ("money", "details") else "ok")


@app.route("/reports")
def reports_page():
    import scam_reports
    return render_template("reports.html", reports=scam_reports.list_reports())


@app.route("/reports/<int:report_id>")
def report_detail(report_id):
    import scam_reports
    report = scam_reports.get(report_id, mark_seen=True)
    if not report:
        abort(404)
    return render_template("report_detail.html", r=report)


@app.route("/reports/<int:report_id>/delete", methods=["POST"])
def report_delete(report_id):
    import scam_reports
    if scam_reports.delete(report_id):
        flash(f"Report #{report_id} and its screenshots were deleted.", "success")
    return redirect(url_for("reports_page"))


@app.route("/reports/<int:report_id>/image/<name>")
def report_image(report_id, name):
    import scam_reports
    report = scam_reports.get(report_id)
    if not report or name not in report["screenshot_files"]:
        abort(404)
    path = uploads.file_path(name)
    if not path or not os.path.exists(path):
        abort(404)
    response = send_file(path, mimetype=uploads.mime_type(name), max_age=0)
    response.headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self'"
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.errorhandler(413)
def upload_too_large(_error):
    if request.endpoint == "intake" or request.path == "/intake":
        return _back_to_site("file")
    return "That upload is too large.", 413


@app.route("/health")
def health():
    return {"ok": True}


# ---------------------------------------------------------------------------
# Website chat (Ask Serena) and privacy-friendly visit counting
# ---------------------------------------------------------------------------
_stats_ready = {"done": False}
_stats_tasks = {}
_stats_tasks_lock = threading.Lock()
_stats_watchdog = {"started": False, "dumped": False}


def _stats_in_background(fn, label):
    """Run a counting task off the request, and watch for it getting stuck."""
    def run():
        key = threading.get_ident()
        with _stats_tasks_lock:
            _stats_tasks[key] = (label, time.time())
        try:
            fn()
        except Exception as exc:
            print(f"[Stats] {label}: {exc}", flush=True)
        finally:
            with _stats_tasks_lock:
                _stats_tasks.pop(key, None)

    _start_stats_watchdog()
    threading.Thread(target=run, daemon=True, name=f"stats-{label}").start()


def _start_stats_watchdog():
    """If a counting task has been running for over 60 seconds, write every
    thread's stack to the log once, so we can see what it's waiting for."""
    with _stats_tasks_lock:
        if _stats_watchdog["started"]:
            return
        _stats_watchdog["started"] = True

    def watch():
        import faulthandler
        import sys
        while True:
            time.sleep(20)
            with _stats_tasks_lock:
                stuck = [(label, time.time() - t) for label, t in _stats_tasks.values() if time.time() - t > 60]
            if stuck and not _stats_watchdog["dumped"]:
                _stats_watchdog["dumped"] = True
                print(f"[Stats] Stuck tasks: {stuck}. Thread stacks follow.", flush=True)
                faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
                sys.stderr.flush()

    threading.Thread(target=watch, daemon=True, name="stats-watchdog").start()


def _stats():
    import site_stats
    if not _stats_ready["done"]:
        site_stats.init()
        _stats_ready["done"] = True
    return site_stats


def _website_origin():
    origin = (request.headers.get("Origin") or "").strip().lower().rstrip("/")
    return origin if origin in WEBSITE_ORIGINS else ""


def _cors(response, origin):
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Max-Age"] = "86400"
    response.headers["Vary"] = "Origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/api/chat", methods=["POST", "OPTIONS"])
def api_chat():
    import serena_chat
    origin = _website_origin()
    if request.method == "OPTIONS":
        return _cors(app.make_response(("", 204)), origin)
    if not origin:
        return _cors(app.make_response(({"error": "Not allowed."}, 403)), "")
    started = time.time()
    print("[Chat] Request received.", flush=True)
    if not serena_chat.chat_enabled():
        return _cors(app.make_response(({"reply": "Serena isn't available right now. You can still send a message to us for a free check at scamwatcher.com.au/check."}, 200)), origin)
    payload = request.get_json(silent=True) or {}
    messages = serena_chat.clean_messages(payload.get("messages"))
    if not messages:
        return _cors(app.make_response(({"error": "Please type a question."}, 400)), origin)
    ok, why = serena_chat.allowed(_client_address())
    if not ok:
        return _cors(app.make_response(({"reply": why}, 429)), origin)
    # The answer is fetched on its own thread with a hard 30-second limit, so
    # a slow or stuck call can never leave the visitor waiting. If a request
    # is stuck for 45 seconds, every thread's stack is written to the log.
    import faulthandler
    import sys
    faulthandler.dump_traceback_later(45, repeat=False, file=sys.stderr)
    result = {}

    def _fetch():
        try:
            result["reply"] = serena_chat.ask(messages)
        except Exception as exc:
            result["error"] = str(exc)

    try:
        worker = threading.Thread(target=_fetch, daemon=True, name="serena-chat")
        worker.start()
        worker.join(30)
    finally:
        faulthandler.cancel_dump_traceback_later()
    if result.get("reply"):
        reply = result["reply"]
        print(f"[Chat] Answered in {time.time() - started:.1f}s.", flush=True)
    else:
        print(f"[Chat] No answer after {time.time() - started:.1f}s: {result.get('error', 'still waiting')}", flush=True)
        reply = ("Sorry, I couldn't answer just now. Please try again in a moment, or send the message to us "
                 "for a free check at scamwatcher.com.au/check.")

    def _count():
        stats = _stats()
        if len(messages) == 1:
            stats.record_event("chat_open")
        stats.record_event("chat_message")

    _stats_in_background(_count, "chat")
    return _cors(app.make_response(({"reply": reply}, 200)), origin)


@app.route("/api/hit", methods=["POST", "OPTIONS"])
def api_hit():
    origin = _website_origin()
    if request.method == "OPTIONS":
        return _cors(app.make_response(("", 204)), origin)
    # Sent with navigator.sendBeacon as text, so no Origin check is possible
    # in every browser; the data is only a page name and a source, and the
    # page list is fixed, so a fake hit can't add anything but a count.
    try:
        data = json.loads(request.get_data(as_text=True)[:2000] or "{}")
    except Exception:
        data = {}
    user_agent = request.headers.get("User-Agent", "")

    def _count():
        stats = _stats()
        if data.get("event"):
            stats.record_event(str(data.get("event"))[:30])
        else:
            stats.record_view(str(data.get("p") or "/")[:200], str(data.get("r") or "")[:300],
                              str(data.get("s") or "")[:60], user_agent)

    # Reply straight away; the count is written in the background.
    _stats_in_background(_count, "hit")
    return _cors(app.make_response(("", 204)), origin)


@app.route("/api/social-stats", methods=["POST"])
def api_social_stats():
    """Daily Facebook, Instagram and LinkedIn figures, sent by the evening
    briefing from Metricool. Needs the SOCIAL_STATS_TOKEN as a bearer token."""
    import hmac
    expected = os.getenv("SOCIAL_STATS_TOKEN", "").strip()
    given = (request.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
    if not expected or len(expected) < 24 or not hmac.compare_digest(given.encode(), expected.encode()):
        return {"error": "Not allowed."}, 403
    payload = request.get_json(silent=True) or {}
    rows = payload.get("rows") if isinstance(payload, dict) else None
    if not isinstance(rows, list) or len(rows) > 500:
        return {"error": "Send {\"rows\": [...]}, at most 500."}, 400
    saved = _stats().save_social(rows)
    print(f"[Stats] Social figures saved: {saved} rows.", flush=True)
    return {"saved": saved}, 200


SOCIAL_STATS_URL = os.getenv("SOCIAL_STATS_URL", "https://scamwatcher-site.onrender.com/social/stats.json")
_social_sync = {"last": 0.0}


def _sync_social_figures():
    """Pick up the social figures file the evening briefing publishes on the
    website (at most every 10 minutes)."""
    if time.time() - _social_sync["last"] < 600:
        return
    _social_sync["last"] = time.time()
    try:
        import urllib.request
        with urllib.request.urlopen(f"{SOCIAL_STATS_URL}?t={int(time.time())}", timeout=6) as response:
            payload = json.loads(response.read(500_000).decode("utf-8"))
        rows = payload.get("rows") if isinstance(payload, dict) else None
        if isinstance(rows, list):
            saved = _stats().save_social(rows[:500])
            print(f"[Stats] Social figures synced: {saved} rows.", flush=True)
    except Exception as exc:
        print(f"[Stats] Social figures not synced: {exc}", flush=True)


@app.route("/stats")
def stats_page():
    _sync_social_figures()
    try:
        days = max(1, min(int(request.args.get("days", 30)), 365))
    except ValueError:
        days = 30
    result = {}

    def _load():
        result["data"] = _stats().summary(days)

    _stats_in_background(_load, "summary")
    deadline = time.time() + 20
    while "data" not in result and time.time() < deadline:
        time.sleep(0.2)
    if "data" not in result:
        return "The statistics are taking too long to load. Please try again in a minute.", 503
    return render_template("stats.html", data=result["data"])


# ------------------------------------------------------------------
# Phone alerts (home-screen app + push notifications), see push_alerts.py
# ------------------------------------------------------------------

@app.route("/manifest.webmanifest")
def app_manifest():
    manifest = {
        "name": "ScamWatcher dashboard",
        "short_name": "ScamWatcher",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#ffffff",
        "theme_color": "#0b1f3a",
        "icons": [
            {"src": url_for("static", filename="icon-192.png"), "sizes": "192x192", "type": "image/png"},
            {"src": url_for("static", filename="icon-512.png"), "sizes": "512x512", "type": "image/png"},
        ],
    }
    response = app.response_class(json.dumps(manifest), mimetype="application/manifest+json")
    response.headers["Cache-Control"] = "no-cache"
    return response


@app.route("/sw.js")
def service_worker():
    response = send_file(os.path.join(app.root_path, "static", "sw.js"), mimetype="text/javascript")
    response.headers["Cache-Control"] = "no-cache"
    response.headers["Service-Worker-Allowed"] = "/"
    return response


@app.route("/alerts")
def alerts_page():
    import push_alerts
    push_alerts.init()
    return render_template(
        "alerts.html",
        configured=push_alerts.is_configured(),
        public_key=push_alerts.VAPID_PUBLIC_KEY,
        devices=push_alerts.subscription_count(),
    )


@app.route("/alerts/subscribe", methods=["POST"])
def alerts_subscribe():
    import push_alerts
    if not push_alerts.is_configured():
        return {"ok": False, "message": "Alerts aren't set up on the server yet."}, 503
    try:
        data = json.loads(request.form.get("subscription", "") or "{}")
    except ValueError:
        data = {}
    push_alerts.init()
    ok, message = push_alerts.save_subscription(data, label=request.form.get("label", ""))
    return {"ok": ok, "message": message}, (200 if ok else 400)


@app.route("/alerts/unsubscribe", methods=["POST"])
def alerts_unsubscribe():
    import push_alerts
    push_alerts.init()
    push_alerts.remove_subscription(request.form.get("endpoint", ""))
    return {"ok": True, "message": "Alerts are off for this device."}


@app.route("/alerts/test", methods=["POST"])
def alerts_test():
    import push_alerts
    delivered = push_alerts.send_to_all("test")
    if delivered:
        return {"ok": True, "message": f"Test alert sent to {delivered} device(s)."}
    return {"ok": False, "message": "No device received it. Turn alerts on first, on this device."}, 400


@app.route("/submission/<int:submission_id>/screenshot/<name>")
def submission_screenshot(submission_id, name):
    submission = get_submission(submission_id)
    if not submission or name not in submission.get("screenshot_files", []):
        abort(404)
    path = uploads.file_path(name)
    if not path or not os.path.exists(path):
        abort(404)
    response = send_file(path, mimetype=uploads.mime_type(name), max_age=0)
    response.headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self'"
    response.headers["Cache-Control"] = "private, no-store"
    return response


RATING_SCORES = {"High Risk": 85, "Needs Attention": 50, "Low Risk": 15}


def save_manual_reply(submission_id, form):
    rating = form.get("risk_rating") or ""
    if rating not in RATING_SCORES:
        return False, "Choose an assessment."
    action = (form.get("recommended_action") or "").strip()[:1500]
    if not action:
        return False, "Add what the person should do."
    scam_type = (form.get("scam_type") or "").strip()[:120]
    findings = [
        line.strip(" -•\t")[:300]
        for line in (form.get("findings") or "").splitlines()
        if line.strip(" -•\t")
    ][:8]

    conn = get_connection()
    conn.execute(
        """
        UPDATE submissions
        SET risk_rating = ?,
            risk_score = ?,
            scam_type = ?,
            recommended_action = ?,
            human_summary = ?,
            proposed_response = ?,
            findings = ?,
            findings_count = ?,
            response_status = CASE
                WHEN LOWER(COALESCE(response_status, 'draft')) = 'manual' THEN 'draft'
                ELSE response_status
            END
        WHERE id = ?
          AND LOWER(COALESCE(response_status, 'draft')) NOT IN ('sent', 'sending')
        """,
        (rating, RATING_SCORES[rating], scam_type or None, action, action, action,
         json.dumps(findings), len(findings), submission_id),
    )
    conn.commit()
    conn.close()
    return True, "Reply saved. Check the preview, then approve and send."


if __name__ == "__main__":
    start_background_threads()
    port = int(os.environ.get("PORT", "5000"))
    # Debug mode exposes an interactive console that can run code, so it is only
    # enabled when explicitly requested for local development.
    debug = os.environ.get("FLASK_DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}
    host = "127.0.0.1" if debug else "0.0.0.0"
    app.run(host=host, port=port, debug=debug)
