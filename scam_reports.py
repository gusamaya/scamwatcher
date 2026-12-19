"""Community scam reports from the website's "Report a scam" form.

People tell us about a scam they know about. These are kept apart from the
checking queue: nobody is waiting for an assessment, nothing is replied to,
and they never trigger approval alerts. They show in the dashboard under
"Scam reports", and help us spot trends and warn others (always described in
our own words, never with the reporter's details).
"""

import json
from datetime import datetime, timezone

import database
import uploads

CHANNELS = [
    "Text message (SMS)",
    "Email",
    "Phone call",
    "Facebook or Messenger",
    "WhatsApp",
    "Instagram",
    "Other social media or app",
    "Website or online ad",
    "Marketplace (buying or selling)",
    "In person or by mail",
    "Other",
]
WHEN = ["Today", "In the last week", "In the last month", "Longer ago"]
OUTCOMES = {
    "none": "Didn't respond",
    "responded": "Responded, but didn't lose money or share details",
    "money": "Lost money",
    "details": "Shared personal or bank details",
}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init():
    conn = database.get_connection()
    try:
        conn.execute("""CREATE TABLE IF NOT EXISTS scam_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            received_at TEXT NOT NULL,
            channel TEXT,
            pretended TEXT,
            happened TEXT,
            details TEXT,
            contact_used TEXT,
            outcome TEXT,
            email TEXT,
            screenshot_files TEXT NOT NULL DEFAULT '[]',
            seen INTEGER NOT NULL DEFAULT 0)""")
        conn.commit()
    finally:
        conn.close()


def save(channel, pretended, happened, details, contact_used, outcome, email, screenshot_files):
    init()
    conn = database.get_connection()
    try:
        cur = conn.execute(
            """INSERT INTO scam_reports (received_at, channel, pretended, happened, details,
                   contact_used, outcome, email, screenshot_files)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (_now(), channel, pretended, happened, details, contact_used, outcome, email,
             json.dumps(screenshot_files or [])))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def _row(r):
    d = dict(r)
    try:
        d["screenshot_files"] = json.loads(d.get("screenshot_files") or "[]")
    except ValueError:
        d["screenshot_files"] = []
    d["outcome_label"] = OUTCOMES.get(d.get("outcome") or "", "Not stated")
    return d


def list_reports(limit=500):
    init()
    conn = database.get_connection()
    try:
        return [_row(r) for r in conn.execute(
            "SELECT * FROM scam_reports ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
    finally:
        conn.close()


def get(report_id, mark_seen=False):
    init()
    conn = database.get_connection()
    try:
        r = conn.execute("SELECT * FROM scam_reports WHERE id = ?", (report_id,)).fetchone()
        if r and mark_seen and not r["seen"]:
            conn.execute("UPDATE scam_reports SET seen = 1 WHERE id = ?", (report_id,))
            conn.commit()
        return _row(r) if r else None
    finally:
        conn.close()


def new_count():
    try:
        init()
        conn = database.get_connection()
        try:
            return conn.execute("SELECT COUNT(*) FROM scam_reports WHERE seen = 0").fetchone()[0]
        finally:
            conn.close()
    except Exception:
        return 0


def delete(report_id):
    report = get(report_id)
    if not report:
        return False
    uploads.delete_files(report["screenshot_files"])
    conn = database.get_connection()
    try:
        conn.execute("DELETE FROM scam_reports WHERE id = ?", (report_id,))
        conn.commit()
    finally:
        conn.close()
    return True
