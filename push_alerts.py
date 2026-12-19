"""Phone alerts for the dashboard: a notification as soon as a submission
needs a person (to approve the reply, or to write it).

How it works:
- The dashboard can be added to a phone's home screen (static/manifest.json)
  and has a service worker (/sw.js) that shows the notifications.
- "Turn on alerts" in the dashboard saves the phone's push subscription here.
- A background thread checks every 30 seconds for submissions waiting for a
  person and sends one alert per submission, once. It only looks at
  submissions that arrived after alerts were first set up, so turning it on
  doesn't send a flood about old items.
- The alert only says the submission number and what it needs. No message
  text, sender or link from the submission is ever put in a notification,
  because it shows on the lock screen.

Needs VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY (a key pair for web push,
base64url). Without them the feature is off and the dashboard says so.
"""

import json
import os
import threading
import time
from datetime import datetime, timezone

import database

VAPID_PUBLIC_KEY = os.getenv("VAPID_PUBLIC_KEY", "").strip()
VAPID_PRIVATE_KEY = os.getenv("VAPID_PRIVATE_KEY", "").strip()
# Who push services can contact about our alerts: a mailto: or https: URL.
VAPID_SUBJECT = os.getenv("VAPID_SUBJECT", "https://scamwatcher.com.au").strip()
CHECK_INTERVAL = 30  # seconds
MAX_SUBSCRIPTIONS = 20

_thread_started = False
_start_lock = threading.Lock()


def _log(message):
    print(f"[Alerts] {message}", flush=True)


def is_configured():
    return bool(VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY)


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init():
    conn = database.get_connection()
    try:
        conn.execute("""CREATE TABLE IF NOT EXISTS push_subscriptions (
            endpoint TEXT PRIMARY KEY,
            p256dh TEXT NOT NULL,
            auth TEXT NOT NULL,
            label TEXT,
            created_at TEXT NOT NULL,
            last_sent_at TEXT,
            failures INTEGER NOT NULL DEFAULT 0)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS push_alerts_sent (
            submission_id INTEGER PRIMARY KEY,
            kind TEXT,
            sent_at TEXT NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS push_meta (
            key TEXT PRIMARY KEY, value TEXT)""")
        conn.commit()
    finally:
        conn.close()


def _meta(key, default=None):
    conn = database.get_connection()
    try:
        row = conn.execute("SELECT value FROM push_meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default
    finally:
        conn.close()


def _set_meta(key, value):
    conn = database.get_connection()
    try:
        conn.execute("INSERT INTO push_meta (key, value) VALUES (?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))
        conn.commit()
    finally:
        conn.close()


def alerts_since():
    """Alerts cover submissions that arrived after the first phone signed up."""
    return _meta("alerts_since")


# ---- subscriptions -------------------------------------------------------

def save_subscription(data, label=""):
    """data is the browser's PushSubscription JSON. Returns (ok, message)."""
    try:
        endpoint = str(data.get("endpoint") or "")
        keys = data.get("keys") or {}
        p256dh = str(keys.get("p256dh") or "")
        auth = str(keys.get("auth") or "")
    except AttributeError:
        return False, "That wasn't a valid subscription."
    if not endpoint.startswith("https://") or len(endpoint) > 1000 or not p256dh or not auth \
            or len(p256dh) > 200 or len(auth) > 100:
        return False, "That wasn't a valid subscription."
    conn = database.get_connection()
    try:
        count = conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0]
        exists = conn.execute("SELECT 1 FROM push_subscriptions WHERE endpoint = ?", (endpoint,)).fetchone()
        if not exists and count >= MAX_SUBSCRIPTIONS:
            return False, "Too many devices have alerts turned on. Turn some off first."
        conn.execute("""INSERT INTO push_subscriptions (endpoint, p256dh, auth, label, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth,
                label = excluded.label, failures = 0""",
                     (endpoint, p256dh, auth, (label or "")[:80], _utc_now()))
        conn.commit()
    finally:
        conn.close()
    if not alerts_since():
        _set_meta("alerts_since", _utc_now())
    return True, "Alerts are on for this device."


def remove_subscription(endpoint):
    conn = database.get_connection()
    try:
        conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (str(endpoint or ""),))
        conn.commit()
    finally:
        conn.close()


def subscription_count():
    conn = database.get_connection()
    try:
        return conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0]
    finally:
        conn.close()


# ---- sending -------------------------------------------------------------

MESSAGES = {
    "approval": ("Needs your approval", "Submission #{id} is waiting for you to check and send the reply."),
    "manual": ("Needs a manual review", "Submission #{id} couldn't be reviewed automatically. Please write the reply."),
    "test": ("Alerts are working", "You'll get an alert like this when a submission needs you."),
}


def _payload(kind, submission_id=None):
    title, body = MESSAGES[kind]
    url = f"/submission/{submission_id}" if submission_id else "/"
    return json.dumps({
        "title": title,
        "body": body.format(id=submission_id),
        "url": url,
        "tag": f"sw-{submission_id}" if submission_id else "sw-test",
    })


def send_to_all(kind, submission_id=None):
    """Send one alert to every subscribed device. Returns how many got it."""
    if not is_configured():
        return 0
    from pywebpush import WebPushException, webpush

    conn = database.get_connection()
    try:
        subs = [dict(r) for r in conn.execute("SELECT * FROM push_subscriptions").fetchall()]
    finally:
        conn.close()

    data = _payload(kind, submission_id)
    delivered = 0
    for sub in subs:
        info = {"endpoint": sub["endpoint"], "keys": {"p256dh": sub["p256dh"], "auth": sub["auth"]}}
        try:
            webpush(info, data, vapid_private_key=VAPID_PRIVATE_KEY,
                    vapid_claims={"sub": VAPID_SUBJECT}, ttl=24 * 3600, timeout=10,
                    headers={"Urgency": "high"})
            delivered += 1
            _update_sub(sub["endpoint"], ok=True)
        except WebPushException as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in (404, 410):
                # The phone turned alerts off or the app was removed.
                remove_subscription(sub["endpoint"])
                _log("Removed a device that no longer accepts alerts.")
            else:
                _update_sub(sub["endpoint"], ok=False)
                _log(f"Alert not delivered (status {status}).")
        except Exception as exc:
            _update_sub(sub["endpoint"], ok=False)
            _log(f"Alert not delivered: {type(exc).__name__}")
    return delivered


def _update_sub(endpoint, ok):
    conn = database.get_connection()
    try:
        if ok:
            conn.execute("UPDATE push_subscriptions SET last_sent_at = ?, failures = 0 WHERE endpoint = ?",
                         (_utc_now(), endpoint))
        else:
            conn.execute("UPDATE push_subscriptions SET failures = failures + 1 WHERE endpoint = ?", (endpoint,))
            # A device that has failed many times in a row is dropped.
            conn.execute("DELETE FROM push_subscriptions WHERE failures >= 20")
        conn.commit()
    finally:
        conn.close()


# ---- the watcher ---------------------------------------------------------

def check_once(find_waiting):
    """find_waiting(since) -> [(submission_id, kind)] of submissions waiting
    for a person. Sends one alert for each that hasn't had one."""
    since = alerts_since()
    if not since or not is_configured():
        return 0
    waiting = find_waiting(since)
    if not waiting:
        return 0
    conn = database.get_connection()
    try:
        done = {r[0] for r in conn.execute("SELECT submission_id FROM push_alerts_sent").fetchall()}
    finally:
        conn.close()
    sent = 0
    for submission_id, kind in waiting:
        if submission_id in done or kind not in MESSAGES:
            continue
        # Record first, so a crash or a slow push service never repeats it.
        conn = database.get_connection()
        try:
            cur = conn.execute("INSERT OR IGNORE INTO push_alerts_sent (submission_id, kind, sent_at) VALUES (?, ?, ?)",
                               (submission_id, kind, _utc_now()))
            conn.commit()
            claimed = cur.rowcount == 1
        finally:
            conn.close()
        if not claimed:
            continue
        delivered = send_to_all(kind, submission_id)
        _log(f"Submission #{submission_id} ({kind}): alert sent to {delivered} device(s).")
        sent += 1
    return sent


def start(find_waiting):
    global _thread_started
    with _start_lock:
        if _thread_started:
            return
        _thread_started = True
    try:
        init()
    except Exception as exc:
        _log(f"Could not set up: {exc}")
        return
    if not is_configured():
        _log("Off: VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY are not set.")
        return

    def loop():
        while True:
            try:
                check_once(find_waiting)
            except Exception as exc:
                _log(f"Check failed: {exc}")
            time.sleep(CHECK_INTERVAL)

    threading.Thread(target=loop, daemon=True, name="push-alerts").start()
    _log(f"Started. Checking every {CHECK_INTERVAL}s.")
