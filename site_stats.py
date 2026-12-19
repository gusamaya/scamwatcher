"""Privacy-friendly website statistics.

Counts page views per day, page and source (Facebook, Instagram, Google,
direct...), plus a few events such as chat conversations. No cookies, no IP
addresses, no browser details and nothing that identifies a person is
stored: only daily totals.
"""

import re
from datetime import date, timedelta
from urllib.parse import urlparse

import database

ALLOWED_PAGES = {"/", "/check/", "/links/", "/privacy.html", "/terms.html"}
ALLOWED_EVENTS = {"chat_open", "chat_message", "copy_email", "form_start"}
BOT_RE = re.compile(r"bot|crawl|spider|slurp|preview|monitor|headless|lighthouse|facebookexternalhit|python|curl|wget",
                    re.IGNORECASE)

SOURCES = [
    ("Instagram", ("instagram.com", "l.instagram.com")),
    ("Facebook", ("facebook.com", "fb.com", "fb.me", "messenger.com")),
    ("Google", ("google.",)),
    ("Bing", ("bing.com",)),
    ("LinkedIn", ("linkedin.com", "lnkd.in")),
    ("X / Twitter", ("t.co", "twitter.com", "x.com")),
    ("TikTok", ("tiktok.com",)),
    ("YouTube", ("youtube.com", "youtu.be")),
    ("Reddit", ("reddit.com",)),
    ("Email", ("mail.", "outlook.", "webmail")),
]
OWN_HOSTS = ("scamwatcher.com.au", "scamwatcher-site.onrender.com", "scamwatcher.onrender.com")


def init():
    conn = database.get_connection()
    conn.execute("""CREATE TABLE IF NOT EXISTS site_views (
        day TEXT NOT NULL, page TEXT NOT NULL, source TEXT NOT NULL, views INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, page, source))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS site_events (
        day TEXT NOT NULL, name TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, name))""")
    conn.commit()
    conn.close()


def source_of(referrer, utm_source=""):
    utm = (utm_source or "").strip().lower()[:40]
    if utm:
        for label, _ in SOURCES:
            if utm.replace("_", " ") in label.lower() or label.lower().startswith(utm[:4]):
                return label
        return "Campaign: " + re.sub(r"[^a-z0-9 _-]", "", utm)[:30]
    try:
        host = (urlparse(referrer or "").hostname or "").lower()
    except Exception:
        host = ""
    if not host or any(host == own or host.endswith("." + own) for own in OWN_HOSTS):
        return "Direct or unknown"
    for label, needles in SOURCES:
        if any(needle in host for needle in needles):
            return label
    return "Other websites"


def record_view(page, referrer, utm_source, user_agent):
    if BOT_RE.search(user_agent or "") or not user_agent:
        return False
    page = (page or "/").split("?")[0].split("#")[0]
    if page.endswith("/index.html"):
        page = page[: -len("index.html")]
    if page in ("/check", "/links"):
        page += "/"
    if page not in ALLOWED_PAGES:
        return False
    source = source_of(referrer, utm_source)
    conn = database.get_connection()
    conn.execute("""INSERT INTO site_views (day, page, source, views) VALUES (?, ?, ?, 1)
        ON CONFLICT(day, page, source) DO UPDATE SET views = views + 1""",
                 (date.today().isoformat(), page, source))
    conn.commit()
    conn.close()
    return True


def record_event(name):
    if name not in ALLOWED_EVENTS:
        return False
    conn = database.get_connection()
    conn.execute("""INSERT INTO site_events (day, name, count) VALUES (?, ?, 1)
        ON CONFLICT(day, name) DO UPDATE SET count = count + 1""", (date.today().isoformat(), name))
    conn.commit()
    conn.close()
    return True


def summary(days=30):
    since = (date.today() - timedelta(days=days - 1)).isoformat()
    conn = database.get_connection()

    def rows(sql, *args):
        return [dict(r) for r in conn.execute(sql, args).fetchall()]

    data = {
        "days": days,
        "total_views": (conn.execute("SELECT COALESCE(SUM(views),0) FROM site_views WHERE day >= ?", (since,)).fetchone()[0]),
        "by_day": rows("SELECT day, SUM(views) AS views FROM site_views WHERE day >= ? GROUP BY day ORDER BY day DESC", since),
        "by_source": rows("SELECT source, SUM(views) AS views FROM site_views WHERE day >= ? GROUP BY source ORDER BY views DESC", since),
        "by_page": rows("SELECT page, SUM(views) AS views FROM site_views WHERE day >= ? GROUP BY page ORDER BY views DESC", since),
        "events": {r["name"]: r["count"] for r in rows(
            "SELECT name, SUM(count) AS count FROM site_events WHERE day >= ? GROUP BY name", since)},
    }
    try:
        data["submissions"] = rows(
            "SELECT COALESCE(submission_type, 'email') AS kind, COUNT(*) AS count FROM submissions "
            "WHERE substr(created_at, 1, 10) >= ? GROUP BY kind", since)
    except Exception:
        data["submissions"] = []
    conn.close()
    return data
