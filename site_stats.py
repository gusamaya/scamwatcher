"""Privacy-friendly website statistics and the live report.

Counts, per day (Brisbane time):
- page views, by page and source;
- visits: a page view that arrives from outside the site (another website,
  a social app, a search engine, or a typed address). Moving between our own
  pages doesn't count as a new visit;
- events such as chat conversations.
No cookies, no IP addresses, no browser details and nothing that identifies a
person is stored: only daily totals.
"""

import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import database

ALLOWED_PAGES = {"/", "/check/", "/links/", "/privacy.html", "/terms.html"}
ALLOWED_EVENTS = {"chat_open", "chat_message", "copy_email", "form_start"}
BOT_RE = re.compile(r"bot|crawl|spider|slurp|preview|monitor|headless|lighthouse|facebookexternalhit|python|curl|wget",
                    re.IGNORECASE)
BRISBANE = timezone(timedelta(hours=10))  # Queensland has no daylight saving

SOURCES = [
    ("Instagram", ("instagram.com",)),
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
INTERNAL = "Within the site"


def today():
    return datetime.now(BRISBANE).date()


def init():
    conn = database.get_connection()
    conn.execute("""CREATE TABLE IF NOT EXISTS site_views (
        day TEXT NOT NULL, page TEXT NOT NULL, source TEXT NOT NULL, views INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, page, source))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS site_visits (
        day TEXT NOT NULL, source TEXT NOT NULL, visits INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, source))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS site_events (
        day TEXT NOT NULL, name TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, name))""")
    # Daily social figures per network, sent nightly from Metricool.
    conn.execute("""CREATE TABLE IF NOT EXISTS social_daily (
        day TEXT NOT NULL, network TEXT NOT NULL,
        followers INTEGER, posts INTEGER, views INTEGER, interactions INTEGER,
        PRIMARY KEY (day, network))""")
    conn.commit()
    conn.close()


SOCIAL_NETWORKS = {"facebook": "Facebook", "instagram": "Instagram", "linkedin": "LinkedIn"}
_SOCIAL_FIELDS = ("followers", "posts", "views", "interactions")


def _as_int(value):
    if value in (None, ""):
        return None
    try:
        number = int(round(float(value)))
    except (TypeError, ValueError):
        return None
    return number if 0 <= number < 10**10 else None


def save_social(rows):
    """Store daily social figures. Each row: {day: YYYY-MM-DD, network,
    followers, posts, views, interactions}. A later send for the same day
    replaces it (figures fill in as Metricool updates). Returns rows saved."""
    saved = 0
    conn = database.get_connection()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        network = str(row.get("network", "")).lower()
        day = str(row.get("day", ""))[:10]
        if network not in SOCIAL_NETWORKS or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
            continue
        values = [_as_int(row.get(f)) for f in _SOCIAL_FIELDS]
        conn.execute(
            """INSERT INTO social_daily (day, network, followers, posts, views, interactions)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(day, network) DO UPDATE SET
                 followers = COALESCE(excluded.followers, followers),
                 posts = COALESCE(excluded.posts, posts),
                 views = COALESCE(excluded.views, views),
                 interactions = COALESCE(excluded.interactions, interactions)""",
            (day, network, *values))
        saved += 1
    conn.commit()
    conn.close()
    return saved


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
    if not host:
        return "Direct or unknown"
    if any(host == own or host.endswith("." + own) for own in OWN_HOSTS):
        return INTERNAL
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
    day = today().isoformat()
    conn = database.get_connection()
    conn.execute("""INSERT INTO site_views (day, page, source, views) VALUES (?, ?, ?, 1)
        ON CONFLICT(day, page, source) DO UPDATE SET views = views + 1""", (day, page, source))
    if source != INTERNAL:
        conn.execute("""INSERT INTO site_visits (day, source, visits) VALUES (?, ?, 1)
            ON CONFLICT(day, source) DO UPDATE SET visits = visits + 1""", (day, source))
    conn.commit()
    conn.close()
    return True


def record_event(name):
    if name not in ALLOWED_EVENTS:
        return False
    conn = database.get_connection()
    conn.execute("""INSERT INTO site_events (day, name, count) VALUES (?, ?, 1)
        ON CONFLICT(day, name) DO UPDATE SET count = count + 1""", (today().isoformat(), name))
    conn.commit()
    conn.close()
    return True


# Submission times are stored in UTC; Brisbane is UTC+10 all year.
_SUB_DAY = "date(created_at, '+10 hours')"


def summary(days=30):
    end = today()
    since = (end - timedelta(days=days - 1)).isoformat()
    week = (end - timedelta(days=6)).isoformat()
    conn = database.get_connection()

    def rows(sql, *args):
        return [dict(r) for r in conn.execute(sql, args).fetchall()]

    def one(sql, *args):
        value = conn.execute(sql, args).fetchone()[0]
        return value or 0

    def periods(table, column, day_expr="day", where=""):
        extra = f" AND {where}" if where else ""
        base = f"SELECT COALESCE(SUM({column}),0) FROM {table} WHERE 1=1{extra}"
        if column == "1":
            base = f"SELECT COUNT(*) FROM {table} WHERE created_at IS NOT NULL{extra}"
        return {
            "today": one(base + f" AND {day_expr} = ?", end.isoformat()),
            "week": one(base + f" AND {day_expr} >= ?", week),
            "period": one(base + f" AND {day_expr} >= ?", since),
            "total": one(base),
        }

    totals = {
        "visits": periods("site_visits", "visits"),
        "views": periods("site_views", "views"),
        "submissions": periods("submissions", "1", _SUB_DAY),
        "chats": periods("site_events", "count", where="name = 'chat_open'"),
    }

    daily = {}
    for i in range(days):
        d = (end - timedelta(days=i)).isoformat()
        daily[d] = {"day": d, "visits": 0, "views": 0, "web_form": 0, "email": 0, "chats": 0}
    for r in rows("SELECT day, SUM(visits) AS n FROM site_visits WHERE day >= ? GROUP BY day", since):
        if r["day"] in daily:
            daily[r["day"]]["visits"] = r["n"]
    for r in rows("SELECT day, SUM(views) AS n FROM site_views WHERE day >= ? GROUP BY day", since):
        if r["day"] in daily:
            daily[r["day"]]["views"] = r["n"]
    for r in rows("SELECT day, count AS n FROM site_events WHERE day >= ? AND name = 'chat_open'", since):
        if r["day"] in daily:
            daily[r["day"]]["chats"] = r["n"]
    try:
        for r in rows(f"SELECT {_SUB_DAY} AS day, COALESCE(submission_type, 'email') AS kind, COUNT(*) AS n "
                      f"FROM submissions WHERE {_SUB_DAY} >= ? GROUP BY day, kind", since):
            if r["day"] in daily:
                key = "web_form" if r["kind"] == "web_form" else "email"
                daily[r["day"]][key] += r["n"]
    except Exception:
        pass

    data = {
        "days": days,
        "today": end.isoformat(),
        "updated": datetime.now(BRISBANE).strftime("%-d %b %Y, %-I:%M %p"),
        "totals": totals,
        "daily": list(daily.values()),
        "by_source": rows("SELECT source, SUM(visits) AS visits FROM site_visits WHERE day >= ? "
                          "GROUP BY source ORDER BY visits DESC", since),
        "by_page": rows("SELECT page, SUM(views) AS views FROM site_views WHERE day >= ? "
                        "GROUP BY page ORDER BY views DESC", since),
        "events": {r["name"]: r["count"] for r in rows(
            "SELECT name, SUM(count) AS count FROM site_events WHERE day >= ? GROUP BY name", since)},
    }
    social = []
    for key, label in SOCIAL_NETWORKS.items():
        def total(column, since_day):
            return one(f"SELECT COALESCE(SUM({column}),0) FROM social_daily WHERE network = ? AND day >= ?", key, since_day)
        latest = conn.execute(
            "SELECT followers, day FROM social_daily WHERE network = ? AND followers IS NOT NULL "
            "ORDER BY day DESC LIMIT 1", (key,)).fetchone()
        week_ago = conn.execute(
            "SELECT followers FROM social_daily WHERE network = ? AND followers IS NOT NULL AND day <= ? "
            "ORDER BY day DESC LIMIT 1", (key, week)).fetchone()
        social.append({
            "network": label,
            "followers": latest[0] if latest else None,
            "followers_change": (latest[0] - week_ago[0]) if latest and week_ago else None,
            "posts_week": total("posts", week), "views_week": total("views", week),
            "interactions_week": total("interactions", week),
            "interactions_period": total("interactions", since),
            "views_period": total("views", since),
        })
    data["social"] = social
    data["social_updated"] = (conn.execute("SELECT MAX(day) FROM social_daily").fetchone() or [None])[0]
    social_by_day = {r["day"]: r["n"] for r in rows(
        "SELECT day, SUM(interactions) AS n FROM social_daily WHERE day >= ? GROUP BY day", since)}
    for row in data["daily"]:
        row["social"] = social_by_day.get(row["day"], 0) or 0

    try:
        data["submission_kinds"] = rows(
            f"SELECT COALESCE(submission_type, 'email') AS kind, COUNT(*) AS count FROM submissions "
            f"WHERE {_SUB_DAY} >= ? GROUP BY kind ORDER BY count DESC", since)
    except Exception:
        data["submission_kinds"] = []
    conn.close()
    return data
