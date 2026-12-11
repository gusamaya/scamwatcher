"""Free website security check (Tier 1: passive).

Looks only at what any visitor's browser would see: one request for the home
page (plus the plain-http version, to see whether it redirects), the TLS
certificate, the response headers, the page's own markup, and the domain's
public email records (SPF and DMARC) over DNS-over-HTTPS.

It never logs in, submits forms, follows links into the site, probes paths or
scans ports, so it can be offered to anyone without proof of ownership.

Safety: every connection resolves the host itself and refuses private,
loopback, link-local and other non-public addresses, on every redirect hop,
so a visitor can't use the checker to reach internal systems.
"""

import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

USER_AGENT = "ScamWatcherWebsiteCheck/1.0 (+https://scamwatcher.com.au; passive check)"
TIMEOUT_SECONDS = 8
MAX_BODY_BYTES = 512 * 1024
MAX_REDIRECTS = 5
ALLOWED_PORTS = {80, 443}
DOH_URL = "https://cloudflare-dns.com/dns-query"

RATINGS = ("high", "medium", "low", "pass", "info", "not_assessed")
RATING_ORDER = {name: i for i, name in enumerate(RATINGS)}

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST_PATTERN = re.compile(rf"^(?:{_LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,59}})$")
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".arpa", ".onion", ".test", ".invalid", ".example")
# Second-level suffixes where the organisation's domain has three labels.
TWO_LEVEL_SUFFIXES = {
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.fj", "org.fj", "gov.fj", "com.pg", "org.pg", "com.sb", "org.ws", "gov.ws", "co.ck", "to.to",
}


class CheckError(Exception):
    """A problem worth showing to the visitor in plain words."""


# ------------------------------------------------------------------
# Input handling
# ------------------------------------------------------------------

def normalise_host(raw):
    """Turn whatever the visitor typed into a bare host name, or None.

    Accepts 'example.com', 'https://www.example.com/contact', 'EXAMPLE.COM.'.
    Rejects IP addresses, single-label names, internal suffixes and ports.
    """
    text = (raw or "").strip()
    if not text or len(text) > 300 or any(c.isspace() for c in text):
        return None
    if "://" not in text:
        text = "http://" + text
    try:
        parsed = urllib.parse.urlsplit(text)
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
        return None
    if port not in (None, 80, 443):
        return None
    host = host.rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(host) > 253 or not HOST_PATTERN.match(host):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if host == "localhost" or host.endswith(BLOCKED_SUFFIXES):
        return None
    return host


def organisational_domain(host):
    """example.com for www.example.com; club.org.au for shop.club.org.au."""
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_public_address(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def resolve_public(host, port):
    """Resolve host and return one public address, or raise CheckError."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise CheckError("We couldn't find that website. Check the address is spelled correctly.")
    addresses = [info[4][0] for info in infos]
    if not addresses:
        raise CheckError("We couldn't find that website. Check the address is spelled correctly.")
    if not all(is_public_address(a) for a in addresses):
        raise CheckError("That address points to a private network, so we can't check it.")
    return addresses[0]


# ------------------------------------------------------------------
# Safe fetching
# ------------------------------------------------------------------

class _SafeHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        address = resolve_public(self.host, self.port)
        self.sock = socket.create_connection((address, self.port), self.timeout)


class _SafeHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port=None, timeout=TIMEOUT_SECONDS, context=None):
        self._sw_context = context or ssl.create_default_context()
        super().__init__(host, port=port, timeout=timeout, context=self._sw_context)

    def connect(self):
        address = resolve_public(self.host, self.port)
        raw = socket.create_connection((address, self.port), self.timeout)
        try:
            self.sock = self._sw_context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def fetch(url):
    """GET url, following up to MAX_REDIRECTS redirects through safe connections.

    Returns a dict: final_url, status, headers (lower-case keys), body (text),
    hops (list of (url, status)), certificate (dict or None for http).
    Raises ssl.SSLError for certificate problems and CheckError otherwise.
    """
    hops = []
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        parts = urllib.parse.urlsplit(current)
        if parts.scheme not in ("http", "https"):
            raise CheckError("The website redirected somewhere we can't follow.")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        host = normalise_host(parts.hostname or "")
        if not host or port not in ALLOWED_PORTS:
            raise CheckError("The website redirected somewhere we can't follow.")
        conn_class = _SafeHTTPSConnection if parts.scheme == "https" else _SafeHTTPConnection
        conn = conn_class(host, port=port, timeout=TIMEOUT_SECONDS)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        try:
            conn.request("GET", path, headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
                "Accept-Encoding": "identity",
                "Connection": "close",
            })
            response = conn.getresponse()
            certificate = None
            if parts.scheme == "https" and conn.sock is not None:
                certificate = conn.sock.getpeercert()
            headers = {k.lower(): v for k, v in response.getheaders()}
            status = response.status
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                hops.append((current, status))
                current = urllib.parse.urljoin(current, headers["location"])
                continue
            body = response.read(MAX_BODY_BYTES)
        except (socket.timeout, TimeoutError):
            raise CheckError("The website took too long to respond.")
        except ssl.SSLError:
            raise
        except (OSError, http.client.HTTPException):
            raise CheckError("We couldn't connect to the website.")
        finally:
            conn.close()
        hops.append((current, status))
        charset = "utf-8"
        match = re.search(r"charset=([\w-]+)", headers.get("content-type", ""))
        if match:
            charset = match.group(1)
        try:
            text = body.decode(charset, errors="replace")
        except LookupError:
            text = body.decode("utf-8", errors="replace")
        return {
            "final_url": current,
            "status": status,
            "headers": headers,
            "body": text,
            "hops": hops,
            "certificate": certificate,
        }
    raise CheckError("The website redirected too many times.")


def dns_txt(name):
    """Public TXT records for name via DNS-over-HTTPS. None if the lookup failed."""
    query = urllib.parse.urlencode({"name": name, "type": "TXT"})
    request = urllib.request.Request(f"{DOH_URL}?{query}", headers={
        "Accept": "application/dns-json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            data = json.loads(response.read(256 * 1024).decode("utf-8"))
    except Exception:
        return None
    if data.get("Status") not in (0, 3):  # 0 = found, 3 = no such name
        return None
    records = []
    for answer in data.get("Answer") or []:
        if answer.get("type") == 16:
            # Long records arrive as several quoted strings: join them.
            records.append("".join(re.findall(r'"((?:[^"\\]|\\.)*)"', answer.get("data", ""))) or answer.get("data", ""))
    return records


# ------------------------------------------------------------------
# Analysis (pure functions, so they can be tested without a network)
# ------------------------------------------------------------------

def finding(fid, title, rating, basis, what, why="", fix=""):
    return {"id": fid, "title": title, "rating": rating, "basis": basis,
            "what": what, "why": why, "fix": fix}


HOSTED_PLATFORMS = [
    ("Shopify", [r"cdn\.shopify\.com", r"Shopify\.theme"], ["x-shopid", "x-shopify-stage"]),
    ("Wix", [r"static\.wixstatic\.com", r"wix-bolt"], ["x-wix-request-id"]),
    ("Squarespace", [r"static1\.squarespace\.com", r"Squarespace\."], []),
    ("Webflow", [r"assets\.website-files\.com", r"data-wf-site"], []),
    ("Weebly", [r"editmysite\.com"], []),
    ("GoDaddy Website Builder", [r"img1\.wsimg\.com"], []),
    ("Duda", [r"dudaone|irp\.cdn-website\.com"], []),
]
SELF_MANAGED = [
    ("WordPress", [r"/wp-content/", r"/wp-includes/"]),
    ("Joomla", [r"/media/jui/", r"Joomla!"]),
    ("Drupal", [r"Drupal\.settings", r"/sites/default/files/"]),
]


def detect_platform(body, headers):
    for name, patterns, header_names in HOSTED_PLATFORMS:
        if any(h in headers for h in header_names) or any(re.search(p, body) for p in patterns):
            return name, "hosted"
    for name, patterns in SELF_MANAGED:
        if any(re.search(p, body) for p in patterns):
            return name, "self_managed"
    return None, None


def check_platform(page):
    body, headers = page["body"], page["headers"]
    name, kind = detect_platform(body, headers)
    if kind == "hosted":
        return [finding(
            "platform", f"Website software is kept up to date by {name}", "pass", "observed",
            f"Your site runs on {name}, which patches its own servers and software.",
            "Most website break-ins use out-of-date software. On a hosted platform that's handled for you.",
            "Nothing to do. Keep your own login to the platform secure with 2-step verification.",
        )], name
    if kind == "self_managed":
        version = None
        generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
        if generator:
            version = generator.group(1).strip()[:60]
        plugins = sorted(set(re.findall(r"/wp-content/plugins/([a-z0-9_-]+)/", body)))[:15]
        what = f"Your site runs on {name}, which you (or your web developer) must keep updated."
        if version:
            what += f" The page shows its version: {version}."
        if plugins:
            what += f" Plugins visible: {', '.join(plugins)}."
        return [finding(
            "platform", f"{name} site: updates are your responsibility", "medium", "observed",
            what,
            f"Out-of-date {name} sites and plugins are among the most common ways small business websites get hacked.",
            f"Ask whoever looks after the site to turn on automatic updates for {name} and its plugins, remove unused plugins, and hide the version number.",
        )], name
    return [finding(
        "platform", "Website platform not identified", "info", "observed",
        "We couldn't tell what the site is built with.",
        "",
        "Make sure whoever runs the site applies software updates promptly.",
    )], None


def check_https(https_page, https_error, http_page):
    out = []
    if https_error:
        out.append(finding(
            "https", "Secure connection (HTTPS) is not working", "high", "observed",
            f"Opening the https:// version of your site failed: {https_error}",
            "Browsers warn visitors that the site is unsafe, and anything typed into it can be read in transit.",
            "Ask your web host to install a valid certificate. Most hosts do this free.",
        ))
        return out
    out.append(finding(
        "https", "Secure connection (HTTPS) works", "pass", "observed",
        "Your site loads over HTTPS with a valid certificate, so information typed into it is encrypted.",
    ))
    if http_page is not None:
        if http_page["final_url"].startswith("https://"):
            out.append(finding(
                "redirect", "Visitors are always sent to the secure version", "pass", "observed",
                "Typing your address without https:// takes visitors to the secure site.",
            ))
        else:
            out.append(finding(
                "redirect", "The insecure version of the site still opens", "medium", "observed",
                "Opening http:// (without the s) shows the site unencrypted instead of redirecting.",
                "Visitors on public Wi-Fi can be shown a tampered page or have details intercepted.",
                "Turn on 'force HTTPS' (sometimes called 'always use HTTPS') in your hosting settings.",
            ))
    return out


def check_certificate(certificate, now_ts=None):
    if not certificate or not certificate.get("notAfter"):
        return []
    now_ts = now_ts if now_ts is not None else time.time()
    try:
        expires = ssl.cert_time_to_seconds(certificate["notAfter"])
    except ValueError:
        return []
    days = int((expires - now_ts) // 86400)
    issuer = ""
    for part in certificate.get("issuer", ()):
        for key, value in part:
            if key == "organizationName":
                issuer = value
    when = datetime.fromtimestamp(expires, tz=timezone.utc).strftime("%d %b %Y")
    detail = f"Your certificate{' from ' + issuer if issuer else ''} expires on {when} ({days} days)."
    if days < 7:
        return [finding("certificate", "Security certificate expires within a week", "high", "observed", detail,
                        "When it expires, browsers block visitors with a full-page warning.",
                        "Ask your web host to renew it now and to switch on automatic renewal.")]
    if days < 14:
        return [finding("certificate", "Security certificate expires soon", "medium", "observed", detail,
                        "Automatic renewal normally happens well before this, so it may not be working.",
                        "Ask your web host to confirm automatic renewal is on.")]
    return [finding("certificate", "Security certificate is valid", "pass", "observed", detail)]


def check_headers(headers):
    out = []
    missing = []
    csp = headers.get("content-security-policy", "")
    if "strict-transport-security" not in headers:
        missing.append("Strict-Transport-Security (forces HTTPS on return visits)")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        missing.append("X-Frame-Options or CSP frame-ancestors (stops other sites framing yours)")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    if not csp:
        missing.append("Content-Security-Policy (limits what scripts can run)")
    if missing:
        out.append(finding(
            "headers", "Some browser protection settings are missing", "low", "observed",
            "Missing: " + "; ".join(missing) + ".",
            "These settings tell browsers to block common tricks such as clickjacking. They are a defence in depth, not urgent.",
            "Your web developer or host can add these in the site or server settings. On hosted platforms some can't be changed, which is fine.",
        ))
    else:
        out.append(finding("headers", "Browser protection settings are in place", "pass", "observed",
                           "Your site sends the recommended security headers."))
    disclosed = []
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        value = headers.get(name, "")
        if re.search(r"\d+\.\d+", value):
            disclosed.append(f"{name}: {value[:60]}")
    if disclosed:
        out.append(finding(
            "disclosure", "Your server reveals its software versions", "low", "observed",
            "Shown to every visitor: " + "; ".join(disclosed) + ".",
            "Attackers use version numbers to look up known weaknesses.",
            "Ask your web host to hide version numbers, and make sure that software is up to date.",
        ))
    return out


def check_page_content(page):
    out = []
    body = page["body"]
    if page["final_url"].startswith("https://"):
        insecure = re.findall(r'<(?:script|iframe|img|link)[^>]+(?:src|href)=["\']http://', body, re.I)
        if insecure:
            out.append(finding(
                "mixed", "Some page content loads insecurely", "low", "observed",
                f"{len(insecure)} item(s) on the home page load over http:// instead of https://.",
                "Browsers may block them or show a 'not fully secure' warning.",
                "Update those links to https://.",
            ))
    insecure_forms = re.findall(r'<form[^>]+action=["\']http://', body, re.I)
    if insecure_forms:
        out.append(finding(
            "forms", "A form sends information unencrypted", "high", "observed",
            "A form on the home page submits to an http:// address.",
            "Anything typed into it, such as names, emails or passwords, can be read in transit.",
            "Change the form's address to https://.",
        ))
    return out


def check_email_records(domain, spf_records, dmarc_records):
    if spf_records is None or dmarc_records is None:
        return [finding("email", "Email spoofing protection", "not_assessed", "not_assessed",
                        "We couldn't look up your email records this time. Try again later.")]
    spf = [r for r in spf_records if r.lower().startswith("v=spf1")]
    dmarc = [r for r in dmarc_records if r.lower().replace(" ", "").startswith("v=dmarc1")]
    policy = None
    if dmarc:
        match = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dmarc[0], re.I)
        policy = match.group(1).lower() if match else None
    spf_all = None
    if spf:
        match = re.search(r"([+\-~?]?)all\b", spf[0], re.I)
        spf_all = (match.group(1) or "+") if match else None

    out = []
    if not dmarc or policy not in ("quarantine", "reject"):
        if not dmarc and not spf:
            rating, what = "high", "Your domain has no SPF or DMARC record."
        elif not dmarc:
            rating, what = "high", "Your domain has an SPF record but no DMARC record."
        else:
            rating, what = "medium", f"Your DMARC record is set to monitor only (p={policy or 'missing'}), so fake emails are still delivered."
        out.append(finding(
            "dmarc", f"Scammers can send emails pretending to be @{domain}", rating, "observed",
            what,
            "Fake invoices and payment requests that appear to come from your real address are one of the most costly scams for small organisations.",
            "Ask whoever manages your email to add a DMARC record, start at p=none to check reports, then move to p=quarantine or p=reject.",
        ))
    else:
        out.append(finding(
            "dmarc", "Email spoofing protection (DMARC) is enforced", "pass", "observed",
            f"Your DMARC policy is p={policy}, so receiving mail servers reject or quarantine fakes.",
        ))
    if not spf:
        out.append(finding(
            "spf", "No SPF record", "medium", "observed",
            "SPF lists the servers allowed to send your email. Your domain doesn't have one.",
            "Without it, fake emails are more likely to reach inboxes and your real emails more likely to land in spam.",
            "Your email provider (for example Microsoft 365 or Google Workspace) gives the exact SPF record to add.",
        ))
    elif len(spf) > 1:
        out.append(finding(
            "spf", "More than one SPF record", "medium", "observed",
            f"Your domain has {len(spf)} SPF records. Only one is allowed, so mail servers may ignore them all.",
            "", "Merge them into a single record.",
        ))
    elif spf_all == "+":
        out.append(finding(
            "spf", "SPF record allows anyone to send as you", "high", "observed",
            "Your SPF record ends in +all, which approves every server in the world.",
            "", "Change +all to ~all or -all.",
        ))
    elif spf_all in ("?", None):
        out.append(finding(
            "spf", "SPF record doesn't block other senders", "low", "observed",
            "Your SPF record doesn't say what to do with unlisted senders.",
            "", "End the record with ~all or -all.",
        ))
    else:
        out.append(finding("spf", "SPF record is set up", "pass", "observed",
                           "Your domain lists which servers may send its email."))
    return out


def not_assessed_findings():
    return [finding(
        "breach", "Email addresses in known data breaches", "not_assessed", "not_assessed",
        "Checking whether your organisation's addresses appear in breaches is part of the full scan, which needs proof you run the domain.",
    )]


def overall_rating(findings):
    ratings = {f["rating"] for f in findings}
    if "high" in ratings:
        return "red"
    if "medium" in ratings:
        return "amber"
    return "green"


def summarise(findings):
    counts = {name: 0 for name in RATINGS}
    for f in findings:
        counts[f["rating"]] = counts.get(f["rating"], 0) + 1
    return counts


def sort_findings(findings):
    return sorted(findings, key=lambda f: RATING_ORDER.get(f["rating"], 99))


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------

def run_check(host, fetcher=fetch, txt_lookup=dns_txt):
    """Run every Tier 1 check on host. Returns a JSON-serialisable report dict.

    Raises CheckError when the site can't be reached at all.
    """
    findings = []
    https_page, https_error = None, None
    try:
        https_page = fetcher(f"https://{host}/")
    except ssl.SSLCertVerificationError as exc:
        https_error = f"the certificate isn't valid ({exc.verify_message or 'verification failed'})."
    except ssl.SSLError:
        https_error = "the secure connection couldn't be set up."
    except CheckError:
        https_page = None

    http_page = None
    try:
        http_page = fetcher(f"http://{host}/")
    except (CheckError, ssl.SSLError, OSError):
        http_page = None

    page = https_page or http_page
    if page is None:
        raise CheckError("We couldn't connect to that website. Check the address and try again.")
    if https_page is None and https_error is None:
        https_error = "the site doesn't answer on https://."

    platform_findings, platform = check_platform(page)
    findings += platform_findings
    findings += check_https(https_page, https_error, http_page)
    findings += check_certificate(https_page.get("certificate") if https_page else None)
    findings += check_headers(page["headers"])
    findings += check_page_content(page)

    domain = organisational_domain(host)
    findings += check_email_records(domain, txt_lookup(domain), txt_lookup(f"_dmarc.{domain}"))
    findings += not_assessed_findings()

    findings = sort_findings(findings)
    return {
        "host": host,
        "domain": domain,
        "final_url": page["final_url"],
        "platform": platform,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "overall": overall_rating(findings),
        "counts": summarise(findings),
        "findings": findings,
        "version": 1,
    }
