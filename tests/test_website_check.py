"""Tests for the free website check. They run offline: network calls are faked.

Run with:  python -m unittest discover -s tests
"""
import os
import ssl
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import website_check as wc


def page(url="https://example.com.au/", headers=None, body="", certificate=None):
    return {"final_url": url, "status": 200, "headers": headers or {}, "body": body,
            "hops": [(url, 200)], "certificate": certificate}


GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'self'",
}


class NormaliseHostTests(unittest.TestCase):
    def test_accepts_common_forms(self):
        self.assertEqual(wc.normalise_host("eastsfootball.com"), "eastsfootball.com")
        self.assertEqual(wc.normalise_host("https://WWW.Example.com.au/contact?x=1"), "www.example.com.au")
        self.assertEqual(wc.normalise_host("example.com."), "example.com")

    def test_rejects_unsafe_or_invalid(self):
        for value in ["", "localhost", "127.0.0.1", "http://10.0.0.5", "[::1]", "intranet",
                      "printer.local", "example.com:8080", "ftp://example.com",
                      "http://user:pw@example.com", "exa mple.com", "a" * 400]:
            self.assertIsNone(wc.normalise_host(value), value)

    def test_organisational_domain(self):
        self.assertEqual(wc.organisational_domain("www.example.com"), "example.com")
        self.assertEqual(wc.organisational_domain("shop.club.org.au"), "club.org.au")
        self.assertEqual(wc.organisational_domain("club.org.au"), "club.org.au")


class AddressSafetyTests(unittest.TestCase):
    def test_public_and_private(self):
        self.assertTrue(wc.is_public_address("8.8.8.8"))
        for address in ["10.1.2.3", "192.168.0.1", "127.0.0.1", "169.254.169.254", "::1",
                        "fd00::1", "::ffff:127.0.0.1", "0.0.0.0", "100.64.0.1"]:
            self.assertFalse(wc.is_public_address(address), address)

    def test_resolve_refuses_private(self):
        fake = [(2, 1, 6, "", ("169.254.169.254", 443))]
        with mock.patch("socket.getaddrinfo", return_value=fake):
            with self.assertRaises(wc.CheckError):
                wc.resolve_public("metadata.example.com", 443)


class EmailRecordTests(unittest.TestCase):
    def ratings(self, findings):
        return {f["id"]: f["rating"] for f in findings}

    def test_nothing_set_is_high(self):
        self.assertEqual(self.ratings(wc.check_email_records("x.com", [], []))["dmarc"], "high")

    def test_monitor_only_dmarc_is_medium(self):
        r = self.ratings(wc.check_email_records("x.com", ["v=spf1 include:_spf.google.com ~all"], ["v=DMARC1; p=none"]))
        self.assertEqual(r["dmarc"], "medium")
        self.assertEqual(r["spf"], "pass")

    def test_enforced_dmarc_passes(self):
        r = self.ratings(wc.check_email_records("x.com", ["v=spf1 -all"], ["v=DMARC1; p=reject; rua=mailto:a@x.com"]))
        self.assertEqual(r, {"dmarc": "pass", "spf": "pass"})

    def test_plus_all_is_high(self):
        self.assertEqual(self.ratings(wc.check_email_records("x.com", ["v=spf1 +all"], ["v=DMARC1; p=reject"]))["spf"], "high")

    def test_lookup_failure_is_not_assessed(self):
        self.assertEqual(wc.check_email_records("x.com", None, [])[0]["rating"], "not_assessed")


class PageTests(unittest.TestCase):
    def test_shopify_detected_as_hosted(self):
        findings, name = wc.check_platform(page(body='<script src="//cdn.shopify.com/s/x.js"></script>'))
        self.assertEqual(name, "Shopify")
        self.assertEqual(findings[0]["rating"], "pass")

    def test_wordpress_version_and_plugins(self):
        body = ('<meta name="generator" content="WordPress 6.1.1">'
                '<link href="/wp-content/plugins/contact-form-7/style.css">')
        findings, name = wc.check_platform(page(body=body))
        self.assertEqual(name, "WordPress")
        self.assertEqual(findings[0]["rating"], "medium")
        self.assertIn("6.1.1", findings[0]["what"])
        self.assertIn("contact-form-7", findings[0]["what"])

    def test_headers(self):
        self.assertEqual(wc.check_headers(GOOD_HEADERS)[0]["rating"], "pass")
        findings = wc.check_headers({"server": "Apache/2.4.29 (Ubuntu)"})
        self.assertEqual({f["id"] for f in findings}, {"headers", "disclosure"})

    def test_insecure_form_is_high(self):
        found = wc.check_page_content(page(body='<form action="http://example.com/send">'))
        self.assertEqual(found[0]["rating"], "high")

    def test_certificate_expiry(self):
        cert = {"notAfter": "Jan  1 00:00:00 2030 GMT", "issuer": ((("organizationName", "Let's Encrypt"),),)}
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        self.assertEqual(wc.check_certificate(cert, now_ts=expires - 3 * 86400)[0]["rating"], "high")
        self.assertEqual(wc.check_certificate(cert, now_ts=expires - 10 * 86400)[0]["rating"], "medium")
        self.assertEqual(wc.check_certificate(cert, now_ts=expires - 60 * 86400)[0]["rating"], "pass")


class RunCheckTests(unittest.TestCase):
    def test_full_report_shape(self):
        cert = {"notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(time.time() + 80 * 86400))}

        def fetcher(url):
            if url.startswith("https://"):
                return page(headers=GOOD_HEADERS, body="cdn.shopify.com", certificate=cert)
            return page(url="https://example.com.au/")

        txt = {"example.com.au": ["v=spf1 include:shops.shopify.com ~all"], "_dmarc.example.com.au": []}
        report = wc.run_check("example.com.au", fetcher=fetcher, txt_lookup=txt.get)
        self.assertEqual(report["platform"], "Shopify")
        self.assertEqual(report["overall"], "red")  # no DMARC record
        self.assertEqual(report["findings"][0]["id"], "dmarc")  # worst first
        self.assertEqual(report["counts"]["not_assessed"], 1)

    def test_unreachable_site(self):
        def fetcher(url):
            raise wc.CheckError("down")
        with self.assertRaises(wc.CheckError):
            wc.run_check("example.com", fetcher=fetcher, txt_lookup=lambda n: [])

    def test_bad_certificate_is_reported(self):
        def fetcher(url):
            if url.startswith("https://"):
                err = ssl.SSLCertVerificationError("bad")
                err.verify_message = "certificate has expired"
                raise err
            return page(url="http://example.com/")
        report = wc.run_check("example.com", fetcher=fetcher, txt_lookup=lambda n: [])
        https = next(f for f in report["findings"] if f["id"] == "https")
        self.assertEqual(https["rating"], "high")
        self.assertIn("expired", https["what"])


class RouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        os.environ.update({"DB_PATH": os.path.join(cls.tmp, "t.db"), "INBOX_WORKER_ENABLED": "false",
                           "AUTO_SEND_ENABLED": "false", "SECRET_KEY": "test", "SESSION_COOKIE_SECURE": "false"})
        import app as app_module
        cls.app_module = app_module
        cls.client = app_module.app.test_client()

    def test_form_page_is_public(self):
        response = self.client.get("/website-check")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Check my website", response.data)

    def test_invalid_address(self):
        response = self.client.post("/website-check", data={"site": "localhost"})
        self.assertEqual(response.status_code, 400)

    def test_check_flow_and_reuse(self):
        report = {"host": "example.org", "domain": "example.org", "final_url": "https://example.org/",
                  "platform": None, "checked_at": "", "overall": "amber",
                  "counts": {k: 0 for k in wc.RATINGS},
                  "findings": [wc.finding("redirect", "The insecure version of the site still opens", "medium",
                                          "observed", "what", "why", "fix it")], "version": 1}
        with mock.patch.object(wc, "run_check", return_value=report):
            response = self.client.post("/website-check", data={"site": "https://example.org/"})
            self.assertEqual(response.status_code, 303)
            location = response.headers["Location"]
            for _ in range(50):
                body = self.client.get(location)
                if b"Moderate" in body.data:
                    break
                time.sleep(0.05)
            self.assertIn(b"Moderate", body.data)
            self.assertIn(b"fix it", body.data)
            self.assertEqual(body.headers.get("X-Robots-Tag"), "noindex, nofollow")
            again = self.client.post("/website-check", data={"site": "example.org"})
            self.assertEqual(again.headers["Location"], location)

    def test_unknown_report_404(self):
        self.assertEqual(self.client.get("/website-check/doesnotexist123").status_code, 404)


if __name__ == "__main__":
    unittest.main()
