import unittest
from unittest.mock import Mock, patch

import requests

from scanner.filters.headers import HeadersFilter


class HeadersFilterTests(unittest.TestCase):
    def setUp(self):
        self.filter = HeadersFilter()

    def make_response(self, headers=None, cookies=None):
        response = Mock()
        response.headers = headers or {}
        response.url = "https://127.0.0.1/"
        response.raw.headers.getlist.return_value = cookies or []
        return response

    @patch("scanner.filters.headers.requests.get")
    def test_reports_missing_security_headers_and_cookie_attributes(self, get):
        get.return_value = self.make_response(
            cookies=["session=example; Path=/"],
        )

        result = self.filter.run("https://127.0.0.1/", {"timeout": 3})

        self.assertEqual(result.status, "ok")
        titles = [finding.title for finding in result.findings]
        self.assertIn("En-tête Content-Security-Policy absent", titles)
        self.assertIn("En-tête Strict-Transport-Security absent", titles)
        self.assertIn("En-tête X-Content-Type-Options absent ou incomplet", titles)
        self.assertIn("Protection contre l’intégration en iframe absente", titles)
        cookie_finding = next(title for title in titles if "cookie" in title)
        self.assertIn("session", cookie_finding)
        cookie_detail = next(f.detail for f in result.findings if "cookie" in f.title)
        self.assertIn("Secure", cookie_detail)
        self.assertIn("HttpOnly", cookie_detail)
        self.assertIn("SameSite", cookie_detail)
        get.assert_called_once_with(
            "https://127.0.0.1/",
            timeout=3,
            allow_redirects=False,
        )

    @patch("scanner.filters.headers.requests.get")
    def test_accepts_present_headers_and_cookie_flags(self, get):
        get.return_value = self.make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
            },
            cookies=["session=example; Secure; HttpOnly; SameSite=Lax"],
        )

        result = self.filter.run("https://127.0.0.1/", {"timeout": 3})

        self.assertEqual(result.status, "ok")
        self.assertEqual(result.findings, [])
        get.assert_called_once_with(
            "https://127.0.0.1/",
            timeout=3,
            allow_redirects=False,
        )

    @patch("scanner.filters.headers.requests.get")
    def test_does_not_check_hsts_or_secure_cookie_on_http(self, get):
        response = self.make_response(cookies=["session=example; Secure"])
        get.return_value = response

        result = self.filter.run("http://127.0.0.1/", {"timeout": 3})
        titles = [finding.title for finding in result.findings]

        self.assertNotIn("En-tête Strict-Transport-Security absent", titles)
        cookie_finding = next(finding for finding in result.findings if "cookie" in finding.title)
        self.assertNotIn("Secure", cookie_finding.detail)
        self.assertIn("HttpOnly", cookie_finding.detail)
        self.assertIn("SameSite", cookie_finding.detail)

    @patch("scanner.filters.headers.requests.get", side_effect=requests.RequestException())
    def test_returns_error_when_target_cannot_be_reached(self, get):
        result = self.filter.run("https://127.0.0.1/", {"timeout": 3})

        self.assertEqual(result.status, "error")
        self.assertIn("Impossible de vérifier", result.message)


if __name__ == "__main__":
    unittest.main()
