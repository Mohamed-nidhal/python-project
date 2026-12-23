"""Scénarios de validation du cahier des charges, sur le mini-labo."""

import tempfile
import threading
import time
import unittest
from pathlib import Path

from app import app
from cli import main
from config import Config
from lab.mini_lab import create_server
from scanner.client import HttpClient, QuotaExceeded
from scanner.engine import ScanOptions, run_scan
from scanner.filters.crawler import injection_points
from scanner.target import TargetError, validate_target

ALL = ["reachability", "crawler", "sqli", "xss", "headers", "waf"]


class LabTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server()
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()


class FullScanTests(LabTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.report = run_scan(cls.url, ALL, ScanOptions(delay=0),
                              Config.ALLOWED_HOSTS)
        cls.results = {r["filter_id"]: r for r in cls.report["results"]}

    def titles(self, module):
        return " | ".join(f["title"] for f in self.results[module]["findings"])

    def test_every_module_succeeds(self):
        self.assertEqual({r["status"] for r in self.results.values()}, {"ok"})

    def test_crawler_finds_pages_and_forms_but_never_logs_out(self):
        data = self.results["crawler"]["data"]
        self.assertEqual(len(data["pages"]), 6)
        self.assertEqual(len(data["forms"]), 4)
        self.assertFalse(
            any("logout" in q["url"] for q in self.report["requests"]))

    def test_sqli_reports_both_vulnerable_parameters_only(self):
        titles = self.titles("sqli")
        self.assertIn("probable : paramètre « q »", titles)
        self.assertIn("booléenne possible : paramètre « id »", titles)
        self.assertNotIn("« name »", titles)

    def test_xss_reports_reflected_parameter(self):
        self.assertIn("XSS réfléchi : paramètre « name »", self.titles("xss"))

    def test_post_forms_are_not_submitted_by_default(self):
        self.assertNotIn("POST", {q["method"] for q in self.report["requests"]})

    def test_headers_and_cookie_are_audited(self):
        titles = self.titles("headers")
        self.assertIn("Content-Security-Policy", titles)
        self.assertIn("cookie « session »", titles)

    def test_waf_cross_evaluation(self):
        data = self.results["waf"]["data"]
        self.assertGreater(data["block_rate"], 0.7)
        self.assertLess(data["false_alarm_rate"], 0.1)
        self.assertEqual(data["attacks"] + data["legit"],
                         self.report["request_count"])


class SafetyTests(LabTestCase):
    def test_refused_targets(self):
        for url in ("http://8.8.8.8/", "http://169.254.169.254/",
                    "http://0.0.0.0/", "ftp://127.0.0.1/",
                    "http://8.8.8.8\\@127.0.0.1/", "http://a@127.0.0.1/", ""):
            with self.subTest(url=url), self.assertRaises(TargetError):
                validate_target(url, Config.ALLOWED_HOSTS)

    def test_client_stays_in_scope(self):
        client = HttpClient(self.url, delay=0)
        self.assertIsNone(client.get("http://example.com/"))
        self.assertIsNone(client.get("http://127.0.0.1:1/"))
        self.assertEqual(client.count, 0)

    def test_quota(self):
        client = HttpClient(self.url, delay=0, max_requests=1)
        client.get(self.url)
        with self.assertRaises(QuotaExceeded):
            client.get(self.url)

    def test_scan_respects_quota(self):
        report = run_scan(self.url, ALL, ScanOptions(delay=0, max_requests=10),
                          Config.ALLOWED_HOSTS)
        self.assertEqual(report["request_count"], 10)

    def test_unreachable_target_does_not_crash(self):
        report = run_scan("http://127.0.0.1:1/", ALL,
                          ScanOptions(delay=0, timeout=1), Config.ALLOWED_HOSTS)
        self.assertIn("error", {r["status"] for r in report["results"]})

    def test_password_forms_are_never_submitted(self):
        form = {"action": self.url + "change", "method": "GET", "fields": [
            {"name": "new", "type": "password", "value": ""}]}
        self.assertEqual(injection_points([], [form]), [])


class InterfaceTests(LabTestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        app.config.update(TESTING=True, REPORTS_DIR=Path(self.folder.name))
        self.client = app.test_client()

    def tearDown(self):
        self.folder.cleanup()

    def test_scan_then_report_history_and_download(self):
        response = self.client.post("/scan", data={
            "url": self.url, "filters": ALL, "delay": "0.05"})
        job = response.headers["Location"].rsplit("/", 1)[1]
        for _ in range(300):
            state = self.client.get(f"/api/scan/{job}").get_json()["state"]
            if state != "running":
                break
            time.sleep(0.2)
        self.assertEqual(state, "done")
        self.assertIn(self.url, self.client.get(f"/rapport/{job}").text)
        self.assertIn(job, self.client.get("/historique").text)
        download = self.client.get(f"/rapport/{job}/html")
        self.assertIn("<style>", download.text)
        # La charge XSS doit être encodée dans le rapport.
        self.assertNotIn("<script>/*p18x", download.text)
        download.close()

    def test_refused_target_shows_message(self):
        response = self.client.post(
            "/scan", data={"url": "http://8.8.8.8/", "filters": ALL},
            follow_redirects=True)
        self.assertIn("pas une cible de laboratoire", response.text)

    def test_unknown_report(self):
        self.assertEqual(self.client.get("/rapport/..%2Fapp").status_code, 404)

    def test_post_without_csrf_token_is_rejected(self):
        app.config["TESTING"] = False
        try:
            self.assertEqual(self.client.post("/scan").status_code, 400)
        finally:
            app.config["TESTING"] = True

    def test_waf_page(self):
        response = self.client.post("/waf", data={
            "method": "GET", "url": "/u?id=1' UNION SELECT password--"})
        self.assertIn("Requête bloquée", response.text)

    def test_cli_exports_report_and_refuses_public_target(self):
        path = Path(self.folder.name) / "r.html"
        code = main(["--url", self.url, "--delai", "0", "--rapport", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("Rapport de scan", path.read_text(encoding="utf-8"))
        self.assertEqual(main(["--url", "http://8.8.8.8/"]), 2)


if __name__ == "__main__":
    unittest.main()
