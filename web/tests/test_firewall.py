"""Pare-feu en relais, explications et démonstration."""

import unittest

import requests

import demo
from app import app
from lab.mini_lab import create_server
from scanner.target import TargetError
from waf.model import get_waf
from waf.proxy import create_proxy


class ProxyTests(unittest.TestCase):
    def test_blocks_attacks_and_forwards_normal_requests(self):
        with demo.running(create_server()) as site:
            proxy = create_proxy(site)
            with demo.running(proxy) as guarded:
                session = requests.Session()
                session.trust_env = False
                ok = session.get(guarded + "search?q=velo", timeout=5)
                attack = session.get(
                    guarded + "search",
                    params={"q": "' UNION SELECT password FROM users--"},
                    timeout=5)
        self.assertEqual(ok.status_code, 200)
        self.assertIn("velo", ok.text)
        self.assertIn("session=demo", ok.headers["Set-Cookie"])
        self.assertEqual(attack.status_code, 403)
        self.assertNotIn("UNION", attack.text)
        self.assertEqual([d["blocked"] for d in proxy.decisions], [False, True])

    def test_refuses_public_target(self):
        with self.assertRaises(TargetError):
            create_proxy("http://8.8.8.8/")


class ExplanationTests(unittest.TestCase):
    def test_highlights_the_attack_and_keeps_the_text(self):
        url = "/search?q=<script>alert(1)</script>"
        segments = get_waf().explain("GET", url)
        self.assertEqual("".join(text for text, _ in segments), url)
        hot = "".join(text for text, level in segments if level)
        self.assertIn("<", hot)


class DemonstrationTests(unittest.TestCase):
    def test_firewall_reduces_exploitable_flaws(self):
        result = demo.compare()
        self.assertEqual(result["before"], 3)
        self.assertLess(result["after"], result["before"])
        self.assertTrue(result["examples"])


class PageTests(unittest.TestCase):
    def test_pages_and_friendly_404(self):
        client = app.test_client()
        for path in ("/", "/demonstration", "/waf"):
            self.assertEqual(client.get(path).status_code, 200, path)
        response = client.get("/nulle-part")
        self.assertEqual(response.status_code, 404)
        self.assertIn("Revenir", response.text)
