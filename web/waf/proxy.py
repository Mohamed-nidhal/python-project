"""Pare-feu IA en action : un relais placé devant une application de labo.

Chaque requête est notée par le modèle. Suspecte : réponse 403, rien n'est
transmis. Sinon : transmise à l'application. Écoute sur 127.0.0.1 seulement.

Usage : python -m waf.proxy --cible http://127.0.0.1:8080 --port 8081
"""

import argparse
import sys
from html import escape
from http.cookiejar import DefaultCookiePolicy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import requests

from config import Config
from scanner.target import validate_target
from waf.model import get_waf

FORWARDED = ("Cookie", "Content-Type", "User-Agent", "Accept")
RETURNED = ("Content-Type", "Location")
MAX_BODY = 1_000_000


class ProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method):
        server = self.server
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY or not self.path.startswith("/"):
            self._reply(400, b"Requete invalide")
            return
        body = self.rfile.read(length) if length else b""
        text = body.decode("utf-8", "replace")
        score = server.waf.score(method, self.path, text)
        blocked = score >= server.waf.threshold
        server.decisions.append({"method": method, "url": self.path,
                                 "body": text, "score": score,
                                 "blocked": blocked})
        if blocked:
            page = ("<!DOCTYPE html><meta charset='utf-8'><h1>Requête bloquée"
                    "</h1><p>Le pare-feu IA juge cette requête suspecte "
                    f"({escape(f'{score:.0%}')}).</p>")
            self._reply(403, page.encode())
            return
        headers = {k: self.headers[k] for k in FORWARDED if self.headers.get(k)}
        try:
            response = server.session.request(
                method, server.upstream + self.path, data=body or None,
                headers=headers, timeout=10, allow_redirects=False)
        except requests.RequestException:
            self._reply(502, b"Application injoignable")
            return
        returned = [(k, response.headers[k]) for k in RETURNED
                    if k in response.headers]
        returned += [("Set-Cookie", value) for value in
                     response.raw.headers.getlist("Set-Cookie")]
        # Une redirection absolue vers l'application doit repasser par ici.
        returned = [(k, v.replace(server.upstream, "") if k == "Location" else v)
                    for k, v in returned]
        self._reply(response.status_code, response.content, returned)

    def _reply(self, status, data, headers=None):
        self.send_response(status)
        for name, value in headers or [("Content-Type",
                                        "text/html; charset=utf-8")]:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def create_proxy(target, port=0, allowed_hosts=Config.ALLOWED_HOSTS):
    """Crée le relais (non démarré) devant une cible de laboratoire."""
    parts = urlsplit(validate_target(target, allowed_hosts))
    server = ThreadingHTTPServer(("127.0.0.1", port), ProxyHandler)
    server.upstream = f"{parts.scheme}://{parts.netloc}"
    server.waf = get_waf()
    server.decisions = []
    server.session = requests.Session()
    server.session.trust_env = False
    # Les cookies restent ceux du visiteur, le relais n'en mémorise aucun.
    server.session.cookies.set_policy(
        DefaultCookiePolicy(
            allowed_domains=[]))
    return server


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(prog="python -m waf.proxy",
                                     description="Pare-feu IA devant un labo.")
    parser.add_argument("--cible", required=True, help="application à protéger")
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args(argv)
    server = create_proxy(args.cible, args.port)
    print(f"Pare-feu IA sur http://127.0.0.1:{args.port} → {server.upstream}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
