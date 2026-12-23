"""Client HTTP unique du scanner : périmètre, quota, délai et journal.

Toutes les requêtes vers la cible passent par cette classe. Elle refuse
d'envoyer quoi que ce soit hors de l'hôte et du port de la cible, y compris
à la suite d'une redirection.
"""

import time
from urllib.parse import urlencode, urljoin, urlparse

import requests

USER_AGENT = "P18-Scanner/1.0 (laboratoire pedagogique)"
MAX_REDIRECTS = 5


class QuotaExceeded(Exception):
    """Le nombre maximal de requêtes a été atteint."""


def origin(url):
    """Couple (hôte, port) qui délimite le périmètre du scan."""
    parsed = urlparse(url)
    default = 443 if parsed.scheme == "https" else 80
    return (parsed.hostname or "").lower(), parsed.port or default


class HttpClient:
    """Session HTTP bridée et journalisée."""

    def __init__(self, target, timeout=5.0, delay=0.2, max_requests=300,
                 session=None, on_request=None):
        self.scope = origin(target)
        self.timeout = timeout
        self.delay = delay
        self.max_requests = max_requests
        self.session = session or requests.Session()
        # Pas de proxy système : le trafic de labo ne doit pas sortir.
        self.session.trust_env = False
        self.session.headers["User-Agent"] = USER_AGENT
        self.on_request = on_request
        self.count = 0
        self.journal = []       # requêtes envoyées (rapport et évaluation WAF)
        self.errors = []
        self._last = 0.0

    def in_scope(self, url):
        try:
            return (urlparse(url).scheme in ("http", "https")
                    and origin(url) == self.scope)
        except ValueError:
            return False

    def request(self, method, url, params=None, data=None,
                kind="legitime", follow=True):
        """Renvoie la réponse, ou None en cas d'erreur ou de hors périmètre.

        `kind` étiquette la requête : "legitime", "sqli" ou "xss".
        """
        for _ in range(MAX_REDIRECTS + 1):
            response = self._send(method, url, params, data, kind)
            if response is None or not follow or not response.is_redirect:
                return response
            location = urljoin(response.url, response.headers["Location"])
            if not self.in_scope(location):
                self.errors.append(
                    f"Redirection hors périmètre non suivie : {location}")
                return response
            if response.status_code not in (307, 308):
                method, data = "GET", None
            url, params, kind = location, None, "legitime"
        self.errors.append(f"Trop de redirections : {url}")
        return None

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def _send(self, method, url, params, data, kind):
        if not self.in_scope(url):
            self.errors.append(f"Hors périmètre, non envoyée : {url}")
            return None
        if self.count >= self.max_requests:
            raise QuotaExceeded(
                f"Quota de {self.max_requests} requêtes atteint.")

        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.count += 1

        full_url = url
        if params:
            separator = "&" if "?" in url else "?"
            full_url = url + separator + urlencode(params)
        entry = {
            "method": method,
            "url": full_url,
            "body": urlencode(data) if data else "",
            "kind": kind,
            "status": None,
        }
        self.journal.append(entry)
        try:
            response = self.session.request(
                method, full_url, data=data, timeout=self.timeout,
                allow_redirects=False)
        except requests.RequestException as exc:
            self.errors.append(f"{method} {url} : {exc.__class__.__name__}")
            return None
        finally:
            if self.on_request:
                self.on_request(self.count)
        entry["status"] = response.status_code
        return response
