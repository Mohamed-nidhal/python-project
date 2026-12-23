"""BF1 : exploration des pages internes et des formulaires HTML."""

from collections import deque
from urllib.parse import parse_qsl, urldefrag, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from ..client import QuotaExceeded
from . import register
from .base import BaseFilter, Finding

IGNORED_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".js", ".pdf",
    ".zip", ".gz", ".mp4", ".woff", ".woff2", ".ttf",
)
# Chemins jamais visités : ils déconnectent ou modifient des données.
FORBIDDEN_WORDS = (
    "logout", "setup", "reset", "delete", "remove", "supprimer", "csrf",
    "captcha", "security.php", "phpids",
)
TESTABLE_TYPES = {"text", "search", "tel", "email", "url", "number",
                  "textarea", "select", ""}


def is_forbidden(url):
    lowered = url.lower()
    return any(word in lowered for word in FORBIDDEN_WORDS)


def extract_forms(page_url, soup):
    """Liste des formulaires d'une page avec leurs champs."""
    forms = []
    for form in soup.find_all("form"):
        fields = []
        for element in form.find_all(["input", "textarea", "select", "button"]):
            name = element.get("name")
            if not name:
                continue
            if element.name == "textarea":
                kind, value = "textarea", element.text or ""
            elif element.name == "select":
                option = element.find("option")
                kind = "select"
                value = option.get("value", option.text) if option else ""
            else:
                default = "submit" if element.name == "button" else "text"
                kind = (element.get("type") or default).lower()
                value = element.get("value") or ""
            fields.append({"name": name, "type": kind, "value": value})
        forms.append({
            "page": page_url,
            "action": urldefrag(urljoin(page_url, form.get("action") or ""))[0],
            "method": (form.get("method") or "GET").upper(),
            "fields": fields,
        })
    return forms


def injection_points(pages, forms, include_post=False):
    """Paramètres testables : [(méthode, url, paramètres, nom)], sans doublon.

    Les formulaires contenant un mot de passe ou un fichier sont écartés :
    les soumettre pourrait modifier des données.
    """
    seen, points = set(), []

    def add(method, url, params, name):
        key = (method, url, name)
        if key not in seen and not is_forbidden(url):
            seen.add(key)
            points.append((method, url, dict(params), name))

    # Les formulaires d'abord : leurs paramètres sont les plus complets.
    for form in forms:
        if form["method"] not in ("GET", "POST"):
            continue
        if form["method"] == "POST" and not include_post:
            continue
        if any(f["type"] in ("password", "file") for f in form["fields"]):
            continue
        parsed = urlparse(form["action"])
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        action = urlunparse(parsed._replace(query=""))
        for item in form["fields"]:
            value = item["value"]
            if not value and item["type"] in TESTABLE_TYPES:
                value = "1"
            if item["type"] in ("submit", "button") and not value:
                value = "Submit"
            params[item["name"]] = value
        for item in form["fields"]:
            if item["type"] in TESTABLE_TYPES:
                add(form["method"], action, params, item["name"])

    for page in pages:
        parsed = urlparse(page["url"])
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        base = urlunparse(parsed._replace(query="", fragment=""))
        for name in params:
            add("GET", base, params, name)
    return points


def crawl(start_url, client, max_pages):
    """Parcours en largeur limité au périmètre du client.

    Renvoie (pages, formulaires, quota_atteint).
    """
    start = urldefrag(start_url)[0]
    if not urlparse(start).path:
        start = urlparse(start)._replace(path="/").geturl()
    queue, seen = deque([start]), {start}
    pages, forms, form_keys, visited = [], [], set(), set()

    while queue and len(pages) < max_pages:
        url = queue.popleft()
        try:
            response = client.get(url)
        except QuotaExceeded:
            return pages, forms, True
        if response is None or response.url in visited:
            continue
        visited.add(response.url)
        soup, title = None, ""
        if "html" in response.headers.get("Content-Type", "").lower():
            soup = BeautifulSoup(response.text, "html.parser")
            if soup.title and soup.title.string:
                title = soup.title.string.strip()
        pages.append({"url": response.url, "status": response.status_code,
                      "title": title})
        if soup is None:
            continue

        for form in extract_forms(response.url, soup):
            key = (form["action"], form["method"],
                   tuple(f["name"] for f in form["fields"]))
            if key not in form_keys and client.in_scope(form["action"]):
                form_keys.add(key)
                forms.append(form)

        for anchor in soup.find_all("a", href=True):
            try:
                link = urldefrag(urljoin(response.url, anchor["href"]))[0]
                path = urlparse(link).path.lower()
            except ValueError:
                continue
            if (link not in seen and client.in_scope(link)
                    and not path.endswith(IGNORED_EXTENSIONS)
                    and not is_forbidden(link)):
                seen.add(link)
                queue.append(link)

    return pages, forms, False


def ensure_crawled(target, context):
    """Explore la cible une seule fois, pour tous les modules d'injection."""
    if not context.get("crawled"):
        pages, forms, limited = crawl(
            target, context["client"], context["max_pages"])
        context.update(pages=pages, forms=forms, crawl_limited=limited,
                       crawled=True)


@register
class CrawlerFilter(BaseFilter):
    id = "crawler"
    label = "Exploration des pages"
    description = "Parcourt les liens internes et recense les formulaires HTML."
    implemented = True

    def run(self, target, context):
        ensure_crawled(target, context)
        pages, forms = context["pages"], context["forms"]
        if not pages:
            return self.result("error", "Aucune page accessible.")
        message = f"{len(pages)} page(s) et {len(forms)} formulaire(s) trouvés."
        if context["crawl_limited"]:
            message += " Exploration interrompue : quota de requêtes atteint."
        findings = [
            Finding(f"Page inaccessible (HTTP {p['status']})", "info",
                    location=p["url"])
            for p in pages if p["status"] >= 400
        ]
        return self.result("ok", message, findings,
                           {"pages": pages, "forms": forms})
