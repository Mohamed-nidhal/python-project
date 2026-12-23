"""Vérifications passives des en-têtes HTTP et des cookies."""

from urllib.parse import urlparse

import requests

from . import register
from .base import BaseFilter, Finding


@register
class HeadersFilter(BaseFilter):
    id = "headers"
    label = "En-têtes et cookies"
    description = "Contrôle CSP, HSTS, X-Content-Type-Options et les attributs Secure, HttpOnly, SameSite."
    implemented = True

    def run(self, target, context):
        client = context.get("client")
        try:
            if client is not None:
                response = client.get(target)
            else:
                response = requests.get(
                    target,
                    timeout=context["timeout"],
                    allow_redirects=False,
                )
        except requests.RequestException as exc:
            return self.result("error", f"Impossible de vérifier les en-têtes : {exc.__class__.__name__}")
        if response is None:
            return self.result("error", "Impossible de vérifier les en-têtes : cible injoignable.")

        headers = response.headers
        findings = []

        if not headers.get("Content-Security-Policy", "").strip():
            findings.append(Finding(
                "En-tête Content-Security-Policy absent",
                "moyenne",
                "Une politique CSP peut limiter les sources de contenu exécutables par le navigateur.",
                response.url,
            ))

        if urlparse(target).scheme == "https":
            hsts = headers.get("Strict-Transport-Security", "")
            if not hsts.strip():
                findings.append(Finding(
                    "En-tête Strict-Transport-Security absent",
                    "moyenne",
                    "Activez HSTS pour demander aux navigateurs de privilégier HTTPS.",
                    response.url,
                ))

        if headers.get("X-Content-Type-Options", "").strip().lower() != "nosniff":
            findings.append(Finding(
                "En-tête X-Content-Type-Options absent ou incomplet",
                "faible",
                "La valeur recommandée est « nosniff ».",
                response.url,
            ))

        csp = headers.get("Content-Security-Policy", "").lower()
        if not headers.get("X-Frame-Options", "").strip() and "frame-ancestors" not in csp:
            findings.append(Finding(
                "Protection contre l’intégration en iframe absente",
                "faible",
                "Définissez X-Frame-Options ou la directive frame-ancestors dans la CSP.",
                response.url,
            ))

        if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
            findings.append(Finding(
                "Politique CSP permissive",
                "faible",
                "La CSP autorise « unsafe-inline » ou « unsafe-eval ».",
                response.url,
            ))

        # Cookies de la réponse, et ceux reçus pendant la connexion.
        cookie_headers = list(_set_cookie_headers(response))
        for previous in context.get("login_responses", []):
            cookie_headers.extend(_set_cookie_headers(previous))

        seen_cookies = set()
        for cookie_header in cookie_headers:
            parts = [part.strip() for part in cookie_header.split(";")]
            cookie_name = parts[0].partition("=")[0].strip()
            if not cookie_name or cookie_name in seen_cookies:
                continue
            seen_cookies.add(cookie_name)

            attributes = {
                part.partition("=")[0].strip().lower()
                for part in parts[1:]
                if part
            }
            missing = []
            if urlparse(target).scheme == "https" and "secure" not in attributes:
                missing.append("Secure")
            if "httponly" not in attributes:
                missing.append("HttpOnly")
            if "samesite" not in attributes:
                missing.append("SameSite")

            if missing:
                findings.append(Finding(
                    f"Attributs de sécurité manquants pour le cookie « {cookie_name} »",
                    "faible",
                    "Attributs manquants : " + ", ".join(missing) + ".",
                    response.url,
                ))

        for finding in findings:
            finding.recommendation = _recommendation(finding.title)

        return self.result(
            "ok",
            "Vérification passive des en-têtes et cookies terminée.",
            findings,
        )


def _recommendation(title):
    if "cookie" in title:
        return "Ajouter les attributs Secure, HttpOnly et SameSite au cookie."
    if "iframe" in title:
        return "Envoyer « X-Frame-Options: DENY » ou « frame-ancestors 'none' »."
    if "CSP" in title or "Content-Security-Policy" in title:
        return "Définir une politique stricte, par exemple « default-src 'self' »."
    if "Transport" in title:
        return "Envoyer « Strict-Transport-Security: max-age=31536000 »."
    return "Envoyer « X-Content-Type-Options: nosniff »."


def _set_cookie_headers(response):
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        return raw_headers.getlist("Set-Cookie")

    cookie_header = response.headers.get("Set-Cookie")
    return [cookie_header] if cookie_header else []
