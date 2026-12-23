"""BF3 : XSS réfléchi à l'aide de marqueurs inoffensifs."""

import secrets

from ..payloads import XSS_MARKERS
from . import register
from .base import Finding
from .injection import InjectionFilter, send

RECOMMENDATION = (
    "Encoder les données selon le contexte HTML avant affichage, valider les "
    "entrées et ajouter une Content-Security-Policy."
)


@register
class XssFilter(InjectionFilter):
    id = "xss"
    label = "XSS réfléchi"
    description = "Injecte un marqueur inoffensif et vérifie s’il est renvoyé tel quel dans la page."
    implemented = True

    def probe(self, client, point):
        method, url, _, name = point
        encoded = False
        for template in XSS_MARKERS:
            token = secrets.token_hex(4)
            payload = template.format(m=token)
            response = send(client, point, payload, "xss")
            if response is None:
                continue
            is_html = "html" in response.headers.get("Content-Type", "").lower()
            if payload in response.text and is_html:
                return Finding(
                    f"XSS réfléchi : paramètre « {name} »", "élevée",
                    "Le marqueur est renvoyé sans encodage dans la page HTML "
                    f"({method}).", url, RECOMMENDATION, payload)
            encoded = encoded or token in response.text
        if encoded:
            return Finding(
                f"Valeur réfléchie mais encodée : paramètre « {name} »",
                "info",
                "La saisie est réaffichée, mais les caractères testés sont "
                "neutralisés ou la réponse n’est pas du HTML.", url)
        return None
