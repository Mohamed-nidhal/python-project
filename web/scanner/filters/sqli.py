"""BF2 : indices d'injection SQL, sans opération destructive."""

import html
import re

from ..payloads import SQLI_BOOLEAN, SQLI_ERROR
from . import register
from .base import Finding
from .injection import InjectionFilter, send

ERROR_SIGNATURES = re.compile("|".join([
    r"you have an error in your sql syntax",
    r"warning.{0,40}mysqli?_",
    r"mysqli_sql_exception",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"\bora-\d{5}\b",
    r"sqlite3?\.\w*error|sqlite_error|unrecognized token",
    r"pg_query\(|syntax error at or near|postgresql.{0,30}error",
    r"sqlstate\[",
]), re.IGNORECASE)

RECOMMENDATION = (
    "Utiliser des requêtes préparées (paramétrées), valider les entrées et "
    "ne jamais afficher les messages d’erreur de la base de données."
)


def sql_error(text):
    match = ERROR_SIGNATURES.search(text or "")
    return match.group(0) if match else None


def without_reflection(text, payload):
    """Retire la charge renvoyée par la page, qui fausserait la comparaison."""
    variants = {payload, html.escape(payload), html.escape(payload, False),
                html.escape(payload).replace("&#x27;", "&#039;")}
    for variant in sorted(variants, key=len, reverse=True):
        text = text.replace(variant, "")
    return text


@register
class SqliFilter(InjectionFilter):
    id = "sqli"
    label = "Injection SQL"
    description = "Envoie des charges d’injection SQL non destructives aux paramètres trouvés."
    implemented = True

    def probe(self, client, point):
        method, url, _, name = point
        baseline = send(client, point, "1", "legitime")
        if baseline is None:
            return None

        for payload in SQLI_ERROR:
            response = send(client, point, payload, "sqli")
            if response is None:
                continue
            signature = sql_error(response.text)
            if signature and not sql_error(baseline.text):
                return Finding(
                    f"Injection SQL probable : paramètre « {name} »", "élevée",
                    f"Message d’erreur SQL dans la réponse : « {signature} » "
                    f"({method}).", url, RECOMMENDATION, payload)

        # Une page qui change d'elle-même rendrait la comparaison trompeuse.
        control = send(client, point, "1", "legitime")
        if control is None:
            return None
        noise = abs(len(control.text) - len(baseline.text))

        for true_payload, false_payload in SQLI_BOOLEAN:
            true_resp = send(client, point, true_payload, "sqli")
            false_resp = send(client, point, false_payload, "sqli")
            if true_resp is None or false_resp is None:
                continue
            true_len = len(without_reflection(true_resp.text, true_payload))
            false_len = len(without_reflection(false_resp.text, false_payload))
            threshold = max(20, 3 * noise,
                            int(0.02 * max(true_len, false_len)))
            if true_len - false_len > threshold:
                return Finding(
                    f"Injection SQL booléenne possible : paramètre « {name} »",
                    "moyenne",
                    f"La condition vraie renvoie {true_len} octets, la "
                    f"condition fausse {false_len} octets ({method}). "
                    "À confirmer manuellement.", url, RECOMMENDATION,
                    f"{true_payload}  |  {false_payload}")
        return None
