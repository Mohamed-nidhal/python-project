"""Orchestration d'un scan, partagée par l'interface web et la CLI."""

import time
from dataclasses import asdict, dataclass
from datetime import datetime

from .auth import dvwa_login
from .client import HttpClient, QuotaExceeded
from .filters import all_filters
from .filters.base import SEVERITIES
from .target import validate_target


@dataclass
class ScanOptions:
    """Paramètres d'un scan (besoin non fonctionnel « Performance »)."""
    timeout: float = 5.0
    delay: float = 0.2
    max_requests: int = 300
    max_pages: int = 30
    include_post: bool = False
    dvwa_login: bool = False
    cookie: str = ""


def run_scan(url, module_ids, options, allowed_hosts, progress=None):
    """Valide la cible, exécute les modules et renvoie le rapport (dict).

    `progress(module_id, requêtes)` est appelé pendant le scan.
    Lève TargetError si la cible est refusée : aucune requête n'est envoyée.
    """
    target = validate_target(url, allowed_hosts)
    selected = [f for f in all_filters() if f.id in module_ids]
    if not selected:
        raise ValueError("Sélectionnez au moins un module.")

    current = {"id": "connexion"}

    def notify(count):
        if progress:
            progress(current["id"], count)

    client = HttpClient(target, options.timeout, options.delay,
                        options.max_requests, on_request=notify)
    for part in options.cookie.split(";"):
        name, separator, value = part.strip().partition("=")
        if separator and name:
            client.session.cookies.set(name, value)

    context = {
        "client": client,
        "timeout": options.timeout,
        "max_pages": options.max_pages,
        "include_post": options.include_post,
        "pages": [],
        "forms": [],
        "login_responses": [],
    }
    notices = []
    started_at = datetime.now()
    start = time.perf_counter()

    if options.dvwa_login:
        client.session.hooks["response"].append(
            lambda r, **_: context["login_responses"].append(r))
        try:
            logged = dvwa_login(client, target)
        except QuotaExceeded:
            logged = False
        client.session.hooks["response"].clear()
        notices.append("Connexion à DVWA réussie (niveau « low »)." if logged
                       else "Échec de la connexion à DVWA : le scan continue "
                            "sans session.")

    results = []
    for flt in selected:
        current["id"] = flt.id
        notify(client.count)
        try:
            result = flt.run(target, context)
        except QuotaExceeded as exc:
            result = flt.result("error", str(exc))
        except Exception as exc:    # un module en panne ne bloque pas le reste
            result = flt.result("error", f"Erreur interne : {exc}")
        result.findings.sort(key=lambda f: SEVERITIES.index(f.severity))
        results.append(asdict(result))

    counts = {severity: 0 for severity in SEVERITIES}
    for result in results:
        for finding in result["findings"]:
            counts[finding["severity"]] += 1

    return {
        "target": target,
        "started_at": started_at.strftime("%d/%m/%Y à %H:%M"),
        "duration": time.perf_counter() - start,
        "results": results,
        "counts": counts,
        "total": sum(counts.values()),
        "request_count": client.count,
        "requests": client.journal,
        "warnings": client.errors[:50],
        "notices": notices,
        "options": {k: v for k, v in asdict(options).items() if k != "cookie"},
    }
