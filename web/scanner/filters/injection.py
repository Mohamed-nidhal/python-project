"""Outils communs aux modules d'injection (SQLi et XSS)."""

from ..client import QuotaExceeded
from .base import BaseFilter
from .crawler import ensure_crawled, injection_points


def send(client, point, value, kind):
    """Envoie `value` dans le paramètre du point d'injection."""
    method, url, params, name = point
    data = dict(params)
    data[name] = value
    if method == "POST":
        return client.post(url, data=data, kind=kind)
    return client.get(url, params=data, kind=kind)


class InjectionFilter(BaseFilter):
    """Teste chaque paramètre trouvé ; les sous-classes codent `probe`."""

    def probe(self, client, point):
        """Renvoie un Finding ou None."""
        raise NotImplementedError

    def run(self, target, context):
        ensure_crawled(target, context)
        points = injection_points(
            context["pages"], context["forms"], context["include_post"])
        if not points:
            return self.result(
                "ok", "Aucun paramètre testable : rien n’a été envoyé.")
        findings, tested, note = [], 0, ""
        for point in points:
            try:
                finding = self.probe(context["client"], point)
            except QuotaExceeded:
                note = " Tests interrompus : quota de requêtes atteint."
                break
            tested += 1
            if finding:
                findings.append(finding)
        message = f"{tested} paramètre(s) testé(s) sur {len(points)}.{note}"
        return self.result("ok", message, findings)
