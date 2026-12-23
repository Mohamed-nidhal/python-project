"""La cible répond-elle ? Relève aussi la bannière du serveur."""

from . import register
from .base import BaseFilter, Finding


@register
class ReachabilityFilter(BaseFilter):
    id = "reachability"
    label = "Disponibilité de la cible"
    description = "Vérifie que l’application répond et relève la bannière du serveur."
    implemented = True

    def run(self, target, context):
        response = context["client"].get(target)
        if response is None:
            return self.result("error", "Cible injoignable.")
        server = response.headers.get("Server", "non communiqué")
        finding = Finding(
            title=f"La cible répond (HTTP {response.status_code})",
            detail=f"Serveur : {server}",
            location=response.url,
        )
        return self.result("ok", "La cible répond.", [finding])
