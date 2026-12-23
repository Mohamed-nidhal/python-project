"""Classe de base commune à tous les filtres de scan."""

from dataclasses import dataclass, field

# Niveaux de gravité, du plus grave au moins grave.
SEVERITIES = ["critique", "élevée", "moyenne", "faible", "info"]


@dataclass
class Finding:
    """Un constat produit par un filtre (repris dans le rapport HTML)."""
    title: str
    severity: str = "info"       # voir SEVERITIES
    detail: str = ""
    location: str = ""
    recommendation: str = ""
    evidence: str = ""           # charge envoyée ou preuve observée


@dataclass
class FilterResult:
    """Résultat d'un filtre après exécution."""
    filter_id: str
    label: str
    status: str = "todo"         # todo | ok | error
    message: str = ""
    findings: list = field(default_factory=list)
    data: dict = field(default_factory=dict)   # tableaux propres au module


class BaseFilter:
    """Hériter de cette classe pour créer un nouveau filtre.

    Attributs à définir : id, label, description.
    Méthode à redéfinir : run(target, context) -> FilterResult
    """
    id = "base"
    label = "Filtre"
    description = ""
    implemented = False          # passer à True quand run() est codé

    def run(self, target, context):
        return self.result("todo", "Pas encore implémenté.")

    def result(self, status="ok", message="", findings=None, data=None):
        """Raccourci pour construire un FilterResult."""
        return FilterResult(self.id, self.label, status, message,
                            findings or [], data or {})
