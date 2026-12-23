"""BF5/BF6 : évaluation croisée du pare-feu IA face aux requêtes du scanner."""

from . import register
from .base import BaseFilter, Finding


def rate(part, total):
    return part / total if total else None


@register
class WafFilter(BaseFilter):
    id = "waf"
    label = "Pare-feu applicatif (IA)"
    description = "Soumet les requêtes du scanner au modèle et mesure le taux de blocage."
    implemented = True

    def run(self, target, context):
        from waf.model import get_waf   # import tardif : scikit-learn

        journal = context["client"].journal
        if not journal:
            return self.result("ok", "Aucune requête à évaluer.")
        waf = get_waf()
        rows = []
        for entry in journal:
            score = waf.score(entry["method"], entry["url"], entry["body"])
            rows.append({**entry, "score": score,
                         "blocked": score >= waf.threshold})

        attacks = [r for r in rows if r["kind"] != "legitime"]
        legit = [r for r in rows if r["kind"] == "legitime"]
        blocked = sum(r["blocked"] for r in attacks)
        false_alarms = sum(r["blocked"] for r in legit)
        by_kind = {}
        for row in attacks:
            stats = by_kind.setdefault(row["kind"], {"total": 0, "blocked": 0})
            stats["total"] += 1
            stats["blocked"] += row["blocked"]

        data = {
            "attacks": len(attacks), "blocked": blocked,
            "block_rate": rate(blocked, len(attacks)),
            "legit": len(legit), "false_alarms": false_alarms,
            "false_alarm_rate": rate(false_alarms, len(legit)),
            "by_kind": by_kind,
            "missed": [r for r in attacks if not r["blocked"]][:20],
            "flagged_legit": [r for r in legit if r["blocked"]][:20],
            "model": waf.metrics,
        }
        if not attacks:
            message = ("Aucune charge envoyée : activez les modules SQLi ou "
                       "XSS pour mesurer le taux de blocage.")
            return self.result("ok", message, data=data)
        message = (f"{blocked}/{len(attacks)} charges bloquées, "
                   f"{false_alarms}/{len(legit)} fausses alertes.")
        finding = Finding(
            f"Le WAF bloque {blocked / len(attacks):.0%} des charges du scanner",
            "info", message, target)
        return self.result("ok", message, [finding], data)
