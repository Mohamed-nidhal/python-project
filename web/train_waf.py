"""Régénère le jeu de données, entraîne le WAF et affiche ses performances.

Usage : python train_waf.py
"""

import sys

from waf.dataset import write_csv
from waf.model import Waf


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    path = write_csv()
    metrics = Waf().metrics
    print(f"Jeu de données : {path} ({metrics['size']} requêtes)")
    print("Matrice de confusion (validation croisée par charge) :")
    print("                    prédit légitime   prédit malveillante")
    print(f"  légitime          {metrics['tn']:>15}   {metrics['fp']:>19}")
    print(f"  malveillante      {metrics['fn']:>15}   {metrics['tp']:>19}")
    for label, key in [("Taux de blocage", "block_rate"),
                       ("Taux de fausses alertes", "false_alarm_rate"),
                       ("Précision", "precision"), ("Score F1", "f1")]:
        print(f"{label:<24}: {metrics[key]:.1%}")


if __name__ == "__main__":
    main()
