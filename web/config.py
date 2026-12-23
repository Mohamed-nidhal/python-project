"""Configuration globale de l'application."""

import os
import secrets
from pathlib import Path


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    # Cadre éthique : seules ces cibles de laboratoire sont autorisées.
    # On accepte aussi toute adresse IP privée (réseau local / VM).
    ALLOWED_HOSTS = {"localhost", "127.0.0.1", "dvwa.local", "juiceshop.local"}

    # Valeurs par défaut des paramètres de scan (modifiables dans l'interface)
    REQUEST_TIMEOUT = 5        # secondes
    REQUEST_DELAY = 0.2        # délai entre deux requêtes (secondes)
    MAX_REQUESTS = 300         # quota total de requêtes
    MAX_PAGES = 30             # limite d'exploration

    REPORTS_DIR = Path(__file__).resolve().parent / "reports"
