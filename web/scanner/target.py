"""Validation de la cible : on ne scanne que des cibles de laboratoire."""

import ipaddress
import socket
from urllib.parse import urlparse


class TargetError(ValueError):
    """URL invalide ou cible non autorisée."""


def validate_target(url, allowed_hosts):
    """Vérifie l'URL et renvoie l'URL normalisée, sinon lève TargetError."""
    url = (url or "").strip()
    if not url:
        raise TargetError("Saisissez l’adresse de la cible.")

    # « \\ » et « @ » sont lus différemment selon les bibliothèques et
    # permettraient de faire passer un site public pour une cible locale.
    if "\\" in url or any(c.isspace() for c in url):
        raise TargetError("URL invalide : caractère interdit.")

    try:
        parsed = urlparse(url)
        parsed.port
    except ValueError:
        raise TargetError("URL invalide.") from None
    if "@" in parsed.netloc:
        raise TargetError("Les identifiants dans l’URL ne sont pas acceptés.")
    if parsed.scheme not in ("http", "https"):
        raise TargetError("L'URL doit commencer par http:// ou https://")
    if not parsed.hostname:
        raise TargetError("URL invalide : nom d'hôte manquant.")

    host = parsed.hostname.lower()
    if host in allowed_hosts or _is_private(host):
        return url

    raise TargetError(
        f"{host} n’est pas une cible de laboratoire. Utilisez localhost, "
        "une adresse IP privée ou un hôte déclaré dans config.py."
    )


def _is_private(host):
    """True si l'hôte est (ou se résout en) une adresse privée / loopback."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
        except (socket.gaierror, ValueError):
            return False
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    return ip.is_private or ip.is_loopback
