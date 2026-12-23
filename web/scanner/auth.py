"""Connexion facultative à DVWA (identifiants par défaut du laboratoire)."""

from urllib.parse import urljoin

from bs4 import BeautifulSoup


def dvwa_root(target):
    """Racine de DVWA déduite de l'URL saisie."""
    base = target.split("?")[0]
    for marker in ("/vulnerabilities/", "/login.php", "/index.php"):
        if marker in base:
            return base.split(marker)[0] + "/"
    return base if base.endswith("/") else base + "/"


def dvwa_login(client, target, username="admin", password="password"):
    """Se connecte à DVWA au niveau « low ». Renvoie True en cas de succès."""
    login_url = urljoin(dvwa_root(target), "login.php")
    page = client.get(login_url)
    if page is None:
        return False
    data = {"username": username, "password": password, "Login": "Login"}
    token = BeautifulSoup(page.text, "html.parser").find(
        "input", {"name": "user_token"})
    if token:
        data["user_token"] = token.get("value", "")
    response = client.post(login_url, data=data)
    if response is None or "logout" not in response.text.lower():
        return False
    # Remplace le niveau de sécurité envoyé par le serveur.
    for cookie in list(client.session.cookies):
        if cookie.name == "security":
            client.session.cookies.clear(
                cookie.domain, cookie.path, cookie.name)
    client.session.cookies.set("security", "low")
    return True
