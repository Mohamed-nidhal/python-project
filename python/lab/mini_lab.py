"""Mini-labo VOLONTAIREMENT vulnérable (SQLi) pour tester le scanner sans DVWA.

!!! Ne l'exposer JAMAIS hors de 127.0.0.1 !!!
Lancer :  python lab/mini_lab.py      puis scanner http://127.0.0.1:8080
"""

import sqlite3
import sys
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs


def _db():
    con = sqlite3.connect(":memory:")
    con.executescript("""
        CREATE TABLE users(id TEXT, name TEXT);
        INSERT INTO users VALUES ('1','alice'),('2','bob'),('3','carol'),('4','dave');
        CREATE TABLE products(name TEXT);
        INSERT INTO products VALUES ('velo'),('casque'),('cadenas');
    """)
    return con


def _page(titre, corps):
    return (f"<html><head><title>{escape(titre)}</title></head><body>"
            f"<h1>{escape(titre)}</h1>{corps}</body></html>").encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _repondre(self, corps, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/":
            self._repondre(_page("Accueil labo", """
                <a href="/about">A propos</a> <a href="/search">Recherche</a>
                <a href="/user?id=1">Utilisateur</a> <a href="/contact">Contact</a>
                <a href="/logout">Deconnexion</a> <a href="http://example.com/externe">Externe</a>
                <img src="/logo.png">"""))
        elif u.path == "/about":
            self._repondre(_page("A propos", "<p>Page statique.</p><a href='/'>retour</a>"))
        elif u.path == "/search":
            self._repondre(self._search(q))
        elif u.path == "/user":
            self._repondre(self._user(q))
        elif u.path == "/contact":
            self._repondre(_page("Contact", """<form method="post" action="/contact">
                <input name="nom" type="text"><textarea name="message"></textarea>
                <input type="submit" value="Envoyer"></form>"""))
        elif u.path == "/logout":
            self._repondre(_page("Deconnecte", "bye"))
        else:
            self._repondre(_page("404", "introuvable"), 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.rfile.read(n)
        self._repondre(_page("Merci", "message recu (non enregistre)"))

    # Vulnérable avec message d'erreur affiché (indice "erreur SQL")
    def _search(self, q):
        formulaire = ('<form method="get" action="/search"><input name="q" type="text">'
                      '<input type="submit" value="Chercher"></form>')
        if "q" not in q:
            return _page("Recherche", formulaire)
        try:
            lignes = _db().execute(
                f"SELECT name FROM products WHERE name LIKE '%{q['q']}%'").fetchall()
            res = "".join(f"<li>{escape(r[0])}</li>" for r in lignes) or "aucun resultat"
        except sqlite3.Error as e:
            res = f"You have an error in your SQL syntax; ({escape(str(e))})"
        return _page("Recherche", formulaire + f"<ul>{res}</ul>")

    # Vulnérable SANS message d'erreur (indice "booléen")
    def _user(self, q):
        formulaire = ('<form method="get" action="/user"><input name="id" type="text">'
                      '<input type="submit" value="Voir"></form>')
        if "id" not in q:
            return _page("Utilisateur", formulaire)
        try:
            lignes = _db().execute(
                f"SELECT name FROM users WHERE id='{q['id']}'").fetchall()
            res = "".join(f"<p>Utilisateur : {escape(r[0])}</p>" for r in lignes)
        except sqlite3.Error:
            res = ""
        return _page("Utilisateur", formulaire + (res or "<p>Aucun utilisateur</p>"))


def creer_serveur(port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    srv = creer_serveur(port)
    print(f"Mini-labo vulnerable sur http://127.0.0.1:{port}  (Ctrl+C pour arreter)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
