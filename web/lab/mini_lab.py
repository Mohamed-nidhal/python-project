"""Mini-labo VOLONTAIREMENT vulnérable (SQLi, XSS, cookies) pour la démo.

!!! Il n'écoute que sur 127.0.0.1 : ne jamais l'exposer !!!
Lancer :  python lab/mini_lab.py      puis scanner http://127.0.0.1:8080
"""

import sqlite3
import sys
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SEARCH_FORM = ('<form method="get" action="/search"><input name="q" type="text">'
               '<input type="submit" value="Chercher"></form>')
USER_FORM = ('<form method="get" action="/user"><input name="id" type="text">'
             '<input type="submit" value="Voir"></form>')
HELLO_FORM = ('<form method="get" action="/hello"><input name="name" type="text">'
              '<input type="submit" value="Saluer"></form>')
CONTACT_FORM = ('<form method="post" action="/contact"><input name="nom">'
                '<textarea name="message"></textarea>'
                '<input type="submit" value="Envoyer"></form>')


def database():
    con = sqlite3.connect(":memory:")
    con.executescript("""
        CREATE TABLE users(id TEXT, name TEXT);
        INSERT INTO users VALUES ('1','alice'),('2','bob'),('3','carol'),
                                 ('4','dave');
        CREATE TABLE products(name TEXT);
        INSERT INTO products VALUES ('velo'),('casque'),('cadenas');
    """)
    return con


def page(title, body):
    return (f"<html><head><meta charset='utf-8'><title>{escape(title)}</title>"
            f"</head><body><h1>{escape(title)}</h1>{body}</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, code=200):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Set-Cookie", "session=demo; Path=/")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        routes = {
            "/": self.home,
            "/about": lambda _: page("À propos", "<a href='/'>retour</a>"),
            "/search": self.search,
            "/user": self.user,
            "/hello": self.hello,
            "/contact": lambda _: page("Contact", CONTACT_FORM),
        }
        if url.path in routes:
            self.reply(routes[url.path](query))
        else:
            self.reply(page("404", "introuvable"), 404)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.reply(page("Merci", "Message reçu (non enregistré)."))

    def home(self, _query):
        links = [("/about", "À propos"), ("/search", "Recherche"),
                 ("/user?id=1", "Utilisateur"), ("/hello", "Bonjour"),
                 ("/contact", "Contact"), ("/logout", "Déconnexion")]
        return page("Accueil labo",
                    " ".join(f"<a href='{u}'>{t}</a>" for u, t in links))

    def search(self, query):
        """Vulnérable avec message d'erreur SQL affiché."""
        if "q" not in query:
            return page("Recherche", SEARCH_FORM)
        try:
            rows = database().execute(
                "SELECT name FROM products WHERE name LIKE "
                f"'%{query['q']}%'").fetchall()
            result = "".join(f"<li>{escape(r[0])}</li>" for r in rows)
        except sqlite3.Error as exc:
            result = f"You have an error in your SQL syntax; ({escape(str(exc))})"
        return page("Recherche", f"{SEARCH_FORM}<ul>{result}</ul>")

    def user(self, query):
        """Vulnérable sans message d'erreur (injection booléenne)."""
        if "id" not in query:
            return page("Utilisateur", USER_FORM)
        try:
            rows = database().execute(
                f"SELECT name FROM users WHERE id='{query['id']}'").fetchall()
        except sqlite3.Error:
            rows = []
        result = "".join(f"<p>Utilisateur : {escape(r[0])}</p>" for r in rows)
        return page("Utilisateur", USER_FORM + (result or "<p>Aucun</p>"))

    def hello(self, query):
        """XSS réfléchi : le nom est réaffiché sans encodage."""
        name = query.get("name", "")
        greeting = f"<p>Bonjour {name}</p>" if name else ""
        return page("Bonjour", HELLO_FORM + greeting)


def create_server(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    number = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    server = create_server(number)
    print(f"Mini-labo vulnérable sur http://127.0.0.1:{number} (Ctrl+C)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
