"""Scanner en ligne de commande avec export du rapport HTML.

Exemples :
  python cli.py --url http://127.0.0.1:8080
  python cli.py --url http://127.0.0.1/dvwa/ --dvwa-login --rapport dvwa.html
"""

import argparse
import sys
from pathlib import Path

from config import Config
from scanner.engine import ScanOptions, run_scan
from scanner.filters import all_filters
from scanner.report import render_report
from scanner.target import TargetError


def build_parser():
    ids = [f.id for f in all_filters()]
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="Scanner de vulnérabilités web et WAF IA "
                    "(cibles de laboratoire uniquement).")
    parser.add_argument("--url", required=True,
                        help="URL de l’application de laboratoire")
    parser.add_argument("--modules", nargs="+", choices=ids, default=ids,
                        help="modules à exécuter (défaut : tous)")
    parser.add_argument("--rapport", default="rapport.html",
                        help="fichier HTML généré (défaut : rapport.html)")
    parser.add_argument("--delai", type=float, default=Config.REQUEST_DELAY,
                        help="pause entre deux requêtes, en secondes")
    parser.add_argument("--timeout", type=float, default=Config.REQUEST_TIMEOUT,
                        help="délai d’attente d’une réponse, en secondes")
    parser.add_argument("--max-requetes", type=int, default=Config.MAX_REQUESTS,
                        help="quota total de requêtes")
    parser.add_argument("--max-pages", type=int, default=Config.MAX_PAGES,
                        help="nombre maximal de pages explorées")
    parser.add_argument("--hote-autorise", action="append", default=[],
                        help="hôte de laboratoire supplémentaire (répétable)")
    parser.add_argument("--cookie", default="",
                        help='cookie de session, ex. "PHPSESSID=…; security=low"')
    parser.add_argument("--dvwa-login", action="store_true",
                        help="se connecter à DVWA (admin/password, niveau low)")
    parser.add_argument("--inclure-post", action="store_true",
                        help="tester aussi les formulaires POST (peut "
                             "enregistrer des données dans le laboratoire)")
    return parser


def main(argv=None):
    """Code de retour : 0 scan terminé, 1 module en échec, 2 cible refusée."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    options = ScanOptions(
        timeout=args.timeout, delay=args.delai,
        max_requests=args.max_requetes, max_pages=args.max_pages,
        include_post=args.inclure_post, dvwa_login=args.dvwa_login,
        cookie=args.cookie)
    seen = set()

    def progress(module, _count):
        if module not in seen:
            seen.add(module)
            print(f"  … {module}", file=sys.stderr)

    try:
        report = run_scan(args.url, args.modules, options,
                          Config.ALLOWED_HOSTS | set(args.hote_autorise),
                          progress)
    except TargetError as exc:
        print(f"[REFUSÉ] {exc}\nAucune requête n’a été envoyée.",
              file=sys.stderr)
        return 2

    print(f"\n=== Scan de {report['target']} "
          f"({report['request_count']} requêtes) ===")
    for notice in report["notices"]:
        print(notice)
    for result in report["results"]:
        print(f"\n[{result['label']}] {result['message']}")
        for finding in result["findings"]:
            print(f"  - {finding['severity'].upper()} : {finding['title']}")

    path = Path(args.rapport)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_report(report), encoding="utf-8")
    print(f"\nRapport HTML : {path.resolve()}")
    return 1 if any(r["status"] == "error" for r in report["results"]) else 0


if __name__ == "__main__":
    sys.exit(main())
