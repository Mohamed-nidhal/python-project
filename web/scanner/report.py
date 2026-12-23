"""Génération du rapport HTML autonome et enregistrement des scans."""

import json
import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parent.parent
_ENV = Environment(
    loader=FileSystemLoader(ROOT / "templates"), autoescape=True)
_ID = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")


def render_report(report):
    """Rapport HTML en un seul fichier (CSS intégré, aucun accès Internet)."""
    css = (ROOT / "static" / "style.css").read_text(encoding="utf-8")
    return _ENV.get_template("export.html").render(report=report, css=css)


def save_report(directory, scan_id, report):
    """Écrit <id>.json et <id>.html, renvoie le chemin du HTML."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{scan_id}.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    path = directory / f"{scan_id}.html"
    path.write_text(render_report(report), encoding="utf-8")
    return path


def load_report(directory, scan_id):
    """Relit un scan enregistré, ou None si l'identifiant est inconnu."""
    if not _ID.match(scan_id):
        return None
    path = Path(directory) / f"{scan_id}.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def list_reports(directory):
    """Scans enregistrés, du plus récent au plus ancien."""
    items = []
    for path in sorted(Path(directory).glob("*.json"), reverse=True):
        report = load_report(directory, path.stem)
        if report:
            items.append({"id": path.stem, **{
                k: report[k] for k in
                ("target", "started_at", "counts", "total", "request_count")}})
    return items
