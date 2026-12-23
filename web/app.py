"""Point d'entrée Flask : interface web du scanner.

Lancement :  python app.py   puis ouvrir http://127.0.0.1:5000
"""

import os
import secrets
import threading
from datetime import datetime

from flask import (Flask, abort, flash, jsonify, redirect, render_template,
                   request, send_file, session, url_for)

import demo
from config import Config
from lab.mini_lab import create_server
from scanner import report as reports
from scanner.engine import ScanOptions, run_scan
from scanner.filters import all_filters, get_filter
from scanner.target import TargetError, validate_target

app = Flask(__name__)
app.config.from_object(Config)

JOBS = {}                 # identifiant -> état d'un scan en cours ou terminé
SCAN_LOCK = threading.Lock()      # un seul scan à la fois

_practice = []                    # site d'entraînement, démarré à la demande
_practice_lock = threading.Lock()


def practice_url():
    """Démarre (une seule fois) le site d'entraînement et renvoie son adresse."""
    with _practice_lock:
        if not _practice:
            server = create_server()
            threading.Thread(target=server.serve_forever, daemon=True).start()
            _practice.append(server)
    return f"http://127.0.0.1:{_practice[0].server_port}/"


# Vérifications qui n'envoient aucune charge d'attaque
PASSIVE_MODULES = ("reachability", "crawler", "headers")

# Bornes des paramètres saisis dans l'interface : (min, max)
LIMITS = {"delay": (0.05, 5.0), "max_requests": (10, 2000),
          "max_pages": (1, 200), "timeout": (1.0, 30.0)}


@app.context_processor
def inject_csrf():
    def csrf_token():
        return session.setdefault("csrf", secrets.token_hex(16))
    return {"csrf_token": csrf_token}


@app.before_request
def check_csrf():
    """Empêche un autre site de lancer un scan à la place de l'utilisateur."""
    if request.method == "POST" and not app.config.get("TESTING"):
        sent = request.form.get("csrf", "")
        if not secrets.compare_digest(sent, session.get("csrf", "-")):
            abort(400, "Formulaire expiré : rechargez la page.")


def read_options(form):
    """Construit les options du scan en bornant les valeurs saisies."""
    defaults = {"delay": app.config["REQUEST_DELAY"],
                "max_requests": app.config["MAX_REQUESTS"],
                "max_pages": app.config["MAX_PAGES"],
                "timeout": app.config["REQUEST_TIMEOUT"]}
    values = {}
    for name, (low, high) in LIMITS.items():
        try:
            value = float(form.get(name, "").replace(",", ".") or defaults[name])
        except ValueError:
            value = defaults[name]
        if not low <= value <= high:        # couvre aussi « nan »
            value = defaults[name]
        values[name] = int(value) if name.startswith("max_") else value
    return ScanOptions(include_post="include_post" in form,
                       dvwa_login="dvwa_login" in form,
                       cookie=form.get("cookie", "").strip(), **values)


@app.route("/")
def index():
    """Page principale : saisie de l'URL et choix des modules."""
    return render_template(
        "index.html",
        filters=all_filters(),
        allowed_hosts=sorted(app.config["ALLOWED_HOSTS"]),
        settings=app.config,
        last_url=request.args.get("url", ""),
    )


def start_job(target, modules, work, result_endpoint):
    """Lance `work(job_id, progress)` en arrière-plan.

    Renvoie l'identifiant du travail, ou None si un autre est en cours.
    """
    if not SCAN_LOCK.acquire(blocking=False):
        return None
    job_id = f"{datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"
    job = JOBS[job_id] = {
        "state": "running", "module": "", "requests": 0, "error": "",
        "target": target, "modules": modules, "endpoint": result_endpoint,
    }

    def progress(module, count):
        job["module"], job["requests"] = module, count

    def run():
        try:
            job["result"] = work(job_id, progress)
            job["state"] = "done"
        except Exception as exc:
            app.logger.exception("Échec du scan")
            job["state"], job["error"] = "error", str(exc)
        finally:
            SCAN_LOCK.release()

    threading.Thread(target=run, daemon=True).start()
    return job_id


def refuse(message, url=""):
    flash(message, "error")
    return redirect(url_for("index", url=url))


@app.route("/scan", methods=["POST"])
def scan():
    """Valide la demande puis lance le scan en arrière-plan."""
    practice = "practice" in request.form
    url = practice_url() if practice else request.form.get("url", "")
    mode = request.form.get("mode", "custom")
    if practice or mode == "full":
        selected = [f.id for f in all_filters()]
    elif mode == "passive":
        selected = list(PASSIVE_MODULES)
    else:
        selected = [i for i in request.form.getlist("filters") if get_filter(i)]
    try:
        target = validate_target(url, app.config["ALLOWED_HOSTS"])
    except TargetError as exc:
        return refuse(str(exc), url)
    if not selected:
        return refuse("Cochez au moins une vérification.", url)

    options = read_options(request.form)

    def work(job_id, progress):
        report = run_scan(target, selected, options,
                          app.config["ALLOWED_HOSTS"], progress)
        reports.save_report(app.config["REPORTS_DIR"], job_id, report)

    modules = [{"id": f.id, "label": f.label}
               for f in all_filters() if f.id in selected]
    job_id = start_job(target, modules, work, "show_report")
    if job_id is None:
        return refuse("Une analyse est déjà en cours. Patientez un instant.", url)
    return redirect(url_for("progress", job_id=job_id))


@app.route("/demonstration", methods=["GET", "POST"])
def demonstration():
    """Présente la démonstration et la lance."""
    if request.method == "POST":
        def work(_job_id, progress):
            return demo.compare(progress)

        modules = [{"id": "direct", "label": "Analyse sans pare-feu"},
                   {"id": "protege", "label": "Analyse avec le pare-feu"}]
        job_id = start_job("Site d’entraînement", modules, work, "demo_result")
        if job_id:
            return redirect(url_for("progress", job_id=job_id))
        flash("Une analyse est déjà en cours. Patientez un instant.", "error")
    return render_template("demo.html", result=None)


@app.route("/demonstration/<job_id>")
def demo_result(job_id):
    job = JOBS.get(job_id)
    if job is None or "result" not in job or job["endpoint"] != "demo_result":
        abort(404)
    return render_template("demo.html", result=job["result"])


def result_url(job_id, job):
    key = "scan_id" if job["endpoint"] == "show_report" else "job_id"
    return url_for(job["endpoint"], **{key: job_id})


@app.route("/scan/<job_id>")
def progress(job_id):
    job = JOBS.get(job_id)
    if job is None:
        abort(404)
    if job["state"] == "done":
        return redirect(result_url(job_id, job))
    return render_template("progress.html", job=job, job_id=job_id,
                           done_url=result_url(job_id, job))


@app.route("/api/scan/<job_id>")
def job_status(job_id):
    job = JOBS.get(job_id)
    if job is None:
        abort(404)
    return jsonify({k: job[k] for k in ("state", "module", "requests", "error")})


@app.route("/rapport/<scan_id>")
def show_report(scan_id):
    report = reports.load_report(app.config["REPORTS_DIR"], scan_id)
    if report is None:
        abort(404)
    return render_template("report.html", report=report, scan_id=scan_id)


@app.route("/rapport/<scan_id>/html")
def download_report(scan_id):
    if reports.load_report(app.config["REPORTS_DIR"], scan_id) is None:
        abort(404)
    path = app.config["REPORTS_DIR"] / f"{scan_id}.html"
    return send_file(path, as_attachment=True,
                     download_name=f"rapport-{scan_id}.html")


@app.route("/historique")
def history():
    return render_template(
        "history.html", scans=reports.list_reports(app.config["REPORTS_DIR"]))


@app.route("/waf", methods=["GET", "POST"])
def waf_lab():
    """Performances du modèle et essai d'une requête saisie à la main."""
    from waf.model import get_waf

    model = get_waf()
    sample = {"method": "GET", "url": "/search?q=velo", "body": ""}
    verdict = None
    if request.method == "POST":
        sample = {k: request.form.get(k, "")[:2000] for k in sample}
        sample["method"] = "POST" if sample["method"] == "POST" else "GET"
        try:
            score = model.score(sample["method"], sample["url"], sample["body"])
            verdict = {"score": score, "blocked": score >= model.threshold,
                       "segments": model.explain(
                           sample["method"], sample["url"], sample["body"])}
        except ValueError:
            flash("URL illisible.", "error")
    return render_template("waf.html", metrics=model.metrics,
                           sample=sample, verdict=verdict)


@app.errorhandler(400)
@app.errorhandler(404)
def show_error(error):
    return render_template("error.html", error=error), error.code


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", threaded=True)
