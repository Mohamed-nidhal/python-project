"""Démonstration : le même scan sans puis avec le pare-feu IA."""

import threading
from contextlib import contextmanager

from config import Config
from lab.mini_lab import create_server
from scanner.engine import ScanOptions, run_scan
from waf.proxy import create_proxy

MODULES = ["crawler", "sqli", "xss"]


@contextmanager
def running(server):
    """Fait tourner un serveur local le temps du bloc."""
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()
        server.server_close()


def flaws(report):
    """Failles exploitables (hors simples informations)."""
    return [{**f, "module": r["filter_id"], "path": f["location"].split("/", 3)[-1]}
            for r in report["results"] for f in r["findings"]
            if r["filter_id"] in ("sqli", "xss") and f["severity"] != "info"]


def compare(progress=None, options=None):
    """Renvoie les failles trouvées sans et avec le pare-feu."""
    options = options or ScanOptions(delay=0.05)

    def step(name):
        return lambda _module, count: progress and progress(name, count)

    with running(create_server()) as site:
        before = run_scan(site, MODULES, options, Config.ALLOWED_HOSTS,
                          step("direct"))
        proxy = create_proxy(site)
        with running(proxy) as guarded:
            after = run_scan(guarded, MODULES, options, Config.ALLOWED_HOSTS,
                             step("protege"))

    before_flaws, after_flaws = flaws(before), flaws(after)
    remaining = {(f["module"], f["path"]) for f in after_flaws}
    for flaw in before_flaws:
        flaw["stopped"] = (flaw["module"], flaw["path"]) not in remaining
    blocked = [d for d in proxy.decisions if d["blocked"]]
    examples = [{**d, "segments": proxy.waf.explain(d["method"], d["url"], d["body"])}
                for d in blocked[:4]]
    return {
        "flaws": before_flaws,
        "before": len(before_flaws),
        "after": len(after_flaws),
        "total": len(proxy.decisions),
        "blocked": len(blocked),
        "examples": examples,
    }
