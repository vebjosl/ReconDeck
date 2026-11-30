"""ReconDeck – web-app som kjører recon-moduler (speiler NodeZero-loggen)."""
import threading
import json

from flask import (Flask, render_template, request, redirect, url_for,
                   jsonify, abort)

import db
import scanner
from modules import MODULES, CATEGORIES

app = Flask(__name__)
db.init_db()


@app.route("/")
def index():
    return render_template("index.html",
                           modules=MODULES, categories=CATEGORIES,
                           jobs=db.jobs())


@app.route("/scan", methods=["POST"])
def scan():
    name = request.form.get("name", "").strip() or "Uten navn"
    scope = request.form.get("scope", "")
    iface = request.form.get("iface", "eth0").strip() or "eth0"
    resolver = request.form.get("resolver", "").strip()
    domains = [d.strip() for d in request.form.get("domains", "").split(",") if d.strip()]
    mods = request.form.getlist("modules")

    targets, bad = scanner.parse_scope(scope)
    if not targets:
        return render_template("index.html", modules=MODULES,
                               categories=CATEGORIES, jobs=db.jobs(),
                               error="Scope er tomt eller ugyldig.",
                               bad=bad), 400
    if not mods:
        return render_template("index.html", modules=MODULES,
                               categories=CATEGORIES, jobs=db.jobs(),
                               error="Velg minst én modul."), 400

    if not request.form.get("authorized"):
        return render_template("index.html", modules=MODULES,
                               categories=CATEGORIES, jobs=db.jobs(),
                               error="Du må bekrefte at du har tillatelse til å "
                                     "skanne dette scopet."), 400

    job_id = db.create_job(name, scope, mods)
    t = threading.Thread(
        target=scanner.run_job,
        args=(job_id, scope, mods),
        kwargs={"iface": iface, "resolver": resolver, "domains": domains},
        daemon=True)
    t.start()
    return redirect(url_for("job_view", job_id=job_id))


@app.route("/job/<int:job_id>")
def job_view(job_id):
    j, cmds, finds = db.job(job_id)
    if not j:
        abort(404)
    for c in cmds:
        try:
            c["summary"] = json.loads(c["summary"]) if c["summary"] else None
            c["argv"] = json.loads(c["argv"]) if c["argv"] else []
        except Exception:
            c["summary"] = None
    return render_template("job.html", job=j, cmds=cmds, finds=finds)


@app.route("/api/job/<int:job_id>")
def job_api(job_id):
    j, cmds, finds = db.job(job_id)
    if not j:
        abort(404)
    done = sum(1 for c in cmds if c["status"] in
               ("done", "nonzero", "error", "timeout", "skipped"))
    return jsonify({"status": j["status"], "total": len(cmds),
                    "done": done, "findings": len(finds)})


@app.route("/api/job/<int:job_id>/export")
def export(job_id):
    j, cmds, finds = db.job(job_id)
    if not j:
        abort(404)
    return jsonify({"job": j, "findings": finds})


if __name__ == "__main__":
    import os
    app.run(host=os.environ.get("RECONDECK_HOST", "127.0.0.1"),
            port=int(os.environ.get("RECONDECK_PORT", "8800")),
            debug=False)
