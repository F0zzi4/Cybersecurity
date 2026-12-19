"""Route principali dell'applicazione (v1: home ed healthcheck)."""

from flask import Blueprint, current_app, jsonify, render_template

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    cfg = current_app.config["APP_CONFIG"]
    return render_template("index.html", rp_name=cfg.rp_name, rp_id=cfg.rp_id, origin=cfg.origin)


@bp.get("/health")
def health():
    return jsonify({"status": "ok"}), 200
