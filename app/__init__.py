"""Pacchetto principale dell'applicazione passkey demo."""

import logging

from flask import Flask, jsonify, render_template, request

from app.config import load_config
from app.db import init_db
from app.routes import bp as main_bp


def create_app() -> Flask:
    """Crea e configura l'istanza Flask."""
    cfg = load_config()

    app = Flask(__name__)
    app.config["SECRET_KEY"] = cfg.secret_key
    app.config["APP_CONFIG"] = cfg

    # Impostazioni base dei cookie di sessione.
    # SESSION_COOKIE_SECURE si attiva automaticamente quando ORIGIN usa HTTPS.
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = cfg.origin.lower().startswith("https://")

    if cfg.using_ephemeral_secret:
        logging.getLogger(__name__).warning(
            "SECRET_KEY non impostata: uso una chiave effimera per questo processo."
        )

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        return response

    @app.errorhandler(404)
    def handle_not_found(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint non trovato."}), 404
        return (
            render_template(
                "error.html",
                code=404,
                title="Pagina non trovata",
                message="La risorsa richiesta non esiste.",
            ),
            404,
        )

    @app.errorhandler(500)
    def handle_internal_error(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Errore interno del server."}), 500
        return (
            render_template(
                "error.html",
                code=500,
                title="Errore interno",
                message="Si è verificato un errore imprevisto. Riprova più tardi.",
            ),
            500,
        )

    init_db(app)
    app.register_blueprint(main_bp)
    return app
