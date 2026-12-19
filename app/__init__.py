"""Pacchetto principale dell'applicazione passkey demo."""

import logging

from flask import Flask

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

    init_db(app)
    app.register_blueprint(main_bp)
    return app
