"""Route principali dell'applicazione (v2: home, healthcheck e creazione account)."""

import hmac
import re
import secrets

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.db import DuplicateUsernameError, count_users, create_user, get_user_by_id

bp = Blueprint("main", __name__)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
MAX_DISPLAY_NAME_LEN = 64


def get_csrf_token() -> str:
    """Restituisce (o crea) il token CSRF legato alla sessione corrente."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token(submitted_token: str) -> bool:
    """Verifica il token CSRF in tempo costante."""
    expected = session.get("csrf_token", "")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(expected, submitted_token)


@bp.app_context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token}


@bp.get("/")
def index():
    cfg = current_app.config["APP_CONFIG"]
    pending_user = None
    pending_user_id = session.get("pending_user_id")
    if pending_user_id is not None:
        pending_user = get_user_by_id(int(pending_user_id))
        if pending_user is None:
            session.pop("pending_user_id", None)

    return render_template(
        "index.html",
        rp_name=cfg.rp_name,
        rp_id=cfg.rp_id,
        origin=cfg.origin,
        user_count=count_users(),
        pending_user=pending_user,
    )


@bp.get("/health")
def health():
    return jsonify({"status": "ok"}), 200


@bp.get("/register")
def register_form():
    return render_template("register.html", error=None, username="", display_name=""), 200


@bp.post("/register")
def register_submit():
    if not verify_csrf_token(request.form.get("csrf_token", "")):
        return (
            render_template(
                "register.html",
                error="Richiesta non valida o sessione scaduta. Riprova.",
                username=request.form.get("username", "").strip(),
                display_name=request.form.get("display_name", "").strip(),
            ),
            403,
        )

    username = request.form.get("username", "").strip()
    display_name = request.form.get("display_name", "").strip()

    if not USERNAME_RE.match(username):
        return (
            render_template(
                "register.html",
                error="Lo username deve essere lungo 3–32 caratteri e contenere solo lettere, numeri, punto, trattino o underscore.",
                username=username,
                display_name=display_name,
            ),
            400,
        )

    if len(display_name) > MAX_DISPLAY_NAME_LEN:
        return (
            render_template(
                "register.html",
                error=f"Il nome visualizzato può avere al massimo {MAX_DISPLAY_NAME_LEN} caratteri.",
                username=username,
                display_name=display_name,
            ),
            400,
        )

    try:
        user = create_user(username=username, display_name=display_name)
    except DuplicateUsernameError:
        return (
            render_template(
                "register.html",
                error="Questo username è già registrato. Scegline un altro.",
                username=username,
                display_name=display_name,
            ),
            409,
        )

    # Teniamo separato l'account in attesa di prima passkey dall'utente autenticato:
    # authenticated_user_id verrà impostato solo dopo verifica WebAuthn (v4).
    session["pending_user_id"] = int(user["id"])
    return redirect(url_for("main.account_created"))


@bp.get("/account/created")
def account_created():
    pending_user_id = session.get("pending_user_id")
    if pending_user_id is None:
        return redirect(url_for("main.register_form"))

    user = get_user_by_id(int(pending_user_id))
    if user is None:
        session.pop("pending_user_id", None)
        return redirect(url_for("main.register_form"))

    return render_template("account_created.html", user=user)
