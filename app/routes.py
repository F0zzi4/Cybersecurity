"""Route principali dell'applicazione (v3: account e registrazione passkey)."""

import hmac
import logging
import re
import secrets
from typing import Optional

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
from webauthn.helpers.exceptions import WebAuthnException

from app.db import (
    DuplicateCredentialError,
    DuplicateUsernameError,
    consume_challenge,
    count_credentials_for_user,
    count_users,
    create_user,
    get_credentials_for_user,
    get_user_by_id,
    save_credential,
    store_challenge,
)
from app.webauthn_service import (
    create_registration_options,
    verify_passkey_registration,
)

bp = Blueprint("main", __name__)
logger = logging.getLogger(__name__)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
MAX_DISPLAY_NAME_LEN = 64
MAX_PASSKEY_LABEL_LEN = 64
CHALLENGE_TTL_SECONDS = 300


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


def get_enrollment_user():
    """Restituisce l'utente abilitato alla registrazione passkey.

    Priorità a authenticated_user_id (introdotto in v4). In v3 permette anche
    pending_user_id così da poter testare subito la registrazione di una o più
    passkey per lo stesso account prima dell'implementazione del login.
    """
    user_id = session.get("authenticated_user_id") or session.get("pending_user_id")
    if user_id is None:
        return None
    user = get_user_by_id(int(user_id))
    if user is None:
        session.pop("authenticated_user_id", None)
        session.pop("pending_user_id", None)
    return user


def _extract_transports(payload: dict) -> list[str]:
    response = payload.get("response")
    if not isinstance(response, dict):
        return []
    raw = response.get("transports")
    if not isinstance(raw, list):
        return []
    return [str(item) for item in raw if isinstance(item, str)][:10]


@bp.app_context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token}


@bp.get("/")
def index():
    cfg = current_app.config["APP_CONFIG"]
    pending_user = get_enrollment_user()
    pending_count = count_credentials_for_user(int(pending_user["id"])) if pending_user else 0

    return render_template(
        "index.html",
        rp_name=cfg.rp_name,
        rp_id=cfg.rp_id,
        origin=cfg.origin,
        user_count=count_users(),
        pending_user=pending_user,
        pending_passkey_count=pending_count,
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
    user = get_enrollment_user()
    if user is None:
        return redirect(url_for("main.register_form"))
    return render_template("account_created.html", user=user)


@bp.get("/passkeys/enroll")
def enroll_page():
    user = get_enrollment_user()
    if user is None:
        return redirect(url_for("main.register_form"))

    credentials = get_credentials_for_user(int(user["id"]))
    return render_template("enroll.html", user=user, credentials=credentials)


@bp.post("/api/webauthn/register/options")
def webauthn_register_options():
    if not verify_csrf_token(request.headers.get("X-CSRF-Token", "")):
        return jsonify({"error": "Token CSRF non valido o mancante."}), 403

    user = get_enrollment_user()
    if user is None:
        return jsonify({"error": "Nessun account attivo per la registrazione passkey."}), 401

    cfg = current_app.config["APP_CONFIG"]
    existing_creds = get_credentials_for_user(int(user["id"]))
    challenge, options = create_registration_options(cfg, user, existing_creds)

    session_nonce = secrets.token_urlsafe(32)
    store_challenge(
        challenge=challenge,
        purpose="registration",
        session_nonce=session_nonce,
        user_id=int(user["id"]),
        ttl_seconds=CHALLENGE_TTL_SECONDS,
    )
    session["reg_challenge_nonce"] = session_nonce
    return jsonify(options), 200


@bp.post("/api/webauthn/register/verify")
def webauthn_register_verify():
    if not verify_csrf_token(request.headers.get("X-CSRF-Token", "")):
        return jsonify({"error": "Token CSRF non valido o mancante."}), 403

    user = get_enrollment_user()
    if user is None:
        return jsonify({"error": "Nessun account attivo per la registrazione passkey."}), 401

    payload: Optional[dict] = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Payload JSON non valido."}), 400

    credential_payload = payload.get("credential")
    if not isinstance(credential_payload, dict):
        return jsonify({"error": "Risposta WebAuthn mancante."}), 400

    raw_label = payload.get("label", "")
    label = raw_label.strip()[:MAX_PASSKEY_LABEL_LEN] if isinstance(raw_label, str) else "Passkey"
    if not label:
        label = "Passkey"

    session_nonce = session.pop("reg_challenge_nonce", None)
    if not session_nonce:
        return jsonify({"error": "Challenge di registrazione assente o già utilizzata."}), 400

    expected_challenge = consume_challenge(
        purpose="registration",
        session_nonce=session_nonce,
        user_id=int(user["id"]),
    )
    if expected_challenge is None:
        return jsonify({"error": "Challenge scaduta, già usata o non valida."}), 400

    cfg = current_app.config["APP_CONFIG"]
    try:
        verified, backup_eligible = verify_passkey_registration(
            cfg,
            credential_payload,
            expected_challenge,
        )
    except WebAuthnException:
        logger.warning("Verifica registrazione WebAuthn fallita per user_id=%s.", user["id"])
        return jsonify({"error": "Verifica della passkey fallita."}), 400
    except Exception:
        logger.exception("Errore inatteso nella verifica registrazione WebAuthn.")
        return jsonify({"error": "Errore durante la verifica della passkey."}), 400

    transports = _extract_transports(credential_payload)
    try:
        saved = save_credential(
            user_id=int(user["id"]),
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            transports=transports,
            label=label,
            aaguid=verified.aaguid,
            backup_eligible=backup_eligible,
            backup_state=verified.credential_backed_up,
        )
    except DuplicateCredentialError:
        return jsonify({"error": "Questa passkey è già registrata."}), 409

    return (
        jsonify(
            {
                "status": "ok",
                "credential": {
                    "id": int(saved["id"]),
                    "label": saved["label"],
                    "created_at": saved["created_at"],
                    "backup_eligible": bool(saved["backup_eligible"]),
                    "backup_state": bool(saved["backup_state"]),
                },
            }
        ),
        201,
    )
