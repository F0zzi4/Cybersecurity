"""Route principali dell'applicazione (v4: account, registrazione e login passkey)."""

import hmac
import logging
import re
import secrets
from typing import Optional

from flask import (
    Blueprint,
    current_app,
    flash,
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
    get_credential_with_user,
    get_credentials_for_user,
    get_user_by_id,
    revoke_credential_for_user,
    save_credential,
    store_challenge,
    update_credential_usage,
)
from app.webauthn_service import (
    create_authentication_options,
    create_registration_options,
    decode_b64url,
    verify_passkey_authentication,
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


def get_authenticated_user():
    """Restituisce l'utente autenticato tramite passkey, se presente."""
    user_id = session.get("authenticated_user_id")
    if user_id is None:
        return None
    user = get_user_by_id(int(user_id))
    if user is None:
        session.pop("authenticated_user_id", None)
    return user


def get_enrollment_user():
    """Restituisce l'utente abilitato a registrare una passkey.

    - Un utente autenticato può aggiungere ulteriori passkey al proprio account.
    - Un account appena creato (pending_user_id) può registrare la PRIMA passkey
      solo se non ne ha ancora alcuna; poi dovrà autenticarsi via passkey.
    """
    auth_user = get_authenticated_user()
    if auth_user is not None:
        return auth_user

    pending_user_id = session.get("pending_user_id")
    if pending_user_id is None:
        return None

    user = get_user_by_id(int(pending_user_id))
    if user is None:
        session.pop("pending_user_id", None)
        return None

    if count_credentials_for_user(int(user["id"])) > 0:
        return None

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
def inject_template_context():
    return {
        "csrf_token": get_csrf_token,
        "current_user": get_authenticated_user(),
    }


@bp.get("/")
def index():
    cfg = current_app.config["APP_CONFIG"]
    auth_user = get_authenticated_user()
    pending_user = get_enrollment_user() if auth_user is None else None
    active_user = auth_user or pending_user
    passkey_count = count_credentials_for_user(int(active_user["id"])) if active_user else 0

    return render_template(
        "index.html",
        rp_name=cfg.rp_name,
        rp_id=cfg.rp_id,
        origin=cfg.origin,
        user_count=count_users(),
        pending_user=pending_user,
        passkey_count=passkey_count,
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

    # Teniamo separato l'account in attesa della prima passkey dall'utente autenticato.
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
        return redirect(url_for("main.login_page"))

    credentials = get_credentials_for_user(int(user["id"]))
    return render_template("enroll.html", user=user, credentials=credentials)


@bp.get("/login")
def login_page():
    if get_authenticated_user() is not None:
        return redirect(url_for("main.account_page"))
    return render_template("login.html")


@bp.post("/logout")
def logout():
    if not verify_csrf_token(request.form.get("csrf_token", "")):
        return redirect(url_for("main.index"))
    session.clear()
    return redirect(url_for("main.index"))


@bp.get("/account")
def account_page():
    user = get_authenticated_user()
    if user is None:
        return redirect(url_for("main.login_page"))
    credentials = get_credentials_for_user(int(user["id"]))
    return render_template("account.html", user=user, credentials=credentials)


@bp.post("/passkeys/<int:credential_id>/revoke")
def revoke_passkey(credential_id: int):
    user = get_authenticated_user()
    if user is None:
        return redirect(url_for("main.login_page"))

    if not verify_csrf_token(request.form.get("csrf_token", "")):
        flash("Richiesta non valida o sessione scaduta. Riprova.", "error")
        return redirect(url_for("main.account_page"))

    status = revoke_credential_for_user(
        credential_db_id=credential_id,
        user_id=int(user["id"]),
    )
    if status == "not_found":
        flash("Passkey non trovata.", "error")
    elif status == "last_key":
        flash(
            "Impossibile revocare l'ultima passkey dell'account: aggiungine prima un'altra per evitare il blocco.",
            "error",
        )
    else:
        flash("Passkey revocata con successo.", "notice")

    return redirect(url_for("main.account_page"))


@bp.post("/api/webauthn/register/options")
def webauthn_register_options():
    if not verify_csrf_token(request.headers.get("X-CSRF-Token", "")):
        return jsonify({"error": "Token CSRF non valido o mancante."}), 403

    user = get_enrollment_user()
    if user is None:
        return jsonify({"error": "Autenticati con una passkey per aggiungerne di nuove."}), 401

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
        return jsonify({"error": "Autenticati con una passkey per aggiungerne di nuove."}), 401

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

    # Se era una prima registrazione tramite pending_user_id, chiudiamo la finestra
    # di setup: da questo momento l'utente accede tramite passkey.
    if get_authenticated_user() is None:
        session.pop("pending_user_id", None)
        next_url = url_for("main.login_page")
    else:
        next_url = url_for("main.account_page")

    return (
        jsonify(
            {
                "status": "ok",
                "next_url": next_url,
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


@bp.post("/api/webauthn/login/options")
def webauthn_login_options():
    if not verify_csrf_token(request.headers.get("X-CSRF-Token", "")):
        return jsonify({"error": "Token CSRF non valido o mancante."}), 403

    cfg = current_app.config["APP_CONFIG"]
    challenge, options = create_authentication_options(cfg)

    session_nonce = secrets.token_urlsafe(32)
    store_challenge(
        challenge=challenge,
        purpose="authentication",
        session_nonce=session_nonce,
        user_id=None,
        ttl_seconds=CHALLENGE_TTL_SECONDS,
    )
    session["auth_challenge_nonce"] = session_nonce
    return jsonify(options), 200


@bp.post("/api/webauthn/login/verify")
def webauthn_login_verify():
    if not verify_csrf_token(request.headers.get("X-CSRF-Token", "")):
        return jsonify({"error": "Token CSRF non valido o mancante."}), 403

    payload: Optional[dict] = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Payload JSON non valido."}), 400

    credential_payload = payload.get("credential")
    if not isinstance(credential_payload, dict):
        return jsonify({"error": "Asserzione WebAuthn mancante."}), 400

    session_nonce = session.pop("auth_challenge_nonce", None)
    if not session_nonce:
        return jsonify({"error": "Challenge di autenticazione assente o già utilizzata."}), 400

    expected_challenge = consume_challenge(
        purpose="authentication",
        session_nonce=session_nonce,
        user_id=None,
    )
    if expected_challenge is None:
        return jsonify({"error": "Challenge scaduta, già usata o non valida."}), 400

    raw_id_b64 = credential_payload.get("rawId") or credential_payload.get("id")
    if not isinstance(raw_id_b64, str) or not raw_id_b64:
        return jsonify({"error": "Identificatore credenziale mancante."}), 400

    try:
        credential_id_bytes = decode_b64url(raw_id_b64)
    except Exception:
        return jsonify({"error": "Identificatore credenziale non valido."}), 400

    cred = get_credential_with_user(credential_id_bytes)
    if cred is None:
        return jsonify({"error": "Autenticazione fallita."}), 401

    response_obj = credential_payload.get("response")
    if isinstance(response_obj, dict):
        raw_user_handle = response_obj.get("userHandle")
        if raw_user_handle:
            try:
                user_handle_bytes = decode_b64url(raw_user_handle)
            except Exception:
                return jsonify({"error": "Autenticazione fallita."}), 401
            if not hmac.compare_digest(user_handle_bytes, bytes(cred["user_handle"])):
                return jsonify({"error": "Autenticazione fallita."}), 401

    cfg = current_app.config["APP_CONFIG"]
    try:
        verified, backup_eligible = verify_passkey_authentication(
            cfg=cfg,
            credential_payload=credential_payload,
            expected_challenge=expected_challenge,
            credential_public_key=bytes(cred["public_key"]),
            credential_current_sign_count=int(cred["sign_count"]),
        )
    except WebAuthnException:
        logger.warning("Verifica login WebAuthn fallita per credential_db_id=%s.", cred["id"])
        return jsonify({"error": "Autenticazione fallita."}), 401
    except Exception:
        logger.exception("Errore inatteso nella verifica login WebAuthn.")
        return jsonify({"error": "Errore durante l'autenticazione."}), 400

    if backup_eligible != bool(cred["backup_eligible"]):
        logger.warning(
            "Flag BE (backup_eligible) modificato per credential_db_id=%s.",
            cred["id"],
        )
        return jsonify({"error": "Autenticazione fallita."}), 401

    update_credential_usage(
        credential_db_id=int(cred["id"]),
        new_sign_count=verified.new_sign_count,
        backup_state=verified.credential_backed_up,
    )

    # Pulizia della sessione precedente e rotazione CSRF dopo login riuscito.
    session.clear()
    session["authenticated_user_id"] = int(cred["user_id"])
    session["csrf_token"] = secrets.token_urlsafe(32)

    return (
        jsonify(
            {
                "status": "ok",
                "redirect_url": url_for("main.account_page"),
            }
        ),
        200,
    )
