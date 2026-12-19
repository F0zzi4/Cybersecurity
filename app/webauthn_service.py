"""Wrapper minimale attorno a py_webauthn per registrazione e autenticazione."""

import json
import sqlite3
from typing import Any

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.authentication.verify_authentication_response import VerifiedAuthentication
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from webauthn.registration.verify_registration_response import VerifiedRegistration

from app.config import Config


def _parse_transports(raw_transports: str | None) -> list[AuthenticatorTransport] | None:
    if not raw_transports:
        return None
    try:
        items = json.loads(raw_transports)
    except json.JSONDecodeError:
        return None
    valid: list[AuthenticatorTransport] = []
    for item in items:
        try:
            valid.append(AuthenticatorTransport(item))
        except ValueError:
            continue
    return valid or None


def create_registration_options(
    cfg: Config,
    user: sqlite3.Row,
    existing_credentials: list[sqlite3.Row],
) -> tuple[bytes, dict[str, Any]]:
    """Genera le opzioni PublicKeyCredentialCreationOptions tramite py_webauthn.

    Richiede resident key (discoverable credential) e user verification per
    abilitare il login passwordless puro.
    """
    exclude_credentials = [
        PublicKeyCredentialDescriptor(
            id=bytes(cred["credential_id"]),
            transports=_parse_transports(cred["transports"]),
        )
        for cred in existing_credentials
    ]

    options = generate_registration_options(
        rp_id=cfg.rp_id,
        rp_name=cfg.rp_name,
        user_id=bytes(user["user_handle"]),
        user_name=user["username"],
        user_display_name=user["display_name"],
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=exclude_credentials,
    )

    return options.challenge, json.loads(options_to_json(options))


def verify_passkey_registration(
    cfg: Config,
    credential_payload: dict[str, Any],
    expected_challenge: bytes,
) -> tuple[VerifiedRegistration, bool]:
    """Verifica crittograficamente e semanticamente la risposta di registrazione.

    Impone sia user presence (UP) sia user verification (UV), oltre a
    expected_challenge, expected_rp_id ed expected_origin.
    """
    verified = verify_registration_response(
        credential=credential_payload,
        expected_challenge=expected_challenge,
        expected_rp_id=cfg.rp_id,
        expected_origin=cfg.origin,
        require_user_presence=True,
        require_user_verification=True,
    )
    backup_eligible = verified.credential_device_type == CredentialDeviceType.MULTI_DEVICE
    return verified, backup_eligible


def create_authentication_options(cfg: Config) -> tuple[bytes, dict[str, Any]]:
    """Genera opzioni PublicKeyCredentialRequestOptions per login passwordless puro.

    Omettendo allow_credentials, il browser propone le discoverable credentials
    (resident keys) associate al RP ID corrente.
    """
    options = generate_authentication_options(
        rp_id=cfg.rp_id,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return options.challenge, json.loads(options_to_json(options))


def decode_b64url(value: str) -> bytes:
    """Decodifica un campo Base64URL tramite helper di py_webauthn."""
    return base64url_to_bytes(value)


def verify_passkey_authentication(
    cfg: Config,
    credential_payload: dict[str, Any],
    expected_challenge: bytes,
    credential_public_key: bytes,
    credential_current_sign_count: int,
) -> tuple[VerifiedAuthentication, bool]:
    """Verifica l'asserzione WebAuthn tramite py_webauthn."""
    verified = verify_authentication_response(
        credential=credential_payload,
        expected_challenge=expected_challenge,
        expected_rp_id=cfg.rp_id,
        expected_origin=cfg.origin,
        credential_public_key=credential_public_key,
        credential_current_sign_count=credential_current_sign_count,
        require_user_verification=True,
    )
    backup_eligible = verified.credential_device_type == CredentialDeviceType.MULTI_DEVICE
    return verified, backup_eligible
