"""Wrapper minimale attorno a py_webauthn per la cerimonia di registrazione."""

import json
import sqlite3
from typing import Any

from webauthn import (
    generate_registration_options,
    options_to_json,
    verify_registration_response,
)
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
    abilitare il login passwordless puro in v4.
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
