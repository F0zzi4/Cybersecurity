"""Livello di persistenza SQLite per utenti, credenziali WebAuthn e challenge."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Optional

from flask import Flask, current_app, g


class DuplicateUsernameError(Exception):
    """Sollevata quando si tenta di registrare uno username già esistente."""


class DuplicateCredentialError(Exception):
    """Sollevata quando una credential_id è già presente nel database."""


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    user_handle BLOB NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    credential_id BLOB NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT,
    label TEXT NOT NULL DEFAULT 'Passkey',
    aaguid TEXT,
    backup_eligible INTEGER NOT NULL DEFAULT 0,
    backup_state INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge BLOB NOT NULL UNIQUE,
    purpose TEXT NOT NULL CHECK (purpose IN ('registration', 'authentication')),
    user_id INTEGER,
    session_nonce TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_credentials_user_id ON credentials (user_id);
CREATE INDEX IF NOT EXISTS idx_challenges_lookup ON challenges (challenge, purpose);
"""


def utc_now() -> datetime:
    """Restituisce l'istante UTC corrente."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Restituisce il timestamp UTC corrente in formato ISO-8601."""
    return utc_now().isoformat()


def _connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def get_db() -> sqlite3.Connection:
    """Restituisce la connessione SQLite associata al contesto della richiesta."""
    if "db" not in g:
        db_path = current_app.config["APP_CONFIG"].database_path
        g.db = _connect(db_path)
    return g.db


def close_db(_exc: Optional[BaseException] = None) -> None:
    """Chiude la connessione SQLite a fine richiesta."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(app: Flask) -> None:
    """Crea la directory del database e inizializza lo schema se assente."""
    db_path = Path(app.config["APP_CONFIG"].database_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with _connect(str(db_path)) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    app.teardown_appcontext(close_db)


def create_user(username: str, display_name: str) -> sqlite3.Row:
    """Inserisce un nuovo utente con user_handle casuale e opaco (32 byte)."""
    canonical_username = username.strip().lower()
    clean_display_name = display_name.strip() or canonical_username
    user_handle = secrets.token_bytes(32)
    created_at = utc_now_iso()

    db = get_db()
    try:
        cursor = db.execute(
            """
            INSERT INTO users (username, display_name, user_handle, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (canonical_username, clean_display_name, user_handle, created_at),
        )
        db.commit()
    except sqlite3.IntegrityError as exc:
        raise DuplicateUsernameError("Username già registrato.") from exc

    row = get_user_by_id(int(cursor.lastrowid))
    assert row is not None
    return row


def get_user_by_id(user_id: int) -> Optional[sqlite3.Row]:
    """Recupera un utente tramite ID interno."""
    return (
        get_db()
        .execute("SELECT * FROM users WHERE id = ?", (user_id,))
        .fetchone()
    )


def get_user_by_username(username: str) -> Optional[sqlite3.Row]:
    """Recupera un utente tramite username (case-insensitive)."""
    return (
        get_db()
        .execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),))
        .fetchone()
    )


def count_users() -> int:
    """Restituisce il numero totale di utenti registrati."""
    row = get_db().execute("SELECT COUNT(*) AS total FROM users").fetchone()
    return int(row["total"]) if row else 0


def store_challenge(
    *,
    challenge: bytes,
    purpose: str,
    session_nonce: str,
    user_id: Optional[int] = None,
    ttl_seconds: int = 300,
) -> None:
    """Salva una challenge monouso con scadenza legata alla sessione."""
    now = utc_now()
    expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()
    db = get_db()
    db.execute(
        """
        INSERT INTO challenges (challenge, purpose, user_id, session_nonce, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (challenge, purpose, user_id, session_nonce, expires_at, now.isoformat()),
    )
    db.commit()


def consume_challenge(
    *,
    purpose: str,
    session_nonce: str,
    user_id: Optional[int] = None,
) -> Optional[bytes]:
    """Consuma atomicamente una challenge valida, non usata e non scaduta.

    Restituisce i byte della challenge se la verifica di stato ha successo,
    altrimenti None.
    """
    now_iso = utc_now_iso()
    db = get_db()

    if user_id is None:
        row = db.execute(
            """
            SELECT id, challenge FROM challenges
            WHERE purpose = ?
              AND session_nonce = ?
              AND user_id IS NULL
              AND used_at IS NULL
              AND expires_at > ?
            """,
            (purpose, session_nonce, now_iso),
        ).fetchone()
    else:
        row = db.execute(
            """
            SELECT id, challenge FROM challenges
            WHERE purpose = ?
              AND session_nonce = ?
              AND user_id = ?
              AND used_at IS NULL
              AND expires_at > ?
            """,
            (purpose, session_nonce, user_id, now_iso),
        ).fetchone()

    if row is None:
        return None

    cursor = db.execute(
        """
        UPDATE challenges
        SET used_at = ?
        WHERE id = ? AND used_at IS NULL AND expires_at > ?
        """,
        (now_iso, int(row["id"]), now_iso),
    )
    db.commit()

    if cursor.rowcount != 1:
        return None
    return bytes(row["challenge"])


def save_credential(
    *,
    user_id: int,
    credential_id: bytes,
    public_key: bytes,
    sign_count: int,
    transports: list[str],
    label: str,
    aaguid: str,
    backup_eligible: bool,
    backup_state: bool,
) -> sqlite3.Row:
    """Salva una credenziale WebAuthn verificata."""
    clean_label = label.strip()[:64] or "Passkey"
    created_at = utc_now_iso()
    db = get_db()
    try:
        cursor = db.execute(
            """
            INSERT INTO credentials (
                user_id, credential_id, public_key, sign_count,
                transports, label, aaguid, backup_eligible, backup_state,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                credential_id,
                public_key,
                sign_count,
                json.dumps(transports) if transports else None,
                clean_label,
                aaguid or None,
                1 if backup_eligible else 0,
                1 if backup_state else 0,
                created_at,
            ),
        )
        db.commit()
    except sqlite3.IntegrityError as exc:
        raise DuplicateCredentialError("Questa passkey è già registrata.") from exc

    row = db.execute(
        "SELECT * FROM credentials WHERE id = ?",
        (int(cursor.lastrowid),),
    ).fetchone()
    assert row is not None
    return row


def get_credentials_for_user(user_id: int) -> list[sqlite3.Row]:
    """Restituisce tutte le passkey associate a un utente."""
    return (
        get_db()
        .execute(
            """
            SELECT id, user_id, credential_id, transports, label, aaguid,
                   sign_count, backup_eligible, backup_state, created_at, last_used_at
            FROM credentials
            WHERE user_id = ?
            ORDER BY id ASC
            """,
            (user_id,),
        )
        .fetchall()
    )


def count_credentials_for_user(user_id: int) -> int:
    """Restituisce il numero di passkey associate a un utente."""
    row = (
        get_db()
        .execute("SELECT COUNT(*) AS total FROM credentials WHERE user_id = ?", (user_id,))
        .fetchone()
    )
    return int(row["total"]) if row else 0


def get_credential_with_user(credential_id: bytes) -> Optional[sqlite3.Row]:
    """Recupera una credenziale e i dati essenziali dell'account associato."""
    return (
        get_db()
        .execute(
            """
            SELECT c.id, c.user_id, c.credential_id, c.public_key, c.sign_count,
                   c.label, c.backup_eligible, c.backup_state,
                   u.username, u.display_name, u.user_handle
            FROM credentials c
            JOIN users u ON u.id = c.user_id
            WHERE c.credential_id = ?
            """,
            (credential_id,),
        )
        .fetchone()
    )


def update_credential_usage(
    *,
    credential_db_id: int,
    new_sign_count: int,
    backup_state: bool,
) -> None:
    """Aggiorna sign_count, backup_state (BS) e timestamp dell'ultimo utilizzo.

    Per WebAuthn L3 §7.2, backup_eligible (BE) non deve cambiare dopo la
    registrazione e quindi non viene sovrascritto qui.
    """
    db = get_db()
    db.execute(
        """
        UPDATE credentials
        SET sign_count = ?,
            backup_state = ?,
            last_used_at = ?
        WHERE id = ?
        """,
        (
            new_sign_count,
            1 if backup_state else 0,
            utc_now_iso(),
            credential_db_id,
        ),
    )
    db.commit()


def revoke_credential_for_user(*, credential_db_id: int, user_id: int) -> str:
    """Revoca una passkey solo se appartiene all'utente e non è l'ultima.

    Restituisce uno stato tra: 'deleted', 'not_found', 'last_key'.
    """
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        owned = db.execute(
            "SELECT id FROM credentials WHERE id = ? AND user_id = ?",
            (credential_db_id, user_id),
        ).fetchone()
        if owned is None:
            db.rollback()
            return "not_found"

        row = db.execute(
            "SELECT COUNT(*) AS total FROM credentials WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        total = int(row["total"]) if row else 0
        if total <= 1:
            db.rollback()
            return "last_key"

        db.execute(
            "DELETE FROM credentials WHERE id = ? AND user_id = ?",
            (credential_db_id, user_id),
        )
        db.commit()
        return "deleted"
    except Exception:
        db.rollback()
        raise
