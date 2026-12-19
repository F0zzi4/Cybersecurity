"""Livello di persistenza SQLite per utenti, credenziali WebAuthn e challenge."""

from datetime import datetime, timezone
from pathlib import Path
import secrets
import sqlite3
from typing import Optional

from flask import Flask, current_app, g


class DuplicateUsernameError(Exception):
    """Sollevata quando si tenta di registrare uno username già esistente."""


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


def utc_now_iso() -> str:
    """Restituisce il timestamp UTC corrente in formato ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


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
