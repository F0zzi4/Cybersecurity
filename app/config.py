"""Configurazione dell'applicazione basata su variabili d'ambiente."""

from dataclasses import dataclass
import os
import secrets


@dataclass(frozen=True)
class Config:
    """Parametri runtime letti dall'ambiente."""

    secret_key: str
    rp_id: str
    rp_name: str
    origin: str
    database_path: str
    debug: bool
    port: int
    using_ephemeral_secret: bool


def load_config() -> Config:
    """Carica la configurazione da variabili d'ambiente.

    Evita segreti hardcoded: se SECRET_KEY non è impostata, genera una chiave
    effimera valida solo per il processo corrente (comodo in sviluppo locale,
    non adatto alla produzione perché invalida le sessioni a ogni riavvio).
    """
    env_secret = os.environ.get("SECRET_KEY", "").strip()
    using_ephemeral = not env_secret
    secret_key = env_secret if env_secret else secrets.token_hex(32)

    debug = os.environ.get("FLASK_DEBUG", "0").strip().lower() in {"1", "true", "yes"}
    port = int(os.environ.get("PORT", "5000"))

    return Config(
        secret_key=secret_key,
        rp_id=os.environ.get("RP_ID", "localhost").strip(),
        rp_name=os.environ.get("RP_NAME", "Passkey Demo (UniVR)").strip(),
        origin=os.environ.get("ORIGIN", "http://localhost:5000").strip(),
        database_path=os.environ.get("DATABASE_PATH", "data/passkey_demo.db").strip(),
        debug=debug,
        port=port,
        using_ephemeral_secret=using_ephemeral,
    )
