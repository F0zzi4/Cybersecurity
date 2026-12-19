# Passkey Demo — Autenticazione Passwordless (FIDO2/WebAuthn)

Progetto universitario di Cybersecurity (Università di Verona) che realizza una web app minimale per la registrazione, l'autenticazione e la gestione di passkey tramite FIDO2/WebAuthn.

> **Nota didattica:** questo progetto è pensato per scopi di studio e dimostrazione locale. Non è destinato all'uso in produzione.

## Stack previsto

- **Backend:** Python + Flask
- **WebAuthn:** `webauthn` (`py_webauthn`) per la generazione e verifica lato server di opzioni e risposte
- **Persistenza:** SQLite (`sqlite3` della libreria standard)
- **Containerizzazione:** Docker Compose (aggiunto in v1)
- **Test locali:** Virtual Authenticator di Chrome DevTools

## Stato attuale (v0 — Scheletro del progetto)

In questa prima versione sono presenti solo la struttura base del repository, la configurazione tramite variabili d'ambiente e le dipendenze principali:

```text
.
├── app/
│   ├── __init__.py
│   └── config.py
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Configurazione iniziale

Copia il file di esempio delle variabili d'ambiente (senza committare `.env`):

```bash
cp .env.example .env
```

Per generare una `SECRET_KEY` casuale:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

## Verifica rapida della configurazione (v0)

```bash
python3 -c "from app.config import load_config; c = load_config(); print(c.rp_id, c.origin, c.port, 'ephemeral:', c.using_ephemeral_secret)"
```
