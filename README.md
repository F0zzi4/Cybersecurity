# Passkey Demo — Autenticazione Passwordless (FIDO2/WebAuthn)

Progetto universitario di Cybersecurity (Università di Verona) che realizza una web app minimale per la registrazione, l'autenticazione e la gestione di passkey tramite FIDO2/WebAuthn.

> **Nota didattica:** questo progetto è pensato per scopi di studio e dimostrazione locale. Non è destinato all'uso in produzione.

## Stack

- **Backend:** Python + Flask
- **WebAuthn:** `webauthn` (`py_webauthn`) per la generazione e verifica lato server di opzioni e risposte
- **Persistenza:** SQLite (`sqlite3` della libreria standard, aggiunto in v2)
- **Containerizzazione:** Docker Compose
- **Test locali:** Virtual Authenticator di Chrome DevTools

## Stato attuale (v1 — Avvio riproducibile)

L'app Flask minimale espone la pagina iniziale (`/`) e un endpoint di stato (`/health`), ed è avviabile tramite Docker Compose con le dipendenze installate nel container.

```text
.
├── app/
│   ├── __init__.py
│   ├── config.py
│   ├── routes.py
│   ├── static/
│   │   └── style.css
│   └── templates/
│       ├── base.html
│       └── index.html
├── .dockerignore
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

## Configurazione locale

Copia il file di esempio (opzionale per v1, non committare `.env`):

```bash
cp .env.example .env
```

Per generare una `SECRET_KEY` casuale:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Per ora la demo locale usa `http://localhost:5000`: i browser trattano `localhost` come *secure context* valido per WebAuthn in sviluppo. In produzione HTTPS è obbligatorio.

## Avvio con Docker Compose

```bash
docker compose up --build -d
```

Verifica dello stato:

```bash
docker compose ps
curl http://localhost:5000/health
```

Risposta attesa:

```json
{"status":"ok"}
```

Apri `http://localhost:5000` nel browser per vedere la pagina iniziale.

Per fermare e rimuovere il container:

```bash
docker compose down
```
