# Passkey Demo — Autenticazione Passwordless (FIDO2/WebAuthn)

Progetto universitario di Cybersecurity (Università di Verona) che realizza una web app minimale per la registrazione, l'autenticazione e la gestione di passkey tramite FIDO2/WebAuthn.

> **Nota didattica:** questo progetto è pensato per scopi di studio e dimostrazione locale. Non è destinato all'uso in produzione.

## Stack e scelte progettuali

- **Backend:** Python + Flask
- **WebAuthn:** `webauthn` (`py_webauthn`) per la generazione e verifica lato server di opzioni e risposte
- **Persistenza:** SQLite (`sqlite3` della libreria standard) su volume Docker
- **Identità account:** `username` (univoco, case-insensitive) + `user_handle` casuale opaco (32 byte)
- **Modalità login prevista (v4):** passwordless puro (*discoverable credentials* / resident keys)
- **Containerizzazione:** Docker Compose
- **Test locali:** Virtual Authenticator di Chrome DevTools

## Stato attuale (v2 — Account e persistenza)

È stato introdotto il database SQLite (`users`, `credentials`, `challenges`) con volume persistente `passkey_data` e il flusso minimale di creazione account (`GET/POST /register`) con validazione server-side e token CSRF.

La creazione dell'account imposta `pending_user_id` in sessione ma **non** autentica l'utente: l'autenticazione avverrà solo dopo la verifica WebAuthn (v4).

## Configurazione locale

Copia il file di esempio (opzionale per lo sviluppo locale, non committare `.env`):

```bash
cp .env.example .env
```

Per generare una `SECRET_KEY` casuale:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

La demo locale usa `http://localhost:5000` (contesto sicuro ammesso dai browser per WebAuthn in sviluppo). In produzione HTTPS è obbligatorio.

## Avvio con Docker Compose

```bash
docker compose up --build -d
```

Verifica dello stato:

```bash
docker compose ps
curl http://localhost:5000/health
```

Apri `http://localhost:5000` nel browser e usa **Crea account** (`/register`).

Per fermare il container (mantenendo il database nel volume `passkey_data`):

```bash
docker compose down
```

Per fermare il container e azzerare anche il database locale:

```bash
docker compose down -v
```
