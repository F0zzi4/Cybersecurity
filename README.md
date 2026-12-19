# Passkey Demo — Autenticazione Passwordless (FIDO2/WebAuthn)

Progetto universitario di Cybersecurity (Università di Verona) che realizza una web app minimale per la registrazione, l'autenticazione passwordless e la gestione di passkey tramite **FIDO2/WebAuthn**.

> **Nota didattica:** questo progetto è pensato per scopi di studio e dimostrazione locale. Non è destinato all'uso in produzione.

## Funzionalità

1. **Creazione account** tramite `username` univoco (case-insensitive) e `user_handle` casuale opaco (32 byte).
2. **Registrazione di una o più passkey** per lo stesso account con `resident_key=required`, `user_presence=true`, `user_verification=required` ed `exclude_credentials`.
3. **Login passwordless puro** (*discoverable credentials*, senza campo username) con verifica lato server tramite `py_webauthn` e rotazione della sessione e del token CSRF.
4. **Elenco e revoca passkey** dall'area protetta `/account` con controllo di proprietà lato server (no IDOR), visualizzazione dei flag di backup (`BE`/`BS`), `sign_count` e **blocco della revoca dell'ultima passkey**.

## Stack

- **Backend:** Python + Flask
- **WebAuthn:** `webauthn` (`py_webauthn`) — nessuna primitiva crittografica o verifica WebAuthn implementata manualmente
- **Persistenza:** SQLite (`sqlite3`) su volume Docker persistente (`passkey_data`)
- **Frontend:** template Jinja2 + JavaScript vanilla (`navigator.credentials.create` / `.get`)
- **Containerizzazione:** Docker Compose

## Struttura del progetto

```text
.
├── app/
│   ├── __init__.py          # factory create_app(), security headers ed error handler
│   ├── config.py            # configurazione da variabili d'ambiente
│   ├── db.py                # schema SQLite e query parametriche
│   ├── routes.py            # route HTML e API WebAuthn
│   ├── webauthn_service.py  # wrapper su py_webauthn
│   ├── static/
│   │   ├── passkey.js       # cerimonie WebAuthn lato browser
│   │   └── style.css
│   └── templates/
│       ├── base.html
│       ├── index.html
│       ├── register.html
│       ├── account_created.html
│       ├── enroll.html
│       ├── login.html
│       ├── account.html
│       └── error.html
├── .dockerignore
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

## Avvio rapido (Docker Compose)

```bash
docker compose up --build -d
```

Verifica dello stato:

```bash
docker compose ps
curl http://localhost:5000/health
```

Apri `http://localhost:5000` nel browser.

Per fermare mantenendo i dati o per azzerare il database locale:

```bash
docker compose down      # mantiene il volume SQLite
docker compose down -v   # rimuove anche il volume SQLite
```

## Configurazione e HTTPS

Le variabili supportate (esempio in [.env.example](.env.example)) sono:

- `SECRET_KEY`: chiave di firma dei cookie di sessione. Se vuota, viene generata una chiave effimera per il processo (comodo in locale, non adatto alla produzione).
- `RP_ID`: default `localhost`.
- `RP_NAME`: default `Passkey Demo (UniVR)`.
- `ORIGIN`: default `http://localhost:5000`.
- `DATABASE_PATH`: default `/app/data/passkey_demo.db`.

Per la demo locale usiamo `http://localhost:5000`: le specifiche browser (*Secure Contexts*) ammettono `localhost` come contesto sicuro per WebAuthn in sviluppo. **In produzione HTTPS è obbligatorio** (`SESSION_COOKIE_SECURE` si attiva automaticamente quando `ORIGIN` inizia con `https://`).

## Configurazione del Virtual Authenticator (Chrome DevTools)

1. Apri Google Chrome su `http://localhost:5000`.
2. Apri DevTools (`F12`) → menu `⋮` → **More tools** → **WebAuthn**.
3. Spunta **Enable virtual authenticator environment**.
4. Aggiungi il primo autenticatore virtuale:
   - **Protocol:** `ctap2`
   - **Transport:** `internal`
   - **Supports resident keys:** ✅ attivo
   - **Supports user verification:** ✅ attivo
   - **User verified:** ✅ attivo
   - Clicca **Add**.
5. *(Per provare la registrazione di una seconda passkey e la revoca)* aggiungi un secondo autenticatore virtuale con le stesse opzioni (es. **Transport:** `usb`) e selezionalo come attivo prima di registrare la seconda passkey. Grazie a `exclude_credentials`, lo stesso autenticatore non può registrare una seconda passkey duplicata per lo stesso account.

## Sceneggiatura della demo live (circa 3–4 minuti)

1. **Creazione account (`/register`):** crea `alice` (nessuna password richiesta).
2. **Prima passkey (`/passkeys/enroll`):** inserisci l'etichetta `Laptop` e clicca **Registra passkey**.
3. **Login passwordless puro (`/login`):** senza inserire lo username, clicca **Accedi con passkey** e osserva il reindirizzamento a `/account`.
4. **Dettagli credenziale (`/account`):** mostra `sign_count`, `ultimo uso`, badge `BE`/`BS` e il pulsante **Revoca** disabilitato sull'ultima passkey rimasta.
5. **Seconda passkey:** aggiungi un secondo Virtual Authenticator in Chrome DevTools, clicca **Aggiungi una passkey** (`Chiave USB`) e torna su `/account`.
6. **Revoca:** revoca una delle due passkey, effettua logout e verifica che solo la passkey rimanente permetta l'accesso.

## Sicurezza e limiti didattici

- Challenge generate tramite `py_webauthn`, salvate in SQLite con scadenza (5 minuti), legate alla sessione (`session_nonce`) e consumate atomicamente (monouso).
- Verifica lato server di `challenge`, `origin`, `rp_id`, tipo cerimonia, `UP` (user presence), `UV` (user verification), `sign_count` e `userHandle` (se presente).
- Protezione CSRF su tutte le form e sugli endpoint JSON `POST` (`X-CSRF-Token`).
- Cookie di sessione `HttpOnly`, `SameSite=Lax` e `Secure` automatico su `https://`.
- Security header base (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy` senza `unsafe-inline`).
- **Limiti intenzionali della demo:** server di sviluppo Flask (`flask run`) invece di Gunicorn; HTTP locale su `localhost` invece di HTTPS con certificato; `attestation=none` (non verifica la marca del token); assenza di meccanismi di account recovery o gestione delle anomalie di `sign_count` oltre al controllo della libreria; nessun rate limiting applicativo.
