# Passkey Demo — Autenticazione Passwordless (FIDO2/WebAuthn)

Progetto universitario di Cybersecurity (Università di Verona) che realizza una web app minimale per la registrazione, l'autenticazione e la gestione di passkey tramite FIDO2/WebAuthn.

> **Nota didattica:** questo progetto è pensato per scopi di studio e dimostrazione locale. Non è destinato all'uso in produzione.

## Stack e scelte progettuali

- **Backend:** Python + Flask
- **WebAuthn:** `webauthn` (`py_webauthn`) per la generazione e verifica lato server di opzioni e risposte
- **Persistenza:** SQLite (`sqlite3` della libreria standard) su volume Docker
- **Identità account:** `username` (univoco, case-insensitive) + `user_handle` casuale opaco (32 byte)
- **Modalità login:** passwordless puro (*discoverable credentials* / resident keys, senza campo username)
- **Containerizzazione:** Docker Compose
- **Test locali:** Virtual Authenticator di Chrome DevTools

## Stato attuale (v4 — Login passkey e sessione)

- Creazione account tramite username (`GET/POST /register`).
- Registrazione passkey WebAuthn (`GET /passkeys/enroll`, `POST /api/webauthn/register/options`, `POST /api/webauthn/register/verify`): la prima passkey può essere associata subito dopo la creazione dell'account; le passkey successive richiedono una sessione autenticata.
- Login passwordless puro (`GET /login`, `POST /api/webauthn/login/options`, `POST /api/webauthn/login/verify`) con verifica lato server tramite `py_webauthn` (`expected_challenge`, `expected_rp_id`, `expected_origin`, `sign_count`, `require_user_verification=True`), controllo costante su `userHandle` se presente e rotazione della sessione/token CSRF al successo.
- Area protetta (`GET /account`) e logout (`POST /logout`, protetto da CSRF).

## Avvio con Docker Compose

```bash
docker compose up --build -d
```

## Configurazione del Virtual Authenticator (Chrome DevTools)

1. Apri Chrome e vai su `http://localhost:5000`.
2. Apri DevTools (`F12`) → menu `⋮` → **More tools** → **WebAuthn**.
3. Seleziona **Enable virtual authenticator environment**.
4. Configura l'autenticatore virtuale con:
   - **Protocol:** `ctap2`
   - **Transport:** `internal` (o `usb`)
   - **Supports resident keys:** ✅ attivo
   - **Supports user verification:** ✅ attivo
   - **User verified:** ✅ attivo
5. Clicca **Add**, crea un account su `/register`, registra la prima passkey su `/passkeys/enroll`, poi prova il login passwordless su `/login`.

## Comandi utili

```bash
docker compose ps
curl http://localhost:5000/health
docker compose down      # ferma mantenendo i dati
docker compose down -v   # ferma e azzera il database SQLite
```
