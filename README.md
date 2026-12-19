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

## Stato attuale (v5 — Gestione e revoca passkey)

- Creazione account tramite username (`GET/POST /register`).
- Registrazione di una o più passkey WebAuthn (`GET /passkeys/enroll`, `POST /api/webauthn/register/options`, `POST /api/webauthn/register/verify`): la prima passkey può essere associata subito dopo la creazione dell'account; le passkey successive richiedono sessione autenticata.
- Login passwordless puro (`GET /login`, `POST /api/webauthn/login/options`, `POST /api/webauthn/login/verify`) con verifica server-side tramite `py_webauthn`, rotazione sessione e token CSRF.
- Gestione e revoca delle passkey dalla pagina protetta `GET /account` (`POST /passkeys/<id>/revoke`): controllo CSRF, verifica di proprietà lato server (no IDOR) e **blocco della revoca dell'ultima passkey** per evitare di restare chiusi fuori dall'account.
- Visualizzazione dei flag di backup (`BE`/`BS`), data di creazione, ultimo utilizzo e `sign_count`.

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
5. Clicca **Add**, crea un account su `/register`, registra la prima passkey su `/passkeys/enroll`, accedi su `/login`, poi aggiungi o revoca passkey da `/account`.

## Comandi utili

```bash
docker compose ps
curl http://localhost:5000/health
docker compose down      # ferma mantenendo i dati
docker compose down -v   # ferma e azzera il database SQLite
```
