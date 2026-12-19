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

## Stato attuale (v3 — Registrazione passkey)

- Creazione account tramite username (`GET/POST /register`).
- Registrazione di una o più passkey WebAuthn per account (`GET /passkeys/enroll`, `POST /api/webauthn/register/options`, `POST /api/webauthn/register/verify`).
- Opzioni generate e risposte verificate tramite `py_webauthn` con `resident_key=required`, `user_presence=true`, `user_verification=required`, `expected_rp_id`, `expected_origin` ed `expected_challenge`.
- Challenge casuali, legate alla sessione, con scadenza (5 minuti) e consumate atomicamente (monouso) su SQLite.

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
5. Clicca **Add**, poi registra un account su `/register` e vai su `/passkeys/enroll` per creare una o più passkey.

## Comandi utili

```bash
docker compose ps
curl http://localhost:5000/health
docker compose down      # ferma mantenendo i dati
docker compose down -v   # ferma e azzera il database SQLite
```
