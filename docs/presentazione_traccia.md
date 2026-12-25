# Traccia presentazione orale (max 15 minuti)

**Progetto:** Autenticazione Passwordless tramite Passkey (FIDO2/WebAuthn)  
**Gruppo:** 2 studenti (Studente A e Studente B)  
**Tempo totale previsto:** ~13 minuti + ~2 minuti di margine per domande.

---

## Slide 1 — Titolo e problema (1 min · Studente A)
- Titolo del progetto, corso e nomi del gruppo.
- Perché le password non bastano: riutilizzo, phishing, credential stuffing, leak di database.
- Obiettivo: web app minimale passwordless con FIDO2/WebAuthn e analisi di sicurezza.

## Slide 2 — Architettura e stack (1,5 min · Studente A)
- Stack: Flask + `py_webauthn` + SQLite + Docker Compose + JS vanilla.
- Perché `py_webauthn`: evitare implementazioni crittografiche custom.
- Scelte progettuali chiave: `username` + `user_handle` opaco (32 byte), *discoverable credentials* (login senza username), `attestation=none`, HTTP su `localhost` solo per demo locale.

## Slide 3 — Cerimonie WebAuthn (2,5 min · Studente A)
- **Registrazione (Attestation):** challenge monouso → `navigator.credentials.create()` → verifica `origin`, `rp_id`, `challenge`, `UP`, `UV` → salvataggio chiave pubblica e `sign_count`.
- **Autenticazione (Assertion):** challenge monouso senza `allow_credentials` → `navigator.credentials.get()` → verifica firma e `userHandle` → rotazione sessione e token CSRF.

## Slide 4 — User Presence (UP) vs User Verification (UV) (1 min · Studente B)
- **UP:** conferma presenza fisica (es. tocco su chiave USB).
- **UV:** conferma identità del proprietario (biometria / PIN).
- Perché in modalità passwordless pura richiediamo `user_verification=REQUIRED` (mostrando che il server rifiuta asserzioni con `UV=0`).

## Slide 5 — Demo dal vivo (3,5 min · Studente B)
1. Mostrare Docker Compose attivo e pannello Chrome DevTools → **WebAuthn** (Virtual Authenticator: `ctap2`, `resident keys`, `UV`).
2. Creare un account su `/register` (nessuna password).
3. Registrare la prima passkey (`Laptop`) su `/passkeys/enroll`.
4. Effettuare login passwordless puro su `/login` (senza inserire lo username).
5. Su `/account`: mostrare `sign_count`, `ultimo uso`, badge `BE`/`BS` e il pulsante **Revoca** disabilitato sull'ultima passkey.
6. Aggiungere un secondo Virtual Authenticator, registrare una seconda passkey (`Chiave USB`) e revocarne una.
7. Mostrare brevemente che dopo la revoca solo la passkey rimanente consente l'accesso.

## Slide 6 — Controlli di sicurezza e limiti (1,5 min · Studente B)
- **Implementati:** challenge monouso atomiche legate alla sessione, verifica server-side completa via `py_webauthn`, CSRF (`hmac.compare_digest`), protezione IDOR su revoca, blocco revoca ultima passkey, cookie `HttpOnly`/`SameSite=Lax`, security header e CSP stretta.
- **Limiti didattici:** `flask run` in locale, HTTP su `localhost` (in produzione HTTPS obbligatorio), `attestation=none`, nessun account recovery, nessun rate limiting.

## Slide 7 — Mappatura MITRE ATT&CK (1,5 min · Studente A)
- **Mitigate:** `T1110` (Brute Force / Spraying / Stuffing), `T1566` (Phishing di credenziali), `T1557` (AiTM al login).
- **Parzialmente mitigate:** `T1552` (Unsecured Credentials — nessuna password sul server, resta il rischio lato autenticatore/cloud).
- **Non mitigate:** `T1539` (Steal Web Session Cookie), `T1185` (Browser Session Hijacking), `T1556` (Modify Authentication Process).

## Slide 8 — Conclusioni (0,5 min · Entrambi)
- Bilancio sicurezza/usabilità delle passkey.
- Possibili sviluppi futuri: reverse proxy HTTPS, account recovery, Conditional UI.

---

## Possibili domande del docente (da preparare)
1. *Perché non avete scritto la verifica della firma a mano?* → Rischio elevato di errori sottili; standard security practice usare una libreria mantenuta (`py_webauthn`).
2. *Perché `localhost` funziona senza HTTPS?* → Eccezione *Secure Contexts* prevista dai browser per lo sviluppo locale; in produzione HTTPS è obbligatorio.
3. *Come evitate il replay di una challenge?* → Challenge casuale salvata su SQLite, legata a `session_nonce`, con scadenza di 5 minuti e marcata usata con `UPDATE ... WHERE used_at IS NULL` atomico.
4. *Cosa succede se un utente perde l'unico dispositivo con la passkey?* → Il blocco dell'ultima revoca previene solo la rimozione volontaria; serve un meccanismo di recovery (es. seconda passkey di backup o codici monouso).
