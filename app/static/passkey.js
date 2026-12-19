/* Helper minimali per le cerimonie WebAuthn lato browser (registrazione e login). */

function base64urlToBuffer(base64url) {
  const padding = "=".repeat((4 - (base64url.length % 4)) % 4);
  const base64 = (base64url + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) {
    bytes[i] = raw.charCodeAt(i);
  }
  return bytes.buffer;
}

function bufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function formatCreationOptions(options) {
  const publicKey = { ...options };
  publicKey.challenge = base64urlToBuffer(options.challenge);
  publicKey.user = {
    ...options.user,
    id: base64urlToBuffer(options.user.id),
  };
  if (Array.isArray(options.excludeCredentials)) {
    publicKey.excludeCredentials = options.excludeCredentials.map((cred) => ({
      ...cred,
      id: base64urlToBuffer(cred.id),
    }));
  }
  return publicKey;
}

function formatRequestOptions(options) {
  const publicKey = { ...options };
  publicKey.challenge = base64urlToBuffer(options.challenge);
  if (Array.isArray(options.allowCredentials)) {
    publicKey.allowCredentials = options.allowCredentials.map((cred) => ({
      ...cred,
      id: base64urlToBuffer(cred.id),
    }));
  }
  return publicKey;
}

function serializeRegistrationCredential(credential) {
  const response = credential.response;
  const serialized = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: bufferToBase64url(response.attestationObject),
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
    },
  };
  if (typeof response.getTransports === "function") {
    serialized.response.transports = response.getTransports();
  }
  return serialized;
}

function serializeAuthenticationCredential(credential) {
  const response = credential.response;
  const serialized = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: bufferToBase64url(response.authenticatorData),
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      signature: bufferToBase64url(response.signature),
    },
  };
  if (response.userHandle) {
    serialized.response.userHandle = bufferToBase64url(response.userHandle);
  }
  return serialized;
}

function mapWebAuthnError(err, mode) {
  const action = mode === "login" ? "autenticazione" : "registrazione";
  if (!err || !err.name) {
    return `Errore imprevisto durante la ${action} con passkey.`;
  }
  switch (err.name) {
    case "NotAllowedError":
      return "Operazione annullata o nessuna passkey valida trovata. Verifica il Virtual Authenticator (CTAP2, Resident Keys, User Verification).";
    case "InvalidStateError":
      return "Questo autenticatore ha già registrato una passkey per questo account.";
    case "NotSupportedError":
      return "L'autenticatore o il browser non supporta i requisiti richiesti (discoverable credential / UV).";
    default:
      return `Impossibile completare la ${action} con passkey.`;
  }
}

function showStatus(element, message, kind) {
  element.textContent = message;
  element.className = kind === "error" ? "alert" : "notice";
  element.hidden = false;
}

function initEnrollForm() {
  const form = document.getElementById("enroll-form");
  if (!form) {
    return;
  }

  const statusEl = document.getElementById("enroll-status");
  const labelInput = document.getElementById("passkey-label");
  const submitBtn = document.getElementById("enroll-submit");
  const csrfToken = form.dataset.csrfToken;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    statusEl.hidden = true;

    if (!window.PublicKeyCredential || !navigator.credentials) {
      showStatus(statusEl, "Questo browser non supporta WebAuthn.", "error");
      return;
    }

    submitBtn.disabled = true;
    try {
      const optionsResp = await fetch("/api/webauthn/register/options", {
        method: "POST",
        headers: {
          "X-CSRF-Token": csrfToken,
        },
      });
      const optionsData = await optionsResp.json();
      if (!optionsResp.ok) {
        showStatus(statusEl, optionsData.error || "Errore nel recupero delle opzioni.", "error");
        return;
      }

      const publicKey = formatCreationOptions(optionsData);
      const credential = await navigator.credentials.create({ publicKey });
      if (!credential) {
        showStatus(statusEl, "Nessuna passkey creata.", "error");
        return;
      }

      const verifyResp = await fetch("/api/webauthn/register/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          label: labelInput.value.trim(),
          credential: serializeRegistrationCredential(credential),
        }),
      });
      const verifyData = await verifyResp.json();
      if (!verifyResp.ok) {
        showStatus(statusEl, verifyData.error || "Verifica lato server fallita.", "error");
        return;
      }

      showStatus(
        statusEl,
        `Passkey "${verifyData.credential.label}" registrata con successo.`,
        "notice"
      );
      window.setTimeout(() => {
        if (verifyData.next_url) {
          window.location.assign(verifyData.next_url);
        } else {
          window.location.reload();
        }
      }, 600);
    } catch (err) {
      showStatus(statusEl, mapWebAuthnError(err, "register"), "error");
    } finally {
      submitBtn.disabled = false;
    }
  });
}

function initLoginButton() {
  const btn = document.getElementById("login-passkey-btn");
  if (!btn) {
    return;
  }

  const statusEl = document.getElementById("login-status");
  const csrfToken = btn.dataset.csrfToken;

  btn.addEventListener("click", async () => {
    statusEl.hidden = true;

    if (!window.PublicKeyCredential || !navigator.credentials) {
      showStatus(statusEl, "Questo browser non supporta WebAuthn.", "error");
      return;
    }

    btn.disabled = true;
    try {
      const optionsResp = await fetch("/api/webauthn/login/options", {
        method: "POST",
        headers: {
          "X-CSRF-Token": csrfToken,
        },
      });
      const optionsData = await optionsResp.json();
      if (!optionsResp.ok) {
        showStatus(statusEl, optionsData.error || "Errore nel recupero delle opzioni.", "error");
        return;
      }

      const publicKey = formatRequestOptions(optionsData);
      const credential = await navigator.credentials.get({ publicKey });
      if (!credential) {
        showStatus(statusEl, "Nessuna passkey selezionata.", "error");
        return;
      }

      const verifyResp = await fetch("/api/webauthn/login/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          credential: serializeAuthenticationCredential(credential),
        }),
      });
      const verifyData = await verifyResp.json();
      if (!verifyResp.ok) {
        showStatus(statusEl, verifyData.error || "Autenticazione fallita.", "error");
        return;
      }

      window.location.assign(verifyData.redirect_url || "/account");
    } catch (err) {
      showStatus(statusEl, mapWebAuthnError(err, "login"), "error");
    } finally {
      btn.disabled = false;
    }
  });
}

function initRevokeForms() {
  const forms = document.querySelectorAll(".revoke-form");
  forms.forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm("Revocare questa passkey? Non potrà più essere usata per accedere.")) {
        event.preventDefault();
      }
    });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initEnrollForm();
  initLoginButton();
  initRevokeForms();
});
