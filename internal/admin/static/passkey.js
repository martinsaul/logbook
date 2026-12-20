// Passkey ceremonies for the admin's login, setup and Passkeys pages. A button
// with data-endpoint="/admin/passkey/login" or ".../register" runs
// <endpoint>/begin, the browser's WebAuthn prompt, then <endpoint>/finish.
// Loaded as a static file so the admin CSP can stay script-src 'self'.
(() => {
  "use strict";
  const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const dec = (s) => {
    const b = atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "="));
    return Uint8Array.from(b, (c) => c.charCodeAt(0)).buffer;
  };
  const csrf = (document.querySelector('meta[name="csrf"]') || {}).content || "";

  async function post(url, body) {
    const r = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF": csrf },
      body: JSON.stringify(body || {}),
    });
    const out = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(out.error || "Something went wrong (" + r.status + ")");
    return out;
  }

  async function login(base) {
    const pk = (await post(base + "/begin")).publicKey;
    pk.challenge = dec(pk.challenge);
    (pk.allowCredentials || []).forEach((c) => { c.id = dec(c.id); });
    const cred = await navigator.credentials.get({ publicKey: pk });
    const res = cred.response;
    return post(base + "/finish", {
      id: cred.id,
      rawId: enc(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: enc(res.clientDataJSON),
        authenticatorData: enc(res.authenticatorData),
        signature: enc(res.signature),
        userHandle: res.userHandle ? enc(res.userHandle) : null,
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    });
  }

  async function register(base) {
    const label = document.getElementById("passkey-label");
    const pk = (await post(base + "/begin", { label: label ? label.value : "" })).publicKey;
    pk.challenge = dec(pk.challenge);
    pk.user.id = dec(pk.user.id);
    (pk.excludeCredentials || []).forEach((c) => { c.id = dec(c.id); });
    const cred = await navigator.credentials.create({ publicKey: pk });
    const res = cred.response;
    return post(base + "/finish", {
      id: cred.id,
      rawId: enc(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: enc(res.clientDataJSON),
        attestationObject: enc(res.attestationObject),
        transports: res.getTransports ? res.getTransports() : [],
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    });
  }

  document.querySelectorAll('[data-endpoint^="/admin/passkey/"]').forEach((btn) => {
    btn.addEventListener("click", async () => {
      const err = document.querySelector("[data-auth-error]");
      if (err) err.hidden = true;
      if (!window.PublicKeyCredential) {
        if (err) { err.textContent = "This browser doesn't support passkeys."; err.hidden = false; }
        return;
      }
      const base = btn.dataset.endpoint;
      btn.disabled = true;
      try {
        const out = base.endsWith("/register") ? await register(base) : await login(base);
        location.assign(out.redirect || "/admin/");
      } catch (e) {
        if (err) {
          err.textContent = e.name === "NotAllowedError" ? "Cancelled or timed out. Try again." : e.message;
          err.hidden = false;
        }
        btn.disabled = false;
      }
    });
  });
})();
