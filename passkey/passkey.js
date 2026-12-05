// auth/passkey's browser script: the three calls a page makes to WebAuthn.
// Serve it from the app (passkey.Script) and load it with a <script src>.
// It has no dependency: it needs fetch and navigator.credentials, and the
// JSON helpers browsers ship with Level 3 (parseCreationOptionsFromJSON,
// parseRequestOptionsFromJSON, toJSON).
//
// A page opts in with data attributes. Every URL is the app's own route.
//
//   data-passkey-signin="<options url>|<prove url>"
//       a button: sign in with a passkey, the first factor.
//   data-passkey-prove="<options url>|<prove url>"
//       a button: a passkey as a second proof, on a flow the cookie holds.
//   <form data-passkey-add data-finish="<finish url>" action="<start url>">
//       adds a passkey: the form's POST to its action starts, the script
//       creates the credential, then POSTs it to data-finish with the form's
//       "label" field as ?label=. data-save-codes is the text shown beside
//       recovery codes the finish answers with.
//   [data-passkey] ... [data-passkey-status]
//       an element, inside the nearest [data-passkey] ancestor of a button
//       or form, that shows an error's message.
//
// Every request carries "X-Passkey: 1" and every URL, in a data attribute or
// in an answer, must be on the page's own origin (an http(s) URL, or a path):
// anything else stops the call with an error. The header makes a request
// cross-origin pages can't send without a CORS preflight, which a route may
// require (answer 403 without it) as its CSRF check; the script sends no
// token from the form, since the form is the user's, not the page's secret.
//
// What the routes answer, as JSON, to a POST with cookies:
//   options url   {"options": <what passkey's Challenge returned>}
//   prove url     {"next": "<url to go to>"}, or an error with {"error": "..."}
//   start url     {"options": ...} for an add, or {"stale": true, "next": "<a
//                 step-up url>"} when the session's proof is too old
//   finish url    {"recovery_codes": [...]} or {"next": "<url>"}
(() => {
  // local makes a URL absolute against the page and refuses another origin
  // or a scheme such as javascript:, so a data attribute a page's content
  // could carry, or an answer, can't send a credential or the user elsewhere.
  const local = (raw) => {
    if (typeof raw !== "string" || raw === "") throw new Error("no address");
    const u = new URL(raw, location.href);
    if ((u.protocol !== "https:" && u.protocol !== "http:") || u.origin !== location.origin) {
      throw new Error("not this site's address");
    }
    return u;
  };
  const json = async (raw, body) => {
    const url = local(raw);
    const res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: body === undefined ? { "X-Passkey": "1" } : { "X-Passkey": "1", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "error",
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (_) { /* not JSON: an error page */ }
    if (!res.ok) throw new Error(data.error || "HTTP " + res.status);
    return data;
  };
  const show = (el, message) => {
    const out = el.closest("[data-passkey]")?.querySelector("[data-passkey-status]");
    if (out) out.textContent = message;
  };

  const supported = () => {
    if (!window.PublicKeyCredential || !PublicKeyCredential.parseRequestOptionsFromJSON || !PublicKeyCredential.parseCreationOptionsFromJSON) {
      throw new Error("this browser can't use passkeys");
    }
  };
  // go leaves the page for the app's answer: a path or an address of this site.
  const go = (next) => location.assign(local(next).href);

  // prove asks the server for options, gets a credential and posts it back.
  const prove = async (optionsURL, proveURL) => {
    supported();
    local(proveURL); // before the user is asked for a touch
    const { options } = await json(optionsURL);
    if (!options) throw new Error("no options");
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey || options);
    const cred = await navigator.credentials.get({ publicKey });
    if (!cred) throw new Error("no passkey was chosen");
    return json(proveURL, cred.toJSON());
  };

  // busy marks an element while a call is under way, so a second click or
  // submit doesn't start a second challenge over the first.
  const busy = new WeakSet();
  const once = async (el, f) => {
    if (busy.has(el)) return;
    busy.add(el);
    try { await f(); } finally { busy.delete(el); }
  };

  document.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-passkey-signin], [data-passkey-prove]");
    if (!b) return;
    e.preventDefault();
    const [optionsURL, proveURL] = (b.dataset.passkeySignin || b.dataset.passkeyProve).split("|");
    await once(b, async () => {
      try {
        show(b, "");
        const { next } = await prove(optionsURL, proveURL);
        go(next);
      } catch (err) {
        show(b, err.message);
      }
    });
  });

  document.addEventListener("submit", async (e) => {
    const f = e.target.closest("form[data-passkey-add]");
    if (!f) return;
    e.preventDefault();
    await once(f, async () => {
      try {
        show(f, "");
        supported();
        const finish = local(f.dataset.finish);
        const started = await json(f.getAttribute("action"));
        if (started.stale) { go(started.next); return; } // a step-up first
        const { options } = started;
        if (!options) throw new Error("no options");
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey || options);
        const cred = await navigator.credentials.create({ publicKey });
        if (!cred) throw new Error("no passkey was made");
        finish.searchParams.set("label", String(new FormData(f).get("label") || ""));
        const { recovery_codes: codes, next } = await json(finish.href, cred.toJSON());
        if (codes && codes.length) {
          document.getElementById("recovery-codes")?.remove();
          const pre = document.createElement("pre");
          pre.id = "recovery-codes";
          pre.textContent = codes.join("\n");
          f.after(pre);
          show(f, f.dataset.saveCodes || "");
        } else {
          go(next);
        }
      } catch (err) {
        show(f, err.message);
      }
    });
  });
})();
