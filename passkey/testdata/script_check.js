// Runs passkey.js against a fake page: node testdata/script_check.js ../passkey.js
// Exits non-zero, printing why, when the script doesn't keep its contract.
const fs = require("fs");
const src = fs.readFileSync(process.argv[2], "utf8");
let failures = 0;
const check = (ok, what) => { if (!ok) { failures++; console.log("FAIL: " + what); } };

function page({ answers }) {
  const listeners = {};
  const calls = [];
  const assigned = [];
  const statusEl = { textContent: "" };
  const container = { querySelector: (sel) => (sel === "[data-passkey-status]" ? statusEl : null) };
  const globals = {
    location: { href: "https://app.example/signin", origin: "https://app.example", assign: (u) => assigned.push(u) },
    document: {
      addEventListener: (t, f) => { listeners[t] = f; },
      getElementById: () => null,
    },
    PublicKeyCredential: {
      parseRequestOptionsFromJSON: (o) => o,
      parseCreationOptionsFromJSON: (o) => o,
    },
    navigator: { credentials: { get: async () => ({ toJSON: () => ({ id: "c" }) }), create: async () => ({ toJSON: () => ({ id: "c" }) }) } },
    fetch: async (url, init) => {
      calls.push({ url: String(url), init });
      const a = answers.shift();
      if (a.gate) await a.gate;
      return { ok: a.ok !== false, status: a.status || 200, text: async () => JSON.stringify(a.body) };
    },
  };
  globals.window = globals;
  new Function(...Object.keys(globals), src)(...Object.values(globals));
  const button = (attr, value) => ({
    dataset: { [attr]: value },
    closest: (sel) => (sel.includes("data-passkey-signin") ? button_(attr, value) : container),
  });
  const button_ = (attr, value) => ({ dataset: { [attr]: value }, closest: () => container });
  const els = {}; // one element per button, as on a real page
  const click = async (attr, value) => {
    const b = (els[attr + value] ??= { dataset: { [attr]: value }, closest(sel) { return sel.startsWith("[data-passkey]") ? container : this; } });
    await listeners.click({ target: b, preventDefault() {} });
  };
  return { click, calls, assigned, statusEl };
}

(async () => {
  // The happy path: options, then prove; X-Passkey on both; goes to a path.
  let p = page({ answers: [{ body: { options: { challenge: "x" } } }, { body: { next: "/admin/" } }] });
  await p.click("passkeySignin", "/o|/p");
  check(p.calls.length === 2, "two calls on the happy path, got " + p.calls.length);
  check(p.calls.every((c) => c.init.headers["X-Passkey"] === "1" && c.init.credentials === "same-origin" && c.init.method === "POST"), "every call is a same-origin POST with X-Passkey");
  check(p.assigned.length === 1 && p.assigned[0] === "https://app.example/admin/", "it goes to the answer's path, got " + JSON.stringify(p.assigned));

  // An answer whose next is a javascript: URL or another site isn't followed.
  for (const next of ["javascript:alert(1)", "https://evil.example/", "//evil.example/", "data:text/html,x", undefined]) {
    p = page({ answers: [{ body: { options: { challenge: "x" } } }, { body: { next } }] });
    await p.click("passkeySignin", "/o|/p");
    check(p.assigned.length === 0, "followed next=" + next + ": " + JSON.stringify(p.assigned));
    check(p.statusEl.textContent !== "", "no error shown for next=" + next);
  }

  // A data attribute naming another site makes no request at all.
  for (const v of ["https://evil.example/o|https://evil.example/p", "/o|https://evil.example/p", "javascript:1|/p"]) {
    p = page({ answers: [{ body: {} }] });
    await p.click("passkeySignin", v);
    check(p.calls.length === 0, "a request was made for " + v + ": " + JSON.stringify(p.calls.map((c) => c.url)));
  }

  // A second click while one is under way starts nothing.
  let release;
  const gate = new Promise((r) => { release = r; });
  p = page({ answers: [{ gate, body: { options: { challenge: "x" } } }, { body: { next: "/ok" } }] });
  const first = p.click("passkeySignin", "/o|/p");
  await new Promise((r) => setTimeout(r, 5));
  const second = p.click("passkeySignin", "/o|/p");
  release();
  await Promise.all([first, second]);
  check(p.calls.length === 2, "a double click made " + p.calls.length + " calls, want 2");

  // A server error's text goes to textContent, not markup.
  p = page({ answers: [{ ok: false, status: 400, body: { error: "<img src=x onerror=alert(1)>" } }] });
  await p.click("passkeySignin", "/o|/p");
  check(p.statusEl.textContent === "<img src=x onerror=alert(1)>", "an error shows as text: " + p.statusEl.textContent);

  process.exit(failures ? 1 : 0);
})();
