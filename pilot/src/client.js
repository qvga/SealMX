import { identityToRecipient, Decrypter } from "age-encryption";
const el = (id) => document.getElementById(id);
const text = (id, value) => (el(id).textContent = value);
const enc = (s) => new TextEncoder().encode(s);
const dec = (b) => new TextDecoder().decode(b);
const b64 = (b) =>
  new Uint8Array(b).toBase64({ alphabet: "base64url", omitPadding: true });
const un = (s) => Uint8Array.fromBase64(s, { alphabet: "base64url" });
const check = (ok) => {
  if (!ok)
    throw Error(
      "Verification failed. Check your identity file and security key.",
    );
};
async function api(path, body = null) {
  const r = await fetch("/api/" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (r.status === 429)
    throw Error("Too many attempts. Wait one minute and retry.");
  if (!r.ok) {
    const step =
      {
        register: "Mailbox ownership check",
        enroll: "Security key registration",
        login: "Login challenge",
        assert: "Security key authentication",
        activate: "Saving the wrapped identity",
        messages: "Inbox session",
        download: "Archive access",
      }[path] || "Request";
    throw Error(
      step + " failed (" + r.status + "). Reload this page and try again.",
    );
  }
  return path === "download" ? new Uint8Array(await r.arrayBuffer()) : r.json();
}
function wire(c, create = false) {
  const response = {};
  for (const name of create
    ? ["attestationObject", "clientDataJSON"]
    : ["authenticatorData", "signature", "clientDataJSON"])
    response[name] = b64(c.response[name]);
  return {
    type: c.type,
    id: c.id,
    rawId: c.id,
    response,
    clientExtensionResults: {},
  };
}
let state,
  identity,
  worker,
  selected,
  epoch = 0;
async function start() {
  state = await api("state");
  el("key").hidden = !state.setup;
  text("title", state.setup ? "Set up your inbox" : "Mailbox locked");
  text(
    "hint",
    state.setup
      ? "Choose mailbox.agekey on this device and connect a PRF-capable security key. Your identity file stays in the browser."
      : "Connect your security key to decrypt messages on this device.",
  );
  text(
    "enter",
    state.setup ? "Register security key" : "Unlock with security key",
  );
  el("enter").hidden = false;
}
async function open() {
  let options, secret;
  if (state.setup) {
    // A restart rotates the encrypted ownership proof while a setup tab may remain open.
    const current = await api("state");
    if (!current.setup) {
      location.reload();
      return;
    }
    check(current.recipient === state.recipient);
    state = current;
    const file = el("key").files[0];
    check(file && file.size < 4096);
    secret = (await file.text())
      .split(/\r?\n/)
      .find((s) => s.startsWith("AGE-SECRET-KEY-"));
    el("key").value = "";
    check((await identityToRecipient(secret)) === state.recipient);
    const d = new Decrypter();
    d.addIdentity(secret);
    const proof = await d.decrypt(Uint8Array.fromBase64(state.setup), "text");
    const reg = await api("register", proof);
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
      reg.publicKey,
    );
    publicKey.extensions = { prf: {} };
    const c = await navigator.credentials.create({ publicKey });
    if (!c.getClientExtensionResults().prf?.enabled)
      throw Error("This security key does not support WebAuthn PRF.");
    options = await api("enroll", wire(c, true));
  } else options = await api("login");
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
    options.publicKey,
  );
  const salt = await crypto.subtle.digest(
    "SHA-256",
    enc("SealMX mail.example.test v1 " + state.recipient),
  );
  publicKey.extensions = { prf: { eval: { first: salt } } };
  const c = await navigator.credentials.get({ publicKey });
  const result = c.getClientExtensionResults().prf?.results?.first;
  check(result);
  const base = await crypto.subtle.importKey("raw", result, "HKDF", false, [
    "deriveKey",
  ]);
  new Uint8Array(result).fill(0);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: enc("SealMX identity v1") },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const reply = await api("assert", wire(c));
  const iv = secret
    ? crypto.getRandomValues(new Uint8Array(12))
    : un(reply).slice(0, 12);
  const params = {
    name: "AES-GCM",
    iv,
    additionalData: enc(
      JSON.stringify([1, location.origin, c.id, state.recipient]),
    ),
  };
  const wrapped = secret
    ? new Uint8Array(await crypto.subtle.encrypt(params, key, enc(secret)))
    : un(reply).slice(12);
  const plain = new Uint8Array(
    await crypto.subtle.decrypt(params, key, wrapped),
  );
  const recovered = dec(plain);
  plain.fill(0);
  check((await identityToRecipient(recovered)) === state.recipient);
  if (secret) {
    await api("activate", b64([...iv, ...wrapped]));
    location.reload();
    return;
  }
  identity = recovered;
  el("gate").hidden = true;
  el("inbox").hidden = false;
  el("lock").hidden = false;
  setTimeout(lock, 14 * 60000);
  await refresh();
}
function lock() {
  identity = null;
  worker?.terminate();
  el("inbox").remove();
  api("logout")
    .catch(() => {})
    .finally(() => location.reload());
}
window.addEventListener("pagehide", () => {
  identity = null;
  worker?.terminate();
  el("inbox")?.remove();
});
window.addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});
function problem(e) {
  text("status", e.message);
}
async function refresh() {
  const names = await api("messages");
  el("list").replaceChildren();
  if (!names.length) text("list", "No messages yet.");
  for (const name of names) {
    const b = document.createElement("button");
    b.textContent =
      name.slice(0, 4) +
      "-" +
      name.slice(4, 6) +
      "-" +
      name.slice(6, 8) +
      " · " +
      name.slice(9, 11) +
      ":" +
      name.slice(11, 13) +
      ":" +
      name.slice(13, 15) +
      " UTC";
    b.onclick = () => read(name, b).catch(problem);
    el("list").append(b);
  }
}
async function read(name, b) {
  const ticket = ++epoch;
  worker?.terminate();
  document.querySelector(".active")?.classList.remove("active");
  b.classList.add("active");
  selected = name;
  el("download").hidden = false;
  text("subject", "Decrypting…");
  text("meta", "");
  text("body", "");
  text("status", "");
  const cipher = await api("download", name);
  if (ticket !== epoch || !identity) return;
  const w = (worker = new Worker("/worker.js"));
  const fail = () => {
    w.terminate();
    if (ticket === epoch) text("subject", "Unable to read this archive");
  };
  const timer = setTimeout(fail, 30000);
  w.onerror = fail;
  w.onmessage = ({ data }) => {
    clearTimeout(timer);
    w.terminate();
    if (ticket !== epoch) return;
    if (data.error) return fail();
    text("subject", data.subject);
    text(
      "meta",
      "From " + data.from + "\nDelivered to " + data.to + "\n" + data.date,
    );
    text("body", data.text);
  };
  w.postMessage({ cipher, identity, name }, [cipher.buffer]);
}
el("download").onclick = async () => {
  try {
    const name = selected;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([await api("download", name)]));
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  } catch (e) {
    problem(e);
  }
};
el("lock").onclick = lock;
el("refresh").onclick = () => refresh().catch(problem);
el("enter").onclick = async () => {
  el("enter").disabled = true;
  text("status", "");
  try {
    await open();
  } catch (e) {
    problem(e);
  } finally {
    el("enter").disabled = false;
  }
};
start().catch(problem);
