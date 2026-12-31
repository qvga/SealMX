import { evidence } from "./evidence.js";
import { icon } from "./icons.js";
import { identityToRecipient, Decrypter, Encrypter } from "age-encryption";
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
  if (r.status === 409)
    throw Object.assign(
      Error("Mailbox changed on another device. Refresh before trying again."),
      { status: 409 },
    );
  if (r.status === 400 && path === "keys/start")
    throw Error("Choose a different key name or refresh the key list.");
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
    throw Object.assign(
      Error(
        step + " failed (" + r.status + "). Reload this page and try again.",
      ),
      { status: r.status },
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
  selected,
  epoch = 0;
async function start() {
  document.title = "SealMX · " + location.hostname;
  document.querySelector(".domain").textContent = location.hostname;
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
    options = await register(reg, "");
  } else options = await api("login");
  const recovered = await unwrap(options, secret, "");
  if (secret) {
    location.reload();
    return;
  }
  const session = await api("touch");
  identity = recovered;
  el("gate").hidden = true;
  el("inbox").hidden = false;
  el("lock").hidden = false;
  el("searchBox").hidden = false;
  watchActivity(session);
  await refresh();
}
const create = (tag, value, cls) => {
  const n = document.createElement(tag);
  if (value != null) n.textContent = value;
  if (cls) n.className = cls;
  return n;
};
const button = (label, action, cls) => {
  const b = create("button", label, cls);
  b.onclick = action;
  return b;
};
const modal = el("modal"),
  panel = el("panel");
let noticeTimer;
function notice(s) {
  clearTimeout(noticeTimer);
  text("status", s);
  noticeTimer = setTimeout(() => text("status", ""), 6000);
}
function problem(e) {
  if (identity || !el("gate").hidden) notice(e.message);
}
const jobs = new Set();
const downloads = new Set();
function clear() {
  identity = null;
  epoch++;
  generation++;
  current = null;
  headers.clear();
  flags.clear();
  names = [];
  selected = null;
  for (const url of downloads) URL.revokeObjectURL(url);
  downloads.clear();
  for (const job of jobs) job.stop();
  modal.close();
  panel.replaceChildren();
  el("inbox")?.remove();
  el("search").value = "";
}
function lock() {
  clear();
  api("logout")
    .catch(() => {})
    .finally(() => location.reload());
}
// Wall-clock deadlines also hold after the device sleeps, when timers stall.
function watchActivity({ idle, remaining }) {
  const limit = Date.now() + remaining * 1000;
  // Tabs share one session, so activity in one keeps the others open.
  const tabs = new BroadcastChannel("sealmx-activity");
  let active = Date.now(),
    reported = active,
    attempted = active,
    shared = active;
  const expired = () => {
    if (!identity) return true;
    if (Date.now() < Math.min(active + idle * 1000, limit)) return false;
    lock();
    return true;
  };
  // The server allows one minute between activity and this report.
  const report = () => {
    if (active <= reported || Date.now() - attempted < 30000) return;
    const latest = active;
    attempted = Date.now();
    api("touch")
      .then(() => (reported = latest))
      .catch((e) => {
        if (e.status === 403 && identity) lock();
      });
  };
  const activity = () => {
    // Check first, so returning to an idle mailbox cannot extend it.
    if (expired()) return;
    active = Date.now();
    if (active - shared >= 1000) {
      shared = active;
      tabs.postMessage(null);
    }
    report();
  };
  tabs.onmessage = () => {
    if (!expired()) active = Date.now();
  };
  for (const type of ["pointerdown", "pointermove", "keydown", "wheel", "touchmove"])
    document.addEventListener(type, activity, { capture: true, passive: true });
  document.addEventListener("visibilitychange", expired);
  // Also sends activity held back by the limit above or by a failed request.
  setInterval(() => expired() || report(), 5000);
}
window.addEventListener("pagehide", clear);
window.addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});
function dialog(title, layout = "") {
  text("dialogTitle", title);
  panel.replaceChildren();
  modal.className = layout;
  modal.showModal();
}
modal.onclose = () => panel.replaceChildren();
el("close").onclick = () => modal.close();
function download(name, data) {
  const a = document.createElement("a");
  a.download = name;
  a.href = URL.createObjectURL(
    new Blob([data], { type: "application/octet-stream" }),
  );
  const url = a.href;
  downloads.add(url);
  a.click();
  setTimeout(() => {
    if (downloads.delete(url)) URL.revokeObjectURL(url);
  }, 30000);
}
function decodeMessage(name, summary) {
  return new Promise((resolve, reject) => {
    const w = new Worker("/worker.js");
    const stop = () => finish(null);
    const job = { stop, summary };
    jobs.add(job);
    const timer = setTimeout(stop, 30000);
    function finish(data) {
      if (!jobs.delete(job)) return;
      clearTimeout(timer);
      w.terminate();
      if (!data || data.error) reject(Error("Unable to read this archive."));
      else resolve(data);
    }
    w.onerror = stop;
    w.onmessage = (e) => finish(e.data);
    api("download", name)
      .then((cipher) => {
        if (identity && jobs.has(job))
          w.postMessage({ cipher, identity, name, summary }, [cipher.buffer]);
      })
      .catch(stop);
  });
}
const READ = 1,
  STAR = 2,
  TRASH = 4;
let names = [],
  flags = new Map(),
  version,
  folder = "Inbox",
  newest = true,
  limit = 50,
  generation = 0,
  current,
  busy = false;
const headers = new Map();
const has = (name, bit) => Boolean((flags.get(name) || 0) & bit);
const idOf = (name) => name.split("-")[1].split(".")[0];
function describe(m) {
  return {
    subject: m.subject,
    from: m.from,
    display: m.display,
    to: m.to.slice(0, 512),
    text: m.text.slice(0, 250).replace(/\s+/g, " "),
    attached: m.attached,
  };
}
function setBusy(value) {
  busy = value;
  for (const id of ["refresh", "delete", "restore", "star", "unread", "emptyTrash"])
    if (el(id)) el(id).disabled = value;
}
async function refresh() {
  if (busy) return;
  setBusy(true);
  try {
    const [list, saved] = await Promise.all([
      api("messages"),
      api("preferences"),
    ]);
    if (!identity) return;
    const d = new Decrypter();
    d.addIdentity(identity);
    const record = saved.blob
      ? JSON.parse(await d.decrypt(Uint8Array.fromBase64(saved.blob), "text"))
      : {};
    if (!identity) return;
    names = list;
    version = saved.version;
    flags = new Map();
    for (const name of names) {
      const bits = record[idOf(name)];
      if (Number.isInteger(bits) && bits > 0 && bits < 8) flags.set(name, bits);
    }
    const known = new Set(names);
    for (const k of headers.keys()) if (!known.has(k)) headers.delete(k);
    if (selected && (!names.includes(selected) || !visible(selected))) back();
    if (selected) tools();
    render();
    index();
  } finally {
    setBusy(false);
  }
}
async function mutate(name, mask, enabled) {
  if (busy || !identity || !names.includes(name)) return false;
  setBusy(true);
  try {
    const next = new Map(flags);
    const value = enabled
      ? (next.get(name) || 0) | mask
      : (next.get(name) || 0) & ~mask;
    if (value) next.set(name, value);
    else next.delete(name);
    const e = new Encrypter();
    e.addRecipient(state.recipient);
    const data = await e.encrypt(
      JSON.stringify(
        Object.fromEntries([...next].map(([n, b]) => [idOf(n), b])),
      ),
    );
    if (!identity) return false;
    version = await api("save", { version, blob: data.toBase64() });
    if (!identity) return false;
    flags = next;
    render();
    if (selected) tools();
    return true;
  } catch (e) {
    problem(e);
    return false;
  } finally {
    setBusy(false);
  }
}
function visible(name, where = folder) {
  if (where === "Trash") return has(name, TRASH);
  if (where === "All mail") return true;
  if (has(name, TRASH)) return false;
  return where === "Unread"
    ? !has(name, READ)
    : where === "Starred"
      ? has(name, STAR)
      : true;
}
function filtered() {
  const q = el("search").value.trim().toLowerCase();
  const items = names.filter((name) => {
    if (!visible(name)) return false;
    const m = headers.get(name);
    return (
      !q ||
      (m &&
        [m.subject, m.from, m.display, m.to, m.text]
          .join(" ")
          .toLowerCase()
          .includes(q))
    );
  });
  return newest ? items : items.reverse();
}
function dateOf(n) {
  const d = new Date(
    n.slice(0, 4) +
      "-" +
      n.slice(4, 6) +
      "-" +
      n.slice(6, 11) +
      ":" +
      n.slice(11, 13) +
      ":" +
      n.slice(13, 19) +
      "Z",
  );
  return d.toDateString() === new Date().toDateString()
    ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : d.toLocaleDateString([], { month: "short", day: "numeric" });
}
function row(name) {
  const m = headers.get(name);
  const r = create(
    "div",
    null,
    "row" +
      (selected === name ? " active" : "") +
      (has(name, READ) ? "" : " unseen"),
  );
  const preview = button(null, () => read(name), "preview");
  preview.append(
    create("time", dateOf(name)),
    create("strong", m?.display || m?.from || "Decrypting…"),
  );
  const title = create("span", m?.subject || "");
  if (m?.attached) title.prepend(icon("clip"));
  preview.append(title, create("p", m?.text || m?.to || ""));
  const star = button(
    null,
    () => mutate(name, STAR, !has(name, STAR)),
    has(name, STAR) ? "starred" : "",
  );
  star.title = has(name, STAR) ? "Remove star" : "Star";
  star.setAttribute("aria-label", star.title);
  star.append(icon("star"));
  r.append(preview, star);
  return r;
}
function render() {
  if (!identity) return;
  for (const b of document.querySelectorAll("[data-folder]")) {
    const f = b.dataset.folder;
    b.classList.toggle("active", f === folder);
    b.querySelector("b").textContent =
      names.filter((n) => visible(n, f)).length || "";
  }
  text("folder", folder);
  const trashed = names.filter((n) => has(n, TRASH)).length;
  el("trashBar").hidden = folder !== "Trash" || !trashed;
  text("trashCount", trashed + (trashed === 1 ? " message" : " messages"));
  const items = filtered();
  el("list").replaceChildren(...items.slice(0, limit).map(row));
  if (!items.length)
    el("list").append(
      create(
        "p",
        el("search").value ? "No matches in loaded mail" : "No messages here",
        "note",
      ),
    );
  const missing = headers.size < names.length;
  el("more").hidden = items.length <= limit && !missing;
  text("more", missing ? "Load more previews" : "Show more messages");
}
async function index() {
  const ticket = ++generation;
  for (const job of jobs) if (job.summary) job.stop();
  const targets = new Set([
    ...filtered().slice(0, limit),
    ...names.slice(0, limit),
  ]);
  for (const n of targets) {
    if (ticket !== generation || !identity) return;
    if (headers.has(n)) continue;
    try {
      const m = await decodeMessage(n, true);
      if (ticket !== generation) return;
      headers.set(n, describe(m));
    } catch {
      if (ticket !== generation) return;
      headers.set(n, {
        from: "Unavailable",
        subject: "Unable to read archive",
        text: "Refresh to retry",
        error: true,
      });
    }
    render();
  }
}
function back() {
  epoch++;
  selected = null;
  current = null;
  for (const job of jobs) if (!job.summary) job.stop();
  el("inbox").classList.remove("reading");
  el("opened").hidden = true;
  el("empty").hidden = false;
  for (const id of [
    "body",
    "subject",
    "from",
    "address",
    "date",
    "avatar",
    "meta",
    "tags",
    "attachments",
  ])
    el(id).replaceChildren();
  render();
}
function tools() {
  const trashed = has(selected, TRASH);
  el("star").classList.toggle("starred", has(selected, STAR));
  el("star").title = has(selected, STAR) ? "Remove star" : "Star";
  el("star").setAttribute("aria-label", el("star").title);
  const mark = has(selected, READ) ? "Mark unread" : "Mark read";
  el("unread").lastChild.textContent = mark;
  el("unread").title = mark;
  el("unread").setAttribute("aria-label", mark);
  el("restore").hidden = !trashed;
  el("delete").lastChild.textContent = trashed ? "Delete forever" : "Delete";
  el("source").disabled = !current;
  el("source").title = "View source";
}
function safeFile(name) {
  const clean =
    name
      .replace(/[\x00-\x1f\x7f<>:"/\\|?*\u202a-\u202e\u2066-\u2069]/g, "_")
      .replace(/^[. ]+|[. ]+$/g, "")
      .slice(0, 140) || "attachment";
  return /\.(?:png|jpe?g|gif|webp|pdf|txt|mp3|wav|mp4|zip)$/i.test(clean)
    ? clean
    : clean + ".bin";
}
async function read(name) {
  if (!identity) return;
  back();
  selected = name;
  const ticket = epoch;
  el("inbox").classList.add("reading");
  el("empty").hidden = true;
  el("opened").hidden = false;
  el("reader").scrollTop = 0;
  el("details").open = false;
  text("subject", "Decrypting…");
  tools();
  render();
  try {
    const m = await decodeMessage(name, false);
    if (ticket !== epoch) return;
    current = m;
    headers.set(name, describe(m));
    text("subject", m.subject);
    text("from", m.display || m.from);
    text("address", m.display ? m.from : "");
    text("avatar", (m.display || m.from).slice(0, 1).toUpperCase());
    text("date", new Date(m.date).toLocaleString());
    const { tags, rows } = evidence(m);
    for (const tag of tags) el("tags").append(create("span", tag));
    for (const [label, value] of [
      ["From", m.from],
      ["To", m.visibleTo],
      ["Cc", m.cc],
      ["Reply-To", m.reply],
      ["Delivered to", m.to],
      ["Envelope sender", m.sender || "<>"],
      ...rows,
    ]) {
      if (value) el("meta").append(create("dt", label), create("dd", value));
    }
    text("body", m.text);
    for (const file of m.files) {
      const b = button(
        safeFile(file.filename) +
          " · " +
          Math.ceil(file.bytes.length / 1024) +
          " KB",
        () => download(safeFile(file.filename), file.bytes),
      );
      b.title = file.type;
      b.prepend(icon("download"));
      el("attachments").append(b);
    }
    tools();
    render();
    if (!has(name, READ)) await mutate(name, READ, true);
  } catch (e) {
    if (ticket === epoch) text("subject", e.message);
  }
}
// Asks for the key used to unlock. Returns null if the view closed meanwhile.
async function authorize(change, alive) {
  const options = await api("keys/start", change);
  if (!alive()) return null;
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
    options.publicKey,
  );
  const credential = await navigator.credentials.get({ publicKey });
  if (!alive()) return null;
  return api("keys/verify", wire(credential));
}
// The key prompt is the confirmation. It covers all of Trash, not only the
// messages that match the current search.
async function emptyTrash() {
  const targets = names.filter((n) => has(n, TRASH));
  if (busy || !identity || !targets.length) return;
  setBusy(true);
  let uncertain = false;
  try {
    notice("Verify with your security key to permanently delete everything in Trash.");
    const result = await authorize(
      { action: "empty", targets, version },
      () => identity,
    );
    if (!result || !identity) return;
    const left = new Set(result.left);
    const deleted = new Set(targets.filter((n) => !left.has(n)));
    names = names.filter((n) => !deleted.has(n));
    for (const n of deleted) {
      flags.delete(n);
      headers.delete(n);
    }
    back();
    index();
    notice(
      left.size
        ? deleted.size + " deleted. " + left.size + " could not be deleted and remain in Trash."
        : "Trash emptied",
    );
  } catch (e) {
    if (e.name === "NotAllowedError")
      notice("Verification cancelled. Nothing was deleted.");
    else {
      uncertain = true;
      if (e.status === 409)
        notice("Mailbox changed on another device. Check the updated Trash and try again.");
      else problem(e);
    }
  } finally {
    setBusy(false);
  }
  // Some archives may be gone. Show what the server still holds.
  if (uncertain && identity) refresh().catch(problem);
}
el("emptyTrash").onclick = emptyTrash;
function confirmDelete() {
  const name = selected,
    permanent = has(name, TRASH);
  dialog(permanent ? "Delete permanently?" : "Move to Trash?");
  panel.append(
    create("p", current?.subject || "Selected message"),
    create(
      "p",
      permanent
        ? "Verify with your current security key to permanently remove this archive. Backups may retain copies."
        : "You can restore this message from Trash.",
    ),
  );
  const actions = create("div", null, "actions");
  const yes = button(
    permanent ? "Delete permanently" : "Move to Trash",
    async () => {
      yes.disabled = true;
      try {
        if (permanent) {
          const options = await api("keys/start", {
            action: "purge",
            target: name,
            version,
          });
          if (!yes.isConnected || !modal.open || !identity) return;
          const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
            options.publicKey,
          );
          const credential = await navigator.credentials.get({ publicKey });
          if (!yes.isConnected || !modal.open || !identity) return;
          await api("keys/verify", wire(credential));
          if (!identity) return;
          names = names.filter((n) => n !== name);
          flags.delete(name);
          headers.delete(name);
        } else if (!(await mutate(name, TRASH, true))) return;
        back();
        index();
        notice(permanent ? "Message deleted" : "Moved to Trash");
      } catch (e) {
        problem(e);
      } finally {
        modal.close();
      }
    },
    "danger",
  );
  actions.append(
    button("Cancel", () => modal.close()),
    yes,
  );
  panel.append(actions);
}
el("source").onclick = () => {
  if (!current) return;
  const m = current;
  dialog("Message source", "source");
  const actions = create("div", null, "actions");
  actions.append(
    button("Download .eml", () => download("message.eml", m.raw), "primary"),
  );
  panel.append(create("pre", dec(m.raw)), actions);
};
function appearanceSettings(box) {
  const theme = create("select");
  theme.setAttribute("aria-label", "Appearance");
  for (const option of ["System", "Light", "Dark"])
    theme.add(new Option(option, option));
  theme.value = localStorage.getItem("appearance") || "System";
  theme.onchange = () => {
    localStorage.setItem("appearance", theme.value);
    appearance();
  };
  box.append(
    create("h3", "Appearance"),
    create("p", "Saved in this browser only."),
    theme,
  );
}
function aboutSettings(box) {
  const shortcuts = create("dl", null, "shortcuts");
  for (const [keys, action] of [
    ["J / K", "Next / previous message"],
    ["S", "Star or unstar"],
    ["/", "Search loaded mail"],
    ["Delete", "Move to Trash"],
    ["Esc", "Back to list"],
  ]) {
    const term = create("dt");
    term.append(create("kbd", keys));
    shortcuts.append(term, create("dd", action));
  }
  box.append(
    create("h3", "Keyboard shortcuts"),
    shortcuts,
    el("legal").content.cloneNode(true),
  );
}
const settingsSections = [
  ["Security", "shield", showKeys, showLock],
  ["Incoming mail", "inbox", showDelivery],
  ["Notifications", "mail", showAlerts],
  ["Appearance", "settings", appearanceSettings],
  ["Shortcuts & about", "code", aboutSettings],
];
// Every section stays in the document, so switching keeps unsaved edits.
el("settings").onclick = () => {
  dialog("Settings", "settings");
  const tabs = create("div", null, "settings-tabs");
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "Settings sections");
  const pages = create("div", null, "settings-pages");
  const show = (chosen) => {
    [...tabs.children].forEach((tab, i) => {
      const active = i === chosen;
      tab.setAttribute("aria-selected", active);
      tab.tabIndex = active ? 0 : -1;
      pages.children[i].hidden = !active;
    });
    pages.scrollTop = 0;
    tabs.children[chosen].scrollIntoView({ block: "nearest", inline: "nearest" });
  };
  settingsSections.forEach(([label, symbol, ...builders], i) => {
    const tab = button(label, () => show(i));
    tab.prepend(icon(symbol));
    tab.id = "settings-tab-" + i;
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-controls", "settings-page-" + i);
    tabs.append(tab);
    const page = create("div");
    page.id = "settings-page-" + i;
    page.setAttribute("role", "tabpanel");
    page.setAttribute("aria-labelledby", tab.id);
    pages.append(page);
    page.append(...builders.map(() => create("section", null, "setting")));
  });
  tabs.onkeydown = (e) => {
    const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const count = tabs.children.length;
    const next = ([...tabs.children].indexOf(e.target) + step + count) % count;
    show(next);
    tabs.children[next].focus();
  };
  panel.append(tabs, pages);
  show(0);
  // Sections check that they are still on screen, so build them after attaching.
  settingsSections.forEach(([, , ...builders], i) =>
    builders.forEach((build, n) => build(pages.children[i].children[n])),
  );
};
function appearance() {
  const mode = localStorage.getItem("appearance") || "System";
  document.documentElement.classList.toggle(
    "dark",
    mode === "Dark" ||
      (mode === "System" && matchMedia("(prefers-color-scheme: dark)").matches),
  );
}
appearance();
for (const b of document.querySelectorAll("[data-folder]"))
  b.onclick = () => {
    folder = b.dataset.folder;
    limit = 50;
    el("search").value = "";
    back();
    el("messages").scrollTop = 0;
    index();
  };
el("more").onclick = () => {
  limit += 50;
  render();
  index();
};
el("search").oninput = () => {
  back();
  render();
};
el("sort").onclick = () => {
  newest = !newest;
  el("sort").lastChild.textContent = newest ? "Newest" : "Oldest";
  render();
  index();
};
el("delete").onclick = confirmDelete;
el("restore").onclick = async () => {
  if (await mutate(selected, TRASH, false)) {
    back();
    notice("Restored to Inbox");
  }
};
el("unread").onclick = () => mutate(selected, READ, !has(selected, READ));
el("star").onclick = () => mutate(selected, STAR, !has(selected, STAR));
el("download").onclick = async () => {
  const name = selected;
  try {
    const blob = await api("download", name);
    if (identity) download(name, blob);
  } catch (e) {
    problem(e);
  }
};
el("lock").onclick = lock;
el("back").onclick = back;
el("refresh").onclick = () => {
  for (const [n, m] of headers) if (m.error) headers.delete(n);
  refresh().catch(problem);
};
document.addEventListener("keydown", (e) => {
  if (!identity || modal.open || e.altKey || e.metaKey || e.ctrlKey) return;
  if (e.target === el("search")) {
    if (e.key === "Escape") {
      el("search").value = "";
      el("search").blur();
      render();
    }
    return;
  }
  if (e.key === "/") {
    e.preventDefault();
    el("search").focus();
  }
  if (e.key === "Escape") back();
  if (e.key === "Delete" && selected && !busy) confirmDelete();
  if (e.key === "s" && selected) el("star").click();
  if (e.key === "j" || e.key === "k") {
    const list = filtered(),
      i = list.indexOf(selected),
      n = list[i < 0 ? 0 : i + (e.key === "j" ? 1 : -1)];
    if (n) read(n);
  }
});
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

async function register(reg, prefix) {
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
    reg.publicKey,
  );
  publicKey.extensions = { prf: {} };
  const c = await navigator.credentials.create({ publicKey });
  if (!c.getClientExtensionResults().prf?.enabled)
    throw Error("This security key does not support WebAuthn PRF.");
  return api(prefix + "enroll", wire(c, true));
}
async function unwrap(options, secret, prefix) {
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
    options.publicKey,
  );
  const salt = await crypto.subtle.digest(
    "SHA-256",
    enc("SealMX " + location.hostname + " v1 " + state.recipient),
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
  const reply = await api(prefix + "assert", wire(c));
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
    await api(prefix + "activate", b64([...iv, ...wrapped]));
  }
  return recovered;
}

async function showDelivery(box) {
  const host = location.hostname;
  box.append(create("h3", "Incoming mail"));
  let saved;
  try {
    saved = await api("keys/delivery");
  } catch {
    box.append(create("p", "Reopen Settings to load delivery rules."));
    return;
  }
  if (!box.isConnected) return;
  const mode = create("select");
  mode.setAttribute("aria-label", "Delivery mode");
  mode.add(new Option("Catch-all", "all"));
  mode.add(new Option("Approved addresses only", "approved"));
  mode.value = saved.mode;
  const description = create("p");
  const editor = create("div");
  const input = create("textarea");
  input.setAttribute("aria-label", "Approved addresses");
  input.spellcheck = false;
  input.autocapitalize = "none";
  input.rows = 4;
  input.placeholder = "hello\nbilling@" + host;
  input.value = saved.addresses.join("\n");
  const count = create("small");
  editor.append(
    create("p", "Type names or paste full addresses, separated by commas or new lines. Include each +alias separately."),
    input,
    count,
  );
  const status = create("p");
  status.setAttribute("role", "status");
  const save = button("Verify and save", commit, "primary");
  box.append(mode, description, editor, save, status);

  function addresses() {
    const names = new Set();
    for (const value of input.value.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)) {
      const parts = value.split("@");
      if (parts.length > 2 || (parts.length === 2 && parts[1].toLowerCase() !== host))
        throw Error("Use addresses at " + host + " only.");
      const name = parts[0];
      if (!/^[a-zA-Z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$/.test(name) ||
          name.startsWith(".") || name.endsWith(".") || name.includes(".."))
        throw Error("Check this address: " + value.slice(0, 80));
      names.add(name.toLowerCase());
    }
    if (!names.size) throw Error("Add at least one approved address.");
    if (names.size > 256) throw Error("Use up to 256 approved addresses.");
    return [...names].sort();
  }
  function update() {
    const all = mode.value === "all";
    editor.hidden = all;
    description.textContent = all
      ? "Accept mail for every address at " + host + ". Your saved list is kept."
      : "Reject mail to all other addresses at " + host + ".";
    status.textContent = "";
    try {
      const list = all ? saved.addresses : addresses();
      count.textContent = list.length + " of 256 approved · Case-insensitive";
      save.disabled = mode.value === saved.mode &&
        JSON.stringify(list) === JSON.stringify(saved.addresses);
    } catch (e) {
      count.textContent = e.message;
      save.disabled = true;
    }
  }
  async function commit() {
    const delivery = {
      mode: mode.value,
      addresses: mode.value === "all" ? saved.addresses : addresses(),
      revision: saved.revision,
    };
    save.disabled = mode.disabled = input.disabled = true;
    status.textContent = "Verify with the key you used to unlock this mailbox.";
    try {
      const options = await api("keys/start", { action: "delivery", delivery });
      if (!box.isConnected || !modal.open || !identity) return;
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
      const credential = await navigator.credentials.get({ publicKey });
      if (!box.isConnected || !modal.open || !identity) return;
      saved = await api("keys/verify", wire(credential));
      input.value = saved.addresses.join("\n");
      update();
      status.textContent = "Delivery settings saved.";
    } catch (e) {
      update();
      status.textContent = e.name === "NotAllowedError"
        ? "Verification cancelled. Your changes were not saved."
        : "Reopen Settings to check the latest delivery rules and try again.";
    } finally {
      mode.disabled = input.disabled = false;
    }
  }
  mode.onchange = input.oninput = update;
  update();
}

async function showLock(box) {
  box.append(create("h3", "Auto-lock"));
  let saved;
  try {
    saved = await api("keys/lock");
  } catch {
    box.append(create("p", "Reopen Settings to load auto-lock."));
    return;
  }
  if (!box.isConnected) return;
  const choice = create("select");
  choice.setAttribute("aria-label", "Lock after inactivity");
  for (const minutes of [5, 15, 30, 60, 240, 480])
    choice.add(
      new Option(
        minutes < 60
          ? minutes + " minutes"
          : minutes / 60 + (minutes === 60 ? " hour" : " hours"),
        minutes,
      ),
    );
  choice.value = saved.minutes;
  const status = create("p");
  status.setAttribute("role", "status");
  const save = button("Verify auto-lock change", commit, "primary");
  const update = () => (save.disabled = Number(choice.value) === saved.minutes);
  choice.onchange = () => {
    status.textContent = "";
    update();
  };
  update();
  box.append(
    create(
      "p",
      "Lock the mailbox after this long without activity. It always locks 12 hours after you unlock it. A change applies to every device from the next unlock.",
    ),
    choice,
    save,
    status,
  );
  async function commit() {
    save.disabled = choice.disabled = true;
    status.textContent = "Verify with the key you used to unlock this mailbox.";
    try {
      const result = await authorize(
        {
          action: "lock",
          lock: { minutes: Number(choice.value), revision: saved.revision },
        },
        () => box.isConnected && modal.open && identity,
      );
      if (!result) return;
      saved = result;
      status.textContent = "Auto-lock saved. It applies from the next unlock.";
    } catch (e) {
      status.textContent =
        e.name === "NotAllowedError"
          ? "Verification cancelled. Your change was not saved."
          : "Reopen Settings to check the latest auto-lock setting and try again.";
    } finally {
      choice.disabled = false;
      update();
    }
  }
}

async function showKeys(box) {
  box.replaceChildren(create("p", "Loading security keys…"));
  try {
    const keys = await api("keys");
    if (!box.isConnected) return;
    box.replaceChildren(create("h3", "Security keys"));
    for (const key of keys) {
      const item = create("div", null, "credential");
      const heading = create("strong", key.label);
      heading.prepend(icon("key"));
      if (key.current) heading.append(create("small", "Current"));
      const date = (value) =>
        value ? new Date(value).toLocaleDateString() : "Unknown";
      const actions = create("div", null, "key-actions");
      actions.append(button("Rename", () => editKey(box, "rename", key)));
      if (!key.current)
        actions.append(
          button("Remove", () => editKey(box, "remove", key), "danger"),
        );
      item.append(
        heading,
        create(
          "p",
          "Added " + date(key.created) + " · Last used " + date(key.used),
        ),
        actions,
      );
      box.append(item);
    }
    if (keys.length < 16)
      box.append(
        button("Add security key", () => editKey(box, "add"), "primary"),
      );
  } catch {
    box.replaceChildren(create("p", "Unlock again to manage security keys."));
  }
}
function editKey(box, action, target) {
  const add = action === "add",
    remove = action === "remove";
  const title = add
    ? "Add security key"
    : remove
      ? "Remove security key?"
      : "Rename security key";
  const prompt = create(
    "p",
    remove
      ? "Remove “" +
          target.label +
          "” and end its sessions? This cannot revoke previously copied keys."
      : "Choose a unique name. This label is stored on the server.",
  );
  const input = create("input");
  input.maxLength = 48;
  input.value = target?.label || "";
  input.placeholder = "Key name";
  input.setAttribute("aria-label", "Key name");
  const status = create(
    "p",
    "Verify with the key you used to unlock this mailbox.",
  );
  status.setAttribute("role", "status");
  const controls = create("div", null, "actions");
  const cancel = button("Cancel", () => showKeys(box));
  const proceed = button(
    remove
      ? "Verify and remove"
      : add
        ? "Verify current key"
        : "Verify and rename",
    async () => {
      if (!remove && !input.value.trim()) {
        input.focus();
        return;
      }
      proceed.disabled = cancel.disabled = input.disabled = true;
      try {
        const options = await api("keys/start", {
          action,
          target: target?.id,
          label: input.value.trim(),
        });
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
          options.publicKey,
        );
        const existing = await navigator.credentials.get({ publicKey });
        if (!box.isConnected || !modal.open || !identity) return;
        const registration = await api("keys/verify", wire(existing));
        if (!add) {
          await showKeys(box);
          return;
        }
        status.textContent =
          "Disconnect the current key. Insert the new key and approve both prompts to register and test it.";
        cancel.disabled = false;
        const enroll = button(
          "Register new key",
          async () => {
            enroll.disabled = cancel.disabled = true;
            try {
              const opts = await register(registration, "keys/");
              if (!box.isConnected || !identity || !modal.open) return;
              status.textContent = "Verify the new key to finish setup.";
              await unwrap(opts, identity, "keys/");
              await showKeys(box);
            } catch (e) {
              fail(e);
            }
          },
          "primary",
        );
        controls.replaceChildren(cancel, enroll);
        enroll.focus();
      } catch (e) {
        fail(e);
      }
    },
    remove ? "danger" : "primary",
  );
  function fail(e) {
    status.textContent =
      e.name === "InvalidStateError"
        ? "This key is already registered."
        : e.name === "NotAllowedError"
          ? "Verification canceled or timed out."
          : e.message;
    controls.replaceChildren(button("Back to keys", () => showKeys(box)));
  }
  box.replaceChildren(create("h3", title), prompt);
  if (!remove) box.append(input);
  controls.append(cancel, proceed);
  box.append(status, controls);
  if (!remove) input.focus();
}

async function showAlerts(box) {
  box.append(create("h3", "Nostr notifications"));
  let saved;
  try {
    saved = await api("keys/alerts");
  } catch {
    box.append(create("p", "Nostr settings unavailable."));
    return;
  }
  const enabled = create("input");
  enabled.type = "checkbox";
  enabled.checked = saved.enabled;
  const toggle = create("label");
  toggle.append(enabled, " Notify me of new mail");
  const recipient = create("input");
  recipient.placeholder = "npub1…";
  recipient.setAttribute("aria-label", "Recipient npub");
  recipient.value = saved.recipient;
  const relays = create("textarea");
  relays.rows = 3;
  relays.placeholder = "wss://relay.example.com";
  relays.setAttribute("aria-label", "Nostr relays");
  relays.value = saved.relays.join("\n");
  const sender = create("p");
  const status = create("p");
  status.setAttribute("role", "status");
  const save = button("Verify Nostr changes", commit, "primary");
  box.append(toggle, create("p", "Encrypted DMs include only a new mail notice and the arrival time in UTC. Relays can see your recipient key and connection time."),
    sender, create("small", "Recipient npub"), recipient,
    create("small", "Inbox relays (up to 5, one wss:// URL per line)"), relays, save, status);
  const urls = () => relays.value.split("\n").map(s => s.trim()).filter(Boolean);
  function update() {
    sender.textContent = saved.sender ? "Sender · " + saved.sender :
      "SealMX generates a dedicated sender key when you enable notifications.";
    recipient.disabled = relays.disabled = !enabled.checked;
    save.disabled = enabled.checked ? !/^npub1[a-z0-9]{58}$/.test(recipient.value.trim()) ||
      !urls().length || urls().length > 5 || urls().some(s => !s.startsWith("wss://")) : !saved.enabled;
  }
  enabled.onchange = recipient.oninput = relays.oninput = update;
  update();
  async function commit() {
    const alerts = {
      enabled: enabled.checked,
      recipient: enabled.checked ? recipient.value.trim() : saved.recipient,
      relays: enabled.checked ? urls() : saved.relays,
      revision: saved.revision,
    };
    save.disabled = enabled.disabled = recipient.disabled = relays.disabled = true;
    status.textContent = "Verify with your security key.";
    try {
      const options = await api("keys/start", { action: "alerts", alerts });
      if (!box.isConnected || !modal.open || !identity) return;
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
      const credential = await navigator.credentials.get({ publicKey });
      if (!box.isConnected || !modal.open || !identity) return;
      saved = await api("keys/verify", wire(credential));
      recipient.value = saved.recipient;
      relays.value = saved.relays.join("\n");
      status.textContent = saved.enabled ? "Nostr notifications enabled." : "Nostr notifications disabled.";
    } catch (e) {
      status.textContent = e.name === "NotAllowedError" ? "Verification cancelled." :
        "Check the npub and public relay URLs, then reopen Settings to verify the saved configuration.";
    } finally {
      enabled.disabled = false;
      update();
    }
  }
}
