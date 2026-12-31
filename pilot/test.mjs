import https from "node:https";
import http from "node:http";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
// Exclusively runs inside the disposable fixture directory created by test.sh.
assert.ok(
  process.env.SEALMX_TEST_BINARY &&
    process.env.SEALMX_DOMAIN === "mail.example.test",
);
let backend;
async function startBackend() {
  backend = spawn(process.env.SEALMX_TEST_BINARY, [], { stdio: "inherit" });
  for (let n = 0; n < 100; n++) {
    if (backend.exitCode !== null) throw Error("test backend stopped");
    try {
      await fetch("http://127.0.0.1:8080/");
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 40));
    }
  }
  throw Error("test backend timed out");
}
async function stopBackend() {
  if (backend?.exitCode === null) {
    const done = once(backend, "exit");
    backend.kill();
    await done;
  }
}
const server = https.createServer(
  { key: readFileSync("tls/key.pem"), cert: readFileSync("tls/cert.pem") },
  (req, res) => {
    const proxy = http.request(
      {
        hostname: "127.0.0.1",
        port: 8080,
        path: req.url,
        method: req.method,
        headers: req.headers,
      },
      (out) => {
        res.writeHead(out.statusCode, out.headers);
        out.pipe(res);
      },
    );
    req.pipe(proxy);
  },
);
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const browser = await chromium.launch({
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
  args: [
    "--no-proxy-server",
    "--host-resolver-rules=MAP mail.example.test 127.0.0.1:" +
      server.address().port,
  ],
});
try {
  await startBackend();
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(9000);
  page.on("console", (m) => console.log(m.text()));
  page.on("pageerror", (e) => console.log(e.message));
  page.on("response", (r) => {
    if (r.status() >= 400) console.log(r.url(), r.status());
  });
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const add = async (hasPrf = true) =>
    (
      await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2",
          ctap2Version: "ctap2_1",
          transport: "usb",
          hasUserVerification: true,
          isUserVerified: true,
          hasPrf,
          automaticPresenceSimulation: true,
        },
      })
    ).authenticatorId;
  const first = await add();
  const presence = (authenticatorId, enabled) =>
    cdp.send("WebAuthn.setAutomaticPresenceSimulation", {
      authenticatorId,
      enabled,
    });
  // Simulate a setup page left open through a restart.
  await page.route(
    "**/api/state",
    async (route) => {
      await route.fulfill({
        json: { recipient: process.env.MAILBOX, setup: "AA==" },
      });
    },
    { times: 1 },
  );
  const asyncErrors = [];
  page.on("pageerror", (err) => asyncErrors.push(err.message));
  await page.addInitScript(() => {
    const create = URL.createObjectURL.bind(URL),
      revoke = URL.revokeObjectURL.bind(URL);
    window.downloads = new Set();
    URL.createObjectURL = (blob) => {
      const url = create(blob);
      window.downloads.add(url);
      return url;
    };
    URL.revokeObjectURL = (url) => {
      window.downloads.delete(url);
      return revoke(url);
    };
  });
  await page.goto("https://mail.example.test/");
  await page.locator("#key").setInputFiles("mailbox");
  await page.locator("#enter").click();
  await page.getByText("Unlock with security key").waitFor();
  await stopBackend();
  const original = JSON.parse(readFileSync("owner.json", "utf8"));
  const { Key, Wrap } = original.Keys[0];
  writeFileSync(
    "owner.json",
    JSON.stringify({ Key, Wrap, Recipient: original.Recipient }),
  );
  await startBackend();
  await page.reload();
  await page.locator("#enter").click();
  await page.locator("#list button").first().click();
  await page.locator("#subject").getByText("Pilot delivery").waitFor();
  assert.ok(
    (await page.locator("#body").textContent()).includes(
      "synthetic-proof-7654",
    ),
  );
  assert.equal(await page.locator("#body img").count(), 0);
  const tags = await page.locator("#tags span").allTextContents();
  assert.ok(tags.length <= 3 && tags[0].startsWith("TLS 1."));
  const details = await page.locator("#meta").textContent();
  assert.match(details, /SHA-256 matched/);
  assert.match(details, /IPv4 · 127.0.0.1/);
  assert.match(details, /TLS_/);
  assert.match(details, /1 attachment/);
  assert.doesNotMatch(details, /DKIMpass|DMARCpass|SPFpass/);
  await page.locator("#details summary").click();
  await page.setViewportSize({ width: 390, height: 844 });
  assert.ok(await page.locator("#reader").evaluate((r) => r.scrollWidth <= r.clientWidth));
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.locator("#details summary").click();
  const attached = page.waitForEvent("download");
  await page.locator("#attachments button").click();
  const attachment = await attached;
  assert.ok(attachment.suggestedFilename().endsWith(".html.bin"));
  assert.ok(!attachment.suggestedFilename().includes("/"));
  assert.match(
    readFileSync(await attachment.path(), "utf8"),
    /<script>test<\/script>/,
  );
  await page.locator("#source").click();
  assert.match(
    await page.locator("#panel pre").textContent(),
    /Subject: Pilot delivery/,
  );
  const got = page.waitForEvent("download");
  await page.getByText("Download .eml").click();
  const file = await got;
  assert.match(
    readFileSync(await file.path(), "utf8"),
    /\r\n\r\n\.\.synthetic-proof-7654\r\n/,
  );
  await page.locator("#close").click();
  const action = async (id) => {
    await page.locator("#" + id).click();
    await page.waitForFunction(
      () => !document.querySelector("#refresh").disabled,
    );
  };
  await action("star");
  await page.locator("#refresh").click();
  await page.locator("#star.starred").waitFor();
  await page.locator("#search").fill("synthetic-proof");
  await page.locator(".preview").first().click();
  await page.locator("#source:enabled").waitFor();
  for (const width of [1440, 1024, 768, 390]) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    if (process.env.SEALMX_SHOTS) {
      await page.evaluate(() => Promise.all(document.getAnimations().map(a => a.finished.catch(() => {}))));
      await page.screenshot({
        path: process.env.SEALMX_SHOTS + "/mail-" + width + ".png",
      });
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.locator("#delete").click();
  await page.getByText("Cancel").click();
  await page.locator("#delete").click();
  await page
    .getByRole("button", { name: "Move to Trash", exact: true })
    .click();
  await page.locator("#modal").waitFor({ state: "hidden" });
  await page.locator('[data-folder="Trash"]').click();
  await page.locator(".preview").first().click();
  await page.locator("#source:enabled").waitFor();
  await action("restore");
  await page.locator('[data-folder="Starred"]').click();
  await page.locator(".preview").first().click();
  await page.locator("#source:enabled").waitFor();
  await action("unread");
  // Hold a refresh until the inbox has been removed. Keep logout pending
  // so the test observes cleanup before navigation destroys the page.
  assert.ok(await page.evaluate(() => window.downloads.size > 0));
  await page.evaluate(() => {
    const real = window.fetch.bind(window);
    window.fetch = async (url, options) => {
      if (url === "/api/preferences")
        await new Promise((r) => (window.releaseRefresh = r));
      if (url === "/api/logout")
        await new Promise((r) => (window.releaseLogout = r));
      return real(url, options);
    };
  });
  await page.locator("#refresh").click();
  await page.waitForFunction(() => !!window.releaseRefresh);
  await page.locator("#lock").click();
  await page.waitForFunction(() => !!window.releaseLogout);
  assert.equal(await page.evaluate(() => window.downloads.size), 0);
  const delayed = page.waitForResponse("**/api/preferences");
  await page.evaluate(() => window.releaseRefresh());
  await (await delayed).finished();
  await page.evaluate(
    () =>
      new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))),
  );
  assert.deepEqual(asyncErrors, []);
  await page.evaluate(() => window.releaseLogout());
  await page.getByText("Unlock with security key").waitFor();
  assert.equal(await page.locator("#gate a").count(), 0);
  if (process.env.SEALMX_SHOTS) {
    await page.evaluate(() => Promise.all(document.getAnimations().map(a => a.finished.catch(() => {}))));
    await page.screenshot({ path: process.env.SEALMX_SHOTS + "/gate.png" });
  }
  await page.locator("#enter").click();
  await page.locator('[data-folder="Starred"]').click();
  await page.locator(".unseen .preview").first().click();
  await page.locator("#source:enabled").waitFor();
  await page.locator("#delete").click();
  await page
    .getByRole("button", { name: "Move to Trash", exact: true })
    .click();
  await page.locator("#modal").waitFor({ state: "hidden" });
  await page.locator('[data-folder="Trash"]').click();
  await page.locator(".preview").first().click();
  await page.locator("#delete").click();
  await page
    .getByRole("button", { name: "Delete permanently", exact: true })
    .click();
  await page.locator("#modal").waitFor({ state: "hidden" });
  await page.locator('[data-folder="All mail"]').click();
  await action("refresh");
  assert.equal(await page.locator(".preview").count(), 1);
  const click = (name) =>
    page.getByRole("button", { name, exact: true }).click();
  const section = (name) => page.getByRole("tab", { name, exact: true }).click();
  const shot = async (name) => {
    if (!process.env.SEALMX_SHOTS) return;
    await page.evaluate(() => Promise.all(document.getAnimations().map(a => a.finished.catch(() => {}))));
    await page.screenshot({ path: process.env.SEALMX_SHOTS + "/" + name + ".png" });
  };
  const begin = async (label) => {
    await click("Add security key");
    await page.getByLabel("Key name").fill(label);
    await click("Verify current key");
    await page.getByText("Register new key", { exact: true }).waitFor();
    await presence(first, false);
  };
  await click("Settings");
  assert.deepEqual(await page.locator("#panel .legal a").allTextContents(), [
    "Source on GitHub",
    "Licenses",
  ]);
  await page.getByText("Original key", { exact: false }).first().waitFor();
  const lockAfter = page.getByLabel("Lock after inactivity");
  assert.equal(await lockAfter.inputValue(), "15");
  await lockAfter.selectOption("5");
  for (const width of [1440, 768, 390]) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
    for (const name of ["Incoming mail", "Notifications", "Appearance", "Shortcuts & about", "Security"]) {
      await section(name);
      assert.ok(await page.locator(".settings-pages").evaluate((n) => n.scrollWidth <= n.clientWidth));
      await shot("settings-" + width + "-" + name.split(" ")[0].toLowerCase());
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  // The unsaved choice survived the visits to other sections.
  assert.equal(await lockAfter.inputValue(), "5");
  await click("Verify auto-lock change");
  await page.getByText("Auto-lock saved. It applies from the next unlock.").waitFor();
  assert.equal(JSON.parse(readFileSync("lock.json")).minutes, 5);
  await section("Notifications");
  const notify = page.getByLabel("Notify me of new mail");
  assert.equal(await notify.isChecked(), false);
  await notify.check();
  await page.getByLabel("Recipient npub").fill("npub10xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqpkge6d");
  await page.getByLabel("Nostr relays").fill("wss://relay.example.test");
  await click("Verify Nostr changes");
  await page.getByText("Nostr notifications enabled.").waitFor();
  const sender = await page.getByText(/^Sender · npub1/).textContent();
  const checkDelivery = (other) => execFileSync("python3", ["-c", `
import smtplib
with smtplib.SMTP("127.0.0.1",2525,timeout=5) as client:
    client.ehlo()
    assert client.mail("")[0] == 250
    assert client.rcpt("Sales@mail.example.test")[0] == 250
    assert client.rcpt("sales+eu@mail.example.test")[0] == 250
    assert client.rcpt("unknown@mail.example.test")[0] == ${other}
    assert client.rcpt("sales@other.test")[0] == 550
    client.rset()
`]);
  const mode = page.getByLabel("Delivery mode");
  const approved = page.getByLabel("Approved addresses", { exact: true });
  const saveDelivery = page.getByRole("button", { name: "Verify and save" });
  await section("Incoming mail");
  assert.equal(await mode.inputValue(), "all");
  await mode.selectOption("approved");
  assert.ok(await saveDelivery.isDisabled());
  await approved.fill("first last");
  assert.ok(await saveDelivery.isDisabled());
  await approved.fill("sales@other.test");
  assert.ok(await saveDelivery.isDisabled());
  await approved.fill("Sales, sales+eu@mail.example.test\nSALES");
  checkDelivery(250);
  await saveDelivery.click();
  await page.getByText("Delivery settings saved.").waitFor();
  assert.equal(await approved.inputValue(), "sales\nsales+eu");
  checkDelivery(550);
  await click("Close");
  await stopBackend();
  await startBackend();
  checkDelivery(550);
  await page.reload();
  await page.locator("#enter").click();
  await click("Settings");
  assert.equal(await lockAfter.inputValue(), "5");
  await section("Notifications");
  assert.ok(await notify.isChecked());
  assert.equal(await page.getByText(/^Sender · npub1/).textContent(), sender);
  await notify.uncheck();
  await click("Verify Nostr changes");
  await page.getByText("Nostr notifications disabled.").waitFor();
  await section("Incoming mail");
  assert.equal(await mode.inputValue(), "approved");
  await mode.selectOption("all");
  await saveDelivery.click();
  await page.getByText("Delivery settings saved.").waitFor();
  checkDelivery(250);
  console.log("Verified delivery changes, persistence and SMTP recipient checks passed");
  await section("Security");
  await begin("Unsupported");
  const bad = await add(false);
  await click("Register new key");
  await page
    .getByText("This security key does not support WebAuthn PRF.")
    .waitFor();
  await cdp.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: bad,
  });
  await presence(first, true);
  await click("Back to keys");
  const devices = [];
  for (const name of ["Spare", "Travel"]) {
    await begin(name);
    const device = await add();
    devices.push(device);
    await click("Register new key");
    await page.getByText(name, { exact: true }).waitFor();
    await presence(device, false);
    await presence(first, true);
  }
  assert.equal(JSON.parse(readFileSync("owner.json")).Keys.length, 3);
  await page
    .locator(".credential")
    .filter({ hasText: "Spare" })
    .getByText("Rename")
    .click();
  await page.getByLabel("Key name").fill("Backup");
  await click("Verify and rename");
  await page.getByText("Backup", { exact: true }).waitFor();
  await click("Close");
  await click("Lock");
  await page.getByText("Unlock with security key").waitFor();
  await stopBackend();
  await startBackend();
  await presence(first, false);
  for (const key of [...devices, first]) {
    await presence(key, true);
    await page.reload();
    await page.locator("#enter").click();
    await page.locator(".preview").first().click();
    await page.locator("#source:enabled").waitFor();
    assert.match(await page.locator("#body").textContent(), /synthetic-proof/);
    if (key === first) {
      await click("Settings");
      await page
        .locator(".credential")
        .filter({ hasText: "Travel" })
        .getByText("Remove")
        .click();
      await click("Verify and remove");
      await page.getByText("Add security key").waitFor();
      assert.equal(await page.locator(".credential").count(), 2);
      await click("Close");
    }
    await click("Lock");
    await page.getByText("Unlock with security key").waitFor();
    await presence(key, false);
  }
  const saved = JSON.parse(readFileSync("owner.json"));
  assert.equal(saved.Keys.length, 2);
  assert.equal(saved.Keys[0].Wrap, Wrap);
  assert.notEqual(saved.Keys[1].Wrap, Wrap);
  console.log(
    "Legacy migration, unsupported PRF, three independent unlocks, rename and removal passed",
  );
  // Two of three messages go to Trash. Emptying it must leave the third.
  execFileSync("python3", ["-c", `
import smtplib
with smtplib.SMTP("127.0.0.1",2525,timeout=5) as client:
    for n in range(2):
        client.sendmail("a@example.test",["test@mail.example.test"],b"Subject: Disposable %d\\r\\n\\r\\ntest\\r\\n" % n)
`]);
  await presence(first, true);
  await page.clock.install();
  await page.reload();
  await page.locator("#enter").click();
  await page.getByText("Disposable 0").waitFor();
  for (const n of [0, 1]) {
    await page.locator(".preview").filter({ hasText: "Disposable " + n }).click();
    await page.locator("#source:enabled").waitFor();
    await page.waitForFunction(() => !document.querySelector("#delete").disabled);
    await page.locator("#delete").click();
    await click("Move to Trash");
    await page.locator("#modal").waitFor({ state: "hidden" });
  }
  const empty = page.getByRole("button", { name: "Empty Trash" });
  assert.equal(await empty.isVisible(), false);
  await page.locator('[data-folder="Trash"]').click();
  await page.getByText("2 messages", { exact: true }).waitFor();
  await shot("trash-1440");
  await page.evaluate(() => {
    const real = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = async () => {
      navigator.credentials.get = real;
      throw new DOMException("Cancelled", "NotAllowedError");
    };
  });
  await empty.click();
  await page.getByText("Verification cancelled. Nothing was deleted.").waitFor();
  assert.equal(readdirSync("mail").length, 3);
  await empty.click();
  await page.getByText("Trash emptied").waitFor();
  assert.equal(readdirSync("mail").length, 1);
  assert.equal(await empty.isVisible(), false);
  await page.locator('[data-folder="All mail"]').click();
  await page.locator(".preview").filter({ hasText: "Pilot delivery" }).waitFor();
  assert.equal(await page.locator(".preview").count(), 1);
  console.log("Trash emptied with one verification, other mail kept");
  // The saved limit is five minutes. Activity after four restarts the count.
  const gate = page.getByText("Unlock with security key");
  await page.mouse.move(300, 300);
  const touched = page.waitForResponse("**/api/touch");
  await page.clock.fastForward("04:00");
  await page.mouse.move(310, 310);
  assert.equal((await touched).status(), 200);
  await page.clock.fastForward("04:00");
  // Another tab reports activity.
  await page.evaluate(() => new Promise((done) => {
    new BroadcastChannel("sealmx-activity").onmessage = done;
    new BroadcastChannel("sealmx-activity").postMessage(null);
  }));
  await page.clock.fastForward("04:00");
  assert.equal(await gate.isVisible(), false);
  await page.clock.fastForward("01:10");
  await gate.waitFor();
  // Constant activity cannot extend the session beyond 20 minutes.
  await page.locator("#enter").click();
  await page.locator(".preview").first().waitFor();
  for (let n = 0; n < 5; n++) {
    await page.clock.fastForward("03:45");
    await page.mouse.move(300 + n, 320);
  }
  assert.equal(await gate.isVisible(), false);
  await page.clock.fastForward("01:20");
  await gate.waitFor();
  console.log("Auto-lock follows activity, the saved limit and the 20-minute cap");
  console.log("Registration, reload, login, Wasm, MIME and lock passed");
} catch (e) {
  console.error(
    await browser.contexts()[0].pages()[0].locator("body").innerText(),
  );
  throw e;
} finally {
  await stopBackend();
  await browser.close();
  server.close();
}
