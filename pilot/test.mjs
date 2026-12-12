import https from "node:https";
import http from "node:http";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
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
    "--host-resolver-rules=MAP mail.example.test 127.0.0.1:" + server.address().port,
  ],
});
try {
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(9000);
  page.on("console", (m) => console.log(m.text()));
  page.on("pageerror", (e) => console.log(e.message));
  page.on("response", (r) => {
    if (r.status() >= 400) console.log(r.url(), r.status());
  });
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport: "usb",
      hasUserVerification: true,
      isUserVerified: true,
      hasPrf: true,
      automaticPresenceSimulation: true,
    },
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
  await page.locator("#enter").click();
  await page.locator("#list button").first().click();
  await page.locator("#subject").getByText("Pilot delivery").waitFor();
  assert.ok(
    (await page.locator("#body").textContent()).includes(
      "synthetic-proof-7654",
    ),
  );
  assert.equal(await page.locator("#body img").count(), 0);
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
    if (process.env.SEALMX_SHOTS)
      await page.screenshot({
        path: process.env.SEALMX_SHOTS + "/mail-" + width + ".png",
      });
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
  if (process.env.SEALMX_SHOTS)
    await page.screenshot({ path: process.env.SEALMX_SHOTS + "/gate.png" });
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
  await page.locator("#lock").click();
  await page.locator("#gate").waitFor();
  console.log("Registration, reload, login, Wasm, MIME and lock passed");
} catch (e) {
  console.error(
    await browser.contexts()[0].pages()[0].locator("body").innerText(),
  );
  throw e;
} finally {
  await browser.close();
  server.close();
}
