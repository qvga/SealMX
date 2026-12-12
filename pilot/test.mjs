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
      await route.fulfill({ json: {recipient: process.env.MAILBOX,setup:"AA=="} });
    },
    { times: 1 },
  );
  await page.goto("https://mail.example.test/");
  await page.locator("#key").setInputFiles("mailbox");
  await page.locator("#enter").click();
  await page.getByText("Unlock with security key").waitFor();
  await page.locator("#enter").click();
  await page.locator("#list button").first().click();
  await page.getByText("Pilot delivery").waitFor();
  assert.ok(
    (await page.locator("#body").textContent()).includes(
      "synthetic-proof-7654",
    ),
  );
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
