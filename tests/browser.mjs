import { chromium } from "playwright-core";
import { build } from "esbuild";
import {
  verifyRegistrationResponse,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import assert from "node:assert/strict";

const code = (
  await build({
    entryPoints: ["browser/probe.js"],
    bundle: true,
    format: "esm",
    write: false,
  })
).outputFiles[0].contents;
const key = execFileSync("age-keygen", { stdio: ["ignore", "pipe", "ignore"] })
  .toString()
  .trim()
  .split("\n")
  .at(-1);
const recipient = execFileSync("age-keygen", ["-y"], { input: key + "\n" })
  .toString()
  .trim();
const tar = execFileSync("python3", [
  "-c",
  String.raw`
import tarfile,io,sys
with tarfile.open(fileobj=sys.stdout.buffer,mode='w|',format=tarfile.USTAR_FORMAT) as t:
    for name,data in [('message.eml',b'\x00\xff\r\n'),('envelope.json',b'{}')]:
        h=tarfile.TarInfo(name)
        h.size=len(data)
        t.addfile(h,io.BytesIO(data))
`,
]);
const fixture = execFileSync("age", ["-r", recipient], {
  input: execFileSync(
    "zstd",
    ["-q", "-c", "--stream-size=10240", "--no-check"],
    { input: tar },
  ),
});
const checked = execFileSync("zstd", ["-q", "-c", "--check"], { input: tar });
assert.deepEqual(execFileSync("zstd", ["-dc"], { input: checked }), tar);
let input = checked;
const wasm = await WebAssembly.instantiate(
  readFileSync("_build/wasm-gc/debug/build/browser/browser.wasm"),
  {
    host: { octet: (i) => input[i], render: () => {} },
  },
);
const result = wasm.instance.exports.check(input.length);
assert.ok(result === 1 || result === -2);
if (result === -2)
  console.warn("Known incompatibility: reference Zstd checksum rejected");
input = execFileSync("zstd", ["-q", "-c", "--no-check"], {
  input: Buffer.alloc(32769),
});
assert.equal(wasm.instance.exports.check(input.length), -3);
const files = new Map([
  [
    "/",
    [
      "text/html",
      '<output></output><script type="module" src="/probe.js"></script>',
    ],
  ],
  ["/probe.js", ["text/javascript", Buffer.from(code)]],
  [
    "/probe.wasm",
    [
      "application/wasm",
      readFileSync("_build/wasm-gc/debug/build/browser/browser.wasm"),
    ],
  ],
  ["/fixture", ["application/octet-stream", fixture]],
]);
for (const length of [65535, 65536, 65537, 131072, 131073]) {
  files.set("/chunk-" + length, [
    "application/octet-stream",
    execFileSync("age", ["-r", recipient], {
      input: Buffer.alloc(length, 0x53),
    }),
  ]);
}
const physical = process.argv.includes("--physical");
if (physical)
  files.set("/", ["text/html", readFileSync("tests/physical.html")]);
const browser = await chromium.launch({
  headless: !physical,
  executablePath: process.env.CHROME || "/usr/bin/google-chrome",
});
try {
  console.log(browser.version());
  const page = await browser.newPage();
  page.on("pageerror", console.error);
  const requests = [];
  if (!physical)
    await page.addInitScript(() => {
      window.outputs = [];
      const get = navigator.credentials.get.bind(navigator.credentials);
      navigator.credentials.get = async (options) => {
        const c = await get(options);
        const secret = new Uint8Array(
          c.getClientExtensionResults().prf.results.first,
        );
        window.outputs.push([
          secret.toBase64(),
          secret.toBase64({ alphabet: "base64url", omitPadding: true }),
          secret.toHex(),
        ]);
        return c;
      };
    });
  async function checkRequests() {
    const outputs = await page.evaluate(() => window.outputs);
    assert.equal(outputs.length, 2);
    for (const variants of outputs)
      for (const value of variants) {
        assert.ok(value.length >= 42);
        assert.ok(!requests.some((r) => r.includes(value)));
      }
  }
  const origin = "http://localhost:8217";
  const credentials = new Map();
  const verified = new Map();
  function verifyPair(ids) {
    assert.equal(ids.length, 2);
    assert.equal(new Set(ids).size, 2);
    for (const id of ids) {
      assert.ok(credentials.has(id));
      assert.ok(verified.get(id) >= 2);
    }
    for (const id of credentials.keys())
      if (!ids.includes(id)) credentials.delete(id);
    assert.equal(credentials.size, 2);
  }
  let challenge, expires;
  await page.route("**/*", async (route) => {
    const req = route.request();
    requests.push(JSON.stringify([req.url(), req.headers(), req.postData()]));
    const path = new URL(req.url()).pathname;
    assert.equal(req.url(), origin + path);
    if (files.has(path)) {
      const [contentType, body] = files.get(path);
      return route.fulfill({ contentType, body });
    }
    if (path === "/challenge") {
      challenge = randomBytes(32);
      expires = Date.now() + 120000;
      return route.fulfill({ body: challenge });
    }
    assert.ok(["/register", "/verify"].includes(path));
    const response = JSON.parse(req.postData());
    assert.deepEqual(Object.keys(response).sort(), [
      "clientExtensionResults",
      "id",
      "rawId",
      "response",
      "type",
    ]);
    assert.deepEqual(response.clientExtensionResults, {});
    assert.deepEqual(
      Object.keys(response.response).sort(),
      path === "/register"
        ? ["attestationObject", "clientDataJSON"]
        : ["authenticatorData", "clientDataJSON", "signature"],
    );
    assert.doesNotMatch(req.postData(), /"prf"|AGE-SECRET-KEY-/i);
    assert.ok(challenge && Date.now() < expires);
    const options = {
      response,
      expectedChallenge: challenge.toString("base64url"),
      expectedOrigin: origin,
      expectedRPID: "localhost",
      requireUserVerification: true,
    };
    challenge = undefined;
    if (path === "/register") {
      const r = await verifyRegistrationResponse(options);
      assert.ok(r.verified);
      credentials.set(response.id, r.registrationInfo.credential);
    } else {
      const credential = credentials.get(response.id);
      await assert.rejects(
        verifyAuthenticationResponse({
          ...options,
          credential,
          expectedOrigin: "https://invalid.example",
        }),
      );
      for (const invalid of [
        { expectedRPID: "invalid.example" },
        { expectedChallenge: randomBytes(32).toString("base64url") },
      ]) {
        await assert.rejects(
          verifyAuthenticationResponse({ ...options, credential, ...invalid }),
        );
      }
      const r = await verifyAuthenticationResponse({ ...options, credential });
      assert.ok(r.verified);
      credential.counter = r.authenticationInfo.newCounter;
      verified.set(response.id, (verified.get(response.id) ?? 0) + 1);
    }
    await route.fulfill({ body: "ok" });
  });
  if (physical) {
    await page.goto(origin);
    await page.bringToFront();
    console.log("Ready for two physical keys");
    await page
      .getByRole("heading", { name: "Both keys unlocked the mailbox" })
      .waitFor({ timeout: 900000 });
    const state = await page.evaluate(() =>
      JSON.parse(sessionStorage.getItem("test")),
    );
    assert.equal(state.verified.length, 2);
    assert.equal(state.verified[0], state.verified[1]);
    verifyPair(state.ids);
    console.log("Two physical credential checks passed");
    await page.waitForTimeout(5000);
  } else {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const add = async (hasPrf) =>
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
    const active = (authenticatorId, enabled) =>
      cdp.send("WebAuthn.setAutomaticPresenceSimulation", {
        authenticatorId,
        enabled,
      });
    await page.goto(origin);
    await page.waitForFunction(() => !!window.archive);
    await page.evaluate((k) => window.archive(k), key);
    console.log(await page.locator("output").textContent());
    const unsupported = await add(false);
    await assert.rejects(
      page.evaluate(() => window.enroll()),
      /PRF unavailable/,
    );
    await cdp.send("WebAuthn.removeVirtualAuthenticator", {
      authenticatorId: unsupported,
    });
    const first = await add(true);
    // Simulate cancellation after the verifier has recorded a registration.
    await page.evaluate(() => {
      const get = navigator.credentials.get;
      navigator.credentials.get = async function (...args) {
        navigator.credentials.get = get;
        throw Error("interrupted assertion");
      };
    });
    await assert.rejects(
      page.evaluate(() => window.enroll()),
      /interrupted assertion/,
    );
    const a = await page.evaluate(() => window.enroll());
    await active(first, false);
    const second = await add(true);
    const b = await page.evaluate(() => window.enroll());
    assert.notEqual(a, b);
    await checkRequests();
    await page.reload();
    await page.waitForFunction(() => !!window.unlock);
    const pub = await page.evaluate((id) => window.unlock(id), b);
    await active(second, false);
    await active(first, true);
    assert.equal(await page.evaluate((id) => window.unlock(id), a), pub);
    await checkRequests();
    assert.equal(credentials.size, 3);
    verifyPair([a, b]);
    console.log("Two virtual credentials verified after reload");
  }
} finally {
  await browser.close();
}
