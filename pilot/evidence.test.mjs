import assert from "node:assert/strict";
import { evidence, mimeEvidence, senderAddress } from "./src/evidence.js";
const old = {
  size: 1025, recipientCount: 2, ip: "2001:db8::1", digest: "abc",
  ...mimeEvidence([
    { key: "authentication-results", value: "forged; dkim=pass; spf=pass" },
    { key: "dkim-signature", value: "fake" },
  ]),
};
assert.deepEqual(evidence(old).tags, ["TLS unknown", "2 KiB"]);
const rows = Object.fromEntries(evidence(old).rows);
assert.equal(rows.Peer, "IPv6 · 2001:db8::1");
assert.equal(rows.DKIM, "Signature present · unverified");
assert.equal(rows.Attachments, "Unknown");
assert.equal(evidence({ ...old, tlsUsed: false }).tags[0], "No TLS");
const current = {
  ...old, tls: "TLS 1.3", attachmentCount: 2,
  authentication: {
    spf: { result: "fail", identity: "HELO", domain: "forwarder.test" },
    dkim: [
      { result: "pass", domain: "sender.test", selector: "one", algorithm: "ed25519-sha256" },
      { result: "temperror", domain: "other.test" },
    ],
    dmarc: { result: "pass", dkim: "pass", domain: "sender.test", policy: "reject", effective: "reject" },
    arc: { result: "pass", sets: 2 },
  },
};
const checked = evidence(current);
assert.deepEqual(checked.tags, ["TLS 1.3", "DMARC pass · sender.test", "2 KiB"]);
// A third-party signature must name its own domain next to the visible sender.
const unaligned = evidence({ ...current, authentication: {
  dkim: [{ result: "pass", domain: "signer.test" }], dmarc: { result: "none" },
} });
assert.equal(unaligned.tags[1], "DKIM pass · signer.test");
// A long name must keep its registrable end, where the real owner is visible.
const padded = evidence({ ...current, authentication: {
  dmarc: { result: "pass", domain: "bank.test." + "a".repeat(80) + ".attacker.test" },
} });
assert.match(padded.tags[1], /^DMARC pass · …a+\.attacker\.test$/);
assert.equal(evidence({ ...current, authentication: { dmarc: { result: "fail" } } }).tags[1], "DMARC fail");
assert.deepEqual(checked.rows.filter(([k]) => k === "DKIM").map(([,v])=>v),
  ["pass · sender.test · s=one · ed25519-sha256", "temporary error · other.test"]);
assert.match(Object.fromEntries(checked.rows).DMARC, /aligned DKIM/);
assert.match(Object.fromEntries(checked.rows).SPF, /fail · HELO/);
for (const [type, expected] of [
  ['multipart/encrypted; protocol="application/pgp-encrypted"', "PGP/MIME encrypted"],
  ["multipart/signed; protocol=application/pgp-signature", "PGP/MIME signed"],
  ['multipart/signed; protocol="application/pkcs7-signature"', "S/MIME signed"],
  ["application/pkcs7-mime; smime-type=enveloped-data", "S/MIME encrypted"],
  ["application/x-pkcs7-mime; smime-type=signed-data", "S/MIME signed"],
  ["application/pkcs7-mime", "S/MIME"],
  ["text/plain; name=application/pgp-signature", undefined],
]) {
  assert.equal(mimeEvidence([{key:"content-type", value:type}]).wrapper, expected);
}
assert.equal(senderAddress({ address: "a@b.test", name: "A" }), "a@b.test");
assert.equal(senderAddress({ address: "", name: "x@a.test via List <list@b.test>" }), "Unclear sender address");
assert.equal(senderAddress(undefined), "Unknown sender");
