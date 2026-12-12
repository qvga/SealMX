import {
  generateIdentity,
  identityToRecipient,
  Encrypter,
  Decrypter,
} from "age-encryption";

const bytes = (s) => new TextEncoder().encode(s);
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const encode = (b) =>
  new Uint8Array(b).toBase64({ alphabet: "base64url", omitPadding: true });
const decode = (s) => Uint8Array.fromBase64(s, { alphabet: "base64url" });
const get = async (path) =>
  new Uint8Array(await (await fetch(path)).arrayBuffer());
const requireOk = (value) => {
  if (!value) throw Error("verification failed");
};
let data;
const { instance } = await WebAssembly.instantiate(await get("/probe.wasm"), {
  host: {
    octet: (i) => data[i],
    render: (ok) =>
      (document.querySelector("output").textContent =
        ok === 1 ? "Archive verified" : "Archive rejected (" + ok + ")"),
  },
});

async function decrypt(identity, ciphertext) {
  const d = new Decrypter();
  d.addIdentity(identity);
  return d.decrypt(ciphertext);
}

window.archive = async (identity) => {
  for (const length of [65535, 65536, 65537, 131072, 131073]) {
    const encrypted = await get("/chunk-" + length);
    const result = await decrypt(identity, encrypted);
    requireOk(result.length === length && result.every((b) => b === 0x53));
    for (const cut of [1, 17]) {
      await decrypt(identity, encrypted.slice(0, -cut)).then(
        () => {
          throw Error("accepted truncated final chunk");
        },
        () => {},
      );
    }
  }
  const cipher = await get("/fixture");
  for (const [key, blob] of [
    [await generateIdentity(), cipher],
    [identity, cipher.slice(0, -1)],
    [identity, cipher.slice()],
  ]) {
    if (key === identity && blob.length === cipher.length)
      blob[blob.length - 1] ^= 1;
    await decrypt(key, blob).then(
      () => {
        throw Error("accepted invalid input");
      },
      () => {},
    );
  }
  data = await decrypt(identity, cipher);
  requireOk(instance.exports.check(data.length - 1) === -1);
  const status = instance.exports.check(data.length);
  if (status !== 1) throw Error("valid archive rejected with status " + status);
};

async function ceremony(create, slot, exclude = []) {
  const challenge = await get("/challenge");
  const common = {
    challenge,
    timeout: 120000,
    extensions: { prf: create ? {} : { eval: { first: decode(slot.salt) } } },
  };
  const c = create
    ? await navigator.credentials.create({
        publicKey: {
          ...common,
          excludeCredentials: exclude.map((id) => ({
            type: "public-key",
            id: decode(id),
          })),
          rp: { name: "SealMX test" },
          user: { id: random(32), name: "test", displayName: "Test" },
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -257 },
          ],
          authenticatorSelection: {
            userVerification: "required",
            authenticatorAttachment: "cross-platform",
            residentKey: "discouraged",
          },
        },
      })
    : await navigator.credentials.get({
        publicKey: {
          ...common,
          userVerification: "required",
          allowCredentials: [{ type: "public-key", id: decode(slot.id) }],
        },
      });
  const prf = c.getClientExtensionResults().prf;
  if (create ? !prf?.enabled : !prf?.results?.first)
    throw Error("PRF unavailable");
  const response = {};
  for (const field of create
    ? ["clientDataJSON", "attestationObject"]
    : ["clientDataJSON", "authenticatorData", "signature"]) {
    response[field] = encode(c.response[field]);
  }
  const reply = await fetch(create ? "/register" : "/verify", {
    method: "POST",
    body: JSON.stringify({
      id: c.id,
      rawId: c.id,
      type: c.type,
      response,
      clientExtensionResults: {},
    }),
  });
  requireOk(reply.ok);
  if (create) return c.id;
  const secret = new Uint8Array(prf.results.first);
  try {
    const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, [
      "deriveKey",
    ]);
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: decode(slot.salt),
        info: bytes("SealMX probe v1 identity"),
      },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    secret.fill(0);
  }
}

function params(slot) {
  return {
    name: "AES-GCM",
    iv: decode(slot.iv),
    additionalData: bytes(
      JSON.stringify([1, location.origin, slot.id, slot.recipient]),
    ),
  };
}

let identity;
window.enroll = async (exclude = []) => {
  const id = await ceremony(true, null, exclude);
  identity ??= await generateIdentity();
  const recipient = await identityToRecipient(identity);
  const slot = {
    id,
    recipient,
    salt: encode(random(32)),
    iv: encode(random(12)),
  };
  const key = await ceremony(false, slot);
  slot.wrap = encode(
    await crypto.subtle.encrypt(params(slot), key, bytes(identity)),
  );
  const e = new Encrypter();
  e.addRecipient(recipient);
  slot.message = encode(await e.encrypt("local message"));
  localStorage.setItem(id, JSON.stringify(slot));
  return id;
};

window.unlock = async (id) => {
  const slot = JSON.parse(localStorage.getItem(id));
  const key = await ceremony(false, slot);
  const plain = await crypto.subtle.decrypt(
    params(slot),
    key,
    decode(slot.wrap),
  );
  const recovered = new TextDecoder().decode(plain);
  new Uint8Array(plain).fill(0);
  requireOk((await identityToRecipient(recovered)) === slot.recipient);
  requireOk(
    new TextDecoder().decode(await decrypt(recovered, decode(slot.message))) ===
      "local message",
  );
  return slot.recipient;
};
