import { mimeEvidence, senderAddress } from "./evidence.js";
import { checkFrame, checkTar } from "./format.js";
import { Decompress } from "fzstd";
import PostalMime from "postal-mime";
import { Decrypter } from "age-encryption";
self.onmessage = async ({ data: { identity, cipher, name, summary } }) => {
  try {
    const d = new Decrypter();
    d.addIdentity(identity);
    const packed = await d.decrypt(cipher);
    const expected = checkFrame(packed);
    const output = new Uint8Array(10616832);
    let used = 0;
    const stream = new Decompress((chunk) => {
      if (used + chunk.length > output.length) throw Error();
      output.set(chunk, used);
      used += chunk.length;
    });
    stream.push(packed, true);
    const input = output.subarray(0, used);
    if (expected && expected !== used) throw Error();
    checkTar(input);
    const parts = [new Uint8Array(10 << 20), new Uint8Array(65536)];
    let length = 0;
    const { instance } = await WebAssembly.instantiate(
      await (await fetch("/reader.wasm")).arrayBuffer(),
      {
        host: {
          octet: (i) => input[i],
          output: (part, i, v) => {
            parts[part][i] = v;
            if (part) length = i + 1;
          },
        },
      },
    );
    const size = instance.exports.read(input.length);
    if (size < 0) throw Error("wasm archive");
    const raw = parts[0].subarray(0, size);
    const meta = JSON.parse(
      new TextDecoder().decode(parts[1].subarray(0, length)),
    );
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", raw),
    ).toHex();
    if (
      meta.schema_version !== 1 ||
      meta.message_id + ".tar.zst.age" !== name ||
      meta.message_size !== size ||
      meta.message_sha256 !== digest
    )
      throw Error();
    const message = {
      to: meta.rcpt_to.join(", "),
      date: meta.received_at,
      size,
      tls: meta.tls_version,
      sender: meta.mail_from,
    };
    if (!summary) Object.assign(message, {
      digest, tlsUsed: meta.tls_used, cipher: meta.tls_cipher, group: meta.tls_group,
      ip: meta.remote_ip, helo: meta.helo, recipientCount: meta.rcpt_to.length,
      authentication: meta.authentication,
    });
    // A MIME parser failure must not prevent inspection of authenticated raw bytes.
    try {
      const m = await PostalMime.parse(raw.slice(), {
        maxNestingDepth: 24,
        maxHeadersSize: 131072,
        maxPartCount: 256,
        maxRfc822NestingDepth: 4,
      });
      if (!summary) Object.assign(message, mimeEvidence(m.headers), {
        attachmentCount: m.attachments.length,
      });
      const addresses = (xs) =>
        (xs || [])
          .map((x) => x.address || x.name)
          .filter(Boolean)
          .join(", ");
      Object.assign(message, {
        subject: (m.subject || "(No subject)").slice(0, 2000),
        from: senderAddress(m.from),
        display: m.from?.name?.slice(0, 200),
        visibleTo: addresses(m.to),
        cc: addresses(m.cc),
        reply: addresses(m.replyTo),
        text: summary
          ? (m.text || "").slice(0, 250)
          : m.text ||
            "No plain-text body available. View source to inspect the original message.",
        files: summary
          ? []
          : m.attachments.map((x) => ({
              filename: x.filename || "attachment",
              type: x.mimeType,
              bytes: new Uint8Array(x.content),
            })),
        attached: m.attachments.length > 0,
      });
    } catch {
      Object.assign(message, {
        subject: "Unparsed message",
        from: "Unknown sender",
        text: "Unable to parse MIME. View source for the original message.",
        files: [],
      });
    }
    if (!summary) message.raw = raw.slice();
    postMessage(message);
  } catch {
    postMessage({ error: true });
  }
};
