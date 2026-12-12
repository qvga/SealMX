import { checkFrame, checkTar } from "./format.js";
import { Decompress } from "fzstd";
import PostalMime from "postal-mime";
import { Decrypter } from "age-encryption";
self.onmessage = async ({ data: { identity, cipher, name } }) => {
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
    const m = await PostalMime.parse(raw, {
      maxNestingDepth: 24,
      maxHeadersSize: 131072,
      maxPartCount: 256,
      maxRfc822NestingDepth: 4,
    });
    postMessage({
      subject: m.subject || "(No subject)",
      from: m.from?.address || "Unknown sender",
      to: meta.rcpt_to.join(", "),
      date: meta.received_at,
      text: m.text || "No plain-text body available.",
    });
  } catch {
    postMessage({ error: true });
  }
};
