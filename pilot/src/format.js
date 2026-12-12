function requireValid(value) {
  if (!value) throw Error("Invalid archive");
}

// Accept just one ordinary frame. Bound the decoder's history allocation before it reads the header.
export function checkFrame(data) {
  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  requireValid(v.getUint32(0, true) === 0xfd2fb528);
  const flags = data[4],
    single = flags & 32,
    kind = flags >>> 6;
  requireValid((flags & 31) === 0 && kind !== 3);
  let p = 5;
  if (!single) {
    const w = data[p++];
    requireValid(w <= 80); // up to 1 MiB
  }
  const bytes = kind === 2 ? 4 : kind === 1 ? 2 : single ? 1 : 0;
  const size =
    bytes === 4
      ? v.getUint32(p, true)
      : bytes === 2
        ? v.getUint16(p, true) + 256
        : bytes
          ? data[p]
          : 0;
  requireValid(size <= 10616832);
  p += bytes;
  for (let count = 0; count < 1024; count++) {
    requireValid(p + 3 <= data.length);
    const block = data[p] | (data[p + 1] << 8) | (data[p + 2] << 16);
    const type = (block >>> 1) & 3,
      n = block >>> 3;
    requireValid(type !== 3 && n <= 131072);
    p += 3 + (type === 1 ? 1 : n);
    if (block & 1) {
      requireValid(p === data.length);
      return size;
    }
  }
  throw Error("Too many blocks");
}

export function checkTar(data) {
  let pos = 0;
  const ascii = (b) => String.fromCharCode(...b);
  const zero = (b) => b.every((x) => x === 0);
  for (const name of ["message.eml", "envelope.json"]) {
    const h = data.subarray(pos, pos + 512);
    requireValid(
      h.length === 512 &&
        ascii(h.subarray(0, name.length)) === name &&
        zero(h.subarray(name.length, 100)),
    );
    requireValid(
      h[156] === 48 &&
        zero(h.subarray(157, 257)) &&
        ascii(h.subarray(257, 265)) === "ustar\x0000" &&
        zero(h.subarray(345)),
    );
    const size = ascii(h.subarray(124, 136)),
      checksum = ascii(h.subarray(148, 156));
    requireValid(
      /^[0-7]{11}\x00$/.test(size) && /^[0-7]{6}\x00 $/.test(checksum),
    );
    requireValid(
      h.reduce((sum, b, i) => sum + (i >= 148 && i < 156 ? 32 : b), 0) ===
        parseInt(checksum, 8),
    );
    const n = parseInt(size, 8);
    requireValid(n <= (name === "message.eml" ? 10485760 : 65536));
    const end = pos + 512 + n;
    pos = Math.ceil(end / 512) * 512;
    requireValid(pos <= data.length && zero(data.subarray(end, pos)));
  }
  requireValid(pos + 1024 === data.length && zero(data.subarray(pos)));
}
