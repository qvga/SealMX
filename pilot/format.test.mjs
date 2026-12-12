import { checkTar, checkFrame } from "./src/format.js";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
const frame = execFileSync(
  "zstd",
  ["-q", "--no-check", "--stream-size=3", "-c"],
  { input: "abc" },
);
checkFrame(frame);
assert.throws(() => checkFrame(Buffer.concat([frame, frame])));
assert.throws(() => checkFrame(frame.subarray(0, -1)));
for (const header of [
  [0, 255],
  [4, 32],
  [160, 255, 255, 255, 127],
]) {
  assert.throws(() =>
    checkFrame(Uint8Array.from([40, 181, 47, 253, ...header, 1, 0, 0])),
  );
}
const tar = execFileSync("python3", [
  "-c",
  `
import tarfile,sys
with tarfile.open(fileobj=sys.stdout.buffer,mode="w|",format=tarfile.USTAR_FORMAT) as t:
    for name in ["message.eml","envelope.json"]:
        t.addfile(tarfile.TarInfo(name))
`,
]).subarray(0, 2048);
checkTar(tar);
assert.throws(() => checkTar(Buffer.concat([tar, tar])));
for (const i of [0, 104, 149, 156, 512, 2047]) {
  const copy = Buffer.from(tar);
  copy[i] ^= 1;
  assert.throws(() => checkTar(copy));
}
