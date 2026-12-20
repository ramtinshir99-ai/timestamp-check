import { webcrypto as crypto } from "node:crypto";
import { checkProof, pictureHash, hamming, pictureVerdict, parseProof } from "./verify.js";
const subtle = crypto.subtle;
const kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const spki = new Uint8Array(await subtle.exportKey("spki", kp.publicKey));
const kid = new Uint8Array(await subtle.digest("SHA-256", spki)).slice(0, 8);
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
function build(time, lat, lon, pic) {
  const h = new Uint8Array(30), dv = new DataView(h.buffer);
  h[0] = 1; h[1] = 1; dv.setUint32(2, time); dv.setInt32(6, Math.round(lat * 1e6)); dv.setInt32(10, Math.round(lon * 1e6));
  h.set(pic, 14); h.set(kid, 22);
  return h;
}
const pic = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
const head = build(1797746643, 49.2827, -123.1207, pic);
const sig = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, head));
const all = new Uint8Array(94); all.set(head); all.set(sig, 30);
const keys = [{ id: hex(kid), name: "Test phone", spki: Buffer.from(spki).toString("base64") }];
let r = await checkProof(all, keys, subtle);
console.log("genuine:", r.status, r.keyName, r.proof.timeSec, r.proof.lat, r.proof.lon);
if (r.status !== "genuine") process.exit(1);
// someone changes the time by one hour
const bad = all.slice(); new DataView(bad.buffer).setUint32(2, 1797746643 + 3600);
r = await checkProof(bad, keys, subtle); console.log("changed time:", r.status); if (r.status !== "bad-signature") process.exit(1);
// changed place
const bad2 = all.slice(); new DataView(bad2.buffer).setInt32(6, 50000000);
r = await checkProof(bad2, keys, subtle); console.log("changed place:", r.status); if (r.status !== "bad-signature") process.exit(1);
// unknown key
r = await checkProof(all, [], subtle); console.log("unknown key:", r.status); if (r.status !== "unknown-key") process.exit(1);
// picture hash: same picture with noise stays close, different picture is far
function img(seed, noise) { const a = new Uint8ClampedArray(576 * 512 * 4); let s = seed;
  for (let y = 0; y < 512; y++) for (let x = 0; x < 576; x++) { const i = (y * 576 + x) * 4;
    const base = 128 + 100 * Math.sin(x / 40 + seed) * Math.cos(y / 55 + seed * 2);
    const v = Math.max(0, Math.min(255, base + (noise ? (Math.random() - .5) * noise : 0)));
    a[i] = v; a[i + 1] = v * 0.9; a[i + 2] = v * 0.8; a[i + 3] = 255; } return a; }
const a = pictureHash(img(1, 0)), b = pictureHash(img(1, 30)), c = pictureHash(img(7, 0));
console.log("same picture + noise:", hamming(a, b), pictureVerdict(hamming(a, b)));
console.log("different picture:", hamming(a, c), pictureVerdict(hamming(a, c)));
