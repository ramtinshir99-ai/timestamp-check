// Checks a Timestamp Camera proof. No server is involved: everything runs in the browser.
// Proof layout (big-endian): version(1) flags(1) time(4, seconds) lat(4) lon(4) picture(8) keyId(8) signature(64)

export const NO_POSITION = -2147483648;

export function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64ToBytes(s) {
  return b64urlToBytes(s);
}

const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

export function parseProof(bytes) {
  if (bytes.length !== 94 || bytes[0] !== 1) throw new Error("This is not a Timestamp Camera proof.");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const lat = dv.getInt32(6), lon = dv.getInt32(10);
  return {
    gpsTime: (bytes[1] & 1) === 1,
    timeSec: dv.getUint32(2),
    lat: lat === NO_POSITION ? null : lat / 1e6,
    lon: lon === NO_POSITION ? null : lon / 1e6,
    picture: bytes.slice(14, 22),
    keyId: hex(bytes.slice(22, 30)),
    signed: bytes.slice(0, 30),
    signature: bytes.slice(30, 94),
  };
}

// result.status: "genuine" | "unknown-key" | "bad-signature"
export async function checkProof(bytes, keys, subtle = globalThis.crypto.subtle) {
  const p = parseProof(bytes);
  const entry = (keys || []).find((k) => k.id === p.keyId);
  if (!entry) return { status: "unknown-key", proof: p };
  const key = await subtle.importKey("spki", b64ToBytes(entry.spki), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, p.signature, p.signed);
  return { status: ok ? "genuine" : "bad-signature", proof: p, keyName: entry.name };
}

// 64-bit picture fingerprint from a 576 x 512 RGBA image (same method as the app).
export function pictureHash(rgba) {
  const W = 576;
  const lum = [];
  for (let cy = 0; cy < 8; cy++) {
    lum.push([]);
    for (let cx = 0; cx < 9; cx++) {
      let sum = 0;
      for (let y = cy * 64; y < cy * 64 + 64; y++) {
        for (let x = cx * 64; x < cx * 64 + 64; x++) {
          const i = (y * W + x) * 4;
          sum += (rgba[i] * 299 + rgba[i + 1] * 587 + rgba[i + 2] * 114) / 1000;
        }
      }
      lum[cy].push(sum / 4096);
    }
  }
  const out = new Uint8Array(8);
  for (let y = 0; y < 8; y++) {
    for (let x = 0; x < 8; x++) {
      if (lum[y][x] > lum[y][x + 1]) {
        const idx = y * 8 + x;
        out[idx >> 3] |= 0x80 >> (idx & 7);
      }
    }
  }
  return out;
}

export function hamming(a, b) {
  let d = 0;
  for (let i = 0; i < 8; i++) {
    let v = a[i] ^ b[i];
    while (v) { d += v & 1; v >>= 1; }
  }
  return d;
}

// 0-12 differences out of 64 = same picture; 13-20 = unsure; above = a different picture.
export function pictureVerdict(d) {
  return d <= 12 ? "match" : d <= 20 ? "unsure" : "different";
}
