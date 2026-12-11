// SHA-1 (FIPS 180-4). Sert à HMAC-SHA1 (AES-CTS-HMAC-SHA1, PBKDF2, n-fold-dérivés).
import { rotl32 } from "./bytes.js";

export function sha1(message) {
  const msgLen = message.length;
  const bitLen = msgLen * 8;
  const padLen = (msgLen % 64) < 56 ? 56 - (msgLen % 64) : 120 - (msgLen % 64);
  const padded = new Uint8Array(msgLen + padLen + 8);
  padded.set(message, 0);
  padded[msgLen] = 0x80;
  let lo = bitLen >>> 0;
  let hi = Math.floor(bitLen / 0x100000000) >>> 0;
  const lenOffset = padded.length - 8;
  // Longueur en bits, big-endian 64 bits.
  padded[lenOffset] = (hi >>> 24) & 0xff;
  padded[lenOffset + 1] = (hi >>> 16) & 0xff;
  padded[lenOffset + 2] = (hi >>> 8) & 0xff;
  padded[lenOffset + 3] = hi & 0xff;
  padded[lenOffset + 4] = (lo >>> 24) & 0xff;
  padded[lenOffset + 5] = (lo >>> 16) & 0xff;
  padded[lenOffset + 6] = (lo >>> 8) & 0xff;
  padded[lenOffset + 7] = lo & 0xff;

  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);

  for (let off = 0; off < padded.length; off += 64) {
    for (let t = 0; t < 16; t++) {
      const o = off + t * 4;
      w[t] =
        ((padded[o] << 24) | (padded[o + 1] << 16) | (padded[o + 2] << 8) | padded[o + 3]) >>> 0;
    }
    for (let t = 16; t < 80; t++) {
      w[t] = rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let t = 0; t < 80; t++) {
      let f, k;
      if (t < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (t < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (t < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = (rotl32(a, 5) + (f >>> 0) + e + k + w[t]) >>> 0;
      e = d;
      d = c;
      c = rotl32(b, 30);
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  const out = new Uint8Array(20);
  const state = [h0, h1, h2, h3, h4];
  for (let i = 0; i < 5; i++) {
    out[i * 4] = (state[i] >>> 24) & 0xff;
    out[i * 4 + 1] = (state[i] >>> 16) & 0xff;
    out[i * 4 + 2] = (state[i] >>> 8) & 0xff;
    out[i * 4 + 3] = state[i] & 0xff;
  }
  return out;
}
