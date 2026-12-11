// MD4 (RFC 1320). Sert au NT hash : MD4(UTF-16LE(password)).
import { rotl32 } from "./bytes.js";

function f(x, y, z) {
  return ((x & y) | (~x & z)) >>> 0;
}
function g(x, y, z) {
  return ((x & y) | (x & z) | (y & z)) >>> 0;
}
function h(x, y, z) {
  return (x ^ y ^ z) >>> 0;
}

const REG_ORDER = [0, 3, 2, 1];
const PERM1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const PERM2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
const PERM3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
const SHIFT1 = [3, 7, 11, 19];
const SHIFT2 = [3, 5, 9, 13];
const SHIFT3 = [3, 9, 11, 15];

function round(s, X, perm, shiftCycle, constant, fn) {
  for (let step = 0; step < 16; step++) {
    const i = REG_ORDER[step % 4];
    const b = (i + 1) % 4;
    const c = (i + 2) % 4;
    const d = (i + 3) % 4;
    const val = (s[i] + fn(s[b], s[c], s[d]) + X[perm[step]] + constant) >>> 0;
    s[i] = rotl32(val, shiftCycle[step % 4]);
  }
}

function md4ProcessBlock(state, block /* 16 x uint32, LE */) {
  const s = state.slice();
  round(s, block, PERM1, SHIFT1, 0, f);
  round(s, block, PERM2, SHIFT2, 0x5a827999, g);
  round(s, block, PERM3, SHIFT3, 0x6ed9eba1, h);
  for (let i = 0; i < 4; i++) state[i] = (state[i] + s[i]) >>> 0;
}

export function md4(message) {
  const msgLen = message.length;
  const bitLen = msgLen * 8;
  // Padding : 0x80, zéros, longueur en bits sur 64 bits little-endian.
  const padLen = ((msgLen % 64) < 56 ? 56 - (msgLen % 64) : 120 - (msgLen % 64));
  const padded = new Uint8Array(msgLen + padLen + 8);
  padded.set(message, 0);
  padded[msgLen] = 0x80;
  // Longueur en bits, little-endian 64 bits (bitLen tient sur 53 bits max en JS, suffisant ici).
  let lo = bitLen >>> 0;
  let hi = Math.floor(bitLen / 0x100000000) >>> 0;
  const lenOffset = padded.length - 8;
  padded[lenOffset] = lo & 0xff;
  padded[lenOffset + 1] = (lo >>> 8) & 0xff;
  padded[lenOffset + 2] = (lo >>> 16) & 0xff;
  padded[lenOffset + 3] = (lo >>> 24) & 0xff;
  padded[lenOffset + 4] = hi & 0xff;
  padded[lenOffset + 5] = (hi >>> 8) & 0xff;
  padded[lenOffset + 6] = (hi >>> 16) & 0xff;
  padded[lenOffset + 7] = (hi >>> 24) & 0xff;

  const state = new Uint32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
  const block = new Uint32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let w = 0; w < 16; w++) {
      const o = off + w * 4;
      block[w] =
        (padded[o] | (padded[o + 1] << 8) | (padded[o + 2] << 16) | (padded[o + 3] << 24)) >>> 0;
    }
    md4ProcessBlock(state, block);
  }

  const out = new Uint8Array(16);
  for (let i = 0; i < 4; i++) {
    out[i * 4] = state[i] & 0xff;
    out[i * 4 + 1] = (state[i] >>> 8) & 0xff;
    out[i * 4 + 2] = (state[i] >>> 16) & 0xff;
    out[i * 4 + 3] = (state[i] >>> 24) & 0xff;
  }
  return out;
}
