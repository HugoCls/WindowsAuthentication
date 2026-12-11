// Utilitaires d'octets : conversions, concaténation, comparaison.
// Toutes les primitives crypto du projet manipulent des Uint8Array.

export function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0) throw new Error("hexToBytes: longueur impaire");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function utf8ToBytes(str) {
  return new TextEncoder().encode(str);
}

export function utf16leToBytes(str) {
  const out = new Uint8Array(str.length * 2);
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    out[i * 2] = code & 0xff;
    out[i * 2 + 1] = (code >> 8) & 0xff;
  }
  return out;
}

export function asciiToBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

// ASCII suivi de l'octet nul final : les constantes des algorithmes de la SAM, de NTDS.dit et
// des secrets LSA entrent dans les condensats avec leur terminateur de chaîne C (§15.1).
export function asciiZToBytes(str) {
  const out = new Uint8Array(str.length + 1);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

export function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function zeros(n) {
  return new Uint8Array(n);
}

export function xorBytes(a, b) {
  if (a.length !== b.length) throw new Error("xorBytes: longueurs différentes");
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function truncate(bytes, n) {
  return bytes.slice(0, n);
}

export function padBytes(bytes, len, fill = 0) {
  if (bytes.length >= len) return bytes.slice(0, len);
  const out = new Uint8Array(len).fill(fill);
  out.set(bytes, 0);
  return out;
}

// Entier 32 bits, little-endian / big-endian.
export function u16le(n) {
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff]);
}

export function u32le(n) {
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}

export function u32be(n) {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

export function rotl32(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

export function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

// Conversions BigInt <-> octets (big-endian), utilisées par dh.js, rsa.js et kerberos.js (n-fold).
export function bytesToBigInt(bytes) {
  let x = 0n;
  for (const b of bytes) x = (x << 8n) | BigInt(b);
  return x;
}

export function bigIntToBytes(x, len) {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}
