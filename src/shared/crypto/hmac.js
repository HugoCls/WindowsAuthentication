// HMAC générique (RFC 2104), instancié pour MD5, SHA-1, SHA-256 et SHA-512.
import { concatBytes, padBytes, xorBytes } from "./bytes.js";
import { md5 } from "./md5.js";
import { sha1 } from "./sha1.js";
import { sha256 } from "./sha256.js";
import { sha512 } from "./sha512.js";

// Taille de bloc de la fonction de hachage, pas une constante globale : 64 octets pour MD5,
// SHA-1 et SHA-256, mais 128 pour SHA-512 (FIPS 180-4), s'en tenir à 64 donnerait un
// HMAC-SHA512 faux, utilisé par DPAPI moderne (§15).
function hmac(hashFn, key, message, blockSize = 64) {
  let k = key.length > blockSize ? hashFn(key) : key;
  k = padBytes(k, blockSize, 0);
  const ipad = new Uint8Array(blockSize).fill(0x36);
  const opad = new Uint8Array(blockSize).fill(0x5c);
  const inner = hashFn(concatBytes(xorBytes(k, ipad), message));
  return hashFn(concatBytes(xorBytes(k, opad), inner));
}

export function hmacMd5(key, message) {
  return hmac(md5, key, message);
}

export function hmacSha1(key, message) {
  return hmac(sha1, key, message);
}

export function hmacSha256(key, message) {
  return hmac(sha256, key, message);
}

export function hmacSha512(key, message) {
  return hmac(sha512, key, message, 128);
}
