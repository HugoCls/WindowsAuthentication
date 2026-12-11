// Primitives Kerberos : n-fold, DR/DK (RFC 3961 §5.1), string-to-key AES (RFC 3962 annexe B),
// dérivation Ke/Ki/Kc (RFC 3961 §5.3), chiffrement AES-CTS-HMAC-SHA1-96 et RC4-HMAC (RFC 4757).
import {
  bigIntToBytes,
  bytesToBigInt,
  concatBytes,
  truncate,
  u32be,
  utf16leToBytes,
  utf8ToBytes,
} from "./bytes.js";
import { aesCbcCtsDecrypt, aesCbcCtsEncrypt, aesEncryptBlock } from "./aes.js";
import { hmacMd5, hmacSha1 } from "./hmac.js";
import { md4 } from "./md4.js";
import { pbkdf2 } from "./pbkdf2.js";
import { rc4 } from "./rc4.js";
import { sha1 } from "./sha1.js";

function gcd(a, b) {
  while (b) [a, b] = [b, a % b];
  return a;
}

// Fait tourner (à droite, circulairement) un entier de l bits par r positions.
function rotrBits(value, l, r) {
  r = r % l;
  if (r === 0) return value;
  const mask = (1n << BigInt(l)) - 1n;
  const v = value & mask;
  const low = v & ((1n << BigInt(r)) - 1n);
  return ((v >> BigInt(r)) | (low << BigInt(l - r))) & mask;
}

// n-fold (RFC 3961 §5.1) : étire ou réduit `input` à `outLen` octets.
export function nfold(input, outLen) {
  const inLen = input.length;
  const l = inLen * 8;
  const nbits = outLen * 8;
  const g = gcd(l, nbits);
  const lcmBits = (l / g) * nbits;
  const numReps = lcmBits / l;

  const inVal = bytesToBigInt(input);

  let padded = 0n;
  for (let i = 0; i < numReps; i++) {
    const rotated = rotrBits(inVal, l, 13 * i);
    padded = (padded << BigInt(l)) | rotated;
  }

  const numChunks = lcmBits / nbits;
  const chunkMask = (1n << BigInt(nbits)) - 1n;
  const overflow = 1n << BigInt(nbits);
  let sum = 0n;
  for (let i = 0; i < numChunks; i++) {
    const shift = BigInt((numChunks - 1 - i) * nbits);
    const chunk = (padded >> shift) & chunkMask;
    sum += chunk;
    if (sum >= overflow) sum = (sum & chunkMask) + 1n;
  }
  while (sum >= overflow) sum = (sum & chunkMask) + 1n;

  return bigIntToBytes(sum, outLen);
}

// DR(key, constant) = k-truncate(E(K, n-fold(c,16)) ‖ E(K, E(K, n-fold(c,16))) ‖ …), AES uniquement (bloc 16 o).
export function dr(key, constant) {
  const keyLen = key.length; // 16 (AES128) ou 32 (AES256)
  let block = nfold(constant, 16);
  const out = [];
  let total = 0;
  while (total < keyLen) {
    block = aesEncryptBlock(key, block);
    out.push(block);
    total += 16;
  }
  return truncate(concatBytes(...out), keyLen);
}

// random-to-key est l'identité pour AES : DK = DR.
export function dk(key, constant) {
  return dr(key, constant);
}

// string-to-key AES (RFC 3962 annexe B) : PBKDF2-HMAC-SHA1(password, salt, 4096, keyLen) puis DK(tkey, "kerberos").
export function stringToKeyAes(password, salt, keyLen, iterations = 4096) {
  const tkey = pbkdf2(utf8ToBytes(password), utf8ToBytes(salt), iterations, keyLen);
  return dk(tkey, utf8ToBytes("kerberos"));
}

// string-to-key RC4 (etype 23) : simplement le NT hash.
export function stringToKeyRc4(password) {
  return md4(utf16leToBytes(password));
}

// octetstring2key (RFC 4556 §3.2.3.1) : dérive la reply key PKINIT à partir du secret DH
// (concaténé aux nonces côté appelant). random-to-key est l'identité pour AES.
export function octetString2Key(x, keyLen) {
  const blocks = [];
  let total = 0;
  for (let counter = 0; total < keyLen; counter++) {
    const block = sha1(concatBytes(new Uint8Array([counter & 0xff]), x));
    blocks.push(block);
    total += block.length;
  }
  return truncate(concatBytes(...blocks), keyLen);
}

// Sous-clés Ke, Ki, Kc (RFC 3961 §5.3) pour un key usage number donné.
export function deriveUsageKeys(baseKey, ku) {
  const kuBytes = u32be(ku);
  return {
    ke: dk(baseKey, concatBytes(kuBytes, new Uint8Array([0xaa]))),
    ki: dk(baseKey, concatBytes(kuBytes, new Uint8Array([0x55]))),
    kc: dk(baseKey, concatBytes(kuBytes, new Uint8Array([0x99]))),
  };
}

// AES-CTS-HMAC-SHA1-96 (RFC 3961 §5.3 + RFC 3962) : chiffrement etypes 17/18.
// `confounder` (16 octets) est fourni par l'appelant, via le PRNG à graine du projet (§3, §10.2).
export function aesCtsHmacSha1Encrypt(baseKey, ku, plaintext, confounder) {
  const { ke, ki } = deriveUsageKeys(baseKey, ku);
  const data = concatBytes(confounder, plaintext);
  const iv = new Uint8Array(16);
  const ciphertext = aesCbcCtsEncrypt(ke, iv, data);
  const checksum = truncate(hmacSha1(ki, data), 12);
  return concatBytes(ciphertext, checksum);
}

export function aesCtsHmacSha1Decrypt(baseKey, ku, blob) {
  const ciphertext = blob.slice(0, blob.length - 12);
  const checksum = blob.slice(blob.length - 12);
  const { ke, ki } = deriveUsageKeys(baseKey, ku);
  const iv = new Uint8Array(16);
  const data = aesCbcCtsDecrypt(ke, iv, ciphertext);
  const expected = truncate(hmacSha1(ki, data), 12);
  let diff = 0;
  for (let i = 0; i < 12; i++) diff |= expected[i] ^ checksum[i];
  if (diff !== 0) throw new Error("aesCtsHmacSha1Decrypt: somme de contrôle invalide");
  return data.slice(16); // retire le confounder
}

// Table de traduction du key usage number pour RC4-HMAC (RFC 4757 §5) : seul ku=3 diffère (T=8).
function rc4MessageType(ku) {
  return ku === 3 ? 8 : ku;
}

// RC4-HMAC (RFC 4757 §5), variante non-export (pas de réduction à 40 bits).
// `confounder` (8 octets) est fourni par l'appelant, via le PRNG à graine du projet (§3, §10.2).
export function rc4HmacEncrypt(key, ku, plaintext, confounder) {
  const tLe = new Uint8Array(4);
  const msgType = rc4MessageType(ku);
  tLe[0] = msgType & 0xff;
  tLe[1] = (msgType >>> 8) & 0xff;
  tLe[2] = (msgType >>> 16) & 0xff;
  tLe[3] = (msgType >>> 24) & 0xff;

  const k1 = hmacMd5(key, tLe);
  const k2 = k1;
  const data = concatBytes(confounder, plaintext);
  const checksum = hmacMd5(k2, data);
  const k3 = hmacMd5(k1, checksum);
  const encrypted = rc4(k3, data);
  return concatBytes(checksum, encrypted);
}

export function rc4HmacDecrypt(key, ku, blob) {
  const checksum = blob.slice(0, 16);
  const encrypted = blob.slice(16);
  const msgType = rc4MessageType(ku);
  const tLe = new Uint8Array(4);
  tLe[0] = msgType & 0xff;
  tLe[1] = (msgType >>> 8) & 0xff;
  tLe[2] = (msgType >>> 16) & 0xff;
  tLe[3] = (msgType >>> 24) & 0xff;

  const k1 = hmacMd5(key, tLe);
  const k2 = k1;
  const k3 = hmacMd5(k1, checksum);
  const data = rc4(k3, encrypted);
  const expected = hmacMd5(k2, data);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= expected[i] ^ checksum[i];
  if (diff !== 0) throw new Error("rc4HmacDecrypt: somme de contrôle invalide");
  return data.slice(8); // retire le confounder
}
