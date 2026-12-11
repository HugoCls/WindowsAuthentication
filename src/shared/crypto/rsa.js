// RSA, signature PKCS#1 v1.5 avec SHA-256 (RFC 8017 §9.2, EMSA-PKCS1-v1_5). Sert aux CSR et
// certificats (§7.5) et à PKINIT en mode RSA. Les paires de clés de démonstration (CA, alice,
// KDC) sont générées une fois avec node:crypto et embarquées en hexadécimal (§3), étiquetées « démo ».
import { bigIntToBytes, bytesToBigInt, concatBytes, hexToBytes } from "./bytes.js";
import { modPow } from "./dh.js";
import { sha256 } from "./sha256.js";

// DigestInfo DER pour SHA-256 (RFC 8017 annexe B.1, OID 2.16.840.1.101.3.4.2.1), hors le hachage lui-même.
const SHA256_DIGEST_INFO_PREFIX = hexToBytes("3031300d060960864801650304020105000420");

function keyByteLength(n) {
  let bits = 0;
  let x = n;
  while (x > 0n) {
    bits++;
    x >>= 1n;
  }
  return Math.ceil(bits / 8);
}

export function rsaSign(privateKey, message) {
  const { n, d } = privateKey;
  const k = keyByteLength(n);
  const digestInfo = concatBytes(SHA256_DIGEST_INFO_PREFIX, sha256(message));
  const psLen = k - 3 - digestInfo.length;
  if (psLen < 8) throw new Error("rsaSign: clé trop courte pour ce hachage");
  const em = concatBytes(
    new Uint8Array([0x00, 0x01]),
    new Uint8Array(psLen).fill(0xff),
    new Uint8Array([0x00]),
    digestInfo
  );
  const m = bytesToBigInt(em);
  const s = modPow(m, d, n);
  return bigIntToBytes(s, k);
}

export function rsaVerify(publicKey, message, signature) {
  const { n, e } = publicKey;
  const k = keyByteLength(n);
  if (signature.length !== k) return false;
  const s = bytesToBigInt(signature);
  const m = modPow(s, e, n);
  const em = bigIntToBytes(m, k);
  const digestInfo = concatBytes(SHA256_DIGEST_INFO_PREFIX, sha256(message));
  const psLen = k - 3 - digestInfo.length;
  if (psLen < 8) return false;
  const expected = concatBytes(
    new Uint8Array([0x00, 0x01]),
    new Uint8Array(psLen).fill(0xff),
    new Uint8Array([0x00]),
    digestInfo
  );
  if (em.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < em.length; i++) diff |= em[i] ^ expected[i];
  return diff === 0;
}

// Chiffrement RSAES-PKCS1-v1_5 (RFC 8017 §7.2), pour le mode RSA de PKINIT (chiffrement de la
// reply key). Attention, `randomPadding` n'est pas facultatif au sens de la norme : sans lui, le
// bourrage vaut 0xFF partout, ce qui rend la démonstration reproductible (§3) mais n'est pas du
// PKCS#1 v1.5 conforme, lequel exige des octets non nuls aléatoires. À ne pas recopier ailleurs.
export function rsaEncrypt(publicKey, data, randomPadding) {
  const { n, e } = publicKey;
  const k = keyByteLength(n);
  const psLen = k - 3 - data.length;
  if (psLen < 8) throw new Error("rsaEncrypt: message trop long pour cette clé");
  const ps = randomPadding
    ? randomPadding.slice(0, psLen).map((b) => (b === 0 ? 1 : b))
    : new Uint8Array(psLen).fill(0xff);
  const em = concatBytes(new Uint8Array([0x00, 0x02]), ps, new Uint8Array([0x00]), data);
  const m = bytesToBigInt(em);
  const c = modPow(m, e, n);
  return bigIntToBytes(c, k);
}

export function rsaDecrypt(privateKey, ciphertext) {
  const { n, d } = privateKey;
  const k = keyByteLength(n);
  const c = bytesToBigInt(ciphertext);
  const m = modPow(c, d, n);
  const em = bigIntToBytes(m, k);
  if (em[0] !== 0x00 || em[1] !== 0x02) throw new Error("rsaDecrypt: bourrage invalide");
  let i = 2;
  while (i < em.length && em[i] !== 0x00) i++;
  if (i === em.length) throw new Error("rsaDecrypt: bourrage invalide");
  return em.slice(i + 1);
}
