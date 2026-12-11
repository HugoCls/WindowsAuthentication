// PBKDF2 (RFC 8018), instancié avec HMAC-SHA1 (string-to-key AES de Kerberos, RFC 3962 annexe B,
// et cache de domaine DCC2, §15.2) et avec HMAC-SHA512 (master key DPAPI moderne, §15.3).
import { concatBytes, u32be, xorBytes } from "./bytes.js";
import { hmacSha1, hmacSha512 } from "./hmac.js";

const H_LEN = 20;

function pbkdf2Generic(prf, hLen, password, salt, iterations, dkLen) {
  const blocks = Math.ceil(dkLen / hLen);
  const out = new Uint8Array(blocks * hLen);
  for (let i = 1; i <= blocks; i++) {
    let u = prf(password, concatBytes(salt, u32be(i)));
    let t = u;
    for (let j = 1; j < iterations; j++) {
      u = prf(password, u);
      t = xorBytes(t, u);
    }
    out.set(t, (i - 1) * hLen);
  }
  return out.slice(0, dkLen);
}

export function pbkdf2(password, salt, iterations, dkLen) {
  return pbkdf2Generic(hmacSha1, H_LEN, password, salt, iterations, dkLen);
}

export function pbkdf2Sha512(password, salt, iterations, dkLen) {
  return pbkdf2Generic(hmacSha512, 64, password, salt, iterations, dkLen);
}
