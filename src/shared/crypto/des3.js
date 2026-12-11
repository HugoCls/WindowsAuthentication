// Triple DES EDE (NIST SP 800-67), mode CBC. Sert à DPAPI hérité, dont la master key est
// chiffrée en 3DES-CBC (§15.3) ; l'authentification, elle, n'utilise que du DES simple.
import { desDecryptBlock, desEncryptBlock } from "./des.js";
import { xorBytes } from "./bytes.js";

export function tripleDesEncryptBlock(key24, block8) {
  const k1 = key24.slice(0, 8);
  const k2 = key24.slice(8, 16);
  const k3 = key24.slice(16, 24);
  return desEncryptBlock(k3, desDecryptBlock(k2, desEncryptBlock(k1, block8)));
}

export function tripleDesDecryptBlock(key24, block8) {
  const k1 = key24.slice(0, 8);
  const k2 = key24.slice(8, 16);
  const k3 = key24.slice(16, 24);
  return desDecryptBlock(k1, desEncryptBlock(k2, desDecryptBlock(k3, block8)));
}

// CBC pleins blocs (pas de bourrage) : la longueur doit être un multiple de 8.
export function tripleDesCbcEncrypt(key24, iv8, plaintext) {
  if (plaintext.length % 8 !== 0) throw new Error("tripleDesCbcEncrypt: longueur non multiple de 8");
  const blocks = plaintext.length / 8;
  const out = new Uint8Array(plaintext.length);
  let prev = iv8;
  for (let i = 0; i < blocks; i++) {
    const enc = tripleDesEncryptBlock(key24, xorBytes(plaintext.slice(i * 8, i * 8 + 8), prev));
    out.set(enc, i * 8);
    prev = enc;
  }
  return out;
}

export function tripleDesCbcDecrypt(key24, iv8, ciphertext) {
  if (ciphertext.length % 8 !== 0) throw new Error("tripleDesCbcDecrypt: longueur non multiple de 8");
  const blocks = ciphertext.length / 8;
  const out = new Uint8Array(ciphertext.length);
  let prev = iv8;
  for (let i = 0; i < blocks; i++) {
    const block = ciphertext.slice(i * 8, i * 8 + 8);
    out.set(xorBytes(tripleDesDecryptBlock(key24, block), prev), i * 8);
    prev = block;
  }
  return out;
}
