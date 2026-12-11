// Partagé entre les situations Kerberos : variantes d'etype de la clé d'alice (§6) et dérivation
// de sa clé à partir du mot de passe (§7.1).
import { stringToKeyAes, stringToKeyRc4 } from "../../../../shared/crypto/kerberos.js";

// cipherOp : nom de fonction concret utilisé dans les formules et info-bulles à la place du
// générique E(K, ku, M) quand l'etype précis est connu (révision du 2 décembre 2026, §5.10).
export const KERBEROS_VARIANT_INFO = {
  rc4: { label: "RC4-HMAC (23)", keyId: "nt_alice", etype: 23, cipherOp: "RC4\\text{-}HMAC" },
  aes128: { label: "AES128-CTS-HMAC-SHA1-96 (17)", keyId: "aes128_alice", etype: 17, keyLen: 16, cipherOp: "AES128" },
  aes256: { label: "AES256-CTS-HMAC-SHA1-96 (18)", keyId: "aes256_alice", etype: 18, keyLen: 32, cipherOp: "AES256" },
};

export function deriveKerberosClientKey(variant, password, user, realm) {
  if (variant === "rc4") return stringToKeyRc4(password);
  const info = KERBEROS_VARIANT_INFO[variant];
  const salt = realm.toUpperCase() + user; // salt utilisateur (§7.1), casse du nom conservée
  return stringToKeyAes(password, salt, info.keyLen);
}
