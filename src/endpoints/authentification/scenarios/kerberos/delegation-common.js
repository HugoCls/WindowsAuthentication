// Partagé entre les trois situations de délégation Kerberos (§6, P3) : délégation non contrainte,
// délégation contrainte (S4U2Self + S4U2Proxy) et RBCD. Les trois reposent sur les mêmes
// primitives que les autres situations Kerberos (§7.3) et sur le même interrupteur « Compte
// sensible » (§8), d'où ce module commun, les noms exportés doivent rester uniques dans tout le
// projet, build.mjs concatène les sources (§3).
import { aesCtsHmacSha1Decrypt, aesCtsHmacSha1Encrypt, rc4HmacDecrypt, rc4HmacEncrypt } from "../../../../shared/crypto/kerberos.js";
import { KERBEROS_VARIANT_INFO } from "./variants.js";

export function delegEncrypt(variant) {
  return variant === "rc4" ? rc4HmacEncrypt : aesCtsHmacSha1Encrypt;
}

export function delegDecrypt(variant) {
  return variant === "rc4" ? rc4HmacDecrypt : aesCtsHmacSha1Decrypt;
}

export function delegConfLen(variant) {
  return variant === "rc4" ? 8 : 16;
}

// Nom de fonction concret en texte brut, pour les info-bulles d'enveloppe et les libellés de
// calcul (§5.10 : plus de E(K, ku, M) générique quand l'etype est connu).
export function delegCipherPlain(variant) {
  return variant === "rc4" ? "RC4-HMAC" : KERBEROS_VARIANT_INFO[variant].cipherOp;
}

// Longueur de clé de l'etype courant : 16 o pour RC4-HMAC, sinon celle de la variante AES.
export function delegKeyLen(variant) {
  return variant === "rc4" ? 16 : KERBEROS_VARIANT_INFO[variant].keyLen;
}

// Aperçu court d'une valeur binaire, pour les contenus « simplifiés » sérialisés en texte
// (§10.2 : les structures chiffrées ne sont pas du DER exact).
export function delegPreview(bytes) {
  return Array.from(bytes.slice(0, 4))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function delegVariants() {
  return [
    { id: "rc4", label: "RC4-HMAC" },
    { id: "aes128", label: "AES128" },
    { id: "aes256", label: "AES256" },
  ];
}

// Interrupteur « Compte sensible » (§8), identique dans les trois situations : c'est la
// contre-mesure commune à toutes les formes de délégation, donc le même id et le même texte
// partout (un id de réglage garde toujours le même sens, §6).
export function delegSensitiveToggle(extra = "") {
  return {
    id: "comptesensible",
    title: "Compte sensible",
    doc: "protected_users",
    note:
      "Le drapeau « le compte est sensible et ne peut pas être délégué » (NOT_DELEGATED), posé directement ou par appartenance au groupe Protected Users, interdit au KDC d'émettre pour ce compte un ticket transférable. Sans ticket transférable, aucune délégation ne peut le reprendre." +
      (extra ? ` ${extra}` : ""),
    default: "non",
    states: [
      { id: "non", label: "non", effect: "Le compte d'alice est délégable : la séquence se déroule jusqu'au bout." },
      { id: "oui", label: "oui", effect: "Pas de ticket transférable pour alice : le KDC refuse (KDC_ERR_BADOPTION, 0xd)." },
    ],
  };
}
