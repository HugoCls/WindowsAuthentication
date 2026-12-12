// DPAPI (§15.3) : master key d'un utilisateur, clé d'un blob, et sauvegarde de domaine.
//
// Le nombre d'itérations et l'algorithme de condensat ne sont pas des constantes à deviner : ils
// sont inscrits dans le fichier de master key lui-même. Les deux valeurs par défaut ci-dessous
// sont celles des deux générations (SHA-1/3DES, puis SHA-512/AES) et restent paramétrables ;
// la structure binaire exacte du fichier n'est pas détaillée (§12, marqué simplifié).
import { bytesEqual, bytesToHex, concatBytes, utf16leToBytes, zeros } from "./bytes.js";
import { sha1 } from "./sha1.js";
import { hmacSha1, hmacSha256, hmacSha512 } from "./hmac.js";
import { pbkdf2, pbkdf2Sha512 } from "./pbkdf2.js";
import { tripleDesCbcDecrypt, tripleDesCbcEncrypt } from "./des3.js";
import { aesCbcDecrypt, aesCbcEncrypt } from "./aes.js";
import { rsaDecrypt, rsaEncrypt } from "./rsa.js";

export const DPAPI_ITERATIONS_LEGACY = 4000;
export const DPAPI_ITERATIONS_MODERN = 8000;

// Mémoïsation des dérivations : une étape de scénario dérive la même clé jusqu'à trois fois
// (chiffrer la valeur de démonstration, l'afficher, la déchiffrer), et l'interface reconstruit
// les étapes à chaque réglage. Quelques milliers d'itérations de PBKDF2 suffisent à rendre cela
// sensible : le cache garde les dernières dérivations, bornées pour ne pas enfler.
const DERIVATION_CACHE = new Map();

function memoizeDerivation(tag, userKey, salt, iterations, compute) {
  const key = `${tag}|${bytesToHex(userKey)}|${bytesToHex(salt)}|${iterations}`;
  const hit = DERIVATION_CACHE.get(key);
  if (hit) return hit;
  const value = compute();
  if (DERIVATION_CACHE.size > 24) DERIVATION_CACHE.clear();
  DERIVATION_CACHE.set(key, value);
  return value;
}

// Pré-clé : le mot de passe de l'utilisateur passe d'abord par SHA-1. C'est le seul endroit où
// le mot de passe entre en jeu : tout le reste de DPAPI en découle.
export function dpapiUserPreKey(password) {
  return sha1(utf16leToBytes(password));
}

// Machine : la pré-clé n'est pas à calculer, elle est déjà là. Le secret LSA DPAPI_SYSTEM
// contient deux blocs de 20 octets, la taille d'un SHA-1, donc d'une pré-clé : le premier pour le
// contexte machine, le second pour le contexte utilisateur de SYSTEM (§15.2). Aucun hachage ne
// s'applique, ils prennent directement la place du SHA-1 du mot de passe d'un utilisateur.
export function dpapiSystemPreKeys(systemSecret) {
  return { machine: systemSecret.slice(0, 20), user: systemSecret.slice(20, 40) };
}

// Puis le SID du propriétaire entre dans la dérivation, par un HMAC-SHA1 (étape ajoutée le
// 11 décembre 2026 : elle manquait, et c'est elle qui explique pourquoi il faut connaître le SID
// pour ouvrir une master key, et pourquoi deux comptes de même mot de passe n'ont pas la même
// clé). Le SID est écrit en UTF-16LE avec son caractère nul final.
export function dpapiPreKeyWithSid(preKey, sid) {
  // Le caractère nul final est écrit en octets (deux zéros en UTF-16LE) plutôt qu'en littéral.
  return hmacSha1(preKey, concatBytes(utf16leToBytes(sid), zeros(2)));
}

// Les fonctions ci-dessous prennent `userKey`, la sortie de dpapiPreKeyWithSid(), et non le
// SHA-1 nu du mot de passe : le PBKDF2 s'applique à la clé déjà liée au SID du propriétaire.
export function dpapiMasterKeyKeyLegacy(userKey, salt, iterations = DPAPI_ITERATIONS_LEGACY) {
  return memoizeDerivation("mk-legacy", userKey, salt, iterations, () => pbkdf2(userKey, salt, iterations, 24));
}

export function dpapiMasterKeyKeyModern(userKey, salt, iterations = DPAPI_ITERATIONS_MODERN) {
  return memoizeDerivation("mk-modern", userKey, salt, iterations, () => pbkdf2Sha512(userKey, salt, iterations, 32));
}

export function dpapiDecryptMasterKeyLegacy(userKey, salt, iv, encryptedMasterKey, iterations) {
  return tripleDesCbcDecrypt(dpapiMasterKeyKeyLegacy(userKey, salt, iterations), iv, encryptedMasterKey);
}

export function dpapiEncryptMasterKeyLegacy(userKey, salt, iv, masterKey, iterations) {
  return tripleDesCbcEncrypt(dpapiMasterKeyKeyLegacy(userKey, salt, iterations), iv, masterKey);
}

export function dpapiDecryptMasterKeyModern(userKey, salt, iv, encryptedMasterKey, iterations) {
  return aesCbcDecrypt(dpapiMasterKeyKeyModern(userKey, salt, iterations), iv, encryptedMasterKey);
}

export function dpapiEncryptMasterKeyModern(userKey, salt, iv, masterKey, iterations) {
  return aesCbcEncrypt(dpapiMasterKeyKeyModern(userKey, salt, iterations), iv, masterKey);
}

// Clé de blob : dérivée de la master key et du sel propre au blob, plus l'entropie facultative
// fournie par l'application (c'est elle qui empêche un autre programme du même utilisateur de
// déchiffrer le blob, sans jamais être stockée à côté).
// La troncature à 32 octets n'est pas un raccourci : CryptDeriveKey rend le condensat tel quel
// quand il est déjà plus long que la clé demandée (64 o pour SHA-512, 32 o pour AES-256), et
// l'appelant le tronque. Pour cette génération, HMAC-SHA512(...)[0..32) est donc exact.
export function dpapiBlobKey(masterKey, blobSalt, entropy) {
  const material = entropy ? concatBytes(blobSalt, entropy) : blobSalt;
  return hmacSha512(masterKey, material).slice(0, 32);
}

export function dpapiProtectBlob(blobKey, iv, data) {
  const ciphertext = aesCbcEncrypt(blobKey, iv, data);
  const hmacTag = hmacSha256(blobKey, concatBytes(iv, ciphertext));
  return { ciphertext, hmacTag };
}

export function dpapiUnprotectBlob(blobKey, iv, ciphertext, hmacTag) {
  const expected = hmacSha256(blobKey, concatBytes(iv, ciphertext));
  return { plaintext: aesCbcDecrypt(blobKey, iv, ciphertext), valid: bytesEqual(expected, hmacTag) };
}

// Sauvegarde de domaine : la master key est aussi chiffrée pour la clé publique du contrôleur de
// domaine. C'est ce qui permet à un administrateur du domaine de déchiffrer n'importe quel blob
// DPAPI de n'importe quel utilisateur, sans son mot de passe.
export function dpapiBackupWithDcKey(dcPublicKey, masterKey, randomPadding) {
  return rsaEncrypt(dcPublicKey, masterKey, randomPadding);
}

export function dpapiRecoverWithDcKey(dcPrivateKey, encryptedMasterKey) {
  return rsaDecrypt(dcPrivateKey, encryptedMasterKey);
}
