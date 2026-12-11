// Secrets au repos dans les magasins Windows (§15.1) : bootkey (SYSKEY), clé de magasin
// (hbootkey de la SAM, clé LSA, PEK de NTDS.dit) et chiffrement d'un hash par RID.
//
// Les trois magasins partagent la même FORME : une clé aléatoire propre au magasin, rangée
// chiffrée sous le bootkey de la machine, puis des enregistrements chiffrés sous cette clé.
// C'est le fait marquant à faire passer, et la raison pour laquelle copier une seule ruche ne
// suffit jamais. En revanche, ce ne sont pas les mêmes FONCTIONS d'un magasin à l'autre : la SAM
// emploie un MD5 unique avec deux constantes de chaîne, le LSA et NTDS.dit un condensat du sel
// répété 1000 fois (voir plus bas). Le projet les confondait jusqu'au 11 décembre 2026.
import { asciiZToBytes, bytesEqual, concatBytes, u32le } from "./bytes.js";
import { crc32Bytes } from "./crc32.js";
import { md5 } from "./md5.js";
import { sha256 } from "./sha256.js";
import { rc4 } from "./rc4.js";
import { aesCbcDecrypt, aesCbcEncrypt, aesDecryptBlock, aesEncryptBlock } from "./aes.js";
import { desDecryptBlock, desEncryptBlock } from "./des.js";
import { desKey56to64 } from "./ntlm.js";

// Les 16 octets du bootkey sont dispersés dans les noms de classe de quatre sous-clés de
// HKLM\SYSTEM\CurrentControlSet\Control\Lsa (JD, Skew1, GBG, Data), puis remis en ordre par
// cette permutation fixe. Aucun secret ici : seulement de l'obscurcissement.
const BOOTKEY_PERMUTATION = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];

export function descrambleBootkey(jd, skew1, gbg, data) {
  const scrambled = concatBytes(jd, skew1, gbg, data);
  const bootkey = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bootkey[i] = scrambled[BOOTKEY_PERMUTATION[i]];
  return bootkey;
}

// Deux chaînes constantes du code de Windows, qui entrent dans le condensat avec le bootkey.
const STOREKEY_QWERTY = asciiZToBytes("!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%");
const STOREKEY_DIGITS = asciiZToBytes("0123456789012345678901234567890123456789");

// Héritage (RC4-MD5) : la clé du magasin est stockée avec sa somme de contrôle (32 octets :
// 16 de clé, 16 de contrôle), le tout chiffré en RC4 sous une clé dérivée du bootkey.
export function decryptStoreKeyLegacy(bootkey, salt, encryptedKeyAndChecksum) {
  const rc4Key = md5(concatBytes(salt, STOREKEY_QWERTY, bootkey, STOREKEY_DIGITS));
  const decrypted = rc4(rc4Key, encryptedKeyAndChecksum);
  const storeKey = decrypted.slice(0, 16);
  const checksum = decrypted.slice(16, 32);
  const expected = md5(concatBytes(storeKey, STOREKEY_DIGITS, storeKey, STOREKEY_QWERTY));
  return { storeKey, checksumValid: bytesEqual(checksum, expected) };
}

export function encryptStoreKeyLegacy(bootkey, salt, storeKey) {
  const rc4Key = md5(concatBytes(salt, STOREKEY_QWERTY, bootkey, STOREKEY_DIGITS));
  const checksum = md5(concatBytes(storeKey, STOREKEY_DIGITS, storeKey, STOREKEY_QWERTY));
  return rc4(rc4Key, concatBytes(storeKey, checksum));
}

// Moderne (Windows 10 1607 / Server 2016 et au-delà) : AES-128-CBC, le sel sert d'IV.
export function decryptStoreKeyModern(bootkey, salt, encryptedKey) {
  return aesCbcDecrypt(bootkey, salt, encryptedKey).slice(0, 16);
}

export function encryptStoreKeyModern(bootkey, salt, storeKey) {
  return aesCbcEncrypt(bootkey, salt, storeKey);
}

// --- Condensat répété : la forme employée par le LSA et par NTDS.dit --------------------
//
// Attention, les trois magasins ne scellent PAS leur clé de la même façon (c'était une erreur
// du projet, corrigée le 11 décembre 2026) :
//   SAM   : un seul MD5, avec deux constantes de chaîne, et une somme de contrôle (ci-dessus).
//   LSA   : H(bootkey ‖ sel répété 1000 fois), MD5 + RC4 avant Vista, SHA-256 + AES ensuite.
//   NTDS  : même forme que le LSA pour la variante héritée (MD5 ×1000 + RC4), AES-CBC ensuite.
// Les 1000 tours et l'ordre des opérandes (la clé d'abord, le sel ensuite) comptent : les
// omettre donnerait une formule fausse à l'écran.
export function repeatHashMd5(key, salt, rounds = 1000) {
  const parts = [key];
  for (let i = 0; i < rounds; i++) parts.push(salt);
  return md5(concatBytes(...parts));
}

export function repeatHashSha256(key, salt, rounds = 1000) {
  const parts = [key];
  for (let i = 0; i < rounds; i++) parts.push(salt);
  return sha256(concatBytes(...parts));
}

// AES bloc par bloc, chaque bloc avec un IV nul : c'est ce que fait Windows pour les secrets
// LSA (un CBC réinitialisé à chaque bloc revient à de l'ECB). Le LSA l'emploie ; NTDS, lui,
// fait un vrai CBC avec le sel de l'enregistrement en IV.
function aesBlocks(key, data, encrypt) {
  const padded = data.length % 16 === 0 ? data : concatBytes(data, new Uint8Array(16 - (data.length % 16)));
  const out = new Uint8Array(padded.length);
  for (let off = 0; off < padded.length; off += 16) {
    const block = padded.slice(off, off + 16);
    out.set(encrypt ? aesEncryptBlock(key, block) : aesDecryptBlock(key, block), off);
  }
  return out;
}

export function aesBlocksEncrypt(key, data) {
  return aesBlocks(key, data, true);
}

export function aesBlocksDecrypt(key, data) {
  return aesBlocks(key, data, false);
}

// Clé de magasin scellée « façon LSA », variante héritée : MD5(clé ‖ sel ×1000) puis RC4.
// Sert à la clé des secrets LSA avant Vista et au PEK de NTDS.dit avant Server 2016.
export function sealStoreKeyRepeatMd5(bootkey, salt, storeKey) {
  return rc4(repeatHashMd5(bootkey, salt), storeKey);
}

export function unsealStoreKeyRepeatMd5(bootkey, salt, encryptedKey) {
  return rc4(repeatHashMd5(bootkey, salt), encryptedKey);
}

// Clé de magasin scellée « façon LSA », variante moderne : SHA-256(clé ‖ sel ×1000) puis AES.
export function sealStoreKeyRepeatSha256(bootkey, salt, storeKey) {
  return aesBlocksEncrypt(repeatHashSha256(bootkey, salt), storeKey);
}

export function unsealStoreKeyRepeatSha256(bootkey, salt, encryptedKey) {
  return aesBlocksDecrypt(repeatHashSha256(bootkey, salt), encryptedKey);
}

const NTPASSWORD_CONST = asciiZToBytes("NTPASSWORD");
const LMPASSWORD_CONST = asciiZToBytes("LMPASSWORD");

// Clé par RID : les 4 octets du RID (little-endian) sont répétés en deux blocs de 7 octets,
// chacun étendu en clé DES de 8 octets avec bits de parité. Le RID est public : cette couche
// n'ajoute aucun secret, elle empêche seulement deux comptes au même mot de passe de donner le
// même enregistrement chiffré.
export function deriveRidKeys(rid) {
  const b = u32le(rid);
  const k1 = new Uint8Array([b[0], b[1], b[2], b[3], b[0], b[1], b[2]]);
  const k2 = new Uint8Array([b[3], b[0], b[1], b[2], b[3], b[0], b[1]]);
  return [desKey56to64(k1), desKey56to64(k2)];
}

// Couche DES par RID, isolée : elle s'applique aux condensats de 16 octets (NT, LM, unicodePwd,
// ntPwdHistory), et à eux seuls. Un attribut de taille variable comme supplementalCredentials
// n'en a pas (correction du 11 décembre 2026 : le projet l'appliquait à tous les attributs).
export function applyRidDesLayer(rid, hash16) {
  const [key1, key2] = deriveRidKeys(rid);
  return concatBytes(desEncryptBlock(key1, hash16.slice(0, 8)), desEncryptBlock(key2, hash16.slice(8, 16)));
}

export function removeRidDesLayer(rid, blob16) {
  const [key1, key2] = deriveRidKeys(rid);
  return concatBytes(desDecryptBlock(key1, blob16.slice(0, 8)), desDecryptBlock(key2, blob16.slice(8, 16)));
}

// --- SAM : couche de magasin propre à la ruche SAM ---------------------------------------
// Héritage (RC4) : hash → DES par RID → RC4 sous MD5(clé du magasin ‖ RID ‖ "NTPASSWORD").
export function decryptRidHashLegacy(storeKey, rid, encryptedHash, isNt) {
  const constant = isNt ? NTPASSWORD_CONST : LMPASSWORD_CONST;
  const rc4Key = md5(concatBytes(storeKey.slice(0, 16), u32le(rid), constant));
  return removeRidDesLayer(rid, rc4(rc4Key, encryptedHash));
}

export function encryptRidHashLegacy(storeKey, rid, hash, isNt) {
  const constant = isNt ? NTPASSWORD_CONST : LMPASSWORD_CONST;
  const rc4Key = md5(concatBytes(storeKey.slice(0, 16), u32le(rid), constant));
  return rc4(rc4Key, applyRidDesLayer(rid, hash));
}

// Moderne : AES-128-CBC avec un sel propre à chaque enregistrement, qui sert d'IV.
export function decryptRidHashModern(storeKey, rid, encryptedHash, salt) {
  const obfKey = aesCbcDecrypt(storeKey.slice(0, 16), salt, encryptedHash).slice(0, 16);
  return removeRidDesLayer(rid, obfKey);
}

export function encryptRidHashModern(storeKey, rid, hash, salt) {
  return aesCbcEncrypt(storeKey.slice(0, 16), salt, applyRidDesLayer(rid, hash));
}

// --- NTDS.dit : couche sous le PEK ------------------------------------------------------
//
// Ce n'est pas la même formule que dans la SAM (erreur du projet corrigée le 11 décembre 2026,
// la formule affichée et la valeur calculée se contredisaient) : ici, ni RID ni constante de
// chaîne n'entrent dans la clé, seulement le PEK et le sel de l'enregistrement.
export function encryptPekLayerLegacy(pek, salt, data) {
  return rc4(md5(concatBytes(pek.slice(0, 16), salt)), data);
}

export function decryptPekLayerLegacy(pek, salt, data) {
  return rc4(md5(concatBytes(pek.slice(0, 16), salt)), data);
}

export function encryptPekLayerModern(pek, salt, data) {
  return aesCbcEncrypt(pek.slice(0, 16), salt, data);
}

export function decryptPekLayerModern(pek, salt, data) {
  return aesCbcDecrypt(pek.slice(0, 16), salt, data);
}

// --- Réplication de l'annuaire (MS-DRSR) : la seule couche de ce fichier qui n'est pas « au
// repos » ------------------------------------------------------------------------------------
//
// Par la voie DCSync, le contrôleur retire lui-même la couche du PEK, puis re-chiffre la valeur
// de l'attribut sous la clé de session de la connexion de réplication avant de l'envoyer. Ce
// que le client reçoit n'est donc JAMAIS chiffré sous le PEK : c'est l'erreur que le projet
// affichait jusqu'au 11 décembre 2026, où l'étape finale de DCSync rejouait la chaîne du
// fichier. La couche DES par RID, elle, subsiste et reste à retirer côté client.
//
// Structure (simplifiée, §10.2 : Microsoft ne publie pas la disposition binaire exacte) :
//   sel (16 o, en clair) ‖ RC4( MD5(clé de session ‖ sel), CRC32 ‖ valeur )
export function drsAttributeKey(sessionKey, salt) {
  return md5(concatBytes(sessionKey, salt));
}

export function encryptDrsAttribute(sessionKey, salt, value) {
  return rc4(drsAttributeKey(sessionKey, salt), concatBytes(crc32Bytes(value), value));
}

// Rend { value, checksumValid } : la somme de contrôle dit si la valeur est arrivée intacte.
export function decryptDrsAttribute(sessionKey, salt, payload) {
  const plain = rc4(drsAttributeKey(sessionKey, salt), payload);
  const value = plain.slice(4);
  return { value, checksumValid: bytesEqual(plain.slice(0, 4), crc32Bytes(value)) };
}
