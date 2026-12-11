// Secrets LSA (HKLM\SECURITY\Policy\Secrets) et cache de domaine (§15.2).
//
// Réécrit le 11 décembre 2026. La version précédente modelait la clé LSA sur la clé de la SAM
// (un MD5 unique, constantes de la SAM comprises) et dérivait la clé d'un secret de son NOM.
// Les deux étaient faux : la clé LSA se descelle par un condensat du sel répété 1000 fois, et
// chaque secret porte son propre sel aléatoire, le nom de l'entrée n'entrant nulle part. Les
// structures binaires (LSA_SECRET, LSA_SECRET_BLOB) ne sont pas publiées par Microsoft, mais
// l'algorithme, lui, est connu : on l'écrit donc exactement plutôt que d'en inventer un (§12).
import { bytesToHex, concatBytes, utf16leToBytes } from "./bytes.js";
import { md4 } from "./md4.js";
import { pbkdf2 } from "./pbkdf2.js";
import { md5 } from "./md5.js";
import { rc4 } from "./rc4.js";
import { aesCbcDecrypt, aesCbcEncrypt } from "./aes.js";
import { desDecryptBlock, desEncryptBlock } from "./des.js";
import { desKey56to64 } from "./ntlm.js";
import {
  aesBlocksDecrypt,
  aesBlocksEncrypt,
  repeatHashSha256,
  sealStoreKeyRepeatMd5,
  sealStoreKeyRepeatSha256,
  unsealStoreKeyRepeatMd5,
  unsealStoreKeyRepeatSha256,
} from "./winstores.js";

// --- La clé LSA elle-même, rangée chiffrée sous le bootkey ---------------------------------
//
// Avant Vista : valeur Policy\PolSecretEncryptionKey, MD5(bootkey ‖ sel ×1000) puis RC4, 16 o.
// Vista et au-delà : valeur Policy\PolEKList, SHA-256(bootkey ‖ sel ×1000) puis AES, 32 o.
export function encryptLsaKeyLegacy(bootkey, salt, lsaKey) {
  return sealStoreKeyRepeatMd5(bootkey, salt, lsaKey);
}

export function decryptLsaKeyLegacy(bootkey, salt, encryptedLsaKey) {
  return unsealStoreKeyRepeatMd5(bootkey, salt, encryptedLsaKey);
}

export function encryptLsaKeyModern(bootkey, salt, lsaKey) {
  return sealStoreKeyRepeatSha256(bootkey, salt, lsaKey);
}

export function decryptLsaKeyModern(bootkey, salt, encryptedLsaKey) {
  return unsealStoreKeyRepeatSha256(bootkey, salt, encryptedLsaKey);
}

// --- Un secret, moderne (Vista et au-delà) ------------------------------------------------
//
// La clé du secret ne vient pas de son nom : elle vient de la clé LSA et des 32 premiers octets
// du secret chiffré lui-même, qui sont un sel aléatoire propre à cette entrée. D'où deux chiffrés
// différents pour deux entrées de même valeur, et c'est le sel, non le nom, qui le garantit.
export function lsaSecretKeyModern(lsaKey, secretSalt) {
  return repeatHashSha256(lsaKey, secretSalt);
}

export function encryptLsaSecretModern(lsaKey, secretSalt, value) {
  return aesBlocksEncrypt(lsaSecretKeyModern(lsaKey, secretSalt), value);
}

export function decryptLsaSecretModern(lsaKey, secretSalt, encryptedValue) {
  return aesBlocksDecrypt(lsaSecretKeyModern(lsaKey, secretSalt), encryptedValue);
}

// --- Un secret, héritage (avant Vista) ----------------------------------------------------
//
// Ni RC4 ni HMAC : du DES par blocs de 8 octets, avec une clé de 7 octets prélevée dans la clé
// LSA et avancée de 7 octets à chaque bloc, en repartant du début quand il reste moins de 7
// octets ([MS-LSAD] §5.1.2). La valeur doit donc faire un multiple de 8 octets.
function lsaSecretDesChain(lsaKey, data, encrypt) {
  if (data.length % 8 !== 0) throw new Error("lsaSecretDesChain: longueur non multiple de 8");
  const out = new Uint8Array(data.length);
  let window = lsaKey; // fenêtre courante dans la clé LSA, avancée de 7 octets par bloc
  for (let i = 0; i < data.length; i += 8) {
    const desKey = desKey56to64(window.slice(0, 7));
    const block = data.slice(i, i + 8);
    out.set(encrypt ? desEncryptBlock(desKey, block) : desDecryptBlock(desKey, block), i);
    window = window.slice(7);
    // Moins de 7 octets disponibles : on repart de la clé, décalé du reste (et non de zéro).
    if (window.length < 7) window = lsaKey.slice(window.length);
  }
  return out;
}

export function encryptLsaSecretLegacy(lsaKey, value) {
  return lsaSecretDesChain(lsaKey, value, true);
}

export function decryptLsaSecretLegacy(lsaKey, encryptedValue) {
  return lsaSecretDesChain(lsaKey, encryptedValue, false);
}

// --- Cache de domaine ---------------------------------------------------------------------
//
// Les entrées Cache\NL$1 à NL$10 ne sont pas chiffrées sous la clé LSA, mais sous le secret LSA
// NL$KM (64 octets), qui est lui-même rangé dans Policy\Secrets comme les autres. Vista et
// au-delà : AES-128-CBC avec les octets 16 à 32 de NL$KM et l'IV écrit dans l'enregistrement.
// Avant : RC4 sous MD5(NL$KM[0..16] ‖ IV).
export function encryptCacheEntryModern(nlkmKey, iv, data) {
  return aesCbcEncrypt(nlkmKey.slice(16, 32), iv, data);
}

export function decryptCacheEntryModern(nlkmKey, iv, encryptedData) {
  return aesCbcDecrypt(nlkmKey.slice(16, 32), iv, encryptedData);
}

export function encryptCacheEntryLegacy(nlkmKey, iv, data) {
  return rc4(md5(concatBytes(nlkmKey.slice(0, 16), iv)), data);
}

export function decryptCacheEntryLegacy(nlkmKey, iv, encryptedData) {
  return rc4(md5(concatBytes(nlkmKey.slice(0, 16), iv)), encryptedData);
}

// MsCacheV1 : un condensat du NT hash et du nom d'utilisateur. MsCacheV2 (Vista et au-delà) :
// PBKDF2-HMAC-SHA1 par-dessus, 10240 itérations par défaut, le nom d'utilisateur en minuscules
// comme sel. Ce sont des vérificateurs, pas des secrets rejouables : on ne peut pas
// s'authentifier avec, seulement les casser hors ligne.
export function mscacheV1(ntHashValue, username) {
  return md4(concatBytes(ntHashValue, utf16leToBytes(username.toLowerCase())));
}

// Mémoïsé comme la dérivation DPAPI : 10240 itérations recalculées à chaque réglage de
// l'interface se sentent, et le scénario demande deux fois la même valeur par rendu.
const DCC_CACHE = new Map();

export function mscacheV2(mscacheV1Value, username, iterations = 10240) {
  const key = `${bytesToHex(mscacheV1Value)}|${username.toLowerCase()}|${iterations}`;
  const hit = DCC_CACHE.get(key);
  if (hit) return hit;
  const value = pbkdf2(mscacheV1Value, utf16leToBytes(username.toLowerCase()), iterations, 16);
  if (DCC_CACHE.size > 24) DCC_CACHE.clear();
  DCC_CACHE.set(key, value);
  return value;
}
