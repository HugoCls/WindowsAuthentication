// NTLM (MS-NLMP). LM, NTLMv1, NTLMv1-ESS, NTLMv2.
import { asciiToBytes, concatBytes, u16le, utf16leToBytes, utf8ToBytes, zeros } from "./bytes.js";
import { desEncryptBlock } from "./des.js";
import { hmacMd5 } from "./hmac.js";
import { md4 } from "./md4.js";
import { md5 } from "./md5.js";
import { rc4 } from "./rc4.js";

// --- NT hash / LM hash --------------------------------------------------

export function ntHash(password) {
  return md4(utf16leToBytes(password));
}

// Étend une clé DES de 7 octets (56 bits) à 8 octets en insérant un bit de parité impaire par octet.
export function desKey56to64(k7) {
  const bits = [];
  for (const byte of k7) for (let b = 7; b >= 0; b--) bits.push((byte >> b) & 1);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    let byte = 0;
    let ones = 0;
    for (let b = 0; b < 7; b++) {
      const bit = bits[i * 7 + b];
      byte = (byte << 1) | bit;
      ones += bit;
    }
    const parity = ones % 2 === 0 ? 1 : 0; // parité impaire
    byte = (byte << 1) | parity;
    out[i] = byte;
  }
  return out;
}

const LM_MAGIC = asciiToBytes("KGS!@#$%");

export function lmHash(password) {
  let oem = password.toUpperCase();
  // OEM 8 bits : approximation ASCII, suffisant pour l'environnement fictif du projet (§2 choix par défaut).
  let bytes = asciiToBytes(oem);
  const padded = new Uint8Array(14);
  padded.set(bytes.slice(0, 14), 0);
  const k1 = desKey56to64(padded.slice(0, 7));
  const k2 = desKey56to64(padded.slice(7, 14));
  return concatBytes(desEncryptBlock(k1, LM_MAGIC), desEncryptBlock(k2, LM_MAGIC));
}

// DESL (MS-NLMP) : étend une clé de 16 octets (NT hash ou LM hash) en 3 clés DES de 7 octets,
// chiffre le même bloc de 8 octets avec chacune, concatène (24 octets).
export function desl(key16, data8) {
  const k1 = desKey56to64(key16.slice(0, 7));
  const k2 = desKey56to64(key16.slice(7, 14));
  const k3 = desKey56to64(concatBytes(key16.slice(14, 16), zeros(5)));
  return concatBytes(
    desEncryptBlock(k1, data8),
    desEncryptBlock(k2, data8),
    desEncryptBlock(k3, data8)
  );
}

// --- NTLMv1 --------------------------------------------------------------

export function ntowfV1(password) {
  return ntHash(password);
}
export function lmowfV1(password) {
  return lmHash(password);
}

export function ntlmV1Response(ntHashVal, serverChallenge) {
  return desl(ntHashVal, serverChallenge);
}
export function lmV1Response(lmHashVal, serverChallenge) {
  return desl(lmHashVal, serverChallenge);
}

// NTLMv1 avec Extended Session Security (ESS).
export function ntlmV1EssResponse(ntHashVal, serverChallenge, clientChallenge) {
  const digest = md5(concatBytes(serverChallenge, clientChallenge)).slice(0, 8);
  return desl(ntHashVal, digest);
}
export function lmV1EssResponse(clientChallenge) {
  return concatBytes(clientChallenge, zeros(16));
}

export function sessionBaseKeyV1(ntHashVal) {
  return md4(ntHashVal);
}

// --- NTLMv2 --------------------------------------------------------------

export function ntowfV2(password, user, userDom) {
  const nt = ntHash(password);
  return hmacMd5(nt, utf16leToBytes(user.toUpperCase() + userDom));
}
export function lmowfV2(password, user, userDom) {
  return ntowfV2(password, user, userDom);
}

// AV_PAIRS (MS-NLMP §2.2.2.1) : une suite de triplets AvId(2 o LE) ‖ AvLen(2 o LE) ‖ Value,
// terminée par MsvAvEOL. C'est le champ « ServerName » du temp de NTLMv2, et il entre donc dans
// NTProofStr. Écrit en octets réels depuis le 11 décembre 2026 : une chaîne de substitution
// lisible empêchait de retrouver les valeurs publiées en MS-NLMP §4.2.4.
const AV_EOL = 0x0000;
const AV_NB_COMPUTER_NAME = 0x0001;
const AV_NB_DOMAIN_NAME = 0x0002;
const AV_CHANNEL_BINDINGS = 0x000a;

function avPair(id, value) {
  return concatBytes(u16le(id), u16le(value.length), value);
}

export function buildAvPairs(domainName, computerName, channelBindings) {
  const parts = [
    avPair(AV_NB_DOMAIN_NAME, utf16leToBytes(domainName)),
    avPair(AV_NB_COMPUTER_NAME, utf16leToBytes(computerName)),
  ];
  // EPA (§8) : l'empreinte du canal TLS, 16 octets, ajoutée à la réponse pour la lier au canal.
  if (channelBindings) parts.push(avPair(AV_CHANNEL_BINDINGS, channelBindings));
  parts.push(avPair(AV_EOL, new Uint8Array(0)));
  return concatBytes(...parts);
}

// temp = Responserversion(1) ‖ HiResponserversion(1) ‖ Z(6) ‖ Time(8) ‖ ClientChallenge(8) ‖ Z(4) ‖ ServerName ‖ Z(4)
export function buildTemp(time8, clientChallenge, avPairsBlob) {
  return concatBytes(
    new Uint8Array([0x01, 0x01]),
    zeros(6),
    time8,
    clientChallenge,
    zeros(4),
    avPairsBlob,
    zeros(4)
  );
}

export function ntProofStr(responseKeyNt, serverChallenge, temp) {
  return hmacMd5(responseKeyNt, concatBytes(serverChallenge, temp));
}

export function ntChallengeResponseV2(responseKeyNt, serverChallenge, temp) {
  return concatBytes(ntProofStr(responseKeyNt, serverChallenge, temp), temp);
}

export function lmChallengeResponseV2(responseKeyLm, serverChallenge, clientChallenge) {
  return concatBytes(hmacMd5(responseKeyLm, concatBytes(serverChallenge, clientChallenge)), clientChallenge);
}

export function sessionBaseKeyV2(responseKeyNt, ntProofStrVal) {
  return hmacMd5(responseKeyNt, ntProofStrVal);
}

// --- Clé de session, signature, MIC --------------------------------------

export function encryptedRandomSessionKey(keyExchangeKey, exportedSessionKey) {
  return rc4(keyExchangeKey, exportedSessionKey);
}

export function computeMic(exportedSessionKey, negotiateMsg, challengeMsg, authenticateMsgWithZeroMic) {
  return hmacMd5(exportedSessionKey, concatBytes(negotiateMsg, challengeMsg, authenticateMsgWithZeroMic)).slice(0, 16);
}

const SIGN_MAGIC_CLIENT = concatBytes(
  utf8ToBytes("session key to client-to-server signing key magic constant"),
  new Uint8Array([0])
);
const SIGN_MAGIC_SERVER = concatBytes(
  utf8ToBytes("session key to server-to-client signing key magic constant"),
  new Uint8Array([0])
);

export function signKeyClientToServer(exportedSessionKey) {
  return md5(concatBytes(exportedSessionKey, SIGN_MAGIC_CLIENT));
}
export function signKeyServerToClient(exportedSessionKey) {
  return md5(concatBytes(exportedSessionKey, SIGN_MAGIC_SERVER));
}
