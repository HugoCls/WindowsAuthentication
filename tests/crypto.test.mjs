// Vecteurs de test officiels pour les primitives cryptographiques (§10.3 du CLAUDE.md).
// node tests/crypto.test.mjs doit être entièrement vert avant toute livraison.
import nodeCrypto from "node:crypto";
import nodeZlib from "node:zlib";

import { asciiToBytes, bytesToHex, hexToBytes, utf16leToBytes, utf8ToBytes } from "../src/shared/crypto/bytes.js";
import { crc32, crc32Bytes } from "../src/shared/crypto/crc32.js";
import { md4 } from "../src/shared/crypto/md4.js";
import { md5 } from "../src/shared/crypto/md5.js";
import { sha1 } from "../src/shared/crypto/sha1.js";
import { sha256 } from "../src/shared/crypto/sha256.js";
import { sha512 } from "../src/shared/crypto/sha512.js";
import { hmacMd5, hmacSha1, hmacSha256, hmacSha512 } from "../src/shared/crypto/hmac.js";
import { rc4 } from "../src/shared/crypto/rc4.js";
import { desDecryptBlock, desEncryptBlock } from "../src/shared/crypto/des.js";
import { tripleDesCbcDecrypt, tripleDesCbcEncrypt } from "../src/shared/crypto/des3.js";
import {
  aesCbcEncrypt,
  aesCbcCtsDecrypt,
  aesCbcCtsEncrypt,
  aesDecryptBlock,
  aesEncryptBlock,
} from "../src/shared/crypto/aes.js";
import { pbkdf2, pbkdf2Sha512 } from "../src/shared/crypto/pbkdf2.js";
import {
  aesCtsHmacSha1Decrypt,
  aesCtsHmacSha1Encrypt,
  dk,
  nfold,
  octetString2Key,
  rc4HmacDecrypt,
  rc4HmacEncrypt,
  stringToKeyAes,
} from "../src/shared/crypto/kerberos.js";
import {
  buildAvPairs,
  lmChallengeResponseV2,
  lmHash,
  lmV1EssResponse,
  lmV1Response,
  ntHash,
  ntlmV1EssResponse,
  ntlmV1Response,
  ntowfV1,
  ntowfV2,
  buildTemp,
  ntProofStr,
  sessionBaseKeyV1,
  sessionBaseKeyV2,
  signKeyClientToServer,
} from "../src/shared/crypto/ntlm.js";
import { createPrng } from "../src/shared/crypto/prng.js";
import { MODP_14_G, MODP_14_P, generatePrivateKey, publicValue, sharedSecret } from "../src/shared/crypto/dh.js";
import { rsaDecrypt, rsaEncrypt, rsaSign, rsaVerify } from "../src/shared/crypto/rsa.js";
import {
  decryptRidHashLegacy,
  decryptRidHashModern,
  decryptStoreKeyLegacy,
  decryptStoreKeyModern,
  descrambleBootkey,
  encryptRidHashLegacy,
  encryptRidHashModern,
  decryptDrsAttribute,
  encryptDrsAttribute,
  encryptStoreKeyLegacy,
  encryptStoreKeyModern,
  repeatHashMd5,
  repeatHashSha256,
} from "../src/shared/crypto/winstores.js";
import {
  decryptCacheEntryLegacy,
  decryptCacheEntryModern,
  decryptLsaKeyLegacy,
  decryptLsaKeyModern,
  decryptLsaSecretLegacy,
  decryptLsaSecretModern,
  encryptCacheEntryLegacy,
  encryptCacheEntryModern,
  encryptLsaKeyLegacy,
  encryptLsaKeyModern,
  encryptLsaSecretLegacy,
  encryptLsaSecretModern,
  lsaSecretKeyModern,
  mscacheV1,
  mscacheV2,
} from "../src/shared/crypto/winlsa.js";
import {
  dpapiBlobKey,
  dpapiDecryptMasterKeyLegacy,
  dpapiDecryptMasterKeyModern,
  dpapiEncryptMasterKeyLegacy,
  dpapiEncryptMasterKeyModern,
  dpapiPreKeyWithSid,
  dpapiProtectBlob,
  dpapiSystemPreKeys,
  dpapiUnprotectBlob,
  dpapiUserPreKey,
} from "../src/shared/crypto/windpapi.js";

let pass = 0;
let fail = 0;
const failures = [];

function eq(actual, expected, label) {
  const a = actual instanceof Uint8Array ? bytesToHex(actual) : String(actual);
  const e = expected instanceof Uint8Array ? bytesToHex(expected) : String(expected);
  if (a === e) {
    pass++;
  } else {
    fail++;
    failures.push(`${label}\n    attendu : ${e}\n    obtenu  : ${a}`);
  }
}

function ok(cond, label) {
  if (cond) pass++;
  else {
    fail++;
    failures.push(label);
  }
}

// ---------------------------------------------------------------------------
// MD4 (RFC 1320)
// ---------------------------------------------------------------------------
eq(md4(utf8ToBytes("")), hexToBytes("31d6cfe0d16ae931b73c59d7e0c089c0"), "MD4('')");
eq(md4(utf8ToBytes("a")), hexToBytes("bde52cb31de33e46245e05fbdbd6fb24"), "MD4('a')");
eq(md4(utf8ToBytes("abc")), hexToBytes("a448017aaf21d8525fc10ae87aa6729d"), "MD4('abc')");
eq(md4(utf8ToBytes("message digest")), hexToBytes("d9130a8164549fe818874806e1c7014b"), "MD4('message digest')");
eq(
  md4(utf8ToBytes("abcdefghijklmnopqrstuvwxyz")),
  hexToBytes("d79e1c308aa5bbcdeea8ed63df412da9"),
  "MD4(alphabet)"
);
eq(
  md4(utf8ToBytes("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")),
  hexToBytes("043f8582f241db351ce627e153e7f0e4"),
  "MD4(62 car.)"
);
eq(
  md4(utf8ToBytes("12345678901234567890123456789012345678901234567890123456789012345678901234567890")),
  hexToBytes("e33b4ddc9c38f2199c3e7b164fcc0536"),
  "MD4(80 chiffres)"
);
// Contrôle rapide CLAUDE.md : NT hash de "Password".
eq(ntHash("Password"), hexToBytes("a4f49c406510bdcab6824ee7c30fd852"), "NT hash('Password')");

// ---------------------------------------------------------------------------
// MD5 (RFC 1321)
// ---------------------------------------------------------------------------
eq(md5(utf8ToBytes("")), hexToBytes("d41d8cd98f00b204e9800998ecf8427e"), "MD5('')");
eq(md5(utf8ToBytes("a")), hexToBytes("0cc175b9c0f1b6a831c399e269772661"), "MD5('a')");
eq(md5(utf8ToBytes("abc")), hexToBytes("900150983cd24fb0d6963f7d28e17f72"), "MD5('abc')");
eq(md5(utf8ToBytes("message digest")), hexToBytes("f96b697d7cb7938d525a2f31aaf161d0"), "MD5('message digest')");
eq(
  md5(utf8ToBytes("abcdefghijklmnopqrstuvwxyz")),
  hexToBytes("c3fcd3d76192e4007dfb496cca67e13b"),
  "MD5(alphabet)"
);
eq(
  md5(utf8ToBytes("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")),
  hexToBytes("d174ab98d277d9f5a5611c2c9f419d9f"),
  "MD5(62 car.)"
);
eq(
  md5(utf8ToBytes("12345678901234567890123456789012345678901234567890123456789012345678901234567890")),
  hexToBytes("57edf4a22be3c955ac49da2e2107b67a"),
  "MD5(80 chiffres)"
);

// ---------------------------------------------------------------------------
// SHA-1 / SHA-256 / MD5 : vecteurs connus + comparaison exhaustive à node:crypto
// ---------------------------------------------------------------------------
eq(sha1(utf8ToBytes("")), hexToBytes("da39a3ee5e6b4b0d3255bfef95601890afd80709"), "SHA-1('')");
eq(sha1(utf8ToBytes("abc")), hexToBytes("a9993e364706816aba3e25717850c26c9cd0d89d"), "SHA-1('abc')");
eq(
  sha256(utf8ToBytes("")),
  hexToBytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
  "SHA-256('')"
);
eq(
  sha256(utf8ToBytes("abc")),
  hexToBytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
  "SHA-256('abc')"
);

{
  const rng = mulberry32(1);
  for (let i = 0; i < 40; i++) {
    const len = Math.floor(rng() * 200);
    const data = randomBytes(rng, len);
    const buf = Buffer.from(data);
    eq(md5(data), nodeCrypto.createHash("md5").update(buf).digest(), `MD5 vs node:crypto (len=${len}, essai ${i})`);
    eq(sha1(data), nodeCrypto.createHash("sha1").update(buf).digest(), `SHA-1 vs node:crypto (len=${len}, essai ${i})`);
    eq(
      sha256(data),
      nodeCrypto.createHash("sha256").update(buf).digest(),
      `SHA-256 vs node:crypto (len=${len}, essai ${i})`
    );
  }
}

// ---------------------------------------------------------------------------
// HMAC-MD5 / HMAC-SHA1 (RFC 2202)
// ---------------------------------------------------------------------------
eq(
  hmacMd5(hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), utf8ToBytes("Hi There")),
  hexToBytes("9294727a3638bb1c13f48ef8158bfc9d"),
  "HMAC-MD5 cas 1"
);
eq(
  hmacMd5(utf8ToBytes("Jefe"), utf8ToBytes("what do ya want for nothing?")),
  hexToBytes("750c783e6ab0b503eaa86e310a5db738"),
  "HMAC-MD5 cas 2"
);
eq(
  hmacMd5(hexToBytes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), new Uint8Array(50).fill(0xdd)),
  hexToBytes("56be34521d144c88dbb8c733f0e8b3f6"),
  "HMAC-MD5 cas 3"
);
eq(
  hmacMd5(
    hexToBytes("0102030405060708090a0b0c0d0e0f10111213141516171819"),
    new Uint8Array(50).fill(0xcd)
  ),
  hexToBytes("697eaf0aca3a3aea3a75164746ffaa79"),
  "HMAC-MD5 cas 4"
);
eq(
  hmacSha1(hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), utf8ToBytes("Hi There")),
  hexToBytes("b617318655057264e28bc0b6fb378c8ef146be00"),
  "HMAC-SHA1 cas 1"
);
eq(
  hmacSha1(utf8ToBytes("Jefe"), utf8ToBytes("what do ya want for nothing?")),
  hexToBytes("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
  "HMAC-SHA1 cas 2"
);
eq(
  hmacSha1(hexToBytes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), new Uint8Array(50).fill(0xdd)),
  hexToBytes("125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
  "HMAC-SHA1 cas 3"
);
eq(
  hmacSha1(
    hexToBytes("0102030405060708090a0b0c0d0e0f10111213141516171819"),
    new Uint8Array(50).fill(0xcd)
  ),
  hexToBytes("4c9007f4026250c6bc8414f9bf50c86c2d7235da"),
  "HMAC-SHA1 cas 4"
);

// ---------------------------------------------------------------------------
// DES (exemple numérique classique, FIPS 81 / manuels de référence)
// ---------------------------------------------------------------------------
eq(
  desEncryptBlock(hexToBytes("133457799BBCDFF1"), hexToBytes("0123456789ABCDEF")),
  hexToBytes("85E813540F0AB405"),
  "DES exemple numérique classique"
);

// ---------------------------------------------------------------------------
// RC4 (RFC 6229)
// ---------------------------------------------------------------------------
eq(
  rc4(hexToBytes("0102030405"), new Uint8Array(16)),
  hexToBytes("b2396305f03dc027ccc3524a0a1118a8"),
  "RC4 key=0102030405, offset 0"
);

// ---------------------------------------------------------------------------
// AES (FIPS 197) : vecteur connu + comparaison exhaustive à node:crypto (ECB et CBC-CTS)
// ---------------------------------------------------------------------------
eq(
  aesEncryptBlock(
    hexToBytes("000102030405060708090a0b0c0d0e0f"),
    hexToBytes("00112233445566778899aabbccddeeff")
  ),
  hexToBytes("69c4e0d86a7b0430d8cdb78070b4c55a"),
  "AES-128 FIPS197 C.1"
);

{
  const rng = mulberry32(2);
  for (const keyLen of [16, 24, 32]) {
    const algo = { 16: "aes-128-ecb", 24: "aes-192-ecb", 32: "aes-256-ecb" }[keyLen];
    for (let i = 0; i < 20; i++) {
      const key = randomBytes(rng, keyLen);
      const block = randomBytes(rng, 16);
      const nodeOut = nodeCrypto.createCipheriv(algo, Buffer.from(key), null).update(Buffer.from(block));
      const mine = aesEncryptBlock(key, block);
      eq(mine, nodeOut, `AES-${keyLen * 8} encrypt vs node:crypto (essai ${i})`);
      eq(aesDecryptBlock(key, mine), block, `AES-${keyLen * 8} decrypt(encrypt(x))=x (essai ${i})`);
    }
  }
}

// Note : le cipher natif 'aes-*-cbc-cts' de node:crypto suit une convention d'ordre des deux
// derniers blocs différente de celle de Kerberos (vérifié empiriquement contre RFC 3962 annexe B :
// node place le bloc tronqué AVANT le bloc plein, Kerberos l'inverse). La comparaison correcte
// est donc contre les vecteurs RFC 3962 ci-dessous, pas contre node:crypto ; seul l'aller-retour
// avec notre propre implémentation est vérifié ici.
{
  const rng = mulberry32(3);
  for (const keyLen of [16, 32]) {
    for (let i = 0; i < 15; i++) {
      const key = randomBytes(rng, keyLen);
      const iv = new Uint8Array(16);
      const len = 17 + Math.floor(rng() * 48); // 17..64 octets
      const data = randomBytes(rng, len);
      const mine = aesCbcCtsEncrypt(key, iv, data);
      ok(mine.length === len, `AES-CBC-CTS-${keyLen * 8} longueur préservée (len=${len}, essai ${i})`);
      eq(aesCbcCtsDecrypt(key, iv, mine), data, `AES-CBC-CTS-${keyLen * 8} round-trip (len=${len}, essai ${i})`);
    }
  }
}

// Vecteurs officiels AES-CBC-CTS (RFC 3962 annexe B), clé AES-128 "chicken teriyaki", IV nul.
{
  const key = utf8ToBytes("chicken teriyaki");
  const iv = new Uint8Array(16);
  const officialVectors = [
    {
      input: "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20",
      output: "c6 35 35 68 f2 bf 8c b4 d8 a5 80 36 2d a7 ff 7f 97",
    },
    {
      input: "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20",
      output:
        "fc 00 78 3e 0e fd b2 c1 d4 45 d4 c8 ef f7 ed 22 97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5",
    },
    {
      input:
        "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43",
      output:
        "39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8 97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84",
    },
    {
      input:
        "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43 68 69 63 6b 65 6e 2c 20 70 6c 65 61 73 65 2c",
      output:
        "97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84 b3 ff fd 94 0c 16 a1 8c 1b 55 49 d2 f8 38 02 9e 39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5",
    },
    {
      input:
        "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43 68 69 63 6b 65 6e 2c 20 70 6c 65 61 73 65 2c 20",
      output:
        "97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84 9d ad 8b bb 96 c4 cd c0 3b c1 03 e1 a1 94 bb d8 39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8",
    },
    {
      input:
        "49 20 77 6f 75 6c 64 20 6c 69 6b 65 20 74 68 65 20 47 65 6e 65 72 61 6c 20 47 61 75 27 73 20 43 68 69 63 6b 65 6e 2c 20 70 6c 65 61 73 65 2c 20 61 6e 64 20 77 6f 6e 74 6f 6e 20 73 6f 75 70 2e",
      output:
        "97 68 72 68 d6 ec cc c0 c0 7b 25 e2 5e cf e5 84 39 31 25 23 a7 86 62 d5 be 7f cb cc 98 eb f5 a8 48 07 ef e8 36 ee 89 a5 26 73 0d bc 2f 7b c8 40 9d ad 8b bb 96 c4 cd c0 3b c1 03 e1 a1 94 bb d8",
    },
  ];
  officialVectors.forEach((v, i) => {
    const input = hexToBytes(v.input.replace(/\s/g, ""));
    const expected = hexToBytes(v.output.replace(/\s/g, ""));
    eq(aesCbcCtsEncrypt(key, iv, input), expected, `AES-CBC-CTS RFC3962 annexe B, vecteur ${i + 1}`);
    eq(aesCbcCtsDecrypt(key, iv, expected), input, `AES-CBC-CTS (déchiffrement) RFC3962 annexe B, vecteur ${i + 1}`);
  });
}

// ---------------------------------------------------------------------------
// n-fold (RFC 3961 annexe A.1)
// ---------------------------------------------------------------------------
eq(nfold(asciiToBytes("012345"), 8), hexToBytes("be072631276b1955"), "64-fold('012345')");
eq(nfold(asciiToBytes("password"), 7), hexToBytes("78a07b6caf85fa"), "56-fold('password')");
eq(
  nfold(asciiToBytes("Rough Consensus, and Running Code"), 8),
  hexToBytes("bb6ed30870b7f0e0"),
  "64-fold('Rough Consensus, and Running Code')"
);
eq(
  nfold(asciiToBytes("password"), 21),
  hexToBytes("59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e"),
  "168-fold('password')"
);
eq(
  nfold(asciiToBytes("MASSACHVSETTS INSTITVTE OF TECHNOLOGY"), 24),
  hexToBytes("db3b0d8f0b061e603282b308a50841229ad798fab9540c1b"),
  "192-fold('MASSACHVSETTS INSTITVTE OF TECHNOLOGY')"
);
eq(
  nfold(asciiToBytes("Q"), 21),
  hexToBytes("518a54a215a8452a518a54a215a8452a518a54a215"),
  "168-fold('Q')"
);
eq(
  nfold(asciiToBytes("ba"), 21),
  hexToBytes("fb25d531ae8974499f52fd92ea9857c4ba24cf297e"),
  "168-fold('ba')"
);
eq(nfold(asciiToBytes("kerberos"), 8), hexToBytes("6b657262 65726f73".replace(/\s/g, "")), "64-fold('kerberos')");
eq(
  nfold(asciiToBytes("kerberos"), 16),
  hexToBytes("6b657262 65726f73 7b9b5b2b 93132b93".replace(/\s/g, "")),
  "128-fold('kerberos')"
);
eq(
  nfold(asciiToBytes("kerberos"), 21),
  hexToBytes("8372c236344e5f1550cd0747e15d62ca7a5a3bcea4".replace(/\s/g, "")),
  "168-fold('kerberos')"
);
eq(
  nfold(asciiToBytes("kerberos"), 32),
  hexToBytes("6b657262 65726f73 7b9b5b2b 93132b93 5c9bdcda d95c9899 c4cae4de e6d6cae4".replace(/\s/g, "")),
  "256-fold('kerberos')"
);

// ---------------------------------------------------------------------------
// PBKDF2-HMAC-SHA1 + string-to-key AES (RFC 3962 annexe B)
// ---------------------------------------------------------------------------
{
  const cases = [
    {
      it: 1,
      pass: "password",
      salt: "ATHENA.MIT.EDUraeburn",
      p128: "cdedb5281bb2f801565a1122b2563515",
      k128: "42263c6e89f4fc28b8df68ee09799f15",
      p256: "cdedb5281bb2f801565a1122b2563515 0ad1f7a04bb9f3a333ecc0e2e1f70837".replace(/\s/g, ""),
      k256: "fe697b52bc0d3ce14432ba036a92e65b bb522809 90a2fa27 8839 98d72af30161".replace(/\s/g, ""),
    },
    {
      it: 2,
      pass: "password",
      salt: "ATHENA.MIT.EDUraeburn",
      p128: "01dbee7f4a9e243e988b62c73cda935d",
      k128: "c651bf29e2300ac27fa469d693bdda13",
      p256: "01dbee7f4a9e243e988b62c73cda935d a05378b93244ec8f48a99e61ad799d86".replace(/\s/g, ""),
      k256: "a2e16d16b36069c135d5e9d2e25f8961 02685618b95914b467c676222258 24ff".replace(/\s/g, ""),
    },
    {
      it: 1200,
      pass: "password",
      salt: "ATHENA.MIT.EDUraeburn",
      p128: "5c08eb61fdf71e4e4ec3cf6ba1f5512b",
      k128: "4c01cd46d632d01e6dbe230a01ed642a",
      p256: "5c08eb61fdf71e4e4ec3cf6ba1f5512b a7e52ddbc5e5142f708a31e2e62b1e13".replace(/\s/g, ""),
      k256: "55a6ac740ad17b4846941051e1e8b0a7 548d93b0ab30a8bc3ff16280382b8c2a".replace(/\s/g, ""),
    },
    {
      it: 50,
      pass: "\u{1D11E}", // g-clef
      passBytes: "f09d849e",
      salt: "EXAMPLE.COMpianist",
      p128: "6b9cf26d45455a43a5b8bb276a403b39",
      k128: "f149c1f2e154a73452d43e7fe62a56e5",
      p256: "6b9cf26d45455a43a5b8bb276a403b39 e7fe37a0c41e02c281ff3069e1e94f52".replace(/\s/g, ""),
      k256: "4b6d9839f84406df1f09cc166db4b83c 571848b784a3d6bdc346589a3e393f9e".replace(/\s/g, ""),
    },
  ];
  for (const c of cases) {
    const passwordBytes = c.passBytes ? hexToBytes(c.passBytes) : utf8ToBytes(c.pass);
    const saltBytes = utf8ToBytes(c.salt);
    const p128 = pbkdf2(passwordBytes, saltBytes, c.it, 16);
    eq(p128, hexToBytes(c.p128), `PBKDF2-128 it=${c.it} salt=${c.salt}`);
    eq(dk(p128, utf8ToBytes("kerberos")), hexToBytes(c.k128), `AES128 key it=${c.it} salt=${c.salt}`);
    const p256 = pbkdf2(passwordBytes, saltBytes, c.it, 32);
    eq(p256, hexToBytes(c.p256), `PBKDF2-256 it=${c.it} salt=${c.salt}`);
    eq(dk(p256, utf8ToBytes("kerberos")), hexToBytes(c.k256), `AES256 key it=${c.it} salt=${c.salt}`);
  }

  // Cas particulier : sel donné en hexadécimal brut (pas une chaîne UTF-8).
  const saltHex = hexToBytes("1234567878563412");
  const p128h = pbkdf2(utf8ToBytes("password"), saltHex, 5, 16);
  eq(p128h, hexToBytes("d1daa78615f287e6a1c8b120d7062a49"), "PBKDF2-128 it=5 sel hexadécimal");
  eq(dk(p128h, utf8ToBytes("kerberos")), hexToBytes("e9b23d522737 47dd 5c35cb55be619d8e".replace(/\s/g, "")), "AES128 key it=5 sel hexadécimal");

  // stringToKeyAes (enveloppe complète) doit redonner le même résultat que pbkdf2+dk.
  eq(
    stringToKeyAes("password", "ATHENA.MIT.EDUraeburn", 16, 1200),
    hexToBytes("4c01cd46d632d01e6dbe230a01ed642a"),
    "stringToKeyAes 128 bits, it=1200"
  );
  eq(
    stringToKeyAes("password", "ATHENA.MIT.EDUraeburn", 32, 1200),
    hexToBytes("55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a"),
    "stringToKeyAes 256 bits, it=1200"
  );
}

// ---------------------------------------------------------------------------
// NTLM (MS-NLMP, valeurs communes §4.2.1, vecteurs repris du jeu de tests de Chromium
// net/ntlm/ntlm_test_data.h, lui-même sourcé sur [MS-NLMP] §4.2)
// ---------------------------------------------------------------------------
{
  const password = "Password";
  const user = "User";
  const domain = "Domain";
  const serverChallenge = hexToBytes("0123456789abcdef");
  const clientChallenge = hexToBytes("aaaaaaaaaaaaaaaa");

  const nt = ntowfV1(password);
  eq(nt, hexToBytes("a4f49c406510bdcab6824ee7c30fd852"), "NTOWFv1('Password')");

  eq(
    ntlmV1Response(nt, serverChallenge),
    hexToBytes("67c43011f30298a2ad35ece64f16331c44bdbed927841f94"),
    "NTLMv1 response"
  );

  eq(
    ntlmV1EssResponse(nt, serverChallenge, clientChallenge),
    hexToBytes("7537f803ae367128ca458204bde7caf81e97ed268326 7232".replace(/\s/g, "")),
    "NTLMv1-ESS response"
  );
  eq(
    lmV1EssResponse(clientChallenge),
    hexToBytes("aaaaaaaaaaaaaaaa00000000000000000000000000000000"),
    "LMv1-ESS response"
  );

  const ntV2 = ntowfV2(password, user, domain);
  eq(ntV2, hexToBytes("0c868a403bfd7a93a3001ef22ef02e3f"), "NTOWFv2('Password','User','Domain')");

  // AV_PAIRS = DomainName("Domain") + ServerName("Server") + EOL, comme dans l'exemple MS-NLMP.
  const avPairs = hexToBytes(
    "02000c0044006f006d00610069006e00" + "01000c00530065007200760065007200" + "00000000"
  );
  const time0 = new Uint8Array(8);
  const temp = buildTemp(time0, clientChallenge, avPairs);
  eq(
    temp,
    hexToBytes(
      "01010000000000000000000000000000" +
        "aaaaaaaaaaaaaaaa" +
        "00000000" +
        "02000c0044006f006d00610069006e00" +
        "01000c00530065007200760065007200" +
        "00000000" +
        "00000000"
    ),
    "temp (NTLMv2)"
  );

  const proof = ntProofStr(ntV2, serverChallenge, temp);
  eq(proof, hexToBytes("68cd0ab851e51c96aabc927bebef6a1c"), "NTProofStr");

  eq(sessionBaseKeyV2(ntV2, proof), hexToBytes("8de40ccadbc14a82f15cb0ad0de95ca3"), "SessionBaseKey (NTLMv2)");

  eq(sessionBaseKeyV1(nt), md4Direct(nt), "SessionBaseKey (NTLMv1) = MD4(NT hash)");
}

function md4Direct(x) {
  return md4(x);
}

// ---------------------------------------------------------------------------
// octetstring2key PKINIT (RFC 4556 §3.2.3.1) : pas de vecteur officiel -> déterminisme et longueur.
// ---------------------------------------------------------------------------
{
  const x = utf8ToBytes("secret DH fictif pour le test");
  const k1 = octetString2Key(x, 32);
  const k2 = octetString2Key(x, 32);
  eq(k1, k2, "octetString2Key : déterministe");
  ok(k1.length === 32, "octetString2Key : longueur demandée respectée");
  const k16 = octetString2Key(x, 16);
  eq(k16, k1.slice(0, 16), "octetString2Key : préfixe stable quel que soit keyLen");
}

// ---------------------------------------------------------------------------
// RC4-HMAC Kerberos (RFC 4757) : pas de vecteur officiel -> aller-retour + détection d'altération.
// ---------------------------------------------------------------------------
{
  const rng = mulberry32(4);
  const key = randomBytes(rng, 16);
  const plaintext = utf8ToBytes("contenu fictif pour le test RC4-HMAC");
  const confounder = randomBytes(rng, 8);
  const blob = rc4HmacEncrypt(key, 3, plaintext, confounder);
  eq(rc4HmacDecrypt(key, 3, blob), plaintext, "RC4-HMAC aller-retour (ku=3)");

  const tampered = blob.slice();
  tampered[tampered.length - 1] ^= 0x01;
  let threw = false;
  try {
    rc4HmacDecrypt(key, 3, tampered);
  } catch {
    threw = true;
  }
  ok(threw, "RC4-HMAC détecte un octet altéré");
}

// ---------------------------------------------------------------------------
// AES-CTS-HMAC-SHA1-96 Kerberos : aller-retour + détection d'altération (pas de vecteur officiel combiné).
// ---------------------------------------------------------------------------
{
  const rng = mulberry32(5);
  for (const keyLen of [16, 32]) {
    const baseKey = randomBytes(rng, keyLen);
    const plaintext = utf8ToBytes("EncTicketPart simplifié pour le test");
    const confounder = randomBytes(rng, 16);
    const blob = aesCtsHmacSha1Encrypt(baseKey, 2, plaintext, confounder);
    eq(aesCtsHmacSha1Decrypt(baseKey, 2, blob), plaintext, `AES-CTS-HMAC-SHA1 aller-retour (AES${keyLen * 8})`);

    const tampered = blob.slice();
    tampered[0] ^= 0x01;
    let threw = false;
    try {
      aesCtsHmacSha1Decrypt(baseKey, 2, tampered);
    } catch {
      threw = true;
    }
    ok(threw, `AES-CTS-HMAC-SHA1 détecte un octet altéré (AES${keyLen * 8})`);
  }
}

// ---------------------------------------------------------------------------
// PRNG à graine (prng.js) : reproductibilité (§3), même graine, même suite.
// ---------------------------------------------------------------------------
{
  const a = createPrng(42).nextBytes(32);
  const b = createPrng(42).nextBytes(32);
  const c = createPrng(43).nextBytes(32);
  eq(a, b, "PRNG : même graine -> même suite");
  ok(bytesToHex(a) !== bytesToHex(c), "PRNG : graine différente -> suite différente");
}

// ---------------------------------------------------------------------------
// Diffie-Hellman, groupe MODP 2048 bits (RFC 3526 §3) : les deux parties obtiennent le même secret.
// ---------------------------------------------------------------------------
{
  const prng = createPrng(7);
  const xa = generatePrivateKey(prng);
  const xb = generatePrivateKey(prng);
  const ya = publicValue(xa, MODP_14_P, MODP_14_G);
  const yb = publicValue(xb, MODP_14_P, MODP_14_G);
  const secretA = sharedSecret(yb, xa);
  const secretB = sharedSecret(ya, xb);
  eq(secretA.toString(16), secretB.toString(16), "DH : les deux parties obtiennent le même secret");
  ok(secretA > 1n, "DH : le secret partagé est non trivial");
}

// ---------------------------------------------------------------------------
// RSA, signature PKCS#1 v1.5 SHA-256 et chiffrement RSAES-PKCS1-v1_5 (RFC 8017) :
// vérifié par aller-retour avec node:crypto (clé générée par node:crypto, §3).
// ---------------------------------------------------------------------------
{
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });
  const b64uToBigInt = (s) => bytesToBigIntLocal(Buffer.from(s, "base64url"));
  function bytesToBigIntLocal(buf) {
    let x = 0n;
    for (const b of buf) x = (x << 8n) | BigInt(b);
    return x;
  }
  const pub = { n: b64uToBigInt(pubJwk.n), e: b64uToBigInt(pubJwk.e) };
  const priv = { n: b64uToBigInt(privJwk.n), d: b64uToBigInt(privJwk.d) };

  const message = utf8ToBytes("CSR fictive pour alice@corp.local");

  // Signature produite par node:crypto, vérifiée par rsa.js.
  const nodeSig = nodeCrypto.sign("sha256", Buffer.from(message), {
    key: privateKey,
    padding: nodeCrypto.constants.RSA_PKCS1_PADDING,
  });
  ok(rsaVerify(pub, message, new Uint8Array(nodeSig)), "rsaVerify accepte une signature de node:crypto");
  ok(
    !rsaVerify(pub, utf8ToBytes("message altéré"), new Uint8Array(nodeSig)),
    "rsaVerify refuse si le message a changé"
  );

  // Signature produite par rsa.js, vérifiée par node:crypto.
  const mySig = rsaSign(priv, message);
  const nodeAccepts = nodeCrypto.verify(
    "sha256",
    Buffer.from(message),
    { key: publicKey, padding: nodeCrypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(mySig)
  );
  ok(nodeAccepts, "node:crypto accepte une signature de rsa.js");

  // Chiffrement RSAES-PKCS1-v1_5 : aller-retour avec rsa.js, et déchiffrement croisé par node:crypto.
  const plain = utf8ToBytes("reply key fictive 0123456789abcdef");
  const ct = rsaEncrypt(pub, plain);
  eq(rsaDecrypt(priv, ct), plain, "RSA chiffrement/déchiffrement, aller-retour rsa.js");
  const nodeDecrypted = nodeCrypto.privateDecrypt(
    { key: privateKey, padding: nodeCrypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(ct)
  );
  eq(new Uint8Array(nodeDecrypted), plain, "node:crypto déchiffre un message chiffré par rsa.js");
}

// ---------------------------------------------------------------------------
// Utilitaires de test (PRNG déterministe, sans dépendance externe)
// ---------------------------------------------------------------------------
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function randomBytes(rng, len) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = Math.floor(rng() * 256);
  return out;
}

// ---------------------------------------------------------------------------
// SHA-512 (FIPS 180-4) et HMAC-SHA512 : la base de DPAPI moderne (§15.3). Les vecteurs sont
// comparés à node:crypto, qui fait ici office de référence indépendante.
// ---------------------------------------------------------------------------
{
  eq(
    sha512(asciiToBytes("abc")),
    new Uint8Array(nodeCrypto.createHash("sha512").update("abc").digest()),
    "SHA-512('abc') = valeur de node:crypto"
  );
  eq(sha512(new Uint8Array(0)), new Uint8Array(nodeCrypto.createHash("sha512").digest()), "SHA-512('') = valeur de node:crypto");
  const long = asciiToBytes("a".repeat(200)); // plus d'un bloc de 1024 bits
  eq(
    sha512(long),
    new Uint8Array(nodeCrypto.createHash("sha512").update("a".repeat(200)).digest()),
    "SHA-512 sur plusieurs blocs"
  );
  const key = asciiToBytes("clé de test HMAC");
  eq(
    hmacSha512(key, asciiToBytes("message")),
    new Uint8Array(nodeCrypto.createHmac("sha512", Buffer.from(key)).update("message").digest()),
    "HMAC-SHA512 (bloc de 128 octets) = valeur de node:crypto"
  );
  const longKey = asciiToBytes("k".repeat(200)); // clé plus longue que le bloc : condensée d'abord
  eq(
    hmacSha512(longKey, asciiToBytes("message")),
    new Uint8Array(nodeCrypto.createHmac("sha512", Buffer.from(longKey)).update("message").digest()),
    "HMAC-SHA512 avec une clé plus longue que le bloc"
  );
  eq(
    hmacSha256(key, asciiToBytes("message")),
    new Uint8Array(nodeCrypto.createHmac("sha256", Buffer.from(key)).update("message").digest()),
    "HMAC-SHA256 = valeur de node:crypto"
  );
  eq(
    pbkdf2Sha512(asciiToBytes("password"), asciiToBytes("salt"), 100, 32),
    new Uint8Array(nodeCrypto.pbkdf2Sync("password", "salt", 100, 32, "sha512")),
    "PBKDF2-HMAC-SHA512 = valeur de node:crypto"
  );
}

// ---------------------------------------------------------------------------
// DES en déchiffrement et 3DES-CBC (§15.3) : node:crypto sert de référence.
// ---------------------------------------------------------------------------
{
  const rng = mulberry32(99);
  const key8 = randomBytes(rng, 8);
  const block = randomBytes(rng, 8);
  eq(desDecryptBlock(key8, desEncryptBlock(key8, block)), block, "DES : déchiffrement inverse du chiffrement");

  const key24 = randomBytes(rng, 24);
  const iv8 = randomBytes(rng, 8);
  const data = randomBytes(rng, 32);
  const ct = tripleDesCbcEncrypt(key24, iv8, data);
  eq(tripleDesCbcDecrypt(key24, iv8, ct), data, "3DES-CBC : aller-retour");
  // node:crypto comme référence indépendante, 3DES peut vivre dans le fournisseur « legacy »
  // d'OpenSSL selon la version, auquel cas createCipheriv refuse : l'aller-retour ci-dessus
  // reste vérifié, et le test le dit plutôt que de s'interrompre.
  try {
    const cipher = nodeCrypto.createCipheriv("des-ede3-cbc", Buffer.from(key24), Buffer.from(iv8));
    cipher.setAutoPadding(false);
    const nodeCt = Buffer.concat([cipher.update(Buffer.from(data)), cipher.final()]);
    eq(ct, new Uint8Array(nodeCt), "3DES-CBC = valeur de node:crypto");
  } catch {
    ok(true, "3DES-CBC : comparaison node:crypto indisponible sur cette version (aller-retour vérifié)");
  }
}

// ---------------------------------------------------------------------------
// Magasins Windows (§15.1) : bootkey, clé de magasin et hash par RID. Aucun vecteur officiel
// publié par Microsoft : on vérifie l'aller-retour, la somme de contrôle et le rejet d'une
// mauvaise clé, exactement ce que §10.3 prévoit pour RC4-HMAC côté Kerberos.
// ---------------------------------------------------------------------------
{
  const rng = mulberry32(4242);
  const jd = randomBytes(rng, 4);
  const skew1 = randomBytes(rng, 4);
  const gbg = randomBytes(rng, 4);
  const data = randomBytes(rng, 4);
  const bootkey = descrambleBootkey(jd, skew1, gbg, data);
  ok(bootkey.length === 16, "descrambleBootkey rend 16 octets");
  const scrambled = new Uint8Array([...jd, ...skew1, ...gbg, ...data]);
  ok(
    [...bootkey].every((b) => scrambled.includes(b)),
    "le bootkey est une permutation des quatre morceaux (aucun calcul, seulement du désordre)"
  );

  const salt = randomBytes(rng, 16);
  const storeKey = randomBytes(rng, 16);
  const storedLegacy = encryptStoreKeyLegacy(bootkey, salt, storeKey);
  const openedLegacy = decryptStoreKeyLegacy(bootkey, salt, storedLegacy);
  eq(openedLegacy.storeKey, storeKey, "clé de magasin héritée : aller-retour");
  ok(openedLegacy.checksumValid, "clé de magasin héritée : somme de contrôle valide avec le bon bootkey");
  const wrongBootkey = randomBytes(rng, 16);
  ok(
    !decryptStoreKeyLegacy(wrongBootkey, salt, storedLegacy).checksumValid,
    "clé de magasin héritée : somme de contrôle invalide avec un mauvais bootkey"
  );
  eq(
    decryptStoreKeyModern(bootkey, salt, encryptStoreKeyModern(bootkey, salt, storeKey)),
    storeKey,
    "clé de magasin moderne (AES-CBC) : aller-retour"
  );

  const nt = ntHash("Password");
  for (const rid of [500, 1001, 502]) {
    eq(
      decryptRidHashLegacy(storeKey, rid, encryptRidHashLegacy(storeKey, rid, nt, true), true),
      nt,
      `hash par RID (héritage, RID ${rid}) : aller-retour`
    );
    const recordSalt = randomBytes(rng, 16);
    eq(
      decryptRidHashModern(storeKey, rid, encryptRidHashModern(storeKey, rid, nt, recordSalt), recordSalt),
      nt,
      `hash par RID (moderne, RID ${rid}) : aller-retour`
    );
  }
  ok(
    bytesToHex(encryptRidHashLegacy(storeKey, 500, nt, true)) !== bytesToHex(encryptRidHashLegacy(storeKey, 1001, nt, true)),
    "deux RID différents donnent deux enregistrements différents pour le même hash"
  );
}

// ---------------------------------------------------------------------------
// Chaîne NTLMv2 complète de MS-NLMP §4.2.4, construite comme les scénarios la construisent
// (buildAvPairs + buildTemp) : c'est ce qui garantit que les valeurs affichées dans l'interface
// avec le préréglage « Valeurs MS-NLMP » sont bien celles de la spécification.
// ---------------------------------------------------------------------------
{
  const serverChallenge = hexToBytes("0123456789abcdef");
  const clientChallenge = hexToBytes("aaaaaaaaaaaaaaaa");
  eq(
    buildAvPairs("Domain", "Server"),
    hexToBytes("02000c0044006f006d00610069006e0001000c0053006500720076006500720000000000"),
    "AV_PAIRS = MsvAvNbDomainName ‖ MsvAvNbComputerName ‖ MsvAvEOL (MS-NLMP §4.2.4.1.3)"
  );
  const responseKeyNt = ntowfV2("Password", "User", "Domain");
  const temp = buildTemp(new Uint8Array(8), clientChallenge, buildAvPairs("Domain", "Server"));
  const proof = ntProofStr(responseKeyNt, serverChallenge, temp);
  eq(proof, hexToBytes("68cd0ab851e51c96aabc927bebef6a1c"), "NTProofStr (MS-NLMP §4.2.4.2.2)");
  eq(
    lmChallengeResponseV2(responseKeyNt, serverChallenge, clientChallenge),
    hexToBytes("86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"),
    "LmChallengeResponse v2 (MS-NLMP §4.2.4.2.1)"
  );
  eq(lmHash("Password"), hexToBytes("e52cac67419a9a224a3b108f3fa6cb6d"), "LMOWFv1('Password') (MS-NLMP §4.2.2.1.2)");
  eq(
    lmV1Response(lmHash("Password"), serverChallenge),
    hexToBytes("98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13"),
    "LmChallengeResponse v1 (MS-NLMP §4.2.2.2.2)"
  );
  // SIGNKEY (MS-NLMP §3.4.5.2) : la constante magique est publique, et le NUL final en fait partie.
  eq(
    signKeyClientToServer(new Uint8Array(16).fill(0x55)),
    md5(new Uint8Array([
      ...new Uint8Array(16).fill(0x55),
      ...utf8ToBytes("session key to client-to-server signing key magic constant"),
      0,
    ])),
    "SignKey client vers serveur = MD5(ESK ‖ constante ‖ Z(1))"
  );
}

// ---------------------------------------------------------------------------
// Secrets LSA et cache de domaine (§15.2).
// ---------------------------------------------------------------------------
{
  const rng = mulberry32(7);
  const lsaKey = randomBytes(rng, 32);
  const lsaKey16 = lsaKey.slice(0, 16);
  const value = randomBytes(rng, 32);
  const saltA = randomBytes(rng, 32);
  const saltB = randomBytes(rng, 32);

  // Clé LSA scellée sous le bootkey : H(bootkey ‖ sel ×1000), MD5 + RC4 ou SHA-256 + AES.
  const bootkey = randomBytes(rng, 16);
  const policySalt = randomBytes(rng, 16);
  eq(
    decryptLsaKeyLegacy(bootkey, policySalt, encryptLsaKeyLegacy(bootkey, policySalt, lsaKey16)),
    lsaKey16,
    "clé LSA héritée : aller-retour"
  );
  eq(
    decryptLsaKeyModern(bootkey, policySalt, encryptLsaKeyModern(bootkey, policySalt, lsaKey)),
    lsaKey,
    "clé LSA moderne : aller-retour"
  );
  eq(repeatHashMd5(bootkey, policySalt, 1), md5(new Uint8Array([...bootkey, ...policySalt])), "condensat répété : 1 tour = MD5(clé ‖ sel)");
  eq(repeatHashSha256(bootkey, policySalt, 1), sha256(new Uint8Array([...bootkey, ...policySalt])), "condensat répété : 1 tour = SHA-256(clé ‖ sel)");
  ok(
    bytesToHex(repeatHashMd5(bootkey, policySalt, 1)) !== bytesToHex(repeatHashMd5(bootkey, policySalt, 1000)),
    "les 1000 tours comptent : le condensat diffère d'un tour unique"
  );
  ok(
    bytesToHex(decryptLsaKeyModern(bootkey, policySalt, encryptLsaKeyModern(bootkey, policySalt, lsaKey))) !==
      bytesToHex(decryptLsaKeyModern(randomBytes(rng, 16), policySalt, encryptLsaKeyModern(bootkey, policySalt, lsaKey))),
    "un mauvais bootkey ne rend pas la clé LSA"
  );

  // Un secret : DES par blocs avec la clé LSA (héritage), AES sous une clé tirée du sel propre
  // à l'entrée (moderne). Le NOM de l'entrée n'intervient dans aucun des deux.
  eq(decryptLsaSecretLegacy(lsaKey16, encryptLsaSecretLegacy(lsaKey16, value)), value, "secret LSA hérité : aller-retour");
  eq(
    decryptLsaSecretModern(lsaKey, saltA, encryptLsaSecretModern(lsaKey, saltA, value)),
    value,
    "secret LSA moderne : aller-retour"
  );
  ok(
    bytesToHex(encryptLsaSecretModern(lsaKey, saltA, value)) !== bytesToHex(encryptLsaSecretModern(lsaKey, saltB, value)),
    "c'est le sel de l'entrée, et non son nom, qui distingue deux secrets de même valeur"
  );
  eq(lsaSecretKeyModern(lsaKey, saltA), repeatHashSha256(lsaKey, saltA), "clé d'un secret = SHA-256(clé LSA ‖ sel ×1000)");

  // Entrées de cache : chiffrées sous NL$KM, octets 16 à 32, et non sous la clé LSA.
  const nlkm = randomBytes(rng, 64);
  const cacheIv = randomBytes(rng, 16);
  eq(
    decryptCacheEntryModern(nlkm, cacheIv, encryptCacheEntryModern(nlkm, cacheIv, value)),
    value,
    "entrée de cache (Vista+) : aller-retour sous NL$KM"
  );
  eq(
    encryptCacheEntryModern(nlkm, cacheIv, value),
    aesCbcEncrypt(nlkm.slice(16, 32), cacheIv, value),
    "entrée de cache : clé = NL$KM[16..32), IV = celui de l'enregistrement"
  );
  eq(
    decryptCacheEntryLegacy(nlkm, cacheIv, encryptCacheEntryLegacy(nlkm, cacheIv, value)),
    value,
    "entrée de cache (héritage) : aller-retour RC4"
  );

  // Cache de domaine : MsCacheV1 est un MD4, MsCacheV2 un PBKDF2-HMAC-SHA1 par-dessus. La
  // référence indépendante est node:crypto pour la seconde étape.
  const nt = ntHash("Password");
  const v1 = mscacheV1(nt, "Alice");
  eq(v1, md4(new Uint8Array([...nt, ...utf16leToBytes("alice")])), "MsCacheV1 = MD4(NT hash ‖ nom en minuscules)");
  eq(
    mscacheV2(v1, "Alice"),
    new Uint8Array(nodeCrypto.pbkdf2Sync(Buffer.from(v1), Buffer.from(utf16leToBytes("alice")), 10240, 16, "sha1")),
    "MsCacheV2 = PBKDF2-HMAC-SHA1(MsCacheV1, nom, 10240) = valeur de node:crypto"
  );
  ok(
    bytesToHex(mscacheV1(nt, "alice")) !== bytesToHex(mscacheV1(nt, "bob")),
    "le nom d'utilisateur sert de sel : deux comptes au même mot de passe diffèrent"
  );
}

// ---------------------------------------------------------------------------
// CRC32 (IEEE 802.3) et couche de réplication de l'annuaire (MS-DRSR, §15.4).
// ---------------------------------------------------------------------------
{
  // Vecteur classique, et comparaison à node:zlib qui expose la même fonction.
  ok(crc32(asciiToBytes("123456789")) === 0xcbf43926, "CRC32('123456789') = 0xCBF43926");
  ok(crc32(new Uint8Array(0)) === 0, "CRC32 de la chaîne vide = 0");
  // Référence indépendante : node:zlib expose la même fonction depuis Node 20.
  for (const sample of ["abc", "The quick brown fox jumps over the lazy dog", ""]) {
    ok(
      crc32(asciiToBytes(sample)) === nodeZlib.crc32(Buffer.from(sample, "ascii")),
      `CRC32('${sample.slice(0, 12)}') = valeur de node:zlib`
    );
  }
  eq(crc32Bytes(asciiToBytes("123456789")), hexToBytes("2639f4cb"), "CRC32 sérialisé en petit-boutiste");

  // Attribut renvoyé par GetNCChanges : RC4 sous MD5(clé de session ‖ sel), somme de contrôle
  // CRC32 en tête du clair. Pas de vecteur officiel publié : aller-retour et rejets (§10.3).
  const rng = mulberry32(99);
  const sessionKey = randomBytes(rng, 16);
  const drsSalt = randomBytes(rng, 16);
  const value = randomBytes(rng, 16);
  const payload = encryptDrsAttribute(sessionKey, drsSalt, value);
  const opened = decryptDrsAttribute(sessionKey, drsSalt, payload);
  eq(opened.value, value, "attribut de réplication : aller-retour");
  ok(opened.checksumValid, "attribut de réplication : somme de contrôle valide");
  const tampered = new Uint8Array(payload);
  tampered[6] ^= 0x01;
  ok(
    !decryptDrsAttribute(sessionKey, drsSalt, tampered).checksumValid,
    "attribut de réplication : un octet modifié invalide la somme de contrôle"
  );
  ok(
    !decryptDrsAttribute(randomBytes(rng, 16), drsSalt, payload).checksumValid,
    "attribut de réplication : une autre clé de session ne rend pas la valeur"
  );
  ok(
    bytesToHex(encryptDrsAttribute(sessionKey, drsSalt, value)) !==
      bytesToHex(encryptDrsAttribute(sessionKey, randomBytes(rng, 16), value)),
    "attribut de réplication : le sel change le chiffré"
  );
}

// ---------------------------------------------------------------------------
// DPAPI (§15.3) : master key, clé de blob, et sceau d'intégrité.
// ---------------------------------------------------------------------------
{
  const rng = mulberry32(31337);
  const preKey = dpapiUserPreKey("Password");
  eq(preKey, sha1(utf16leToBytes("Password")), "pré-clé DPAPI = SHA-1(UTF-16LE(mot de passe))");

  // Le SID entre dans la clé, par un HMAC-SHA1 sur le SID en UTF-16LE suivi d'un octet nul.
  const sidA = "S-1-5-21-1004336348-1177238915-682003330-1001";
  const sidB = "S-1-5-21-1004336348-1177238915-682003330-1002";
  const userKeyA = dpapiPreKeyWithSid(preKey, sidA);
  eq(
    userKeyA,
    hmacSha1(preKey, new Uint8Array([...utf16leToBytes(sidA), 0, 0])),
    "clé DPAPI de l'utilisateur = HMAC-SHA1(pré-clé, SID ‖ Z(2))"
  );
  ok(
    bytesToHex(userKeyA) !== bytesToHex(dpapiPreKeyWithSid(preKey, sidB)),
    "le SID discrimine : même mot de passe, deux comptes, deux clés"
  );

  // DPAPI_SYSTEM (§15.2) : deux pré-clés déjà formées, prises telles quelles dans le secret de
  // 40 octets, sans passer par aucun hachage (là où un utilisateur hache son mot de passe).
  const systemSecret = randomBytes(rng, 40);
  const systemKeys = dpapiSystemPreKeys(systemSecret);
  eq(systemKeys.machine, systemSecret.slice(0, 20), "DPAPI_SYSTEM : la pré-clé machine est le 1er bloc de 20 o");
  eq(systemKeys.user, systemSecret.slice(20, 40), "DPAPI_SYSTEM : la pré-clé SYSTEM est le 2nd bloc de 20 o");
  ok(bytesToHex(systemKeys.machine) !== bytesToHex(systemKeys.user), "les deux contextes ont des pré-clés différentes");
  eq(
    dpapiPreKeyWithSid(systemKeys.machine, "S-1-5-18"),
    hmacSha1(systemKeys.machine, new Uint8Array([...utf16leToBytes("S-1-5-18"), 0, 0])),
    "contexte machine : la pré-clé entre directement dans le HMAC du SID, sans hachage"
  );

  const masterKey = randomBytes(rng, 64);
  const salt = randomBytes(rng, 16);
  const iv8 = randomBytes(rng, 8);
  const iv16 = randomBytes(rng, 16);
  eq(
    dpapiDecryptMasterKeyLegacy(preKey, salt, iv8, dpapiEncryptMasterKeyLegacy(preKey, salt, iv8, masterKey, 50), 50),
    masterKey,
    "master key héritée (PBKDF2-SHA1 + 3DES-CBC) : aller-retour"
  );
  eq(
    dpapiDecryptMasterKeyModern(preKey, salt, iv16, dpapiEncryptMasterKeyModern(preKey, salt, iv16, masterKey, 50), 50),
    masterKey,
    "master key moderne (PBKDF2-SHA512 + AES-CBC) : aller-retour"
  );
  ok(
    bytesToHex(dpapiDecryptMasterKeyModern(dpapiUserPreKey("MauvaisMotDePasse"), salt, iv16, dpapiEncryptMasterKeyModern(preKey, salt, iv16, masterKey, 50), 50)) !==
      bytesToHex(masterKey),
    "un mauvais mot de passe ne rend pas la master key"
  );

  const blobSalt = randomBytes(rng, 16);
  const entropy = asciiToBytes("entropie de l'application");
  const keyNoEntropy = dpapiBlobKey(masterKey, blobSalt, null);
  const keyEntropy = dpapiBlobKey(masterKey, blobSalt, entropy);
  ok(bytesToHex(keyNoEntropy) !== bytesToHex(keyEntropy), "l'entropie de l'application change la clé du blob");

  const data = randomBytes(rng, 32);
  const sealed = dpapiProtectBlob(keyNoEntropy, iv16, data);
  const opened = dpapiUnprotectBlob(keyNoEntropy, iv16, sealed.ciphertext, sealed.hmacTag);
  ok(opened.valid, "blob DPAPI : sceau valide");
  eq(opened.plaintext, data, "blob DPAPI : donnée rendue intacte");
  const tampered = new Uint8Array(sealed.ciphertext);
  tampered[0] ^= 0x01;
  ok(
    !dpapiUnprotectBlob(keyNoEntropy, iv16, tampered, sealed.hmacTag).valid,
    "blob DPAPI : un octet modifié invalide le sceau"
  );
}

// ---------------------------------------------------------------------------
console.log(`\n${pass} tests réussis, ${fail} échecs.`);
if (failures.length) {
  console.log("\nÉchecs :");
  for (const f of failures) console.log(" - " + f);
  process.exit(1);
} else {
  console.log("Crypto vérifiée.");
}
