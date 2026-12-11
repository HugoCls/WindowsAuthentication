// SHA-512 (FIPS 180-4). Sert à HMAC-SHA512, donc à PBKDF2-HMAC-SHA512 : c'est la dérivation de
// DPAPI moderne (§15.3). Vecteurs de test : FIPS 180-4, « abc », et comparaison à node:crypto.
//
// Implémentation en paires de mots de 32 bits, pas en BigInt : une première version en BigInt
// était correcte mais environ dix fois trop lente, au point de geler l'interface pendant les
// 8000 itérations de PBKDF2 du mode DPAPI (défaut signalé le 5 décembre 2026). Les tables de
// constantes restent écrites en BigInt, elles sont lisibles ainsi, et vérifiées, puis sont
// converties une seule fois au chargement.
const SHA512_K_BIG = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

const SHA512_H0_BIG = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];

function sha512SplitWords(table) {
  const hi = new Uint32Array(table.length);
  const lo = new Uint32Array(table.length);
  table.forEach((v, i) => {
    hi[i] = Number((v >> 32n) & 0xffffffffn);
    lo[i] = Number(v & 0xffffffffn);
  });
  return { hi, lo };
}

const SHA512_K = sha512SplitWords(SHA512_K_BIG);
const SHA512_H0 = sha512SplitWords(SHA512_H0_BIG);

// Bourrage FIPS 180-4 : 0x80, des zéros, puis la longueur en bits sur 128 bits (bloc de 1024).
function sha512Pad(msgLen) {
  const padLen = (112 - ((msgLen + 1) % 128) + 128) % 128;
  const out = new Uint8Array(1 + padLen + 16);
  out[0] = 0x80;
  // La longueur tient sur 64 bits utiles : les 8 octets de poids fort restent nuls.
  const bitsLo = (msgLen % 536870912) * 8; // msgLen * 8 sur 32 bits, sans dépassement
  const bitsHi = Math.floor(msgLen / 536870912);
  const base = 1 + padLen;
  out[base + 8] = (bitsHi >>> 24) & 0xff;
  out[base + 9] = (bitsHi >>> 16) & 0xff;
  out[base + 10] = (bitsHi >>> 8) & 0xff;
  out[base + 11] = bitsHi & 0xff;
  out[base + 12] = (bitsLo >>> 24) & 0xff;
  out[base + 13] = (bitsLo >>> 16) & 0xff;
  out[base + 14] = (bitsLo >>> 8) & 0xff;
  out[base + 15] = bitsLo & 0xff;
  return out;
}

const wHi = new Uint32Array(80);
const wLo = new Uint32Array(80);

export function sha512(message) {
  const hHi = Uint32Array.from(SHA512_H0.hi);
  const hLo = Uint32Array.from(SHA512_H0.lo);

  const pad = sha512Pad(message.length);
  const total = message.length + pad.length;
  const full = new Uint8Array(total);
  full.set(message, 0);
  full.set(pad, message.length);

  for (let offset = 0; offset < total; offset += 128) {
    for (let i = 0; i < 16; i++) {
      const o = offset + i * 8;
      wHi[i] = ((full[o] << 24) | (full[o + 1] << 16) | (full[o + 2] << 8) | full[o + 3]) >>> 0;
      wLo[i] = ((full[o + 4] << 24) | (full[o + 5] << 16) | (full[o + 6] << 8) | full[o + 7]) >>> 0;
    }
    for (let i = 16; i < 80; i++) {
      // s0 = ROTR1(w[i-15]) ^ ROTR8(w[i-15]) ^ SHR7(w[i-15])
      let xh = wHi[i - 15];
      let xl = wLo[i - 15];
      const s0h = (((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7)) >>> 0;
      const s0l = (((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25))) >>> 0;
      // s1 = ROTR19(w[i-2]) ^ ROTR61(w[i-2]) ^ SHR6(w[i-2])
      xh = wHi[i - 2];
      xl = wLo[i - 2];
      const s1h = (((xh >>> 19) | (xl << 13)) ^ ((xl >>> 29) | (xh << 3)) ^ (xh >>> 6)) >>> 0;
      const s1l = (((xl >>> 19) | (xh << 13)) ^ ((xh >>> 29) | (xl << 3)) ^ ((xl >>> 6) | (xh << 26))) >>> 0;

      let lo = (wLo[i - 16] + s0l) >>> 0;
      let carry = wLo[i - 16] + s0l > 0xffffffff ? 1 : 0;
      let hi = (wHi[i - 16] + s0h + carry) >>> 0;
      const lo2 = (lo + wLo[i - 7]) >>> 0;
      carry = lo + wLo[i - 7] > 0xffffffff ? 1 : 0;
      hi = (hi + wHi[i - 7] + carry) >>> 0;
      const lo3 = (lo2 + s1l) >>> 0;
      carry = lo2 + s1l > 0xffffffff ? 1 : 0;
      hi = (hi + s1h + carry) >>> 0;
      wHi[i] = hi;
      wLo[i] = lo3;
    }

    let ah = hHi[0], al = hLo[0];
    let bh = hHi[1], bl = hLo[1];
    let ch = hHi[2], cl = hLo[2];
    let dh = hHi[3], dl = hLo[3];
    let eh = hHi[4], el = hLo[4];
    let fh = hHi[5], fl = hLo[5];
    let gh = hHi[6], gl = hLo[6];
    let hh = hHi[7], hl = hLo[7];

    for (let i = 0; i < 80; i++) {
      // S1 = ROTR14(e) ^ ROTR18(e) ^ ROTR41(e)
      const S1h = (((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23))) >>> 0;
      const S1l = (((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23))) >>> 0;
      const chh = ((eh & fh) ^ (~eh & gh)) >>> 0;
      const chl = ((el & fl) ^ (~el & gl)) >>> 0;
      // S0 = ROTR28(a) ^ ROTR34(a) ^ ROTR39(a)
      const S0h = (((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25))) >>> 0;
      const S0l = (((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25))) >>> 0;
      const majh = ((ah & bh) ^ (ah & ch) ^ (bh & ch)) >>> 0;
      const majl = ((al & bl) ^ (al & cl) ^ (bl & cl)) >>> 0;

      // temp1 = h + S1 + ch + K[i] + w[i]
      let lo = hl + S1l;
      let hi = hh + S1h + (lo > 0xffffffff ? 1 : 0);
      lo = (lo >>> 0) + chl;
      hi = hi + chh + (lo > 0xffffffff ? 1 : 0);
      lo = (lo >>> 0) + SHA512_K.lo[i];
      hi = hi + SHA512_K.hi[i] + (lo > 0xffffffff ? 1 : 0);
      lo = (lo >>> 0) + wLo[i];
      hi = hi + wHi[i] + (lo > 0xffffffff ? 1 : 0);
      const t1l = lo >>> 0;
      const t1h = hi >>> 0;

      // temp2 = S0 + maj
      let lo2 = S0l + majl;
      const t2h = (S0h + majh + (lo2 > 0xffffffff ? 1 : 0)) >>> 0;
      const t2l = lo2 >>> 0;

      hh = gh; hl = gl;
      gh = fh; gl = fl;
      fh = eh; fl = el;
      // e = d + temp1
      lo = dl + t1l;
      eh = (dh + t1h + (lo > 0xffffffff ? 1 : 0)) >>> 0;
      el = lo >>> 0;
      dh = ch; dl = cl;
      ch = bh; cl = bl;
      bh = ah; bl = al;
      // a = temp1 + temp2
      lo = t1l + t2l;
      ah = (t1h + t2h + (lo > 0xffffffff ? 1 : 0)) >>> 0;
      al = lo >>> 0;
    }

    const add = (idx, xh, xl) => {
      const lo = hLo[idx] + xl;
      hHi[idx] = (hHi[idx] + xh + (lo > 0xffffffff ? 1 : 0)) >>> 0;
      hLo[idx] = lo >>> 0;
    };
    add(0, ah, al);
    add(1, bh, bl);
    add(2, ch, cl);
    add(3, dh, dl);
    add(4, eh, el);
    add(5, fh, fl);
    add(6, gh, gl);
    add(7, hh, hl);
  }

  const out = new Uint8Array(64);
  for (let i = 0; i < 8; i++) {
    const o = i * 8;
    out[o] = (hHi[i] >>> 24) & 0xff;
    out[o + 1] = (hHi[i] >>> 16) & 0xff;
    out[o + 2] = (hHi[i] >>> 8) & 0xff;
    out[o + 3] = hHi[i] & 0xff;
    out[o + 4] = (hLo[i] >>> 24) & 0xff;
    out[o + 5] = (hLo[i] >>> 16) & 0xff;
    out[o + 6] = (hLo[i] >>> 8) & 0xff;
    out[o + 7] = hLo[i] & 0xff;
  }
  return out;
}
