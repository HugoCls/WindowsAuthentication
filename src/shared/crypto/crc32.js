// CRC32 (IEEE 802.3, polynôme réfléchi 0xEDB88320). Ce n'est pas une fonction cryptographique :
// c'est une somme de contrôle, qui détecte une altération accidentelle et rien de plus. Elle
// sert uniquement à la couche de réplication de l'annuaire (MS-DRSR, §15.4), où chaque valeur
// d'attribut renvoyée par GetNCChanges porte la sienne.
import { u32le } from "./bytes.js";

const TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// Les quatre octets tels qu'ils voyagent dans la structure, en petit-boutiste.
export function crc32Bytes(bytes) {
  return u32le(crc32(bytes));
}
