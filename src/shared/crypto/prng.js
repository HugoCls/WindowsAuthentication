// PRNG à graine (mulberry32), pour que chaque démonstration de §10 soit reproductible (§3).
// La graine est affichée et modifiable dans l'interface des calculs en direct.
import { hexToBytes } from "./bytes.js";
export function createPrng(seed) {
  let a = seed >>> 0;
  return {
    seed,
    nextUint32() {
      a |= 0;
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return (t ^ (t >>> 14)) >>> 0;
    },
    nextBytes(len) {
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) out[i] = this.nextUint32() & 0xff;
      return out;
    },
  };
}

// Les deux défis NTLM sont des entrées de la démonstration (§10.1) : saisis en hexadécimal, ils
// permettent de rejouer exactement les exemples publiés de MS-NLMP §4.2 (ServerChallenge
// 0123456789abcdef, ClientChallenge aaaaaaaaaaaaaaaa). Laissés vides ou mal formés, ils sont
// tirés du PRNG à graine comme avant. Le tirage a lieu dans tous les cas, pour que la suite des
// valeurs aléatoires de la scène ne dépende pas de ce réglage.
function challengeOrDraw(value, drawn) {
  if (typeof value !== "string") return drawn;
  const hex = value.trim().replace(/\s/g, "");
  if (!/^[0-9a-fA-F]{16}$/.test(hex)) return drawn;
  return hexToBytes(hex);
}

export function challengeFromInput(inputs) {
  const prng = createPrng(inputs.seed);
  const drawnServer = prng.nextBytes(8);
  const drawnClient = prng.nextBytes(8);
  return {
    prng,
    serverChallenge: challengeOrDraw(inputs.serverChallenge, drawnServer),
    clientChallenge: challengeOrDraw(inputs.clientChallenge, drawnClient),
  };
}
