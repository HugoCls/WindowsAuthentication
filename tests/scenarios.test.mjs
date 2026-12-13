// Cohérence des données de scénarios des deux endpoints (§12, §15). node tests/scenarios.test.mjs
// doit être vert avant toute livraison.
import katex from "../vendor/katex/katex.mjs";

import { KEY_REGISTRY, FAMILY_COLORS } from "../src/shared/model/keys.js";
import { DOCS, resolveLinks } from "../src/shared/model/docs.js";
import { preprocessLatex, katexTrust, katexStrict, KATEX_MACROS } from "../src/shared/model/latex.js";
import { ENDPOINT_REGISTRY } from "../src/shared/endpoints.js";
import { findScenarioAnywhereIn, groupedScenariosIn, findScenarioIn } from "../src/shared/scenarioUtils.js";
import { STORE_SHAPES } from "../src/shared/engine/storemap.js";
import { ENDPOINT_AUTHENTIFICATION } from "../src/endpoints/authentification/endpoint.js";
import { ENDPOINT_SECRETS } from "../src/endpoints/secrets/endpoint.js";

const ENDPOINTS = [ENDPOINT_AUTHENTIFICATION, ENDPOINT_SECRETS];

let pass = 0;
let fail = 0;
const failures = [];

function ok(cond, label) {
  if (cond) pass++;
  else {
    fail++;
    failures.push(label);
  }
}

// Un pictogramme du mode « Protections » (§19.1) : une chaîne courte, sans espace, d'un ou deux
// points de code (un emoji seul, ou un emoji suivi de son sélecteur de variante U+FE0F), et pas
// un caractère ASCII, qui serait du texte déguisé en icône.
function isEmoji(value) {
  if (typeof value !== "string" || value.trim() !== value || value.length === 0) return false;
  const points = [...value];
  return points.length <= 2 && points.every((c) => c.codePointAt(0) > 0x7f);
}

// Key usage numbers admis par clé (§7.3 et §7.6). Une enveloppe chiffrée avec une clé de compte
// ne peut porter qu'un ku de ticket ou de pré-authentification, une clé de session que les ku de
// son échange. Une clé absente de la table n'est pas contrainte (clé de magasin, par exemple).
const KU_BY_KEY = {
  nt_alice: [1, 3],
  aes128_alice: [1, 3],
  aes256_alice: [1, 3],
  k_krbtgt: [2],
  k_svc: [2],
  k_svc_b: [2],
  k_trust: [2],
  sk_tgs: [7, 8, 14],
  sk_svc: [11, 12, 14],
  subkey: [11, 12],
  reply_key: [3, 16],
};

const APPROVED_DOC_HOSTS = [
  "en.wikipedia.org",
  "fr.wikipedia.org",
  "learn.microsoft.com",
  "support.microsoft.com",
  "techcommunity.microsoft.com",
  "www.microsoft.com",
  "beta.hackndo.com",
  "en.hackndo.com",
  "specterops.io",
];

// ---------------------------------------------------------------------------
// docs.js : chaque URL pointe vers une source approuvée (§11.1, §11.5).
// ---------------------------------------------------------------------------
for (const [id, doc] of Object.entries(DOCS)) {
  let host = null;
  try {
    host = new URL(doc.url).host;
  } catch {
    /* host reste null, signalé ci-dessous */
  }
  ok(host && APPROVED_DOC_HOSTS.includes(host), `docs.js['${id}'] : hôte approuvé (${host})`);
  ok(["W", "MS", "H", "X"].includes(doc.source), `docs.js['${id}'] : source valide (${doc.source})`);
}

// ---------------------------------------------------------------------------
// keys.js : chaque clé dit sa relation au secret racine (§4.2, §5.19), une phrase complète
// (`secret`, affichée au survol) et une forme courte (`fromSecret`, affichée dans la légende),
// et où elle est stockée (`storage`, affiché au survol d'un nœud de l'arbre, §9).
// ---------------------------------------------------------------------------
for (const [id, key] of Object.entries(KEY_REGISTRY)) {
  ok(typeof key.secret === "string" && key.secret.trim().length > 0, `keys.js['${id}'] : relation au secret (secret) non vide`);
  ok(
    typeof key.storage === "string" && key.storage.trim().length > 0 && key.storage.trim().split(/\s+/).length <= 32,
    `keys.js['${id}'] : lieu de stockage (storage) non vide et bref`
  );
  ok(
    typeof key.fromSecret === "string" && key.fromSecret.trim().length > 0 && key.fromSecret.trim().split(/\s+/).length <= 5,
    `keys.js['${id}'] : fromSecret non vide et court (${key.fromSecret})`
  );
  ok(typeof key.tag === "string" && key.tag.length > 0, `keys.js['${id}'] : étiquette courte (tag) présente`);
  ok(Object.prototype.hasOwnProperty.call(FAMILY_COLORS, key.family), `keys.js['${id}'] : famille connue ('${key.family}')`);
}

// ---------------------------------------------------------------------------
// endpoints.js : chaque endpoint déclaré a un descripteur, et réciproquement (§15).
// ---------------------------------------------------------------------------
for (const meta of ENDPOINT_REGISTRY) {
  ok(Boolean(ENDPOINTS.find((e) => e.id === meta.id)), `endpoints.js['${meta.id}'] : descripteur présent`);
  ok(typeof meta.file === "string" && meta.file.endsWith(".html"), `endpoints.js['${meta.id}'] : page HTML déclarée`);
  ok(typeof meta.blurb === "string" && meta.blurb.trim().length > 0, `endpoints.js['${meta.id}'] : description non vide`);
  ok(Array.isArray(meta.moons) && meta.moons.length > 0, `endpoints.js['${meta.id}'] : modes listés pour la constellation`);
}
for (const endpoint of ENDPOINTS) {
  ok(
    ENDPOINT_REGISTRY.some((m) => m.id === endpoint.id),
    `endpoint '${endpoint.id}' : déclaré dans ENDPOINT_REGISTRY (sinon ni planète, ni lien)`
  );
  ok(
    Boolean(findScenarioIn(endpoint, endpoint.defaultMode, endpoint.defaultScenarioId)),
    `endpoint '${endpoint.id}' : situation par défaut trouvable`
  );
  ok(Array.isArray(endpoint.inputFields) && endpoint.inputFields.length > 0, `endpoint '${endpoint.id}' : champs d'entrée déclarés`);
  for (const field of endpoint.inputFields || []) {
    ok(
      Object.prototype.hasOwnProperty.call(endpoint.inputs, field.key),
      `endpoint '${endpoint.id}' : le champ '${field.key}' a une valeur par défaut`
    );
  }
  for (const mode of Object.keys(endpoint.scenarios)) {
    ok(Boolean(endpoint.modeLabels[mode]), `endpoint '${endpoint.id}' : le mode '${mode}' a un libellé`);
    ok(Boolean(endpoint.modeAccent[mode]), `endpoint '${endpoint.id}' : le mode '${mode}' a une couleur de repère`);
    ok(Boolean(endpoint.variantHelp[mode]), `endpoint '${endpoint.id}' : le mode '${mode}' a une aide de variante`);
  }
}

const LINK_ID_RE = /\[\[([a-z0-9_]+)\|/g;

function extractLinkIds(text) {
  const ids = [];
  let m;
  while ((m = LINK_ID_RE.exec(text))) ids.push(m[1]);
  return ids;
}

function countWords(text) {
  return text
    .replace(/\[\[[a-z0-9_]+\|([^\]]+)\]\]/g, "$1") // ne compte que le texte affiché du lien
    .trim()
    .split(/\s+/)
    .filter(Boolean).length;
}

// ---------------------------------------------------------------------------
// Carte 3D des magasins (§17), pour un endpoint qui en déclare une : chaque mode a exactement un
// objet sur la carte (sinon un magasin devient inatteignable, ou s'affiche deux fois), chaque
// objet a une forme connue du moteur, et dit ce qu'il garde.
// ---------------------------------------------------------------------------
for (const endpoint of ENDPOINTS) {
  if (!endpoint.map) continue;
  const map = endpoint.map;
  const mapLabel = `endpoint '${endpoint.id}' carte`;
  ok(typeof map.title === "string" && map.title.trim().length > 0, `${mapLabel} : titre non vide`);
  ok(typeof map.intro === "string" && map.intro.trim().length > 0, `${mapLabel} : intro non vide`);

  const placed = [];
  for (const zone of map.zones || []) {
    ok(typeof zone.label === "string" && zone.label.trim().length > 0, `${mapLabel} zone '${zone.id}' : libellé non vide`);
    ok(typeof zone.hint === "string" && zone.hint.trim().length > 0, `${mapLabel} zone '${zone.id}' : phrase courte non vide`);
    ok(Array.isArray(zone.stores) && zone.stores.length > 0, `${mapLabel} zone '${zone.id}' : au moins un magasin`);
    for (const storeId of zone.stores || []) {
      ok(Boolean(map.stores[storeId]), `${mapLabel} zone '${zone.id}' : magasin '${storeId}' décrit`);
      placed.push(storeId);
    }
  }
  ok(placed.length === new Set(placed).size, `${mapLabel} : aucun magasin placé deux fois (${placed.join(", ")})`);

  // Un élément de nature « overlay » (§19.2) n'est pas un magasin : il n'est dans aucune zone, il
  // n'a ni forme 3D, ni place, ni secrets gardés, et aucune route ne le touche. Tout le reste de
  // la validation ci-dessous ne concerne donc que les magasins.
  const storeEntries = Object.entries(map.stores).filter(([, st]) => st.kind !== "overlay");
  const overlayEntries = Object.entries(map.stores).filter(([, st]) => st.kind === "overlay");
  ok(
    storeEntries.every(([id]) => placed.includes(id)),
    `${mapLabel} : aucun magasin décrit mais absent des zones (donc inatteignable)`
  );
  for (const [id, overlay] of overlayEntries) {
    const ol = `${mapLabel} couche '${id}'`;
    ok(!placed.includes(id), `${ol} : hors zone, puisque ce n'est pas un lieu`);
    ok(!overlay.pos && !overlay.shape && !overlay.holds, `${ol} : ni place, ni forme 3D, ni secrets gardés`);
    for (const field of ["name", "tagline", "subtitle", "where"]) {
      ok(typeof overlay[field] === "string" && overlay[field].trim().length > 0, `${ol} : '${field}' non vide`);
    }
    // Le bandeau porte le même pictogramme que le mode qu'il ouvre (§19.1), donc la carte et la
    // page des fiches se reconnaissent l'une l'autre.
    ok(isEmoji(overlay.emoji), `${ol} : pictogramme Unicode court ('${overlay.emoji}')`);
    ok(
      Array.isArray(overlay.covers) && overlay.covers.length > 0 && overlay.covers.every((c) => Boolean(map.stores[c])),
      `${ol} : 'covers' ne cite que des magasins décrits`
    );
    ok(
      (map.links || []).every((l) => l.from !== id && l.to !== id),
      `${ol} : aucune route ne la touche, elle n'a pas de place dans la scène`
    );
    ok(
      Boolean(endpoint.protections) && endpoint.protections.mode === overlay.mode,
      `${ol} : son mode est celui des fiches de protection, sinon elle est inatteignable`
    );
  }

  const mapModes = Object.keys(endpoint.scenarios);
  const mappedModes = storeEntries.map(([, st]) => st.mode);
  for (const mode of mapModes) {
    ok(mappedModes.filter((m) => m === mode).length === 1, `${mapLabel} : le mode '${mode}' apparaît une fois et une seule`);
  }
  for (const [id, store] of storeEntries) {
    const sl = `${mapLabel} magasin '${id}'`;
    ok(mapModes.includes(store.mode), `${sl} : mode connu de l'endpoint ('${store.mode}')`);
    ok(STORE_SHAPES.includes(store.shape), `${sl} : forme 3D connue du moteur ('${store.shape}')`);
    for (const field of ["name", "subtitle", "where"]) {
      ok(typeof store[field] === "string" && store[field].trim().length > 0, `${sl} : '${field}' non vide`);
    }
    // Place dans la scène (§17, révision du 11 décembre 2026) : en pourcentage de la largeur et
    // de la hauteur, donc bornée, sinon l'objet sort du champ ou se superpose à un autre.
    ok(
      store.pos &&
        typeof store.pos.x === "number" &&
        typeof store.pos.y === "number" &&
        store.pos.x >= 5 &&
        store.pos.x <= 95 &&
        store.pos.y >= 10 &&
        store.pos.y <= 90,
      `${sl} : position dans la scène valide`
    );
    // Étiquettes portées par l'objet (F et V de la SAM) : chacune doit être expliquée, sinon
    // elle reste une lettre sur un tiroir.
    if (store.chips) {
      ok(Array.isArray(store.chips) && store.chips.every((c) => typeof c === "string" && c.length > 0), `${sl} : chips non vides`);
    }
    for (const line of store.labels || []) {
      ok(typeof line === "string" && line.trim().length > 0, `${sl} : explication d'étiquette non vide`);
    }
    // Le contenu se déclare en liste plate (`holds`) ou en groupes nommés quand le magasin a deux
    // états (au repos et en mémoire, cas de LSA et LSASS, §17) : `holdGroups`, chaque groupe avec
    // son intitulé.
    const holdEntries = store.holdGroups
      ? store.holdGroups.flatMap((group) => {
          ok(typeof group.label === "string" && group.label.trim().length > 0, `${sl} : chaque groupe de contenu a un intitulé`);
          return group.items || [];
        })
      : store.holds || [];
    ok(holdEntries.length >= 2, `${sl} : au moins deux types de secrets listés`);
    for (const hold of holdEntries) {
      ok(typeof hold.label === "string" && hold.label.trim().length > 0, `${sl} : chaque ligne a un libellé`);
      if (hold.keyId) {
        ok(Object.prototype.hasOwnProperty.call(KEY_REGISTRY, hold.keyId), `${sl} : clé connue ('${hold.keyId}')`);
      }
    }
  }

  // Routes entre magasins (§17) : chacune relie deux magasins décrits, dans un sens qui n'est pas
  // déjà pris, et dit ce qui circule. Une route vers un magasin inconnu ne se dessinerait pas.
  const seenPairs = new Set();
  for (const link of map.links || []) {
    const ll = `${mapLabel} route ${link.from} ↔ ${link.to}`;
    ok(Boolean(map.stores[link.from]) && Boolean(map.stores[link.to]), `${ll} : relie deux magasins décrits`);
    ok(link.from !== link.to, `${ll} : relie deux magasins différents`);
    const pair = [link.from, link.to].sort().join("|");
    ok(!seenPairs.has(pair), `${ll} : pas de route en double`);
    seenPairs.add(pair);
    ok(typeof link.label === "string" && link.label.trim().length > 0, `${ll} : intitulé non vide`);
    ok(typeof link.note === "string" && link.note.trim().length > 0, `${ll} : explication non vide`);
  }

  // Deux objets trop proches se chevaucheraient dans la scène, et leurs panneaux encore plus.
  const spots = Object.values(map.stores).map((st) => st.pos || { x: 0, y: 0 });
  for (let i = 0; i < spots.length; i++) {
    for (let j = i + 1; j < spots.length; j++) {
      const dx = spots[i].x - spots[j].x;
      const dy = spots[i].y - spots[j].y;
      ok(Math.hypot(dx, dy) >= 15, `${mapLabel} : objets ${i} et ${j} assez éloignés dans la scène`);
    }
  }

  // Liens de documentation de la carte (§5.6), comme pour les textes de scénario.
  const mapTexts = [map.intro, map.note || ""];
  for (const link of map.links || []) mapTexts.push(link.label, link.note);
  for (const store of Object.values(map.stores)) {
    mapTexts.push(store.subtitle, store.where, ...(store.labels || []));
    const holdEntries = store.holdGroups
      ? store.holdGroups.flatMap((g) => [{ label: g.label }, ...(g.items || [])])
      : store.holds || [];
    for (const hold of holdEntries) mapTexts.push(hold.label, hold.note || "");
  }
  for (const text of mapTexts) {
    for (const id of extractLinkIds(text)) {
      ok(Object.prototype.hasOwnProperty.call(DOCS, id), `${mapLabel} : lien [[${id}]] existe dans docs.js`);
    }
    try {
      resolveLinks(text, new Set());
      ok(true, `${mapLabel} : resolveLinks ne lève pas d'exception`);
    } catch (e) {
      ok(false, `${mapLabel} : resolveLinks a levé ${e.message}`);
    }
  }
}

// Ne compare que les champs pertinents pour « quelque chose de visible a changé » : titre,
// phrase, formule, message, enveloppes, erreur, pas les valeurs calculées (fonctions, donc
// non sérialisables telles quelles).
function summarizeStep(step) {
  return {
    title: step.title,
    phase: step.phase,
    phrase: step.phrase,
    formula: step.formula,
    message: step.message,
    envelopes: step.envelopes,
    error: step.error,
    banner: step.banner,
  };
}

// ---------------------------------------------------------------------------
// Parcours de chaque situation de chaque endpoint.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Fiches de protection (§19) : un mode sans situation, rendu en cartes. Ce qui est vérifié ici,
// c'est ce qui rend la page utile : chaque fiche dit ce qu'elle ferme ET ce qu'elle ne ferme pas,
// chaque clé citée existe, chaque lien « Voir » pointe une situation qui existe vraiment, et la
// matrice couvre toutes les fiches sans en inventer.
// ---------------------------------------------------------------------------
for (const endpoint of ENDPOINTS) {
  if (!endpoint.protections) continue;
  const prot = endpoint.protections;
  const pl = `endpoint '${endpoint.id}' protections`;

  ok(typeof prot.mode === "string" && prot.mode.length > 0, `${pl} : mode déclaré`);
  ok(!Object.prototype.hasOwnProperty.call(endpoint.scenarios, prot.mode), `${pl} : ce mode n'a aucune situation, c'est voulu`);
  ok(Boolean((endpoint.modeAccent || {})[prot.mode]), `${pl} : couleur de repère déclarée pour ce mode`);
  ok(typeof prot.title === "string" && prot.title.trim().length > 0, `${pl} : 'title' non vide`);
  // Pas d'`intro` exigée : la phrase qui décrivait la page a été retirée le 11 décembre 2026
  // (§19.1), la légende dessinée des niveaux la remplace. Le champ reste accepté par le moteur.

  const cardsById = new Map();
  ok(Array.isArray(prot.groups) && prot.groups.length > 0, `${pl} : au moins un groupe`);
  const groupEmoji = (prot.groups || []).map((g) => g.emoji);
  const groupAccents = (prot.groups || []).map((g) => (g.accent || "").toUpperCase());
  ok(new Set(groupEmoji).size === groupEmoji.length, `${pl} : un pictogramme différent par zone`);
  ok(new Set(groupAccents).size === groupAccents.length, `${pl} : une teinte différente par zone`);
  const cardEmoji = (prot.groups || []).flatMap((g) => (g.cards || []).map((c) => c.emoji));
  ok(new Set(cardEmoji).size === cardEmoji.length, `${pl} : un pictogramme différent par fiche`);
  for (const group of prot.groups || []) {
    const gl = `${pl} groupe '${group.id}'`;
    for (const field of ["id", "label", "hint"]) {
      ok(typeof group[field] === "string" && group[field].trim().length > 0, `${gl} : '${field}' non vide`);
    }
    // Pictogramme et teinte de zone (§19.1). La teinte ne porte pas seule l'information, mais
    // deux zones de la même teinte ne se distingueraient plus du tout : d'où l'unicité, vérifiée
    // après la boucle.
    ok(isEmoji(group.emoji), `${gl} : pictogramme Unicode court ('${group.emoji}')`);
    ok(/^#[0-9A-Fa-f]{6}$/.test(group.accent || ""), `${gl} : teinte de zone en hexadécimal ('${group.accent}')`);
    ok(Array.isArray(group.cards) && group.cards.length > 0, `${gl} : au moins une fiche`);
    for (const card of group.cards || []) {
      const cl = `${gl} fiche '${card.id}'`;
      ok(!cardsById.has(card.id), `${cl} : identifiant unique (il sert d'ancre #mode/id)`);
      cardsById.set(card.id, card);
      for (const field of ["id", "name", "what", "cost", "where"]) {
        ok(typeof card[field] === "string" && card[field].trim().length > 0, `${cl} : '${field}' non vide`);
      }
      ok(isEmoji(card.emoji), `${cl} : pictogramme Unicode court ('${card.emoji}')`);
      // Le parti pris du mode : une fiche qui ne dit pas ce qu'elle laisse ouvert ne sert à rien.
      // Les deux listes sont donc exigées depuis le retrait du groupe « Faux amis » (11 décembre
      // 2026), seul cas qui pouvait n'avoir aucune ligne « ferme ».
      ok(Array.isArray(card.leaves) && card.leaves.length > 0, `${cl} : dit ce qu'elle ne ferme pas`);
      ok(Array.isArray(card.closes) && card.closes.length > 0, `${cl} : dit ce qu'elle ferme`);
      for (const line of [...(card.closes || []), ...(card.leaves || [])]) {
        ok(typeof line.label === "string" && line.label.trim().length > 0, `${cl} : chaque ligne a un libellé`);
        if (line.keyId) {
          ok(Object.prototype.hasOwnProperty.call(KEY_REGISTRY, line.keyId), `${cl} : clé connue ('${line.keyId}')`);
        }
        try {
          resolveLinks(line.label, new Set());
          ok(true, `${cl} : resolveLinks ne lève pas sur une ligne`);
        } catch (e) {
          ok(false, `${cl} : resolveLinks a levé (${e.message})`);
        }
      }
      // Les liens « Voir » sont la raison d'être du mode : une fiche renvoie au schéma qui montre
      // l'attaque qu'elle bloque. Un lien mort les rendrait inutiles.
      for (const ref of card.see || []) {
        const target = ENDPOINTS.find((e) => e.id === ref.endpoint);
        ok(Boolean(target), `${cl} : lien vers un endpoint connu ('${ref.endpoint}')`);
        ok(
          Boolean(target) && Boolean(findScenarioAnywhereIn(target, ref.scenario)),
          `${cl} : lien vers une situation qui existe ('${ref.scenario}')`
        );
        ok(typeof ref.label === "string" && ref.label.trim().length > 0, `${cl} : chaque lien porte un libellé`);
      }
    }
  }

  // La matrice : l'élément qui justifie la page. Chaque fiche y figure une fois, chaque colonne
  // déclarée existe, et toute case non vide porte sa justification, sinon ce n'est qu'une opinion.
  const matrix = prot.matrix;
  ok(Boolean(matrix), `${pl} : matrice de couverture présente`);
  if (matrix) {
    const colIds = new Set((matrix.columns || []).map((c) => c.id));
    ok(colIds.size === (matrix.columns || []).length, `${pl} matrice : identifiants de colonne uniques`);
    for (const col of matrix.columns || []) {
      ok(typeof col.label === "string" && col.label.trim().length > 0, `${pl} matrice : colonne '${col.id}' nommée`);
    }
    const rowCards = (matrix.rows || []).map((r) => r.card);
    ok(rowCards.length === new Set(rowCards).size, `${pl} matrice : une ligne par fiche, sans doublon`);
    for (const card of cardsById.keys()) {
      ok(rowCards.includes(card), `${pl} matrice : la fiche '${card}' a sa ligne`);
    }
    for (const row of matrix.rows || []) {
      ok(cardsById.has(row.card), `${pl} matrice : la ligne '${row.card}' correspond à une fiche`);
      for (const [colId, cell] of Object.entries(row.cells || {})) {
        const rl = `${pl} matrice ${row.card} / ${colId}`;
        ok(colIds.has(colId), `${rl} : colonne déclarée`);
        ok(["full", "partial", "open"].includes(cell.level), `${rl} : niveau connu ('${cell.level}')`);
        ok(typeof cell.note === "string" && cell.note.trim().length > 0, `${rl} : justification présente`);
      }
    }
    ok(Array.isArray(matrix.readings) && matrix.readings.length > 0, `${pl} matrice : au moins une lecture commentée`);
  }

  // §19/§24 : la seconde matrice (méthodes de lecture de la mémoire × protections) se valide
  // comme la première, avec des lignes nommées par leur méthode au lieu d'une fiche liée à son
  // ancre.
  const methodMatrix = prot.methodMatrix;
  if (methodMatrix) {
    const mColIds = new Set((methodMatrix.columns || []).map((c) => c.id));
    ok(mColIds.size === (methodMatrix.columns || []).length, `${pl} methodMatrix : identifiants de colonne uniques`);
    for (const col of methodMatrix.columns || []) {
      ok(typeof col.label === "string" && col.label.trim().length > 0, `${pl} methodMatrix : colonne '${col.id}' nommée`);
    }
    ok(typeof methodMatrix.title === "string" && methodMatrix.title.trim().length > 0, `${pl} methodMatrix : titre non vide`);
    ok(
      typeof methodMatrix.rowHeader === "string" && methodMatrix.rowHeader.trim().length > 0,
      `${pl} methodMatrix : en-tête de ligne non vide`
    );
    ok((methodMatrix.rows || []).length >= 2, `${pl} methodMatrix : au moins deux méthodes`);
    for (const row of methodMatrix.rows || []) {
      ok(typeof row.method === "string" && row.method.trim().length > 0, `${pl} methodMatrix : chaque ligne nomme sa méthode`);
      for (const [colId, cell] of Object.entries(row.cells || {})) {
        const rl = `${pl} methodMatrix '${row.method}' / ${colId}`;
        ok(mColIds.has(colId), `${rl} : colonne déclarée`);
        ok(["full", "partial", "open"].includes(cell.level), `${rl} : niveau connu ('${cell.level}')`);
        ok(typeof cell.note === "string" && cell.note.trim().length > 0, `${rl} : justification présente`);
      }
    }
    ok(
      Array.isArray(methodMatrix.readings) && methodMatrix.readings.length > 0,
      `${pl} methodMatrix : au moins une lecture commentée`
    );
  }
}

for (const endpoint of ENDPOINTS) {
  const baseInputs = { ...endpoint.inputs };

  // Identifiants de situation uniques dans tout l'endpoint, tous modes confondus : la vue
  // mémorisée dans l'adresse de la page (#<id>, §15.0) et findScenarioAnywhereIn() en dépendent,
  // un doublon rendrait une des deux situations inatteignable par son lien.
  const seenScenarioIds = new Set();
  for (const [, list] of Object.entries(endpoint.scenarios)) {
    for (const scenario of list) {
      ok(
        !seenScenarioIds.has(scenario.id),
        `endpoint '${endpoint.id}' : identifiant de situation unique ('${scenario.id}')`
      );
      seenScenarioIds.add(scenario.id);
    }
  }
  // Et le même identifiant se retrouve bien par ce seul identifiant, sans connaître son mode.
  for (const [mode, list] of Object.entries(endpoint.scenarios)) {
    for (const scenario of list) {
      const found = findScenarioAnywhereIn(endpoint, scenario.id);
      ok(
        Boolean(found) && found.mode === mode && found.scenario === scenario,
        `endpoint '${endpoint.id}' : '${scenario.id}' retrouvée par son seul identifiant`
      );
    }
  }

  for (const [mode, list] of Object.entries(endpoint.scenarios)) {
    for (const scenario of list) {
      const label = `${endpoint.id}/${mode}/${scenario.id}`;
      ok(typeof scenario.id === "string" && scenario.id.length > 0, `${label} : id présent`);
      ok(scenario.mode === mode, `${label} : champ mode cohérent avec le registre ('${scenario.mode}')`);
      ok(["P1", "P2", "P3"].includes(scenario.priority), `${label} : priorité valide (${scenario.priority})`);
      ok(Array.isArray(scenario.actors) && scenario.actors.length > 0, `${label} : au moins un acteur`);
      for (const actor of scenario.actors) {
        ok(
          Object.prototype.hasOwnProperty.call(FAMILY_COLORS, actor.family),
          `${label} acteur '${actor.id}' : family connue ('${actor.family}')`
        );
        ok(typeof actor.icon === "string" && actor.icon.length > 0, `${label} acteur '${actor.id}' : icon définie`);
      }
      ok((scenario.toggles || []).length <= 4, `${label} : au plus 4 interrupteurs (§5.8)`);

      // §5.18 : chaque situation appartient à un groupe déclaré pour son mode, sinon elle
      // disparaîtrait du sélecteur de situation (qui n'affiche que les groupes connus).
      ok((endpoint.groups[mode] || []).some((g) => g.id === scenario.group), `${label} : groupe connu ('${scenario.group}')`);

      // §5.17 : aperçu de situation (survol du champ Situation), écrit à la main.
      ok(
        Boolean(scenario.overview) && typeof scenario.overview.intro === "string" && scenario.overview.intro.trim().length > 0,
        `${label} : overview.intro non vide`
      );
      ok(
        Boolean(scenario.overview) && Array.isArray(scenario.overview.steps) && scenario.overview.steps.length > 0,
        `${label} : overview.steps non vide`
      );

      for (const toggle of scenario.toggles || []) {
        ok(toggle.states.length >= 2 && toggle.states.length <= 4, `${label} toggle '${toggle.id}' : 2 à 4 états`);
        ok(typeof toggle.note === "string" && toggle.note.trim().length > 0, `${label} toggle '${toggle.id}' : note explicative (§5.17)`);
        ok(
          !toggle.doc || Object.prototype.hasOwnProperty.call(DOCS, toggle.doc),
          `${label} toggle '${toggle.id}' : lien de documentation connu ('${toggle.doc}')`
        );
      }

      const actorIds = new Set(scenario.actors.map((a) => a.id));
      const defaultCtx = {
        variant: scenario.defaultVariant,
        toggles: Object.fromEntries((scenario.toggles || []).map((t) => [t.id, t.default])),
        inputs: baseInputs,
      };

      // --- Arbre de dérivation des clés (§9) : structure, et surtout sens des arêtes -----
      const tree = typeof scenario.keyTree === "function" ? scenario.keyTree(defaultCtx) : scenario.keyTree;
      if (tree) {
        const nodeById = new Map((tree.nodes || []).map((n) => [n.id, n]));
        for (const node of tree.nodes || []) {
          ok(
            Object.prototype.hasOwnProperty.call(KEY_REGISTRY, node.keyId),
            `${label} arbre : nœud '${node.id}' référence une clé connue ('${node.keyId}')`
          );
        }
        for (const edge of tree.edges || []) {
          ok(nodeById.has(edge.from), `${label} arbre : arête depuis un nœud existant ('${edge.from}')`);
          ok(nodeById.has(edge.to), `${label} arbre : arête vers un nœud existant ('${edge.to}')`);
          const from = nodeById.get(edge.from);
          const to = nodeById.get(edge.to);
          if (!from || !to) continue;
          const target = KEY_REGISTRY[to.keyId];
          const source = KEY_REGISTRY[from.keyId];
          if (!target || !source) continue;
          // Une clé aléatoire, générée, calculée ou stockée ne DÉRIVE de rien : une arête qui
          // pointe vers elle ne peut être qu'une relation de protection (kind: "wrap").
          const notDerived =
            target.nature === "stored" ||
            target.fromSecret === "le secret lui-même" ||
            /^(aléatoire|générée|calculée)/.test(target.fromSecret || "");
          ok(
            !notDerived || edge.kind === "wrap",
            `${label} arbre : '${to.keyId}' ne dérive de rien (${target.fromSecret}), l'arête depuis '${from.keyId}' doit être kind:"wrap"`
          );
          // Une clé annoncée « du mot de passe » doit venir d'un nœud de mot de passe, sinon
          // l'arbre raconte une dérivation qui n'existe pas (cas du LM hash issu du NT hash).
          if (/^du mot de passe/.test(target.fromSecret || "") && edge.kind !== "wrap") {
            ok(
              source.nature === "password",
              `${label} arbre : '${to.keyId}' vient du mot de passe, son parent '${from.keyId}' doit être un mot de passe`
            );
          }
        }
      }

      let defaultSteps;
      try {
        defaultSteps = scenario.buildSteps(defaultCtx);
        ok(true, `${label} : buildSteps (état par défaut) ne lève pas d'exception`);
      } catch (e) {
        ok(false, `${label} : buildSteps (état par défaut) a levé ${e.message}`);
        continue;
      }
      ok(defaultSteps.length > 0, `${label} : au moins une étape`);

      for (const [i, step] of defaultSteps.entries()) {
        const stepLabel = `${label} étape ${i} ('${step.title}')`;

        ok(countWords(step.title) <= 5, `${stepLabel} : titre ≤ 5 mots (${countWords(step.title)})`);
        ok(countWords(step.phrase) <= 40, `${stepLabel} : phrase ≤ 40 mots (${countWords(step.phrase)})`);
        ok(typeof step.detail === "string" && step.detail.trim().length > 0, `${stepLabel} : a une explication précise (detail)`);

        if (step.phase !== undefined) {
          ok(typeof step.phase === "string" && step.phase.trim().length > 0, `${stepLabel} : phase non vide si présente`);
        }

        for (const id of extractLinkIds(step.phrase)) {
          ok(Object.prototype.hasOwnProperty.call(DOCS, id), `${stepLabel} : lien [[${id}]] existe dans docs.js (phrase)`);
        }
        if (step.detail) {
          for (const id of extractLinkIds(step.detail)) {
            ok(Object.prototype.hasOwnProperty.call(DOCS, id), `${stepLabel} : lien [[${id}]] existe dans docs.js (detail)`);
          }
        }
        try {
          resolveLinks(step.phrase, new Set());
          if (step.detail) resolveLinks(step.detail, new Set());
          ok(true, `${stepLabel} : resolveLinks ne lève pas d'exception`);
        } catch (e) {
          ok(false, `${stepLabel} : resolveLinks a levé ${e.message}`);
        }

        for (const a of step.actors || []) {
          ok(actorIds.has(a), `${stepLabel} : acteur '${a}' existe dans scenario.actors`);
        }
        if (step.message) {
          ok(actorIds.has(step.message.from), `${stepLabel} : message.from '${step.message.from}' valide`);
          ok(actorIds.has(step.message.to), `${stepLabel} : message.to '${step.message.to}' valide`);
        }

        for (const env of step.envelopes || []) {
          ok(
            Object.prototype.hasOwnProperty.call(KEY_REGISTRY, env.key),
            `${stepLabel} : enveloppe référence une clé connue ('${env.key}')`
          );
          for (const f of env.fields || []) {
            if (typeof f !== "string") {
              ok(Object.prototype.hasOwnProperty.call(KEY_REGISTRY, f.key), `${stepLabel} : champ-clé connu ('${f.key}')`);
            }
          }
          if (env.nested) {
            ok(
              Object.prototype.hasOwnProperty.call(KEY_REGISTRY, env.nested.key),
              `${stepLabel} : enveloppe imbriquée référence une clé connue ('${env.nested.key}')`
            );
          }
          if (env.fn) {
            ok(typeof env.fn === "string" && env.fn.length > 0, `${stepLabel} : enveloppe 'fn' non vide`);
            // Les key usage numbers n'existent que dans Kerberos (§7.3) : exigés pour l'endpoint
            // Authentification, sans objet pour un magasin de secrets au repos (§15).
            if (endpoint.id === "authentification") {
              ok(env.ku != null, `${stepLabel} : enveloppe avec 'fn' a aussi un 'ku' (key usage)`);
              if (env.ku != null) {
                // §12 promettait un key usage « cohérent avec §7.3 » : le contrôle n'existait pas,
                // seule la présence était vérifiée. Il est écrit ici (11 décembre 2026).
                const allowed = KU_BY_KEY[env.key];
                ok(
                  !allowed || allowed.includes(env.ku),
                  `${stepLabel} : key usage ${env.ku} cohérent avec §7.3 pour la clé '${env.key}' (attendus : ${allowed})`
                );
              }
            }
          }
          // §12 : un acteur n'ouvre une enveloppe que s'il détient la clé à cette étape. La clé
          // doit donc au moins figurer dans la légende de l'étape (contrôle absent avant le
          // 11 décembre 2026).
          if (env.opened) {
            ok(
              (step.keys || []).includes(env.key),
              `${stepLabel} : enveloppe ouverte '${env.label}' a sa clé '${env.key}' dans les clés de l'étape`
            );
          }
        }
        for (const k of step.keys || []) {
          ok(Object.prototype.hasOwnProperty.call(KEY_REGISTRY, k), `${stepLabel} : clé de légende connue ('${k}')`);
        }

        if (step.formula) {
          const keyIds = [...step.formula.matchAll(/\\key\{([a-z0-9_]+)\}/g)].map((m) => m[1]);
          for (const id of keyIds) {
            ok(Object.prototype.hasOwnProperty.call(KEY_REGISTRY, id), `${stepLabel} : \\key{${id}} existe dans le registre`);
          }
          try {
            katex.renderToString(preprocessLatex(step.formula), {
              displayMode: false,
              trust: katexTrust,
              macros: { ...KATEX_MACROS },
              strict: katexStrict,
            });
            ok(true, `${stepLabel} : formule rendue par KaTeX sans erreur`);
          } catch (e) {
            ok(false, `${stepLabel} : rendu KaTeX a échoué (${e.message})`);
          }
        }

        if (step.compute) {
          try {
            const fields = step.compute(defaultCtx) || [];
            for (const f of fields) {
              ok(f.bytes instanceof Uint8Array, `${stepLabel} : compute() champ '${f.label}' a des octets`);
              if (f.keyId) {
                ok(
                  Object.prototype.hasOwnProperty.call(KEY_REGISTRY, f.keyId),
                  `${stepLabel} : compute() champ '${f.label}' référence une clé connue ('${f.keyId}')`
                );
              }
            }
          } catch (e) {
            ok(false, `${stepLabel} : compute() a levé ${e.message}`);
          }
        }
      }

      // §8 : chaque interrupteur doit changer au moins un élément de la scène.
      for (const toggle of scenario.toggles || []) {
        let changedSomething = false;
        for (const state of toggle.states) {
          if (state.id === toggle.default) continue;
          const ctx = {
            variant: scenario.defaultVariant,
            toggles: { ...defaultCtx.toggles, [toggle.id]: state.id },
            inputs: baseInputs,
          };
          let altSteps;
          try {
            altSteps = scenario.buildSteps(ctx);
          } catch (e) {
            ok(false, `${label} toggle '${toggle.id}'='${state.id}' : buildSteps a levé ${e.message}`);
            continue;
          }
          const differs =
            altSteps.length !== defaultSteps.length ||
            JSON.stringify(altSteps.map(summarizeStep)) !== JSON.stringify(defaultSteps.map(summarizeStep));
          if (differs) changedSomething = true;
        }
        ok(changedSomething, `${label} : l'interrupteur '${toggle.id}' change au moins un élément de la scène`);
      }

      // Variantes : chaque variante non désactivée doit pouvoir construire les étapes.
      for (const variant of scenario.variants || []) {
        if (variant.disabled) continue;
        const ctx = { ...defaultCtx, variant: variant.id };
        try {
          const s = scenario.buildSteps(ctx);
          ok(Array.isArray(s) && s.length > 0, `${label} variante '${variant.id}' : buildSteps produit des étapes`);
        } catch (e) {
          ok(false, `${label} variante '${variant.id}' : buildSteps a levé ${e.message}`);
        }
      }
    }
  }

  // §5.18 : le sélecteur de situation n'affiche que groupedScenariosIn(endpoint, mode), aucune
  // situation ne doit se retrouver hors groupe, sinon elle devient inatteignable.
  for (const [mode, list] of Object.entries(endpoint.scenarios)) {
    const grouped = groupedScenariosIn(endpoint, mode).flatMap((g) => g.scenarios);
    ok(
      grouped.length === list.length,
      `${endpoint.id}/${mode} : toutes les situations atteignables dans le sélecteur (${grouped.length}/${list.length})`
    );
    for (const g of groupedScenariosIn(endpoint, mode)) {
      ok(typeof g.label === "string" && g.label.trim().length > 0, `${endpoint.id}/${mode} groupe '${g.id}' : libellé non vide`);
      ok(typeof g.hint === "string" && g.hint.trim().length > 0, `${endpoint.id}/${mode} groupe '${g.id}' : phrase courte non vide`);
    }
  }
}

// ---------------------------------------------------------------------------
console.log(`\n${pass} tests réussis, ${fail} échecs.`);
if (failures.length) {
  console.log("\nÉchecs :");
  for (const f of failures) console.log(" - " + f);
  process.exit(1);
} else {
  console.log("Scénarios cohérents.");
}
