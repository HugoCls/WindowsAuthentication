// Rendu de la scène : timeline continue façon diagramme de séquence (révision 2 décembre 2026,
// §5.10), tous les messages et enveloppes de la situation à la suite verticalement, lignes de
// vie continues, acteurs dessinés une seule fois en haut. Le panneau de droite dépend de la
// ligne survolée (voir main.js), pas d'un « step courant » poussé par un lecteur.
import { FAMILY_COLORS, KEY_REGISTRY } from "../model/keys.js";
import { SVG_NS, svgEl } from "./svg.js";
import { certificateIcon, computerIcon, keyIcon, lockIcon, serverIcon, shieldIcon } from "./icons.js";
import { attachTooltip } from "./tooltip.js";
import { GLOSSARY } from "../model/glossary.js";

export { SVG_NS, svgEl, keyIcon, lockIcon };

// Thème effectif : la bascule manuelle (§5.12, data-theme posé par main.js) l'emporte sur
// prefers-color-scheme dans les deux sens, exactement comme la cascade CSS de tokens.css.
function theme() {
  const override = document.documentElement.dataset.theme;
  if (override === "dark" || override === "light") return override;
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

export function keyColor(id) {
  const k = KEY_REGISTRY[id];
  return k ? (theme() === "dark" ? k.dark : k.light) : "#888";
}

export function familyColor(family) {
  const f = FAMILY_COLORS[family];
  return f ? (theme() === "dark" ? f.dark : f.light) : "var(--ink-2)";
}

// Étiquette courte en texte brut (§4.1) à partir du symbole LaTeX du registre, utilisée dans
// les notations concrètes "FN(clé, ku, …)" des info-bulles (§5.10), hors rendu KaTeX.
export function keyTag(id) {
  const k = KEY_REGISTRY[id];
  return k ? k.tag || id : id;
}

const ACTOR_ICON_FNS = { client: computerIcon, server: serverIcon, ca: shieldIcon, cert: certificateIcon };

const NATURE_FR = {
  symmetric: "symétrique",
  private: "privée",
  ephemeral: "éphémère",
  password: "humaine",
  // « stored » : un secret que Windows génère et conserve pour lui-même (mot de passe du compte
  // machine, DPAPI_SYSTEM), ni saisi par un humain, ni une clé de chiffrement (§15).
  stored: "stockée",
};

const ACTOR_SPACING = 240;
const MARGIN_X = 110;
const ROW_GAP = 44;
// Lignes sans enveloppe (message simple ou traitement interne) : moins de respiration qu'après
// une rangée de cartes, pour un rythme vertical qui suit le contenu plutôt qu'un pas fixe.
const ROW_GAP_COMPACT = 30;
const MESSAGE_GAP = 46;
const ENV_GAP = 30;

function actorCard(actor, x, y, color) {
  const w = 128;
  const h = 74;
  const g = svgEl("g", {
    class: `actor-card key key--family-${actor.family || "none"}`,
    transform: `translate(${x},${y})`,
    tabindex: "0",
  });
  g.appendChild(
    svgEl("rect", { class: "actor-card-bg", x: -w / 2, y: -h / 2, width: w, height: h, rx: 10, fill: color, "fill-opacity": 0.13, stroke: color, "stroke-width": 1.6 })
  );
  const iconFn = ACTOR_ICON_FNS[actor.icon || "server"] || serverIcon;
  const icon = iconFn(color, 30);
  icon.setAttribute("transform", `translate(-15,${-h / 2 + 8})`);
  g.appendChild(icon);
  const label = svgEl("text", { class: "actor-label", "text-anchor": "middle", y: h / 2 - 10 });
  label.textContent = actor.label;
  g.appendChild(label);
  const glossary = GLOSSARY[actor.id];
  if (glossary) attachTooltip(g, () => ({ ...glossary, color }));
  return g;
}

// Un champ de contenu : texte simple, ou { key, label } rendu avec une petite icône clé.
function fieldLine(field, x, y) {
  if (typeof field === "string") {
    const t = svgEl("text", { class: "field-line", x, y });
    t.textContent = field;
    return t;
  }
  const g = svgEl("g", { class: `field-line field-line--key key key--${field.key}`, transform: `translate(${x},${y - 9})` });
  const icon = keyIcon(keyColor(field.key), 14);
  g.appendChild(icon);
  const t = svgEl("text", { class: "field-line", x: 19, y: 9 });
  t.textContent = field.label;
  g.appendChild(t);
  // Un champ qui EST une clé (SK_tgs dans un TGT, par exemple) explique au survol ce qu'il est
  // par rapport au secret racine (§5.19) : c'est là qu'on comprend qu'une clé de session ne
  // vient d'aucun mot de passe, alors qu'elle voyage dans la même enveloppe qu'un nom de compte.
  const keyInfo = KEY_REGISTRY[field.key];
  if (keyInfo) {
    attachTooltip(g, () => ({
      what: `${keyInfo.name}, ${keyInfo.size}, clé ${NATURE_FR[keyInfo.nature] || keyInfo.nature}.`,
      crypto: keyInfo.origin ? `Origine : ${keyInfo.origin}.` : "",
      why: keyInfo.secret || "",
      color: keyColor(field.key),
    }));
  }
  return g;
}

// Contenu en clair d'une enveloppe, en texte brut : la liste de ses champs (et, le cas échéant,
// le nom de son enveloppe imbriquée), dans l'ordre d'affichage.
function envelopeContentPlain(env) {
  const parts = (env.fields || []).map((f) => (typeof f === "string" ? f : f.label));
  if (env.nested) parts.push(env.nested.label);
  return parts.join(", ");
}

// Notation concrète "FN(clé, ku, contenu)" (§5.10) : utilise env.fn/env.ku quand le scénario
// les fournit, avec le contenu réel de l'enveloppe plutôt qu'un « … » générique.
function cipherNotation(env, key) {
  if (env.fn) {
    const ku = env.ku != null ? `, ${env.ku}` : "";
    const content = envelopeContentPlain(env);
    return `${env.fn}(${keyTag(env.key)}${ku}${content ? `, ${content}` : ""})`;
  }
  return null;
}

// Carte « contenu chiffré » façon Hackndo : bloc teinté, en-tête en gras, champs listés,
// cadenas en médaillon sur le coin. `nested`, s'il existe, est une mini-carte à l'intérieur.
function envelopeCard(env, x, y) {
  const color = keyColor(env.key);
  const fields = env.fields || [];
  // La mini-carte imbriquée entre dans le calcul de largeur : son en-tête et son cadenas vivent
  // dans w - 20, et se chevaucheraient sur une enveloppe étroite (premier usage réel de `nested` :
  // le TGT transféré dans le KRB-CRED de la délégation non contrainte, §7.6).
  const w = Math.max(
    132,
    ...fields.map((f) => (typeof f === "string" ? f.length : f.label.length) * 6.4 + 28),
    env.label.length * 7 + 40,
    env.nested ? env.nested.label.length * 7 + 72 : 0
  );
  const headerH = 24;
  const fieldH = 17;
  const nestedH = env.nested ? 46 : 0;
  const h = headerH + fields.length * fieldH + nestedH + 14;

  const g = svgEl("g", { class: `envelope key key--${env.key}`, transform: `translate(${x},${y})` });
  g.appendChild(
    svgEl("rect", { class: "envelope-bg", x: 0, y: 0, width: w, height: h, rx: 10, fill: color, "fill-opacity": 0.12, stroke: color, "stroke-width": 1.6 })
  );
  const header = svgEl("text", { class: "envelope-header", x: 12, y: 18 });
  header.textContent = env.label;
  g.appendChild(header);

  fields.forEach((f, i) => {
    g.appendChild(fieldLine(f, 16, headerH + 14 + i * fieldH));
  });

  if (env.nested) {
    const ny = headerH + fields.length * fieldH + 6;
    const nColor = keyColor(env.nested.key);
    const ng = svgEl("g", { class: `envelope envelope--nested key key--${env.nested.key}`, transform: `translate(10,${ny})` });
    ng.appendChild(svgEl("rect", { class: "envelope-bg envelope-bg--nested", x: 0, y: 0, width: w - 20, height: nestedH - 8, rx: 7, fill: nColor, "fill-opacity": 0.22, stroke: nColor, "stroke-width": 1.3 }));
    const nHeader = svgEl("text", { class: "envelope-header envelope-header--nested", x: 8, y: 15 });
    nHeader.textContent = env.nested.label;
    ng.appendChild(nHeader);
    const nLock = lockIcon(nColor, 18, env.nested.opened);
    nLock.setAttribute("transform", `translate(${w - 20 - 24},${nestedH - 8 - 20})`);
    ng.appendChild(nLock);
    g.appendChild(ng);
  }

  const lock = lockIcon(color, 26, env.opened);
  lock.setAttribute("transform", `translate(${w - 24},${h - 22})`);
  g.appendChild(lock);

  const key = KEY_REGISTRY[env.key];
  if (key) {
    const notation = cipherNotation(env, key);
    attachTooltip(g, () => ({
      what: notation ? `${env.label} : ${notation}.` : `${env.label} : ${key.name}.`,
      crypto: `Clé ${NATURE_FR[key.nature] || key.nature} de ${key.size}. ${key.secret || `Dérivée par : ${key.origin}.`}`,
      why: env.opened
        ? "Cet acteur possède cette clé à cette étape : il peut ouvrir ce contenu."
        : "Cet acteur ne possède pas cette clé à cette étape : ce contenu lui reste fermé.",
      color,
    }));
  }

  return { el: g, w, h };
}

// Largeur « naturelle » pour N acteurs, espacés régulièrement, avec marge de chaque côté.
function naturalActorWidth(n) {
  return MARGIN_X * 2 + Math.max(0, n - 1) * ACTOR_SPACING;
}

// Bandes de phase (révision du 3 décembre 2026, §5.15) : regroupe les étapes consécutives qui
// partagent le même `step.phase` (ex. « Échange AS », « Échange TGS »…) sous un bandeau neutre.
// Volontairement sans nouvelle couleur sémantique (§4.1, §5.2 réservent la teinte à « à qui
// appartient la clé ») : juste un filet et une étiquette, pour que l'enchaînement protocolaire se
// lise d'un coup d'œil dans une timeline qui affiche désormais toutes les étapes à la suite.
function computePhaseBands(steps, rowTops, rows) {
  const bands = [];
  let i = 0;
  while (i < steps.length) {
    const phase = steps[i].phase;
    if (!phase) {
      i++;
      continue;
    }
    let j = i;
    while (j < steps.length && steps[j].phase === phase) j++;
    const lastIdx = j - 1;
    bands.push({ phase, startY: rowTops[i] - 14, endY: rowTops[lastIdx] + rows[lastIdx].height + 14 });
    i = j;
  }
  return bands;
}

function layoutActors(actors, width) {
  const n = actors.length;
  const natural = naturalActorWidth(n);
  const offsetX = (width - natural) / 2 + MARGIN_X;
  return actors.map((a, i) => ({ actor: a, x: n === 1 ? width / 2 : offsetX + ACTOR_SPACING * i }));
}

function rowInvolvedIds(step) {
  return new Set(step.actors || (step.message ? [step.message.from, step.message.to] : []));
}

// Construit une ligne (une étape) à partir des cartes d'enveloppe déjà dimensionnées (`cards`,
// calculées à l'avance par l'appelant pour connaître la largeur totale du contenu, §5.10) :
// message (ou, sans message, une étiquette de traitement interne) centré sur `width`. Retourne
// { el, height } sans la positionner verticalement : la position Y dépend des lignes précédentes.
function buildRow(step, cards, byId, width) {
  const g = svgEl("g", { class: "timeline-row", tabindex: "0" });
  const involvedIds = rowInvolvedIds(step);

  const maxCardH = cards.reduce((m, c) => Math.max(m, c.h), 0);
  const hasCards = cards.length > 0;
  const bodyH = hasCards ? MESSAGE_GAP + ENV_GAP + maxCardH : MESSAGE_GAP + 14;

  // Bande de survol : couvre toute la largeur et la hauteur de la ligne, sous le reste (§5.10 :
  // la colonne de droite dépend de la zone survolée, pas d'un step courant poussé par un lecteur).
  const hover = svgEl("rect", { class: "row-hover", x: 0, y: -10, width, height: bodyH + 10 });
  g.appendChild(hover);

  const accent = svgEl("rect", { class: "row-accent", x: 0, y: -10, width: 4, height: bodyH + 10 });
  g.appendChild(accent);

  const messageY = MESSAGE_GAP - 14;

  if (step.message) {
    const from = byId.get(step.message.from);
    const to = byId.get(step.message.to);
    if (from && to) {
      const isError = Boolean(step.error);
      const dir = to.x >= from.x ? 1 : -1;
      const x1 = from.x + dir * 8;
      const x2 = to.x - dir * 8;
      g.appendChild(svgEl("line", { class: `message-line${isError ? " error" : ""}`, x1, y1: messageY, x2, y2: messageY }));
      const ah = 7;
      g.appendChild(
        svgEl("polygon", {
          class: `message-arrow${isError ? " error" : ""}`,
          points: `${x2},${messageY} ${x2 - dir * ah * 1.8},${messageY - ah} ${x2 - dir * ah * 1.8},${messageY + ah}`,
        })
      );
      const labelWidth = Math.max(64, step.message.label.length * 7.5 + 20);
      const labelX = (x1 + x2) / 2;
      g.appendChild(
        svgEl("rect", { class: `message-label-bg${isError ? " error" : ""}`, x: labelX - labelWidth / 2, y: messageY - 30, width: labelWidth, height: 22, rx: 6 })
      );
      g.appendChild(svgEl("text", { class: "message-label", x: labelX, y: messageY - 15, "text-anchor": "middle" }, [document.createTextNode(step.message.label)]));
    }
  } else {
    // Pas de message réseau : étiquette de traitement interne, posée sur le premier acteur impliqué.
    const anchor = byId.get([...involvedIds][0]) || { x: width / 2 };
    const labelWidth = Math.max(80, step.title.length * 6.6 + 24);
    g.appendChild(
      svgEl("rect", { class: "message-label-bg message-label-bg--internal", x: anchor.x - labelWidth / 2, y: messageY - 11, width: labelWidth, height: 22, rx: 6 })
    );
    g.appendChild(
      svgEl("text", { class: "message-label message-label--internal", x: anchor.x, y: messageY + 4, "text-anchor": "middle" }, [
        document.createTextNode(step.title),
      ])
    );
  }

  if (hasCards) {
    const gap = 22;
    const totalW = cards.reduce((s, c) => s + c.w, 0) + gap * Math.max(0, cards.length - 1);
    let cx = width / 2 - totalW / 2;
    const envY = MESSAGE_GAP + ENV_GAP - 14;
    cards.forEach((c) => {
      c.el.setAttribute("transform", `translate(${cx},${envY})`);
      g.appendChild(c.el);
      cx += c.w + gap;
    });
  }

  if (step.error) {
    const banner = svgEl("text", { class: "row-error-code", x: width / 2, y: bodyH - 6, "text-anchor": "middle" });
    banner.textContent = `${step.error.label} (${step.error.code})`;
    g.appendChild(banner);
  }

  return { el: g, height: bodyH, involvedIds };
}

export const HEADER_HEIGHT = 92;
// Décalage entre le bas de l'en-tête et le centre vertical des cartes d'acteur (cardY plus bas), 
// exporté pour que main.js puisse aligner les boutons de zoom exactement sur ce même niveau,
// plutôt que de dupliquer ce nombre magique (§5.15).
export const HEADER_CARD_OFFSET = 44;

// Rend la timeline complète (toutes les étapes, §5.10) dans `container`, et un en-tête avec les
// cartes d'acteur dans `headerContainer` (fixe au-dessus pendant le défilement, §5.11) :
// `onHoverStep(index|null)` est appelé quand la ligne survolée/focalisée change ; `index` est null
// quand le pointeur quitte toute la scène (le dernier contenu affiché à droite reste visible).
export function renderTimeline(container, headerContainer, scenario, steps, { onHoverStep, availableWidth } = {}) {
  container.innerHTML = "";
  const available = Math.max(availableWidth || container.clientWidth || 640, 420) - 2 * 24;

  // Les cartes d'enveloppe sont construites avant de fixer la largeur du canevas : une ligne
  // avec beaucoup de champs peut être plus large que l'espacement naturel des acteurs, et la
  // largeur finale doit tenir compte du contenu le plus large pour ne jamais le couper (§5.10).
  const cardsByStep = steps.map((step) => (step.envelopes || []).map((env) => envelopeCard(env, 0, 0)));
  const maxCardsRowWidth = cardsByStep.reduce((m, cards) => {
    if (!cards.length) return m;
    const gap = 22;
    const rowW = cards.reduce((s, c) => s + c.w, 0) + gap * (cards.length - 1) + MARGIN_X * 2;
    return Math.max(m, rowW);
  }, 0);

  const contentWidth = Math.max(naturalActorWidth(scenario.actors.length), maxCardsRowWidth);
  const width = Math.max(contentWidth, available);

  const positions = layoutActors(scenario.actors, width);
  const byId = new Map(positions.map((p) => [p.actor.id, p]));

  const rows = steps.map((step, i) => buildRow(step, cardsByStep[i], byId, width));

  let cursorY = 28;
  const rowTops = [];
  rows.forEach((row, i) => {
    rowTops.push(cursorY);
    const gap = cardsByStep[i].length > 0 ? ROW_GAP : ROW_GAP_COMPACT;
    cursorY += row.height + gap;
  });
  const totalHeight = cursorY + 20;

  const svg = svgEl("svg", { class: "scene", viewBox: `0 0 ${width} ${totalHeight}`, width, height: totalHeight });

  for (const p of positions) {
    svg.appendChild(svgEl("line", { class: "lifeline", x1: p.x, y1: 0, x2: p.x, y2: totalHeight - 16 }));
  }

  // Bandes de phase (§5.15) : sous les lignes de vie et les rangées, juste un filet + une
  // étiquette à chaque bascule de phase, jamais de couleur, pour ne pas empiéter sur le sens de
  // la couleur par clé (§4.1, §5.2).
  for (const band of computePhaseBands(steps, rowTops, rows)) {
    svg.appendChild(svgEl("rect", { class: "phase-band", x: 0, y: band.startY, width, height: Math.max(0, band.endY - band.startY) }));
    svg.appendChild(svgEl("line", { class: "phase-divider", x1: 0, y1: band.startY, x2: width, y2: band.startY }));
    const label = svgEl("text", { class: "phase-label", x: 16, y: band.startY + 17 });
    label.textContent = band.phase;
    svg.appendChild(label);
  }

  // Cartes d'acteur : dans l'en-tête fixe (headerContainer), pas dans le canevas qui défile
  // (§5.11), un petit tronçon de ligne de vie relie chaque carte au haut du canevas en dessous.
  headerContainer.innerHTML = "";
  const headerSvg = svgEl("svg", { class: "scene-header-svg", viewBox: `0 0 ${width} ${HEADER_HEIGHT}`, width, height: HEADER_HEIGHT });
  const cardY = HEADER_HEIGHT - HEADER_CARD_OFFSET;

  // Dégradé de la couleur de l'acteur vers le gris neutre des lignes de vie (défs par acteur) :
  // adoucit la rupture entre la carte pleine de couleur et la ligne pointillée sobre qui continue
  // dans la scène (la couleur reste réservée aux cartes/enveloppes, §5.10, ce dégradé ne fait que
  // laisser s'estomper celle de la carte sur quelques pixels, il n'en introduit pas de nouvelle).
  const defs = svgEl("defs");
  headerSvg.appendChild(defs);

  const actorColors = new Map();
  const actorGroups = new Map();
  for (const p of positions) {
    const color = familyColor(p.actor.family || "service");
    actorColors.set(p.actor.id, color);
    const gradId = `lifeline-fade-${p.actor.id}`;
    const grad = svgEl("linearGradient", { id: gradId, x1: "0", y1: "0", x2: "0", y2: "1" });
    grad.appendChild(svgEl("stop", { offset: "0%", style: `stop-color:${color}` }));
    grad.appendChild(svgEl("stop", { offset: "100%", style: "stop-color:var(--line)" }));
    defs.appendChild(grad);
    headerSvg.appendChild(svgEl("line", { class: "lifeline", style: `stroke:url(#${gradId})`, x1: p.x, y1: cardY + 37, x2: p.x, y2: HEADER_HEIGHT }));
    const cardG = actorCard(p.actor, p.x, cardY, color);
    actorGroups.set(p.actor.id, cardG);
    headerSvg.appendChild(cardG);
  }
  headerContainer.appendChild(headerSvg);

  rows.forEach((row, i) => {
    row.el.setAttribute("transform", `translate(0,${rowTops[i]})`);
    svg.appendChild(row.el);

    const dominant = [...row.involvedIds][0];
    const accentColor = dominant ? actorColors.get(dominant) || "var(--focus)" : "var(--focus)";
    row.el.querySelector(".row-accent").style.fill = accentColor;

    const enter = () => {
      for (const [id, g] of actorGroups) g.classList.toggle("dimmed", row.involvedIds.size > 0 && !row.involvedIds.has(id));
      if (onHoverStep) onHoverStep(i);
    };
    row.el.addEventListener("mouseenter", enter);
    row.el.addEventListener("focus", enter);
  });

  const leaveAll = () => {
    for (const g of actorGroups.values()) g.classList.remove("dimmed");
  };
  svg.addEventListener("mouseleave", leaveAll);

  container.appendChild(svg);

  return { width, height: totalHeight };
}

// Fil de clé épinglable (§5.15) : relie, par un trait coloré, toutes les occurrences d'une clé
// dans la scène courante (enveloppes qui en sont chiffrées, champs qui en sont une instance, 
// SK_tgs listée dans un TGT, par exemple). Vient en complément de `highlightKey` (légende, §5.5) :
// celle-ci estompe déjà tout le reste, le fil rend en plus la trajectoire visible d'un coup d'œil
// plutôt que de s'appuyer sur la seule mémoire de la couleur.
//
// Les points sont calculés en coordonnées internes du <svg> (repère du viewBox, via getCTM/
// getBBox) : ils vivent donc dans ce même <svg>, défilent et zooment avec lui sans recalcul.
export function drawKeyThread(sceneSvg, id) {
  clearKeyThread(sceneSvg);
  if (!sceneSvg || !id) return;
  const nodes = [...sceneSvg.querySelectorAll(`.key--${id}`)].filter((el) => el instanceof SVGGraphicsElement);
  if (nodes.length < 2) return; // une seule occurrence : rien à relier

  const points = nodes
    .map((el) => {
      const bbox = el.getBBox();
      const ctm = el.getCTM();
      if (!ctm) return null;
      return new DOMPoint(bbox.x + bbox.width / 2, bbox.y + bbox.height / 2).matrixTransform(ctm);
    })
    .filter(Boolean)
    .sort((a, b) => a.y - b.y);
  if (points.length < 2) return;

  const color = keyColor(id);
  const g = svgEl("g", { class: "key-thread" });
  const d = points.map((p, i) => `${i === 0 ? "M" : "L"}${p.x},${p.y}`).join(" ");
  g.appendChild(svgEl("path", { class: "key-thread-line", d, stroke: color }));
  for (const p of points) {
    g.appendChild(svgEl("circle", { class: "key-thread-dot", cx: p.x, cy: p.y, r: 5, fill: color }));
  }
  sceneSvg.appendChild(g);
}

export function clearKeyThread(sceneSvg) {
  if (!sceneSvg) return;
  for (const n of sceneSvg.querySelectorAll(".key-thread")) n.remove();
}
