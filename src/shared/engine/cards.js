// Vue en cartes du mode « Protections » (§19). Volontairement beaucoup plus simple que la carte
// 3D des magasins (§17) : pas de volume, pas de placement, pas de routes. Une protection n'est
// pas un lieu, c'est une fiche, donc la carte est la bonne forme. C'est la première version de
// la carte des magasins, écartée là-bas le 11 décembre 2026 parce qu'elle redonnait une page de
// documentation là où il fallait un lieu, et réemployée ici à l'endroit où elle convient.
import { ENDPOINT_REGISTRY } from "../endpoints.js";
import { KEY_REGISTRY } from "../model/keys.js";
import { resolveLinks } from "../model/docs.js";
import { keyColor } from "./scene.js";
import { attachTooltip } from "./tooltip.js";

// Les titres de ce mode portent un pictogramme Unicode plutôt qu'une icône SVG (demande du
// 11 décembre 2026, reprise des pictogrammes du brouillon) : un par groupe et un par fiche, ce
// qui donne un repère non verbal avant la lecture. Ils viennent des données, le moteur n'en
// connaît aucun. Les icônes SVG originales (§12) restent la règle partout ailleurs.

// Trois niveaux de couverture dans la matrice, plus un quatrième à part pour les faux amis :
// une case qui OUVRE au lieu de fermer. Le symbole ne porte jamais seul l'information, le titre
// de la case le redit en mots (§4.1).
const MATRIX_LEVELS = {
  full: { symbol: "●", label: "ferme" },
  partial: { symbol: "◐", label: "ferme en partie" },
  open: { symbol: "▲", label: "ouvre, au contraire" },
  none: { symbol: "○", label: "ne ferme pas" },
};

function cardEl(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const c of children) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  return e;
}

// Adresse d'une situation : dans le même endpoint, le seul fragment suffit ; dans l'autre, il
// faut la page, que le registre des endpoints connaît (§15.0).
function seeHref(ref, currentEndpointId) {
  if (ref.endpoint === currentEndpointId) return `#${ref.scenario}`;
  const meta = ENDPOINT_REGISTRY.find((m) => m.id === ref.endpoint);
  return meta ? `${meta.file}#${ref.scenario}` : `#${ref.scenario}`;
}

// Une ligne de « Ferme » ou de « Ne ferme pas ». La pastille reprend la couleur de la clé du
// registre quand la ligne en cite une (§4.1), pleine pour ce qui est fermé, en pointillé pour ce
// qui reste ouvert : le même vocabulaire visuel que la carte des magasins, où le pointillé dit
// déjà « la pièce qui n'est pas là » (§17.2).
function buildCardLine(line, closed, seen) {
  const li = cardEl("li", { class: closed ? "pcard-line" : "pcard-line pcard-line--open" });
  const dot = cardEl("span", { class: "pcard-dot" });
  const key = line.keyId ? KEY_REGISTRY[line.keyId] : null;
  if (key) {
    dot.style.setProperty("--pcard-dot", keyColor(line.keyId));
    dot.classList.add("pcard-dot--key");
  }
  li.appendChild(dot);
  const text = cardEl("span", { class: "pcard-line-text" });
  text.innerHTML = resolveLinks(line.label, seen);
  li.appendChild(text);
  if (key) {
    const tag = cardEl("span", { class: "pcard-key-tag" }, [key.tag]);
    tag.style.setProperty("--pcard-dot", keyColor(line.keyId));
    li.appendChild(tag);
    // Au survol, la clé dit ce qu'elle est, d'où elle vient et où elle est stockée : exactement
    // les mêmes phrases que partout ailleurs (§4.2, §9), pour qu'une clé ne s'explique qu'une
    // fois dans tout le projet.
    attachTooltip(li, () => ({
      what: `${key.name}, ${key.size}.`,
      crypto: key.secret || "",
      why: `Où elle est stockée : ${key.storage}`,
      color: keyColor(line.keyId),
    }));
  }
  return li;
}

function buildCard(card, endpointId, seen) {
  // L'identifiant passe par l'attribut, qui est aussi l'ancre du lien profond #mode/fiche.
  const article = cardEl("article", { class: "pcard", id: `fiche-${card.id}` });

  const head = cardEl("div", { class: "pcard-head" });
  if (card.emoji) {
    head.appendChild(cardEl("span", { class: "pcard-emoji", "aria-hidden": "true" }, [card.emoji]));
  }
  head.appendChild(cardEl("h3", { class: "pcard-name" }, [card.name]));
  article.appendChild(head);

  const what = cardEl("p", { class: "pcard-what" });
  what.innerHTML = resolveLinks(card.what, seen);
  article.appendChild(what);

  // Les deux listes ont rigoureusement le même poids visuel : c'est le parti pris du mode, la
  // seconde est celle qui corrige les idées reçues.
  for (const [field, label, closed] of [
    ["closes", "Ferme", true],
    ["leaves", "Ne ferme pas", false],
  ]) {
    const lines = card[field] || [];
    if (!lines.length) continue;
    article.appendChild(cardEl("h4", { class: "pcard-heading" }, [label]));
    const list = cardEl("ul", { class: "pcard-lines" });
    for (const line of lines) list.appendChild(buildCardLine(line, closed, seen));
    article.appendChild(list);
  }

  for (const [field, label] of [
    ["cost", "Ce que ça coûte"],
    ["where", "Où ça se règle"],
  ]) {
    if (!card[field]) continue;
    const row = cardEl("p", { class: "pcard-meta" });
    row.innerHTML = `<span class="pcard-meta-label">${label}</span> ${resolveLinks(card[field], seen)}`;
    article.appendChild(row);
  }

  if (card.note) {
    const note = cardEl("p", { class: "pcard-note" });
    note.innerHTML = resolveLinks(card.note, seen);
    article.appendChild(note);
  }

  if ((card.see || []).length) {
    const list = cardEl("nav", { class: "pcard-see", "aria-label": `Schémas liés à ${card.name}` });
    for (const ref of card.see) {
      const a = cardEl("a", { class: "pcard-see-link", href: seeHref(ref, endpointId) }, [ref.label]);
      list.appendChild(a);
    }
    article.appendChild(list);
  }

  return article;
}

// La matrice : l'élément qui justifie la page, puisqu'il montre qu'aucune colonne n'est couverte
// par une seule ligne. Elle vient en fin de page (demande du 11 décembre 2026), donc comme un
// récapitulatif de fiches déjà lues et non comme un sommaire à déchiffrer d'avance. Rendue en
// vrai tableau, pour que la lecture au lecteur d'écran suive les en-têtes de ligne et de colonne.
function buildMatrix(data, cardsById) {
  const wrap = cardEl("section", { class: "pmatrix" });
  wrap.appendChild(cardEl("h3", { class: "pmatrix-title" }, ["Qui couvre quoi"]));
  if (data.lead) wrap.appendChild(cardEl("p", { class: "pmatrix-lead" }, [data.lead]));

  const scroller = cardEl("div", { class: "pmatrix-scroll" });
  const table = cardEl("table", { class: "pmatrix-table" });
  const thead = cardEl("thead");
  const headRow = cardEl("tr");
  headRow.appendChild(cardEl("th", { scope: "col" }, ["Protection"]));
  for (const col of data.columns) headRow.appendChild(cardEl("th", { scope: "col" }, [col.label]));
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = cardEl("tbody");
  for (const row of data.rows) {
    const card = cardsById.get(row.card);
    const tr = cardEl("tr");
    const th = cardEl("th", { scope: "row" });
    th.appendChild(cardEl("a", { class: "pmatrix-rowlink", href: `#fiche-${row.card}` }, [card ? card.name : row.card]));
    tr.appendChild(th);
    for (const col of data.columns) {
      const cell = (row.cells || {})[col.id];
      const level = MATRIX_LEVELS[(cell && cell.level) || "none"];
      const td = cardEl("td", { class: `pmatrix-cell pmatrix-cell--${(cell && cell.level) || "none"}` });
      // Le symbole seul ne dit rien à un lecteur d'écran, ni à qui ne connaît pas la légende :
      // le libellé l'accompagne toujours, en texte masqué visuellement (§4.1).
      td.appendChild(cardEl("span", { class: "pmatrix-symbol", "aria-hidden": "true" }, [level.symbol]));
      td.appendChild(cardEl("span", { class: "pmatrix-sr" }, [`${level.label}${cell && cell.note ? ` : ${cell.note}` : ""}`]));
      if (cell && cell.note) {
        attachTooltip(td, () => ({
          what: `${card ? card.name : row.card} et ${col.label} : ${level.label}.`,
          crypto: cell.note,
          why: "",
        }));
      }
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  scroller.appendChild(table);
  wrap.appendChild(scroller);

  const legend = cardEl("p", { class: "pmatrix-legend" });
  legend.textContent = Object.values(MATRIX_LEVELS)
    .map((l) => `${l.symbol} ${l.label}`)
    .join("   ");
  wrap.appendChild(legend);

  if ((data.readings || []).length) {
    const list = cardEl("ul", { class: "pmatrix-readings" });
    for (const reading of data.readings) list.appendChild(cardEl("li", {}, [reading]));
    wrap.appendChild(list);
  }
  return wrap;
}

// `opts.accent` : la couleur de repère du mode (hors clé, §5.10). `opts.endpointId` : pour
// distinguer un lien interne d'un lien vers l'autre documentation.
export function renderCards(container, data, opts = {}) {
  container.innerHTML = "";
  // Un seul Set de liens pour toute la page : seule la première occurrence d'un terme est un
  // lien (§5.6).
  const seen = new Set();
  const pane = cardEl("div", { class: "pcards" });
  if (opts.accent) pane.style.setProperty("--cards-accent", opts.accent);

  const head = cardEl("header", { class: "pcards-head" });
  head.appendChild(cardEl("h2", { class: "pcards-title" }, [data.title]));
  if (data.intro) head.appendChild(cardEl("p", { class: "pcards-intro" }, [data.intro]));
  pane.appendChild(head);

  const cardsById = new Map();
  for (const group of data.groups || []) for (const card of group.cards || []) cardsById.set(card.id, card);

  for (const group of data.groups || []) {
    const section = cardEl("section", { class: "pcards-group" });
    // Une teinte par zone, posée en variable CSS : elle lave le fond du groupe et colore son
    // filet. La couleur ne porte jamais seule l'information (§4.1), le pictogramme et le titre
    // la redisent, et le lavage reste assez pâle pour ne pouvoir se confondre avec une pastille
    // de clé.
    if (group.accent) section.style.setProperty("--group-accent", group.accent);
    const title = cardEl("h3", { class: "pcards-group-title" });
    if (group.emoji) title.appendChild(cardEl("span", { class: "pcards-group-emoji", "aria-hidden": "true" }, [group.emoji]));
    title.appendChild(cardEl("span", { class: "pcards-group-label" }, [group.label]));
    if (group.hint) title.appendChild(cardEl("span", { class: "pcards-group-hint" }, [group.hint]));
    section.appendChild(title);
    const grid = cardEl("div", { class: "pcards-grid" });
    for (const card of group.cards || []) grid.appendChild(buildCard(card, opts.endpointId, seen));
    section.appendChild(grid);
    pane.appendChild(section);
  }

  if (data.matrix) pane.appendChild(buildMatrix(data.matrix, cardsById));

  container.appendChild(pane);

  // Lien profond vers une fiche (#protections/credential-guard) : on l'amène sous les yeux
  // plutôt que de laisser le lecteur la chercher dans la grille.
  if (opts.focusCard) {
    const target = container.querySelector(`#fiche-${opts.focusCard}`);
    if (target) {
      target.classList.add("pcard--focus");
      if (typeof target.scrollIntoView === "function") target.scrollIntoView({ block: "center" });
    }
  }
}
