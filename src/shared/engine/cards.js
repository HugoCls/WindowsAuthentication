// Vue en cartes du mode « Protections » (§19). Volontairement beaucoup plus simple que la carte
// 3D des magasins (§17) : pas de volume, pas de placement, pas de routes. Une protection n'est
// pas un lieu, c'est une fiche, donc la carte est la bonne forme. C'est la première version de
// la carte des magasins, écartée là-bas le 11 décembre 2026 parce qu'elle redonnait une page de
// documentation là où il fallait un lieu, et réemployée ici à l'endroit où elle convient.
//
// Révision du 11 décembre 2026 (« rends l'ensemble moins textuel et plus visuel, et réduis le
// texte ») : la couverture de chaque fiche se lit maintenant sur une bande de six pastilles
// dessinées en SVG, une par magasin, au lieu de se déduire d'une phrase ; le coût, le réglage et
// la note passent derrière trois pastilles à survoler, comme le détail d'une ligne de la carte
// des magasins (§17.2) ; et les deux listes portent un cadenas fermé ou ouvert, le pictogramme
// que le projet emploie déjà pour « scellé » et « ouvert » (§4.3).
import { SVG_NS } from "./svg.js";
import { ENDPOINT_REGISTRY } from "../endpoints.js";
import { KEY_REGISTRY } from "../model/keys.js";
import { resolveLinks } from "../model/docs.js";
import { keyColor } from "./scene.js";
import { attachTooltip } from "./tooltip.js";
import { gaugeIcon, infoIcon, lockIcon, tuneIcon } from "./icons.js";

// Les titres de ce mode portent un pictogramme Unicode plutôt qu'une icône SVG (demande du
// 11 décembre 2026, reprise des pictogrammes du brouillon) : un par groupe et un par fiche, ce
// qui donne un repère non verbal avant la lecture. Ils viennent des données, le moteur n'en
// connaît aucun. Les icônes SVG originales (§12) restent la règle pour tout le reste.

// Les niveaux de couverture qu'une case peut déclarer. `open` dit l'inverse des trois autres,
// une case qui OUVRE au lieu de fermer : le moteur le sait rendre, mais aucune donnée ne l'emploie
// depuis le retrait du groupe « Faux amis » (11 décembre 2026), et la légende n'affiche que les
// niveaux réellement présents, donc il ne s'y voit plus. Le dessin ne porte jamais seul
// l'information (§4.1) : le libellé l'accompagne, en clair dans la légende et en texte masqué
// visuellement ailleurs.
const MATRIX_LEVELS = {
  full: { label: "ferme" },
  partial: { label: "ferme en partie" },
  open: { label: "ouvre, au contraire" },
  none: { label: "ne ferme pas" },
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

function pipSvg(children) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  for (const c of children) svg.appendChild(c);
  return svg;
}

function pipNode(tag, attrs) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  return e;
}

// Les icônes du projet rendent un `<g>` dans un repère 0..24 (§5.9), à envelopper dans un `<svg>`.
function cardIconSvg(iconFn, size = 15, open = false) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("aria-hidden", "true");
  svg.appendChild(iconFn("currentColor", 24, open));
  return svg;
}

// La pastille de niveau, dessinée plutôt qu'écrite : carré plein (ferme), carré à demi rempli
// (ferme en partie), carré en pointillé (ne ferme pas, le même pointillé qui dit déjà « la pièce
// qui n'est pas là », §17.2) et triangle d'alerte (ouvre, au contraire). La taille vient de la
// CSS et la couleur de la classe, donc du thème et de la zone, jamais du dessin.
function levelPip(level) {
  if (level === "full") {
    return pipSvg([pipNode("rect", { x: 2, y: 2, width: 12, height: 12, rx: 3.4, fill: "currentColor" })]);
  }
  if (level === "partial") {
    return pipSvg([
      pipNode("rect", { x: 2.9, y: 2.9, width: 10.2, height: 10.2, rx: 2.9, fill: "none", stroke: "currentColor", "stroke-width": 1.8 }),
      pipNode("rect", { x: 5, y: 7.6, width: 6, height: 3.6, rx: 1.2, fill: "currentColor" }),
    ]);
  }
  if (level === "open") {
    return pipSvg([
      pipNode("path", { d: "M8 1.8 15.2 14.2H0.8Z", fill: "currentColor" }),
      pipNode("rect", { x: 7.1, y: 6, width: 1.8, height: 4.2, rx: 0.9, fill: "var(--bg)" }),
      pipNode("circle", { cx: 8, cy: 12, r: 0.95, fill: "var(--bg)" }),
    ]);
  }
  return pipSvg([
    pipNode("rect", {
      x: 2.9,
      y: 2.9,
      width: 10.2,
      height: 10.2,
      rx: 2.9,
      fill: "none",
      stroke: "currentColor",
      "stroke-width": 1.6,
      "stroke-dasharray": "2.4 2.2",
    }),
  ]);
}

function levelOf(cell) {
  return (cell && cell.level) || "none";
}

// Les niveaux que la matrice emploie vraiment, dans l'ordre de MATRIX_LEVELS : une légende qui
// annoncerait un niveau absent de la page ferait chercher au lecteur quelque chose qui n'existe
// pas.
function levelsInUse(matrix) {
  const used = new Set();
  for (const row of (matrix && matrix.rows) || []) {
    for (const col of (matrix && matrix.columns) || []) used.add(levelOf((row.cells || {})[col.id]));
  }
  return Object.keys(MATRIX_LEVELS).filter((level) => used.has(level));
}

// Adresse d'une situation : dans le même endpoint, le seul fragment suffit ; dans l'autre, il
// faut la page, que le registre des endpoints connaît (§15.0).
function seeHref(ref, currentEndpointId) {
  if (ref.endpoint === currentEndpointId) return `#${ref.scenario}`;
  const meta = ENDPOINT_REGISTRY.find((m) => m.id === ref.endpoint);
  return meta ? `${meta.file}#${ref.scenario}` : `#${ref.scenario}`;
}

// La bande de couverture d'une fiche : une pastille par magasin, dans l'ordre des colonnes de la
// matrice. C'est ce qui remplace une phrase du genre « ferme la mémoire, pas le disque » : on
// voit d'un coup combien de colonnes sont pleines, et lesquelles. Le nom du magasin et le niveau
// s'affichent au survol de la pastille (attribut `title`, suffisant pour quatre mots), et la
// liste complète est rendue en texte masqué pour un lecteur d'écran.
function buildCoverage(row, columns) {
  const strip = cardEl("div", { class: "pcover" });
  const said = [];
  for (const col of columns) {
    const level = levelOf((row.cells || {})[col.id]);
    const seg = cardEl("span", {
      class: `pcover-seg plevel plevel--${level}`,
      title: `${col.label} : ${MATRIX_LEVELS[level].label}`,
    });
    seg.appendChild(levelPip(level));
    strip.appendChild(seg);
    if (level !== "none") said.push(`${col.label} : ${MATRIX_LEVELS[level].label}`);
  }
  strip.appendChild(cardEl("span", { class: "psr" }, [said.length ? said.join(", ") : "ne ferme aucun des magasins listés"]));
  return strip;
}

// Une ligne de « Ferme » ou de « Ne ferme pas ». La pastille reprend la couleur de la clé du
// registre quand la ligne en cite une (§4.1), pleine pour ce qui est fermé, en pointillé pour ce
// qui reste ouvert : le même vocabulaire visuel que la carte des magasins, où le pointillé dit
// déjà « la pièce qui n'est pas dans ce magasin » (§17.2).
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

// Coût, réglage et note : trois phrases longues qui occupaient le tiers de chaque fiche. Elles
// passent derrière trois pastilles à survoler (révision du 11 décembre 2026), comme le détail
// d'une ligne de contenu sur la carte des magasins (§17.2). Ce sont des `<button>` et non des
// `<span>` pour que le clavier les atteigne, puisque l'info-bulle s'ouvre aussi au focus (§5.8).
const CARD_CHIPS = [
  { field: "cost", label: "Ce que ça coûte", icon: gaugeIcon },
  { field: "where", label: "Où ça se règle", icon: tuneIcon },
  { field: "note", label: "À savoir", icon: infoIcon },
];

function buildChips(card) {
  const row = cardEl("div", { class: "pcard-chips" });
  for (const chip of CARD_CHIPS) {
    const value = card[chip.field];
    if (!value) continue;
    const button = cardEl("button", { class: "pcard-chip", type: "button" });
    button.appendChild(cardEl("span", { class: "pcard-chip-icon" }, [cardIconSvg(chip.icon, 15)]));
    button.appendChild(cardEl("span", {}, [chip.label]));
    // Le texte garde ses liens de documentation (§5.6) : l'info-bulle les rend comme partout.
    attachTooltip(button, () => ({
      what: `${card.name}, ${chip.label.toLowerCase()}.`,
      crypto: value,
      why: "",
    }));
    row.appendChild(button);
  }
  return row.children.length ? row : null;
}

function buildCard(card, endpointId, seen, ctx) {
  // L'identifiant passe par l'attribut, qui est aussi l'ancre du lien profond #mode/fiche.
  const article = cardEl("article", { class: "pcard", id: `fiche-${card.id}` });

  const head = cardEl("div", { class: "pcard-head" });
  if (card.emoji) {
    head.appendChild(cardEl("span", { class: "pcard-emoji", "aria-hidden": "true" }, [card.emoji]));
  }
  head.appendChild(cardEl("h3", { class: "pcard-name" }, [card.name]));
  // La bande de couverture vit dans le titre, poussée à droite de la fiche (demande du
  // 12 décembre 2026) : elle se lit comme un indicateur de la fiche, pas comme sa première ligne
  // de contenu. Sur écran étroit, la CSS la renvoie sous le nom (§19.1).
  const row = ctx.rowsByCard.get(card.id);
  if (row && ctx.columns.length) head.appendChild(buildCoverage(row, ctx.columns));
  article.appendChild(head);

  const what = cardEl("p", { class: "pcard-what" });
  what.innerHTML = resolveLinks(card.what, seen);
  article.appendChild(what);

  // Les deux listes ont rigoureusement le même poids visuel : c'est le parti pris du mode, la
  // seconde est celle qui corrige les idées reçues. Le cadenas, fermé puis ouvert, dit laquelle
  // est laquelle avant même qu'on ait lu le titre.
  for (const [field, label, closed] of [
    ["closes", "Ferme", true],
    ["leaves", "Ne ferme pas", false],
  ]) {
    const lines = card[field] || [];
    if (!lines.length) continue;
    const heading = cardEl("h4", { class: `pcard-heading pcard-heading--${closed ? "closed" : "open"}` });
    heading.appendChild(cardEl("span", { class: "pcard-heading-icon" }, [cardIconSvg(lockIcon, 16, !closed)]));
    heading.appendChild(cardEl("span", {}, [label]));
    article.appendChild(heading);
    const list = cardEl("ul", { class: "pcard-lines" });
    for (const line of lines) list.appendChild(buildCardLine(line, closed, seen));
    article.appendChild(list);
  }

  const chips = buildChips(card);
  if (chips) article.appendChild(chips);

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

// La clé de lecture des pastilles, dessinée en tête de page et sous la matrice. Un dessin et un
// mot par niveau employé : c'est ce qui remplace la phrase qui décrivait la page.
function buildLevelLegend(levels) {
  const legend = cardEl("ul", { class: "plegend" });
  for (const level of levels) {
    const item = cardEl("li", { class: `plegend-item plevel plevel--${level}` });
    item.appendChild(levelPip(level));
    item.appendChild(cardEl("span", { class: "plegend-label" }, [MATRIX_LEVELS[level].label]));
    legend.appendChild(item);
  }
  return legend;
}

// La matrice : l'élément qui justifie la page, puisqu'il montre qu'aucune colonne n'est couverte
// par une seule ligne. Elle vient en fin de page (demande du 11 décembre 2026), donc comme un
// récapitulatif de fiches déjà lues et non comme un sommaire à déchiffrer d'avance. Rendue en
// vrai tableau, pour que la lecture au lecteur d'écran suive les en-têtes de ligne et de colonne.
//
// Deux matrices l'emploient : celle des protections (lignes = fiches liées à leur ancre, colonnes
// = magasins, une jauge par colonne) et celle des méthodes de lecture (§24, lignes = méthodes,
// colonnes = protections). Trois champs suffisent à la seconde : `title`, `rowHeader`, et
// `gauges: false` (une jauge y compterait des méthodes fermées, ce que le « ferme en partie » de
// Credential Guard fausserait, puisqu'il ne bloque aucune méthode et vide leur contenu).
function buildMatrix(data, cardsById, seen = new Set()) {
  const wrap = cardEl("section", { class: "pmatrix" });
  wrap.appendChild(cardEl("h3", { class: "pmatrix-title" }, [data.title || "Qui couvre quoi"]));
  if (data.lead) wrap.appendChild(cardEl("p", { class: "pmatrix-lead" }, [data.lead]));

  const scroller = cardEl("div", { class: "pmatrix-scroll" });
  const table = cardEl("table", { class: "pmatrix-table" });
  const thead = cardEl("thead");
  const headRow = cardEl("tr");
  headRow.appendChild(cardEl("th", { scope: "col" }, [data.rowHeader || "Protection"]));
  for (const col of data.columns) {
    const th = cardEl("th", { scope: "col" });
    th.appendChild(cardEl("span", { class: "pmatrix-colname" }, [col.label]));
    // Une jauge par colonne, calculée depuis les cases elles-mêmes : une colonne que presque
    // personne ne ferme se voit vide, sans qu'une phrase ait à le dire. Une couverture partielle
    // compte pour la moitié, puisque c'est exactement ce qu'annonce sa pastille.
    if (data.gauges !== false) {
      let score = 0;
      for (const row of data.rows) {
        const level = levelOf((row.cells || {})[col.id]);
        if (level === "full") score += 1;
        else if (level === "partial") score += 0.5;
      }
      const ratio = data.rows.length ? score / data.rows.length : 0;
      const gauge = cardEl("span", {
        class: "pmatrix-colbar",
        title: `${score} protection${score > 1 ? "s" : ""} sur ${data.rows.length} ferment cette colonne`,
      });
      const fill = cardEl("span", { class: "pmatrix-colbar-fill" });
      fill.style.setProperty("--colbar", `${Math.round(ratio * 100)}%`);
      gauge.appendChild(fill);
      th.appendChild(gauge);
    }
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = cardEl("tbody");
  for (const row of data.rows) {
    const card = row.card ? cardsById.get(row.card) : null;
    const rowName = card ? card.name : row.method;
    const tr = cardEl("tr");
    const th = cardEl("th", { scope: "row" });
    if (card && card.emoji) th.appendChild(cardEl("span", { class: "pmatrix-rowemoji", "aria-hidden": "true" }, [card.emoji]));
    if (card) th.appendChild(cardEl("a", { class: "pmatrix-rowlink", href: `#fiche-${row.card}` }, [rowName]));
    else th.appendChild(cardEl("span", { class: "pmatrix-rowlabel" }, [rowName]));
    tr.appendChild(th);
    for (const col of data.columns) {
      const cell = (row.cells || {})[col.id];
      const level = levelOf(cell);
      const td = cardEl("td", { class: `pmatrix-cell plevel plevel--${level}` });
      // Le dessin seul ne dit rien à un lecteur d'écran, ni à qui ne connaît pas la légende : le
      // libellé l'accompagne toujours, en texte masqué visuellement (§4.1).
      td.appendChild(levelPip(level));
      const sr = cardEl("span", { class: "psr" });
      // Le texte masqué passe par resolveLinks comme le reste : sans cela, un lecteur d'écran
      // lirait la syntaxe brute (`**`, `*`, backticks) de la justification.
      sr.innerHTML = resolveLinks(`${MATRIX_LEVELS[level].label}${cell && cell.note ? ` : ${cell.note}` : ""}`, seen);
      td.appendChild(sr);
      if (cell && cell.note) {
        attachTooltip(td, () => ({
          what: `${rowName} et ${col.label} : ${MATRIX_LEVELS[level].label}.`,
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
  wrap.appendChild(buildLevelLegend(levelsInUse(data)));

  if ((data.readings || []).length) {
    const list = cardEl("ul", { class: "pmatrix-readings" });
    // Les lectures passent par resolveLinks comme le reste des textes : aucun lien aujourd'hui,
    // mais le gras `**…**` y est possible, et tout le reste est échappé (§5.6).
    for (const reading of data.readings) {
      const li = cardEl("li", {});
      li.innerHTML = resolveLinks(reading, seen);
      list.appendChild(li);
    }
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
  // La clé des pastilles plutôt qu'une phrase de présentation : la bande de couverture des fiches
  // ne se lit qu'avec elle, et elle ne redit rien que la page dise déjà ailleurs.
  const columns = (data.matrix && data.matrix.columns) || [];
  if (columns.length) head.appendChild(buildLevelLegend(levelsInUse(data.matrix)));
  pane.appendChild(head);

  const cardsById = new Map();
  for (const group of data.groups || []) for (const card of group.cards || []) cardsById.set(card.id, card);
  const rowsByCard = new Map(((data.matrix && data.matrix.rows) || []).map((r) => [r.card, r]));
  const ctx = { columns, rowsByCard };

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
    for (const card of group.cards || []) grid.appendChild(buildCard(card, opts.endpointId, seen, ctx));
    section.appendChild(grid);
    pane.appendChild(section);
  }

  if (data.matrix) pane.appendChild(buildMatrix(data.matrix, cardsById, seen));
  // Seconde matrice (§24) : les méthodes de lecture de la mémoire, mises en regard des mêmes
  // protections. Même rendu, moins de champs (en-tête « Méthode », pas de jauge).
  if (data.methodMatrix) pane.appendChild(buildMatrix(data.methodMatrix, cardsById, seen));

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
