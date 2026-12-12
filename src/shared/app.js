// Moteur partagé par les endpoints (§15) : construit l'interface d'une documentation à partir de
// son descripteur (modes, situations, couleurs, entrées), relie moteur et scénarios (§5.8,
// timeline continue et panneau piloté par le survol depuis la révision du 2 décembre 2026,
// §5.10). Aucun mode, aucune situation en dur ici : `startApp(endpoint)` reçoit tout.
import { endpointMeta } from "./endpoints.js";
import { findScenarioAnywhereIn, findScenarioIn, groupedScenariosIn } from "./scenarioUtils.js";
import { defaultToggleState, renderToggles } from "./engine/toggles.js";
import { renderTimeline, familyColor, drawKeyThread, clearKeyThread, HEADER_HEIGHT, HEADER_CARD_OFFSET, SVG_NS } from "./engine/scene.js";
import { sunIcon, moonIcon, keyIcon, routeIcon, tuneIcon, orbitIcon, cubeIcon } from "./engine/icons.js";
import { renderLegend, highlightKey, clearHighlight } from "./engine/legend.js";
import { renderScenarioPicker } from "./engine/picker.js";
import { renderStoreMap } from "./engine/storemap.js";
import { renderCards } from "./engine/cards.js";
import { renderTree } from "./engine/tree.js";
import { renderCalcPanel } from "./engine/livecalc.js";
import { attachTooltip, closeAllTooltips, COARSE_POINTER } from "./engine/tooltip.js";
import { resolveLinks } from "./model/docs.js";
import { renderLatex } from "./model/latex.js";
import { applyThemeAttr, effectiveTheme, toggleManualTheme } from "./theme.js";

// Descripteur de l'endpoint courant (§15), posé par startApp() : modes, situations, groupes,
// couleurs de repère, entrées de la démonstration. `null` avant le démarrage.
let EP = null;

const state = {
  // Vue courante : "map" = la carte 3D des magasins (§17, étape intermédiaire, seulement pour un
  // endpoint qui en déclare une), "steps" = le schéma détaillé d'une situation (timeline, panneau,
  // légende), "cards" = les fiches de protection (§19), qui n'ont ni timeline ni calcul. Un
  // endpoint sans carte ni fiches ne connaît que "steps", comme avant.
  view: "steps",
  mode: null,
  scenarioId: null,
  variant: null,
  toggles: {},
  inputs: {},
};

// Couleur de repère du mode courant (§5.10) : une identité visuelle par mode plutôt qu'une barre
// neutre. Vient du descripteur d'endpoint, qui porte sa propre palette de modes.
function modeAccent(mode = state.mode) {
  return (EP && EP.modeAccent && EP.modeAccent[mode]) || "var(--focus)";
}

// Info-bulle du sélecteur de variante (§5.8) : ce que ce réglage change vraiment, par mode.
// Le texte vient du descripteur d'endpoint, qui connaît ses propres modes.
function variantHelp() {
  return (EP && EP.variantHelp && EP.variantHelp[state.mode]) || {
    what: "Variante cryptographique de cette situation.",
    crypto: "",
    why: "",
  };
}

let scenario = null;
let steps = [];
let hoveredIndex = 0;
let zoom = 1;
// Clé épinglée (§5.15, fil de clé) : null = aucune. Survit à un changement de paramètre
// (variante, interrupteur, thème…) comme le reste de la vue (§5.13) ; remise à null uniquement
// au changement de situation (setScenario), où l'ensemble des clés change de sens.
let pinnedKeyId = null;
// 0,3 et non 0,5 depuis la passe mobile du 12 décembre 2026 : sur un téléphone, la timeline la
// plus large du projet (1180 px, la réplication NTDS avec ses cinq acteurs) doit pouvoir tenir
// dans 390 px, sinon on ne voit jamais la structure d'ensemble et un acteur reste hors cadre.
// La valeur ne change rien sur bureau, où personne n'atteint cette borne.
const ZOOM_MIN = 0.3;
const ZOOM_MAX = 2.2;

function ctx() {
  return { variant: state.variant, toggles: state.toggles, inputs: state.inputs };
}

// `preserveView` : garde le zoom, le défilement et l'étape inspectée au lieu de tout remettre à
// zéro (§5.13), un changement de paramètre (variante, interrupteur, entrée) ne doit pas faire
// perdre l'endroit de la timeline qu'on était en train de regarder. Seul un changement de
// situation (setScenario, nouveau diagramme) repart du début.
function rebuildSteps(preserveView = false) {
  steps = scenario.buildSteps(ctx());
  if (!preserveView) hoveredIndex = 0;
  else hoveredIndex = Math.max(0, Math.min(hoveredIndex, steps.length - 1));
  renderTimelineAndReset(preserveView);
}

// --- La vue courante vit dans l'adresse de la page ------------------------------------------
//
// Sans cela, un rechargement (Ctrl+R) ramenait l'endpoint Secrets sur sa carte et l'endpoint
// Authentification sur sa situation par défaut : on perdait l'endroit qu'on était en train de
// lire (signalé en session le 11 décembre 2026). Le fragment porte donc la vue :
//   #carte                            la carte des magasins (§17)
//   #secrets-sam-stockage             une situation
//   #secrets-sam-stockage/legacy      une situation et sa variante
// Écrit avec replaceState : l'historique n'est pas encombré, et le bouton Retour continue de
// quitter la page comme avant. Les interrupteurs, eux, ne sont pas dans l'adresse : ils sont à
// un clic, et les y mettre rendrait les liens illisibles.
const MAP_HASH = "carte";
// Le fragment des fiches est le nom du mode lui-même, pour qu'il n'y ait rien à tenir à jour.
function cardsHash() {
  return EP && EP.protections ? EP.protections.mode : null;
}
let applyingHash = false; // garde contre une boucle écriture -> hashchange -> lecture

function writeViewToHash() {
  if (applyingHash || typeof window === "undefined" || !window.history) return;
  let hash = MAP_HASH;
  if (state.view === "cards") hash = cardsHash() || MAP_HASH;
  else if (state.view === "steps" && state.scenarioId) {
    hash = state.scenarioId;
    if (scenario && state.variant && state.variant !== scenario.defaultVariant) hash += `/${state.variant}`;
  }
  if (`#${hash}` !== window.location.hash) window.history.replaceState(null, "", `#${hash}`);
}

// Rend la vue demandée par l'adresse, ou null si elle ne désigne rien de connu (fragment vide,
// identifiant d'une situation supprimée depuis, lien d'une autre documentation).
function readViewFromHash() {
  if (typeof window === "undefined") return null;
  const raw = (window.location.hash || "").replace(/^#/, "").trim();
  if (!raw) return null;
  if (raw === MAP_HASH) return EP && EP.map ? { view: "map" } : null;
  const [id, variant] = raw.split("/");
  // Les fiches de protection (§19) : le mode seul, ou le mode et une fiche précise.
  if (EP && EP.protections && id === EP.protections.mode) {
    const cards = (EP.protections.groups || []).flatMap((g) => g.cards || []);
    return { view: "cards", card: cards.some((c) => c.id === variant) ? variant : null };
  }
  const found = findScenarioAnywhereIn(EP, decodeURIComponent(id));
  if (!found) return null;
  const known = (found.scenario.variants || []).some((v) => v.id === variant && !v.disabled);
  return { view: "steps", mode: found.mode, scenarioId: found.scenario.id, variant: known ? variant : null };
}

// Applique une vue lue dans l'adresse. `applyingHash` empêche de la réécrire au passage.
function applyView(target) {
  applyingHash = true;
  try {
    if (target.view === "map") showStoreMap(null);
    else if (target.view === "cards") showProtectionCards(target.card);
    else {
      if (EP.map) openStoreFromMap(target.mode, target.scenarioId);
      else setScenario(target.mode, target.scenarioId);
      if (target.variant && target.variant !== state.variant) {
        state.variant = target.variant;
        renderTopbar();
        rebuildSteps(false);
      }
    }
  } finally {
    applyingHash = false;
  }
}

function setScenario(mode, id) {
  if (state.view !== "steps") showView("steps");
  state.mode = mode;
  scenario = findScenarioIn(EP, mode, id);
  state.scenarioId = scenario.id;
  state.variant = scenario.defaultVariant;
  state.toggles = defaultToggleState(scenario.toggles || []);
  pinnedKeyId = null; // un changement de situation change le sens de toutes les clés (§5.15)
  renderTopbar();
  rebuildSteps(false);
  writeViewToHash();
}

// Épingle/désépingle une clé (clic ou Entrée/Espace sur un chip de légende, §5.15) : la mise en
// évidence (highlightKey) et le fil tracé dans la scène (drawKeyThread) deviennent persistants
// au lieu de ne durer que le survol.
function togglePinnedKey(id) {
  pinnedKeyId = pinnedKeyId === id ? null : id;
  if (pinnedKeyId) highlightKey(pinnedKeyId);
  else clearHighlight();
  updateKeyThread();
  renderLegend(document.getElementById("legend-row"), (steps[hoveredIndex] || {}).keys || [], pinnedKeyId, togglePinnedKey);
}

function updateKeyThread() {
  const sceneSvg = document.querySelector("#scene-canvas svg.scene");
  if (!sceneSvg) return;
  if (pinnedKeyId) drawKeyThread(sceneSvg, pinnedKeyId);
  else clearKeyThread(sceneSvg);
}

function el(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const c of children) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  return e;
}

// L'icône montre le thème vers lequel on bascule au clic (lune = passer en sombre, soleil =
// passer en clair), pas le thème courant, convention la plus répandue pour ce type de bouton.
function updateThemeToggleIcon(btn) {
  btn.innerHTML = "";
  btn.setAttribute("aria-label", effectiveTheme() === "dark" ? "Passer au thème clair" : "Passer au thème sombre");
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "16");
  svg.setAttribute("height", "16");
  svg.appendChild(effectiveTheme() === "dark" ? sunIcon("currentColor", 24) : moonIcon("currentColor", 24));
  btn.appendChild(svg);
}

function buildAppSkeleton() {
  const app = document.getElementById("app");
  app.innerHTML = "";

  const topbar = el("div", { class: "topbar", id: "topbar" });
  const main = el("div", { class: "main", id: "main" });

  // .scene-pane ne défile jamais lui-même : il sert d'ancre fixe pour les boutons de zoom et
  // l'en-tête des acteurs, pendant que .scene-viewport (son unique enfant qui défile) défile et
  // zoome indépendamment (§5.10, §5.11). L'en-tête reste visible en haut (les acteurs, WS01,
  // DC01, SRV01…, ne doivent jamais disparaître en descendant dans la timeline) et son contenu
  // suit le défilement horizontal et le zoom de la scène pour rester aligné avec les lignes de vie.
  const scenePane = el("div", { class: "scene-pane" });
  const sceneHeader = el("div", { class: "scene-header", id: "scene-header" });
  sceneHeader.style.height = `${HEADER_HEIGHT}px`;
  const sceneHeaderInner = el("div", { class: "scene-header-inner", id: "scene-header-inner" });
  sceneHeader.appendChild(sceneHeaderInner);
  const sceneViewport = el("div", { class: "scene-viewport", id: "scene-viewport" });
  sceneViewport.style.top = `${HEADER_HEIGHT}px`;
  const sceneCanvas = el("div", { class: "scene-canvas", id: "scene-canvas" });
  sceneViewport.appendChild(sceneCanvas);
  scenePane.appendChild(sceneHeader);
  scenePane.appendChild(sceneViewport);

  // Au même niveau vertical que les cartes d'acteur, pas au-dessus (§5.15) : centré sur cardY,
  // le même niveau que scene.js utilise pour les cartes elles-mêmes.
  const zoomControls = el("div", { class: "zoom-controls" });
  zoomControls.style.top = `${HEADER_HEIGHT - HEADER_CARD_OFFSET}px`;
  const zoomOut = el("button", { class: "zoom-btn", type: "button", "aria-label": "Dézoomer" }, ["−"]);
  const zoomLabel = el("span", { class: "zoom-label", id: "zoom-label" }, ["100 %"]);
  const zoomIn = el("button", { class: "zoom-btn", type: "button", "aria-label": "Zoomer" }, ["+"]);
  const zoomReset = el("button", { class: "zoom-btn zoom-btn--reset", type: "button" }, ["Réinitialiser"]);
  zoomControls.appendChild(zoomOut);
  zoomControls.appendChild(zoomLabel);
  zoomControls.appendChild(zoomIn);
  zoomControls.appendChild(zoomReset);
  scenePane.appendChild(zoomControls);

  const rightPanel = el("div", { class: "right-panel", id: "right-panel" });
  const panelPhrase = el("section", { class: "panel-section panel-phrase" });
  const title = el("h2", { class: "step-title", id: "step-title" });
  const phrase = el("p", { class: "step-phrase", id: "step-phrase" });
  panelPhrase.appendChild(title);
  panelPhrase.appendChild(phrase);

  const panelDetail = el("section", { class: "panel-section panel-detail" });
  const formulaBox = el("div", { class: "step-formula", id: "step-formula" });
  // `<div>`, pas `<p>` : l'aperçu de situation au survol du champ Situation (§5.17) y place une
  // liste d'étapes (`<ul>`), invalide dans un `<p>`.
  const detailText = el("div", { class: "step-detail", id: "step-detail" });
  panelDetail.appendChild(formulaBox);
  panelDetail.appendChild(detailText);

  const panelValues = el("section", { class: "panel-section panel-values" });
  const valuesHeading = el("h3", { class: "panel-heading" }, ["Valeurs calculées"]);
  const calcFields = el("div", { class: "calc-fields", id: "calc-fields" });
  panelValues.appendChild(valuesHeading);
  panelValues.appendChild(calcFields);

  const inputsDetails = el("details", { class: "panel-disclosure", id: "inputs-disclosure" });
  const inputsSummary = el("summary", {}, ["Entrées de la démonstration"]);
  const inputsBody = el("div", { class: "inputs-form", id: "inputs-form" });
  inputsDetails.appendChild(inputsSummary);
  inputsDetails.appendChild(inputsBody);

  // L'arbre de dérivation des clés (§9) est affiché en permanence, au-dessus des valeurs
  // calculées, et non plus dans un tiroir : c'est le fil conducteur du projet (d'où vient
  // chaque clé), pas une annexe à déplier (demande du 5 décembre 2026).
  const panelTree = el("section", { class: "panel-section panel-tree" });
  panelTree.appendChild(el("h3", { class: "panel-heading" }, ["Arbre de dérivation des clés"]));
  const treeContainer = el("div", { id: "tree-container" });
  panelTree.appendChild(treeContainer);

  rightPanel.appendChild(panelPhrase);
  rightPanel.appendChild(panelDetail);
  rightPanel.appendChild(panelTree);
  rightPanel.appendChild(panelValues);
  rightPanel.appendChild(inputsDetails);

  main.appendChild(scenePane);
  main.appendChild(rightPanel);

  const bottombar = el("div", { class: "bottombar", id: "bottombar" });
  const legendRow = el("div", { class: "legend-row", id: "legend-row" });
  bottombar.appendChild(legendRow);

  app.appendChild(topbar);
  // Vue carte (§17) : un panneau plein cadre, caché tant qu'on regarde un schéma. Masqué, il
  // sort de la grille de #app (display: none), donc les trois lignes de layout.css continuent de
  // correspondre aux trois enfants visibles (barre du haut, contenu, barre du bas).
  app.appendChild(el("div", { class: "map-pane", id: "map-pane", hidden: "hidden" }));
  // Vue fiches (§19) : même principe que la carte, un panneau plein cadre masqué par défaut.
  app.appendChild(el("div", { class: "map-pane", id: "cards-pane", hidden: "hidden" }));
  app.appendChild(main);
  app.appendChild(bottombar);

  zoomIn.addEventListener("click", () => setZoom(zoom + 0.15, null));
  zoomOut.addEventListener("click", () => setZoom(zoom - 0.15, null));
  zoomReset.addEventListener("click", () => {
    const natural = Number(document.getElementById("scene-canvas").dataset.naturalWidth || 0);
    setZoom(defaultZoom(natural), null);
  });
  sceneViewport.addEventListener(
    "wheel",
    (e) => {
      if (!e.ctrlKey) return; // pinch-zoom du pavé tactile ou Ctrl+molette ; le défilement normal reste natif.
      e.preventDefault();
      const rect = sceneViewport.getBoundingClientRect();
      setZoom(zoom * Math.exp(-e.deltaY * 0.0015), { x: e.clientX - rect.left, y: e.clientY - rect.top });
    },
    { passive: false }
  );
  // L'en-tête des acteurs suit le défilement horizontal de la scène pour rester aligné avec les
  // lignes de vie en dessous (§5.11) ; le défilement vertical, lui, ne le bouge jamais.
  sceneViewport.addEventListener("scroll", syncHeaderTransform);

  renderInputsForm(inputsBody);
}

// Aligne l'en-tête des acteurs (fixe verticalement) sur le défilement horizontal de la scène
// (§5.11), pour qu'il reste exactement au-dessus des lignes de vie qu'il prolonge. Le zoom lui-
// même n'est plus un transform CSS séparé (voir setZoom) : il n'y a donc qu'un décalage horizontal
// à reproduire ici, pas d'échelle à recomposer.
function syncHeaderTransform() {
  const viewport = document.getElementById("scene-viewport");
  const headerInner = document.getElementById("scene-header-inner");
  if (!viewport || !headerInner) return;
  headerInner.style.transform = `translateX(${-viewport.scrollLeft}px)`;
}

// Le zoom change directement les attributs width/height du <svg> (pas une transform CSS sur un
// wrapper) : le viewBox reste fixe, donc le navigateur ré-échelonne le rendu lui-même, exactement
// comme un <img> redimensionné. C'est ce qui garantit un alignement pixel-perfect avec l'en-tête,
// qui applique le même changement d'attributs sur son propre <svg> (§5.11), un transform scale()
// combiné à une largeur de conteneur explicite avait produit un double-échelonnement incorrect
// dès que le SVG, plus étroit que son conteneur, se recentrait via `margin: 0 auto` (§5.10).
// Écran étroit : le schéma s'ouvre ajusté à la largeur plutôt qu'à 100 %, pour qu'on voie d'abord
// qui parle à qui avant d'aller lire un détail au zoom (passe mobile du 12 décembre 2026). Sur
// bureau, la fonction rend exactement 1 : la vue n'y change pas.
// 860 px : la même borne que la mise en page empilée (layout.css). En dessous, la scène occupe
// toute la largeur disponible et la page défile d'un bloc, donc c'est là qu'un schéma trop large
// mérite de s'ouvrir ajusté plutôt qu'à 100 %.
const NARROW_SCREEN = typeof window !== "undefined" && window.matchMedia ? window.matchMedia("(max-width: 860px)") : { matches: false };

function defaultZoom(naturalWidth) {
  const viewport = document.getElementById("scene-viewport");
  if (!NARROW_SCREEN.matches || !naturalWidth || !viewport || !viewport.clientWidth) return 1;
  const fit = (viewport.clientWidth - 6) / naturalWidth;
  return Math.max(ZOOM_MIN, Math.min(1, Math.round(fit * 1000) / 1000));
}

function setZoom(next, cursor) {
  const clamped = Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, next));
  const viewport = document.getElementById("scene-viewport");
  const canvasSvg = document.querySelector("#scene-canvas svg.scene");
  const headerSvg = document.querySelector("#scene-header-inner svg.scene-header-svg");
  const naturalW = Number(document.getElementById("scene-canvas").dataset.naturalWidth || 0);
  const naturalH = Number(document.getElementById("scene-canvas").dataset.naturalHeight || 0);
  if (!naturalW || !naturalH || !canvasSvg) {
    zoom = clamped;
  } else {
    const before = cursor || { x: viewport.clientWidth / 2, y: viewport.clientHeight / 2 };
    const contentX = (viewport.scrollLeft + before.x) / zoom;
    const contentY = (viewport.scrollTop + before.y) / zoom;
    zoom = clamped;
    canvasSvg.setAttribute("width", naturalW * zoom);
    canvasSvg.setAttribute("height", naturalH * zoom);
    if (headerSvg) {
      headerSvg.setAttribute("width", naturalW * zoom);
      headerSvg.setAttribute("height", HEADER_HEIGHT * zoom);
    }
    const headerPx = HEADER_HEIGHT * zoom;
    document.getElementById("scene-header").style.height = `${headerPx}px`;
    viewport.style.top = `${headerPx}px`;
    viewport.scrollLeft = contentX * zoom - before.x;
    viewport.scrollTop = contentY * zoom - before.y;
  }
  const zoomLabel = document.getElementById("zoom-label");
  if (zoomLabel) zoomLabel.textContent = `${Math.round(zoom * 100)} %`;
  syncHeaderTransform();
}

// Un « champ » de la barre du haut (§5.16) : icône dédiée + légende courte au-dessus du contrôle,
// pour qu'on sache ce que chaque sélecteur règle sans avoir à le deviner par essai-erreur.
// `accentColor`, quand fourni, teinte le médaillon et le cadre (réservé au champ Mode : c'est la
// seule couleur de repère déjà établie hors clé, §5.10). Les autres champs restent monochromes,
// §4.1/§5.2 réservant la teinte à « à qui appartient la clé ».
function buildField(iconFn, labelText, controlEl, accentColor, labelTag) {
  const field = el("div", { class: "topbar-field" });
  if (accentColor) {
    field.classList.add("topbar-field--accent");
    field.style.setProperty("--field-accent", accentColor);
  }
  const badge = el("span", { class: "topbar-field-icon" });
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "16");
  svg.setAttribute("height", "16");
  svg.appendChild(iconFn("currentColor", 24));
  badge.appendChild(svg);
  const body = el("div", { class: "topbar-field-body" });
  // `data-label-for` : un contrôle composite (sélecteur maison, groupe de boutons) n'est pas un
  // élément étiquetable ; il désigne alors lui-même celui qui l'est (§5.18). Sans rien de tel,
  // la légende reste un simple <span> plutôt qu'un <label> qui ne pointerait sur rien.
  const labelFor = controlEl.dataset ? controlEl.dataset.labelFor || controlEl.id : controlEl.id;
  const label = labelFor
    ? el("label", { class: "topbar-field-label", for: labelFor }, [labelText])
    : el("span", { class: "topbar-field-label" }, [labelText]);
  // Étiquette secondaire sur la même ligne que la légende (§5.18, révisé) : pour le champ
  // Situation, le groupe de la situation courante (Fonctionnement, Attaques, Délégation…), au
  // lieu d'une pastille collée au titre dans le bouton lui-même, qui l'allongeait inutilement.
  if (labelTag) {
    label.classList.add("topbar-field-label--inline");
    const line = el("div", { class: "topbar-field-labelline" });
    line.appendChild(label);
    line.appendChild(el("span", { class: "topbar-field-tag" }, [labelTag]));
    body.appendChild(line);
  } else {
    body.appendChild(label);
  }
  body.appendChild(controlEl);
  field.appendChild(badge);
  field.appendChild(body);
  return field;
}

// Bouton rond sous sa légende (§16.1, révisé) : la légende reprend exactement la classe des
// légendes de groupe (« Scénario », « Interrupteurs »), donc les quatre textes de la barre du
// haut s'alignent sur la même ligne de base, et les deux boutons font la même taille.
function buildIconField(labelText, controlEl) {
  const field = el("div", { class: "topbar-icon-field" });
  field.appendChild(el("span", { class: "topbar-group-label" }, [labelText]));
  field.appendChild(controlEl);
  return field;
}

// Groupe nommé (§5.16) : réunit des champs sous une légende de section, en sentence case (jamais
// de capitales, §5.3). Pas une couleur de section non plus (§5.15 l'écarte déjà pour les bandes
// de phase, même raisonnement ici : la couleur reste réservée aux clés).
function buildGroup(labelText, fieldsEl) {
  const group = el("div", { class: "topbar-group" });
  group.appendChild(el("span", { class: "topbar-group-label" }, [labelText]));
  group.appendChild(fieldsEl);
  return group;
}

// Groupe de boutons exclusifs (§5.18) : remplace un <select> quand les options sont peu
// nombreuses et courtes (mode, variante). Tout est visible d'un coup, on voit qu'il existe
// quatre variantes sans ouvrir quoi que ce soit, et un choix se fait en un clic.
// Motif ARIA radiogroup : tabindex roulant, flèches gauche/droite pour changer d'option.
function buildSegmented(items, currentId, onPick, label, name) {
  const wrap = el("div", { class: "segmented", role: "radiogroup", "aria-label": label });
  if (name) wrap.dataset.seg = name;
  const buttons = [];
  items.forEach((item) => {
    const selected = item.id === currentId;
    const btn = el("button", {
      class: `segmented-option${selected ? " selected" : ""}`,
      type: "button",
      role: "radio",
      "aria-checked": selected ? "true" : "false",
      tabindex: selected ? "0" : "-1",
    }, [item.label]);
    btn.dataset.value = item.id;
    if (item.disabled) {
      btn.disabled = true;
      btn.setAttribute("aria-disabled", "true");
    }
    btn.addEventListener("click", () => onPick(item.id));
    btn.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft" && e.key !== "Home" && e.key !== "End") return;
      e.preventDefault();
      const enabled = buttons.filter((b) => !b.disabled);
      const i = enabled.indexOf(btn);
      let next = i;
      if (e.key === "ArrowRight") next = (i + 1) % enabled.length;
      else if (e.key === "ArrowLeft") next = (i - 1 + enabled.length) % enabled.length;
      else if (e.key === "Home") next = 0;
      else next = enabled.length - 1;
      enabled[next].focus();
      enabled[next].click();
    });
    buttons.push(btn);
    wrap.appendChild(btn);
  });
  // Le premier bouton actif reste atteignable au Tab même si l'option sélectionnée est désactivée.
  if (!buttons.some((b) => b.getAttribute("tabindex") === "0")) {
    const first = buttons.find((b) => !b.disabled);
    if (first) first.setAttribute("tabindex", "0");
  }
  // Mise à jour sur place, pour un réglage qui ne change rien d'autre dans la barre du haut (la
  // variante) : reconstruire toute la barre y perdrait le focus clavier au premier appui sur une
  // flèche, et donc la navigation au clavier d'un bouton au suivant (§5.8).
  wrap.setSelected = (id) => {
    for (const b of buttons) {
      const on = b.dataset.value === id;
      b.classList.toggle("selected", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
      b.setAttribute("tabindex", on ? "0" : "-1");
    }
  };
  return wrap;
}

// Élément à refocaliser après la reconstruction de la barre du haut (changement de mode ou de
// situation) : sans cela, le focus clavier retombe sur le corps du document au premier clic.
let focusAfterTopbar = null;

function renderTopbar() {
  const topbar = document.getElementById("topbar");
  topbar.innerHTML = "";
  const meta = endpointMeta(EP.id);
  // En vue carte, aucun magasin n'est sélectionné : la barre prend la couleur de la documentation
  // elle-même (§17), et non celle d'un mode qui n'est pas encore choisi.
  topbar.style.setProperty("--mode-accent", state.view === "map" && meta ? meta.accent : modeAccent());

  // Une seule ligne : « Scénario » (mode, situation, variante) à gauche, « Interrupteurs » (§8)
  // puis le thème à droite (§5.16, §5.17). Les interrupteurs restent à côté du scénario, pas
  // en dessous, pour que tout le réglage courant se lise d'un seul regard horizontal.
  const row = el("div", { class: "topbar-row" });

  // Coin haut gauche (§16.1, étendu aux endpoints le 5 décembre 2026) : un tout petit logo qui
  // ramène à la constellation d'accueil, puis la bascule de thème juste en dessous, à la même
  // taille. Aucun nom de documentation écrit ici, la planète d'accueil et le titre de l'onglet
  // suffisent, et la barre reste disponible pour les réglages.
  const nav = el("div", { class: "topbar-nav" });
  if (meta) nav.style.setProperty("--endpoint-accent", meta.accent);
  const home = el("a", {
    class: "home-link",
    href: "index.html",
    title: "Toutes les documentations",
    "aria-label": "Toutes les documentations",
  });
  const homeSvg = document.createElementNS(SVG_NS, "svg");
  homeSvg.setAttribute("viewBox", "0 0 24 24");
  homeSvg.setAttribute("width", "17");
  homeSvg.setAttribute("height", "17");
  homeSvg.appendChild(orbitIcon("currentColor", 24));

  const themeToggle = el("button", { class: "theme-toggle", type: "button" });
  updateThemeToggleIcon(themeToggle);
  themeToggle.addEventListener("click", () => {
    toggleManualTheme();
    updateThemeToggleIcon(themeToggle);
    // Les pastilles de clé de la carte, comme les clés de la scène, sont colorées en JS au rendu
    // (keyColor lit le thème courant) : il faut donc redessiner la vue affichée, quelle qu'elle soit.
    if (state.view === "map") renderMapPane();
    else if (state.view === "cards") renderCardsPane(null);
    else if (scenario) renderTimelineAndReset(true); // recolore la scène sans faire sauter la vue (§5.13)
  });

  home.appendChild(homeSvg);
  nav.appendChild(buildIconField("Accueil", home));
  nav.appendChild(buildIconField("Thème", themeToggle));

  // Retour à la carte des magasins (§17), à côté du retour à l'accueil : on doit pouvoir passer
  // d'un magasin à l'autre par la carte sans repasser par la constellation. Seulement pour un
  // endpoint qui déclare une carte, et seulement quand on regarde un schéma.
  if (EP.map && state.view !== "map") {
    const mapBtn = el("button", {
      class: "round-btn",
      type: "button",
      title: EP.map.title,
      "aria-label": `Revenir à la carte des magasins (${EP.map.title})`,
    });
    const mapSvg = document.createElementNS(SVG_NS, "svg");
    mapSvg.setAttribute("viewBox", "0 0 24 24");
    mapSvg.setAttribute("width", "17");
    mapSvg.setAttribute("height", "17");
    mapSvg.appendChild(cubeIcon("currentColor", 24));
    mapBtn.appendChild(mapSvg);
    mapBtn.addEventListener("click", () => showStoreMap(state.mode));
    nav.appendChild(buildIconField("Carte", mapBtn));
  }
  row.appendChild(nav);

  // Vues sans schéma (carte §17, fiches §19) : ni mode, ni situation, ni variante, ni interrupteur
  // à régler, la vue elle-même est le sélecteur. La barre ne porte donc que la navigation et le
  // nom de la documentation.
  if (state.view !== "steps") {
    const titleBlock = el("div", { class: "topbar-title" });
    titleBlock.appendChild(el("h1", {}, [meta ? meta.title : EP.map.title]));
    // La scène ne porte aucun texte d'explication (§17) : c'est la barre du haut qui dit quoi
    // faire, une fois, en une ligne. Les fiches, elles, se passent de consigne (leur légende
    // dessinée tient ce rôle depuis le 11 décembre 2026, §19.1), donc la barre se contente du
    // sous-titre de la documentation.
    const line =
      state.view === "cards"
        ? meta
          ? meta.subtitle
          : ""
        : (EP.map && (COARSE_POINTER.matches ? EP.map.introTouch || EP.map.intro : EP.map.intro)) || (meta ? meta.subtitle : "");
    if (line) titleBlock.appendChild(el("p", {}, [line]));
    row.appendChild(titleBlock);
    topbar.appendChild(row);
    return;
  }

  const scenarioFields = el("div", { class: "topbar-group-fields" });

  // Mode : trois options courtes, donc un groupe de boutons plutôt qu'un <select> (§5.18).
  // C'est le seul champ teinté, par la couleur de repère du mode (§5.10).
  const modeSeg = buildSegmented(
    Object.keys(EP.scenarios).map((m) => ({ id: m, label: EP.modeLabels[m] })),
    state.mode,
    (m) => {
      if (m === state.mode) return;
      focusAfterTopbar = `.segmented[data-seg="mode"] [data-value="${m}"]`;
      setScenario(m, null);
    },
    "Mode",
    "mode"
  );
  scenarioFields.appendChild(buildField(keyIcon, "Mode", modeSeg, modeAccent()));

  // Situation : sélecteur maison, groupé et descriptif (§5.18).
  const groups = groupedScenariosIn(EP, state.mode);
  const currentGroup = groups.find((g) => g.scenarios.some((s) => s.id === state.scenarioId));
  const picker = renderScenarioPicker({
    groups,
    currentId: state.scenarioId,
    onSelect: (id) => {
      focusAfterTopbar = ".picker-trigger";
      setScenario(state.mode, id);
    },
    onPreview: (s) => renderScenarioOverview(s),
    onPreviewEnd: () => restoreSituationPanel(),
  });
  const situationField = buildField(routeIcon, "Situation", picker, null, currentGroup ? currentGroup.label : null);
  situationField.id = "situation-field";
  // Survoler (ou focaliser) le champ Situation montre, dans la colonne de droite, la description
  // de la situation et un résumé ordonné de ce qui s'y passe (§5.17). En quittant le champ, le
  // panneau revient au contenu de l'étape de timeline actuellement survolée/focalisée.
  situationField.addEventListener("mouseenter", () => renderScenarioOverview());
  situationField.addEventListener("focusin", (e) => {
    // `focusin` remonte depuis les entrées du menu, et il est délivré après leur propre
    // `focus` : sans ce garde-fou, l'aperçu de l'entrée parcourue au clavier serait aussitôt
    // remplacé par celui de la situation courante (§5.18).
    if (e.target && e.target.closest && e.target.closest(".picker-menu")) return;
    renderScenarioOverview();
  });
  situationField.addEventListener("mouseleave", restoreStepInfo);
  situationField.addEventListener("focusout", (e) => {
    // Le focus qui passe du bouton à une entrée du menu reste dans le champ : ne pas rendre la
    // colonne de droite à la timeline dans ce cas (§5.18).
    if (situationField.contains(e.relatedTarget)) return;
    restoreStepInfo();
  });
  scenarioFields.appendChild(situationField);

  if (scenario.variants && scenario.variants.length) {
    const variantSeg = buildSegmented(
      scenario.variants,
      state.variant,
      (id) => {
        if (id === state.variant) return;
        state.variant = id;
        variantSeg.setSelected(id);
        rebuildSteps(true);
        writeViewToHash();
      },
      "Variante",
      "variante"
    );
    attachTooltip(variantSeg, () => ({ ...variantHelp(), color: modeAccent() }));
    scenarioFields.appendChild(buildField(tuneIcon, "Variante", variantSeg));
  }

  row.appendChild(buildGroup("Scénario", scenarioFields));

  // Bloc de droite : interrupteurs (§8) puis thème, toujours ensemble à l'extrême droite de la
  // même ligne (`.topbar-right`, `margin-left: auto` en CSS) plutôt que sur une ligne séparée.
  const rightCluster = el("div", { class: "topbar-right" });
  if ((scenario.toggles || []).length) {
    const togglesWrap = el("div", { class: "toggles", id: "toggles-wrap" });
    renderToggles(togglesWrap, scenario.toggles || [], state.toggles, () => {
      renderTopbar();
      rebuildSteps(true);
    });
    rightCluster.appendChild(buildGroup("Interrupteurs", togglesWrap));
  }

  row.appendChild(rightCluster);
  topbar.appendChild(row);

  if (focusAfterTopbar) {
    const target = topbar.querySelector(focusAfterTopbar);
    focusAfterTopbar = null;
    if (target) target.focus();
  }
}

// En quittant une entrée du menu de situation : si le pointeur est encore sur le champ Situation,
// revenir à l'aperçu de la situation courante ; sinon, rendre la colonne de droite à l'étape de
// timeline survolée (§5.17, §5.18).
function restoreSituationPanel() {
  const field = document.getElementById("situation-field");
  if (field && field.matches(":hover")) renderScenarioOverview();
  else restoreStepInfo();
}

// Résumé d'une situation (§5.17, révisé) : un plan statique en français courant, écrit à la main
// par scénario (`scenario.overview`), délibérément indépendant des étapes réelles de la timeline
// (`buildSteps`) qui restent techniques par nécessité (noms de messages, codes d'erreur, §1).
// Ce résumé répond à un besoin différent : comprendre l'idée d'ensemble avant de défiler dedans.
function buildScenarioOutlineHtml(overviewSteps) {
  // Liste ordonnée et numérotée (§5.18) : ce résumé est un enchaînement, pas un ensemble de
  // remarques, les pastilles numérotées et le trait qui les relie le disent visuellement.
  return `<ol class="overview-steps">${overviewSteps.map((s) => `<li>${s}</li>`).join("")}</ol>`;
}

// Aperçu de la situation survolée dans le champ « Situation » (§5.17) : un paragraphe de
// présentation puis le plan en français courant ci-dessus, à la place du contenu habituellement
// piloté par la ligne de timeline survolée. `restoreStepInfo` (en quittant le champ) revient à ce
// contenu habituel.
function renderScenarioOverview(which) {
  const target = which || scenario;
  closeAllTooltips();
  const seen = new Set();
  const overview = target.overview;
  document.getElementById("step-title").textContent = target.title;
  document.getElementById("step-phrase").innerHTML = resolveLinks((overview && overview.intro) || target.description || "", seen);

  const formulaBox = document.getElementById("step-formula");
  formulaBox.innerHTML = "";
  formulaBox.hidden = true;

  const detailEl = document.getElementById("step-detail");
  detailEl.innerHTML = overview
    ? `<p class="overview-label">Dans les grandes lignes :</p>${buildScenarioOutlineHtml(overview.steps)}`
    : "";
  detailEl.hidden = !overview;

  document.getElementById("calc-fields").textContent = "Survole une étape de la timeline pour voir ses valeurs calculées.";

  document.getElementById("right-panel").style.setProperty("--panel-accent", modeAccent());
}

function restoreStepInfo() {
  renderStepInfo(hoveredIndex);
}

let recalcTimer = null;
function scheduleRecalc() {
  if (recalcTimer) clearTimeout(recalcTimer);
  recalcTimer = setTimeout(() => {
    recalcTimer = null;
    rebuildSteps(true);
  }, 200);
}

// Entrées de la démonstration (§10.1) : la liste des champs et les boutons de préréglage sont
// propres à l'endpoint (un mot de passe de service côté authentification, un RID ou un nom de
// machine côté secrets), donc fournis par son descripteur (§15).
function renderInputsForm(container) {
  container.innerHTML = "";
  for (const field of EP.inputFields || []) {
    const { key, label, type } = field;
    const wrap = el("div", { class: "calc-field" });
    const lbl = el("span", { class: "calc-label" }, [label]);
    const input = el("input", { type, value: String(state.inputs[key]), class: "selector" });
    input.addEventListener("input", () => {
      state.inputs[key] = type === "number" ? Number(input.value) : input.value;
      scheduleRecalc();
    });
    wrap.appendChild(lbl);
    wrap.appendChild(input);
    container.appendChild(wrap);
  }
  const btnRow = el("div", { class: "calc-field" });
  for (const preset of EP.presets || []) {
    const btn = el("button", { class: "nav-btn", type: "button" }, [preset.label]);
    btn.addEventListener("click", () => {
      Object.assign(state.inputs, preset.values);
      renderInputsForm(container);
      rebuildSteps(true);
    });
    btnRow.appendChild(btn);
  }
  const btnRandom = el("button", { class: "nav-btn", type: "button" }, ["Nouvelles valeurs aléatoires"]);
  btnRandom.addEventListener("click", () => {
    state.inputs.seed = Math.floor(Math.random() * 1e9);
    renderInputsForm(container);
    rebuildSteps(true);
  });
  btnRow.appendChild(btnRandom);
  container.appendChild(btnRow);
}

// Rend la timeline entière. Par défaut (nouvelle situation), repart du haut à 100 %. Avec
// `preserveView`, garde le zoom et la position de défilement courants (§5.13) : un changement de
// paramètre redessine le contenu sans faire sauter la vue ailleurs dans la timeline.
function renderTimelineAndReset(preserveView = false) {
  const canvas = document.getElementById("scene-canvas");
  const viewport = document.getElementById("scene-viewport");
  const headerInner = document.getElementById("scene-header-inner");
  const prevScrollTop = viewport.scrollTop;
  const prevScrollLeft = viewport.scrollLeft;
  const prevZoom = zoom;

  const { width, height } = renderTimeline(canvas, headerInner, scenario, steps, {
    onHoverStep: renderStepInfo,
    availableWidth: viewport.clientWidth,
  });
  canvas.dataset.naturalWidth = width;
  canvas.dataset.naturalHeight = height;

  zoom = preserveView ? prevZoom : defaultZoom(width);
  if (zoom !== 1) {
    const canvasSvg = canvas.querySelector("svg.scene");
    const headerSvg = headerInner.querySelector("svg.scene-header-svg");
    if (canvasSvg) {
      canvasSvg.setAttribute("width", width * zoom);
      canvasSvg.setAttribute("height", height * zoom);
    }
    if (headerSvg) {
      headerSvg.setAttribute("width", width * zoom);
      headerSvg.setAttribute("height", HEADER_HEIGHT * zoom);
    }
  }
  const headerPx = HEADER_HEIGHT * zoom;
  document.getElementById("scene-header").style.height = `${headerPx}px`;
  viewport.style.top = `${headerPx}px`;
  const zoomLabel = document.getElementById("zoom-label");
  if (zoomLabel) zoomLabel.textContent = `${Math.round(zoom * 100)} %`;

  // scrollTop/scrollLeft sont naturellement bornés par le navigateur à la nouvelle zone
  // défilable : pas besoin de les bercer manuellement si le contenu a rétréci.
  viewport.scrollTop = preserveView ? prevScrollTop : 0;
  viewport.scrollLeft = preserveView ? prevScrollLeft : 0;
  syncHeaderTransform();
  renderStepInfo(hoveredIndex);
  updateKeyThread(); // la timeline vient d'être reconstruite : le fil épinglé doit l'être aussi (§5.15)
}

function renderStepInfo(index) {
  const step = steps[index];
  if (!step) return;
  hoveredIndex = index;
  closeAllTooltips();

  document.getElementById("step-title").textContent = step.title;
  const seen = new Set();
  document.getElementById("step-phrase").innerHTML = resolveLinks(step.phrase, seen);

  const formulaBox = document.getElementById("step-formula");
  formulaBox.innerHTML = "";
  formulaBox.hidden = !step.formula;
  if (step.formula) {
    try {
      formulaBox.innerHTML = renderLatex(window.katex, step.formula, false);
    } catch (e) {
      formulaBox.textContent = `[erreur de rendu LaTeX : ${e.message}]`;
    }
  }

  const detailEl = document.getElementById("step-detail");
  detailEl.innerHTML = step.detail ? resolveLinks(step.detail, seen) : "";
  detailEl.hidden = !step.detail;

  renderCalcPanel(document.getElementById("calc-fields"), step, ctx());

  renderTree(document.getElementById("tree-container"), scenario, step.keys || [], ctx());

  renderLegend(document.getElementById("legend-row"), step.keys || [], pinnedKeyId, togglePinnedKey);

  // Couleur de repère du panneau de droite (§5.10) : celle de l'acteur principal de l'étape
  // survolée, pour que le panneau change visiblement avec ce qui est survolé.
  const mainActorId = (step.actors || (step.message ? [step.message.from] : []))[0];
  const mainActor = mainActorId ? (scenario.actors || []).find((a) => a.id === mainActorId) : null;
  const accent = mainActor ? familyColor(mainActor.family || "service") : "var(--focus)";
  document.getElementById("right-panel").style.setProperty("--panel-accent", accent);
}

// --- Vue carte des magasins (§17) -------------------------------------------------------------
// L'étape intermédiaire entre l'accueil et un schéma : un objet en volume par mode, ce qu'il
// garde, et un clic qui ouvre la timeline. Rien ici ne connaît les magasins eux-mêmes, tout vient
// du champ `map` du descripteur d'endpoint (§15.0) ; un endpoint sans carte ne passe jamais là.
function renderMapPane(focusMode) {
  const pane = document.getElementById("map-pane");
  if (!pane || !EP.map) return;
  renderStoreMap(pane, EP.map, {
    accentFor: (mode) => modeAccent(mode),
    scenariosFor: (mode) => (EP.scenarios || {})[mode] || [],
    onOpen: openStoreFromMap,
    focusMode,
  });
}

// Les fiches de protection (§19). Aucune timeline, aucune formule, aucun calcul : seulement des
// faits mis en regard, donc un rendu bien plus simple que la carte.
function renderCardsPane(focusCard) {
  const pane = document.getElementById("cards-pane");
  if (!pane || !EP.protections) return;
  renderCards(pane, EP.protections, {
    accent: modeAccent(EP.protections.mode),
    endpointId: EP.id,
    focusCard,
  });
}

// Une seule fonction pour montrer l'une des trois vues, afin que les trois panneaux ne puissent
// jamais être visibles en même temps (défaut vu au premier rendu de la carte, §17.4 : `hidden`
// seul perd contre le display de la grille, d'où la règle CSS, mais l'état doit rester exclusif).
function showView(view) {
  state.view = view;
  closeAllTooltips();
  document.getElementById("map-pane").hidden = view !== "map";
  document.getElementById("cards-pane").hidden = view !== "cards";
  document.getElementById("main").hidden = view !== "steps";
  document.getElementById("bottombar").hidden = view !== "steps";
}

// Affiche la carte. `focusMode` : le magasin dont la carte reçoit le focus clavier (celui qu'on
// vient de quitter), pour ne pas renvoyer le focus en haut de la page (§5.8).
function showStoreMap(focusMode) {
  showView("map");
  renderTopbar();
  renderMapPane(focusMode);
  writeViewToHash();
}

// Affiche les fiches de protection. `focusCard` : la fiche à amener sous les yeux, quand on
// arrive par un lien profond (#protections/credential-guard).
function showProtectionCards(focusCard) {
  state.mode = EP.protections.mode;
  showView("cards");
  renderTopbar();
  renderCardsPane(focusCard);
  writeViewToHash();
}

// Ouvre un magasin : on quitte la carte pour le schéma détaillé. L'ordre compte, `.main` doit
// être visible avant que la timeline se construise, puisqu'elle mesure la largeur disponible de
// la scène (une largeur nulle donnerait une scène repliée, §5.10).
function openStoreFromMap(mode, scenarioId) {
  // Le statut spécial du bandeau « Protections » (§19.2) : il n'ouvre pas un schéma, il ouvre
  // les fiches. C'est le seul mode de l'endpoint qui n'a aucune situation.
  if (EP.protections && mode === EP.protections.mode) {
    showProtectionCards(null);
    return;
  }
  showView("steps");
  focusAfterTopbar = ".picker-trigger"; // le focus clavier atterrit sur le sélecteur de situation
  setScenario(mode, scenarioId || null);
}

// Démarre le moteur sur un endpoint (§15). Appelé par l'amorce de page que build.mjs ajoute au
// bundle : `startApp(ENDPOINT_SECRETS)` par exemple. Aucun démarrage automatique ici, puisque le
// moteur ne sait pas de lui-même quelle documentation il rend.
export function startApp(endpoint) {
  EP = endpoint;
  state.mode = endpoint.defaultMode;
  state.inputs = { ...endpoint.inputs };
  const run = () => {
    applyThemeAttr(); // avant le premier rendu, pour éviter un flash du mauvais thème
    buildAppSkeleton();
    // L'adresse de la page l'emporte : un rechargement ou un lien partagé rouvre la vue
    // demandée. À défaut, un endpoint qui déclare une carte s'ouvre dessus (§17), les autres
    // sur leur situation par défaut.
    const fromHash = readViewFromHash();
    if (fromHash) applyView(fromHash);
    else if (endpoint.map) showStoreMap(null);
    else setScenario(endpoint.defaultMode, endpoint.defaultScenarioId);
    // Fragment modifié à la main, ou collé dans la barre d'adresse de l'onglet courant.
    window.addEventListener("hashchange", () => {
      const target = readViewFromHash();
      if (target) applyView(target);
    });
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run);
  else run();
}
