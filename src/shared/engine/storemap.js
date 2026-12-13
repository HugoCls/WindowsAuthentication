// Carte des magasins en 3D (§17) : l'étape intermédiaire entre la page d'accueil (§16) et le
// schéma détaillé d'une situation. Une scène où flotte un objet par magasin, reconnaissable à sa
// forme (un classeur, un coffre en verre, un coffre à trois serrures, un coffre-fort), et un clic
// qui ouvre la timeline correspondante.
//
// Révision du 11 décembre 2026 : plus de cartes ni de vignettes, et **aucun texte dans la scène**
// en dehors du nom des magasins et des étiquettes portées par les objets eux-mêmes. Tout le reste
// (ce que le magasin garde, son emplacement exact, ses schémas) apparaît au survol ou au focus,
// dans un panneau attaché à l'objet.
//
// Moteur générique : aucun magasin, aucun secret en dur ici. Les données viennent du champ `map`
// du descripteur d'endpoint (§15.0), les situations de son registre de scénarios.
//
// Le volume est obtenu par transformations CSS 3D (perspective + transform-style: preserve-3d),
// pas en WebGL ni avec une bibliothèque : six faces par boîte, positionnées en JS parce que les
// tailles changent d'un objet à l'autre, teintées en CSS par mélange de la couleur de repère du
// magasin (§5.10). Ces nuances sont des valeurs de rendu, pas des couleurs porteuses de sens :
// §4.1 réserve la teinte aux clés, et c'est la même règle que les planètes de l'accueil (§16.3).
import { KEY_REGISTRY } from "../model/keys.js";
import { svgEl, SVG_NS } from "./svg.js";
import { shieldIcon } from "./icons.js";
import { resolveLinks } from "../model/docs.js";
import { keyColor } from "./scene.js";
import { attachTooltip, COARSE_POINTER } from "./tooltip.js";

// Formes connues de la carte. Exportée pour que tests/scenarios.test.mjs refuse une forme
// inconnue, qui donnerait une carte muette (une boîte sans rien qui la distingue).
export const STORE_SHAPES = ["drawers", "glass", "chest", "vault"];

const NATURE_LABELS_MAP = {
  symmetric: "clé symétrique",
  private: "clé privée",
  ephemeral: "clé éphémère",
  password: "mot de passe",
  stored: "secret stocké",
};

function smapEl(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const c of children) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  return e;
}

// --- Primitives de volume ---------------------------------------------------------------------
// Une face : positionnée au centre de sa boîte (left/top 50 % en CSS), ramenée sur son propre
// centre par translate(-50%, -50%), puis tournée et poussée vers l'extérieur. L'ordre des
// transformations compte : centrer d'abord, tourner ensuite.
function storeFace(cls, w, h, transform) {
  const f = smapEl("span", { class: `s3-face ${cls}` });
  f.style.width = `${w}px`;
  f.style.height = `${h}px`;
  f.style.transform = `translate(-50%, -50%) ${transform}`;
  return f;
}

// Boîte à six faces. `offset` déplace la boîte entière dans le volume de l'objet (le couvercle
// d'un coffre, le socle d'un coffre-fort), sans toucher à ses faces.
function store3dBox(w, h, d, cls = "", offset = "") {
  const box = smapEl("span", { class: `s3-box ${cls}` });
  if (offset) box.style.transform = offset;
  box.appendChild(storeFace("s3-back", w, h, `rotateY(180deg) translateZ(${d / 2}px)`));
  box.appendChild(storeFace("s3-bottom", w, d, `rotateX(-90deg) translateZ(${h / 2}px)`));
  box.appendChild(storeFace("s3-left", d, h, `rotateY(-90deg) translateZ(${w / 2}px)`));
  box.appendChild(storeFace("s3-right", d, h, `rotateY(90deg) translateZ(${w / 2}px)`));
  box.appendChild(storeFace("s3-top", w, d, `rotateX(90deg) translateZ(${h / 2}px)`));
  const front = storeFace("s3-front", w, h, `translateZ(${d / 2}px)`);
  box.appendChild(front);
  box.front = front;
  return box;
}

function storeDecor(cls, styles = {}, children = []) {
  const e = smapEl("span", { class: cls }, children);
  for (const [k, v] of Object.entries(styles)) e.style[k] = v;
  return e;
}

// --- Les quatre objets ------------------------------------------------------------------------
// Chaque forme est choisie pour se retenir, pas pour décorer : la forme dit quelque chose de
// vrai du magasin (deux tiroirs F et V, un contenu lisible à travers le verre, trois serrures
// pour une même donnée, une seule porte pour tout un domaine).

// SAM : un classeur à deux tiroirs, étiquetés F et V, les deux valeurs du registre (§15.1).
function storeShapeDrawers(chips) {
  const body = store3dBox(150, 118, 92, "s3-body");
  const labels = chips && chips.length ? chips : ["F", "V"];
  labels.slice(0, 2).forEach((label, i) => {
    const drawer = storeDecor("s3-drawer", { top: `${14 + i * 48}px` }, [
      storeDecor("s3-drawer-label", {}, [label]),
      storeDecor("s3-drawer-pull"),
    ]);
    body.front.appendChild(drawer);
  });
  return [body];
}

// LSA et LSASS : un coffre en verre. Ce qu'il garde se lit à travers les parois, et flotte à
// trois profondeurs différentes pour qu'on sente le volume quand l'objet se balance.
function storeShapeGlass(chips) {
  const body = store3dBox(148, 124, 104, "s3-body s3-body--glass");
  const depths = [-30, 4, 30];
  const heights = [-34, 2, 36];
  (chips || []).slice(0, 3).forEach((label, i) => {
    const chip = storeDecor("s3-float", {}, [label]);
    chip.style.transform = `translate(-50%, -50%) translate3d(0, ${heights[i]}px, ${depths[i]}px)`;
    body.appendChild(chip);
  });
  return [body];
}

// DPAPI : un coffre à trois serrures. Trois façons d'ouvrir la même donnée (§15.3), donc trois
// serrures sur une seule caisse, et un couvercle à peine soulevé.
function storeShapeChest() {
  const body = store3dBox(152, 80, 98, "s3-body");
  for (const left of [34, 76, 118]) {
    body.front.appendChild(storeDecor("s3-keyhole", { left: `${left}px`, top: "30px" }));
  }
  const lid = store3dBox(158, 26, 104, "s3-lid", "translateY(-53px) rotateX(-7deg)");
  return [body, lid];
}

// NTDS.dit : un coffre-fort de banque. Une porte, une seule clé (le PEK), et un socle qui le
// pose dans une salle de serveurs plutôt que sur un bureau.
function storeShapeVault(chips) {
  const body = store3dBox(152, 132, 96, "s3-body");
  const door = storeDecor("s3-door", {}, [storeDecor("s3-door-hub"), storeDecor("s3-keyhole s3-keyhole--door")]);
  body.front.appendChild(door);
  if (chips && chips.length) body.front.appendChild(storeDecor("s3-plate", {}, [chips[0]]));
  const base = store3dBox(164, 14, 104, "s3-base", "translateY(73px)");
  return [body, base];
}

const SHAPE_BUILDERS = {
  drawers: storeShapeDrawers,
  glass: storeShapeGlass,
  chest: storeShapeChest,
  vault: storeShapeVault,
};

// Objet complet : la scène en perspective, qui porte la montée/descente et l'ombre au sol, et
// l'objet lui-même, qui se balance dedans (l'ombre ne tourne donc pas avec lui, comme une ombre
// réelle). Chaque magasin flotte à son propre rythme et démarre décalé : quatre objets qui
// battent la mesure ensemble feraient une mécanique, pas une scène (§16.3).
function buildStoreObject(store, index) {
  const stage = smapEl("span", { class: "smap-object" });
  stage.style.setProperty("--bob", `${9 + index * 1.7}s`);
  stage.style.setProperty("--bob-delay", `${index * -2.3}s`);
  const obj = smapEl("span", { class: `store3d store3d--${store.shape}` });
  obj.style.setProperty("--sway", `${15 + index * 2.5}s`);
  const builder = SHAPE_BUILDERS[store.shape] || storeShapeDrawers;
  for (const part of builder(store.chips)) obj.appendChild(part);
  stage.appendChild(obj);
  return stage;
}


// --- Contenu d'un magasin ---------------------------------------------------------------------
// « Ce qu'il contient » : un type de secret par ligne, et rien de plus à l'écran, pour que la
// liste se lise d'un coup. La pastille reprend la couleur de la clé du registre (§4.1 : une clé
// garde la même couleur partout, ici comme dans les schémas). Le détail (comment ce secret est
// protégé, où la clé vit, ce que la connaître implique) est à un survol de là, dans l'info-bulle,
// qui réunit la note de la carte et les deux phrases que le registre porte déjà (§4.2, §9).
// Une ligne marquée `outside` est la pièce qui manque : elle appartient à un autre magasin, mais
// sans elle celui-ci ne s'ouvre pas.
function buildHoldItem(hold, accent) {
  const key = hold.keyId ? KEY_REGISTRY[hold.keyId] : null;
  const color = key ? keyColor(hold.keyId) : accent;
  const li = smapEl("li", { class: `smap-hold${hold.outside ? " smap-hold--outside" : ""}` });
  li.style.setProperty("--hold-color", color);
  const dot = smapEl("span", { class: "smap-hold-dot" });
  if (hold.keyId) dot.classList.add("key", `key--${hold.keyId}`);
  li.appendChild(dot);
  const label = smapEl("span", { class: "smap-hold-label" });
  // Les liens de documentation restent dans l'info-bulle : une ligne de liste doit rester une
  // ligne de liste, et un lien souligné en pointillé y ferait un second niveau de lecture.
  label.textContent = hold.label.replace(/\[\[[a-z0-9_]+\|([^\]]+)\]\]/g, "$1");
  li.appendChild(label);
  // Un complément court en bout de ligne, pour les listes qui ne sont pas faites de clés : les
  // méthodes de lecture de LSASS disent en trois mots ce qu'elles produisent (§24).
  if (hold.hint) li.appendChild(smapEl("span", { class: "smap-hold-hint" }, [hold.hint]));
  if (hold.outside) li.appendChild(smapEl("span", { class: "smap-hold-tag" }, [`ailleurs : ${hold.outside}`]));
  attachTooltip(li, () => ({
    // La nature vient en clair à côté du nom (« clé symétrique », « secret stocké ») : elle ne
    // repose pas sur la couleur (§4.1), et un mot de passe ou un secret de la machine n'est pas
    // annoncé comme une « clé » (retour du 12 décembre 2026 sur la ligne $MACHINE.ACC).
    what: key ? `${key.name}, ${key.size}, ${NATURE_LABELS_MAP[key.nature] || key.nature}.` : hold.label,
    crypto: hold.note || "",
    storage: key && key.storage ? `Où elle est stockée : ${key.storage}` : "",
    why: key ? key.secret || "" : "",
    color,
  }));
  return li;
}

// Panneau du magasin : le seul texte de la scène en dehors des noms, et il n'apparaît qu'au
// survol ou au focus de l'objet. Il vit **à l'intérieur** de l'élément survolé : le pointeur qui
// y entre reste donc dans la zone de survol (il peut lire, suivre un lien, cliquer un schéma), et
// le clavier y tabule naturellement, sans gestionnaire de fermeture différée.
function buildStorePanel(store, zone, opts, seen) {
  const panel = smapEl("div", { class: "smap-panel" });

  // La zone (« Sur la machine », « Sur le contrôleur de domaine ») ne s'écrit nulle part dans la
  // scène : le regroupement s'y voit, mais c'est ici qu'il se nomme.
  if (zone) {
    const line = smapEl("p", { class: "smap-zone-line" }, [zone.label]);
    if (zone.hint) line.appendChild(smapEl("span", { class: "smap-zone-hint" }, [zone.hint]));
    panel.appendChild(line);
  }
  const head = smapEl("div", { class: "smap-panel-head" });
  head.appendChild(smapEl("h2", { class: "smap-panel-title" }, [store.name]));
  panel.appendChild(head);

  const subtitle = smapEl("p", { class: "smap-subtitle" });
  subtitle.innerHTML = resolveLinks(store.subtitle, seen);
  panel.appendChild(subtitle);

  const where = smapEl("p", { class: "smap-where" });
  where.innerHTML = `<span class="smap-where-label">Emplacement :</span> ${resolveLinks(store.where, seen)}`;
  panel.appendChild(where);

  // Les étiquettes portées par l'objet lui-même (F et V sur les tiroirs de la SAM) : elles
  // doivent être expliquées là où on les lit, sinon elles restent deux lettres (§15.1).
  if ((store.labels || []).length) {
    const list = smapEl("ul", { class: "smap-labels" });
    for (const line of store.labels) {
      const li = smapEl("li", {});
      li.innerHTML = resolveLinks(line, seen);
      list.appendChild(li);
    }
    panel.appendChild(list);
  }

  // « Ce qu'il contient » se lit en une liste, ou en deux quand le magasin a deux états : au
  // repos dans une ruche, et en mémoire dans un processus, le cas de LSA et LSASS (§17). Le
  // scénario qui le déclare fournit alors `holdGroups`, chaque groupe avec son propre intitulé,
  // qui remplace l'intitulé générique.
  const accent = opts.accentFor(store.mode);
  if (store.holdGroups) {
    for (const group of store.holdGroups) {
      panel.appendChild(smapEl("h3", { class: "smap-heading" }, [group.label]));
      const list = smapEl("ul", { class: "smap-holds" });
      for (const hold of group.items || []) list.appendChild(buildHoldItem(hold, accent));
      panel.appendChild(list);
    }
  } else {
    panel.appendChild(smapEl("h3", { class: "smap-heading" }, ["Ce qu'il contient"]));
    const holds = smapEl("ul", { class: "smap-holds" });
    for (const hold of store.holds || []) holds.appendChild(buildHoldItem(hold, accent));
    panel.appendChild(holds);
  }

  const scenarios = opts.scenariosFor(store.mode) || [];
  if (scenarios.length) {
    panel.appendChild(smapEl("h3", { class: "smap-heading" }, [scenarios.length > 1 ? "Les schémas" : "Le schéma"]));
    const list = smapEl("div", { class: "smap-situations" });
    for (const s of scenarios) {
      const btn = smapEl("button", { class: "smap-situation", type: "button" });
      btn.appendChild(smapEl("span", { class: "smap-situation-title" }, [s.title]));
      btn.appendChild(smapEl("span", { class: "smap-situation-desc" }, [s.description || ""]));
      btn.addEventListener("click", () => opts.onOpen(store.mode, s.id));
      list.appendChild(btn);
    }
    panel.appendChild(list);
  }

  return panel;
}

// Place du panneau : toujours à côté de l'objet, du côté où il reste de la largeur. Un panneau
// posé en dessous recouvrirait l'objet dès qu'il est long (la plupart des magasins), or c'est
// justement l'objet qu'on est en train de regarder. À côté, il reste visible, et le pointeur n'a
// qu'un pas à faire pour entrer dans le panneau.
function panelPlacement(pos) {
  return [pos.x < 55 ? "smap-item--side-right" : "smap-item--side-left"];
}

// Le placement par classes (ci-dessus) suffit presque toujours, mais un panneau long près d'un
// bord dépasserait quand même : avant de l'afficher, on le mesure et on le ramène dans la scène.
// `visibility: hidden` laisse l'élément dans le flux, donc mesurable avant d'être visible.
// Un écran tactile n'a pas de survol (demande du 12 décembre 2026, passe mobile) : un appui sur
// l'objet ouvrait directement son schéma, donc tout ce que le panneau raconte (ce que le magasin
// garde, son emplacement exact, ses schémas) était inatteignable au doigt. Le premier appui
// l'ouvre, le second ouvre le magasin, et un appui ailleurs le referme. Détecté par la requête
// média `hover: none`, donc rigoureusement sans effet sur la vue bureau.
function tapToReveal(item, open, onOpen) {
  // L'état est relevé au `pointerdown`, donc AVANT le `focus` que l'appui provoque : c'est ce
  // focus qui pose la classe `open`, et la tester dans le `click` faisait croire que le panneau
  // était déjà ouvert, si bien que le premier appui ouvrait le schéma sans rien montrer (mesuré
  // le 12 décembre 2026).
  let wasOpen = false;
  open.addEventListener("pointerdown", () => {
    wasOpen = item.classList.contains("open");
  });
  open.addEventListener("click", (e) => {
    if (!COARSE_POINTER.matches || wasOpen) return onOpen();
    e.preventDefault();
    for (const other of (item.closest(".smap-field") || document).querySelectorAll(".smap-item.open")) {
      if (other !== item) other.classList.remove("open");
    }
    item.classList.add("open");
  });
}

function fitPanel(item, panel) {
  const pane = item.closest(".map-pane");
  if (!pane) return;
  const bounds = pane.getBoundingClientRect();
  panel.style.maxHeight = `${Math.round(bounds.height - 24)}px`;
  // Le centrage horizontal des panneaux posés sous un objet passe déjà par une marge négative
  // (CSS) : on repart donc de la valeur calculée, et on y ajoute le recalage.
  panel.style.marginTop = "0px";
  panel.style.removeProperty("margin-left");
  const baseLeft = parseFloat(getComputedStyle(panel).marginLeft) || 0;
  const r = panel.getBoundingClientRect();
  let dy = 0;
  if (r.bottom > bounds.bottom - 12) dy = bounds.bottom - 12 - r.bottom;
  if (r.top + dy < bounds.top + 12) dy = bounds.top + 12 - (r.top + dy);
  let dx = 0;
  if (r.right > bounds.right - 12) dx = bounds.right - 12 - r.right;
  if (r.left + dx < bounds.left + 12) dx = bounds.left + 12 - (r.left + dx);
  panel.style.marginTop = `${Math.round(dy)}px`;
  panel.style.marginLeft = `${Math.round(baseLeft + dx)}px`;
}

// Le panneau reste ouvert tant que le pointeur est dans l'objet, dans le panneau, **ou dans
// l'info-bulle** d'une de ses lignes. Sans cela, aller lire cette info-bulle refermait le
// panneau : l'info-bulle est posée dans `<body>` (tooltip.js), donc la quitter du regard revenait
// à quitter la zone de survol, et il ne restait plus que le texte flottant (défaut signalé en
// session le 11 décembre 2026). Un court délai avant la fermeture laisse traverser l'espace
// entre les deux, comme le fait déjà l'info-bulle elle-même.
let stickyItem = null;
let stickyTimer = null;

function releaseSticky() {
  if (stickyTimer) clearTimeout(stickyTimer);
  stickyTimer = null;
  if (stickyItem) stickyItem.classList.remove("sticky");
  stickyItem = null;
  document.removeEventListener("pointerover", onStickyPointerOver, true);
}

function onStickyPointerOver(e) {
  if (!stickyItem) return;
  const t = e.target;
  const inside = stickyItem.contains(t) || (t.closest && t.closest(".tooltip-popover"));
  if (inside) {
    if (stickyTimer) clearTimeout(stickyTimer);
    stickyTimer = null;
    return;
  }
  if (stickyTimer) return;
  stickyTimer = setTimeout(releaseSticky, 160);
}

function holdSticky(item) {
  if (stickyItem && stickyItem !== item) releaseSticky();
  if (stickyItem === item) {
    if (stickyTimer) clearTimeout(stickyTimer);
    stickyTimer = null;
    return;
  }
  stickyItem = item;
  item.classList.add("sticky");
  document.addEventListener("pointerover", onStickyPointerOver, true);
}

function buildStoreItem(store, zone, index, opts, seen) {
  const pos = store.pos || { x: 20 + index * 22, y: 45 };
  const item = smapEl("div", { class: "smap-item" });
  item.dataset.mode = store.mode;
  item.style.setProperty("--store-accent", opts.accentFor(store.mode));
  item.style.left = `${pos.x}%`;
  item.style.top = `${pos.y}%`;
  for (const cls of panelPlacement(pos)) item.classList.add(cls);

  // L'objet et son nom forment un seul bouton : c'est lui qu'on clique pour entrer, et le seul
  // élément focalisable tant que le panneau est fermé. Son contenu est en <span> pour qu'un
  // bouton ne contienne que du phrasé.
  const open = smapEl("button", { class: "smap-open", type: "button" });
  // Le soulèvement au survol est porté par ce calque intérieur, jamais par le bouton : un
  // bouton qui se déplace sort de sous le pointeur qui vient de l'activer, le survol se perd,
  // le bouton revient, et le panneau clignote (défaut signalé le 11 décembre 2026, « ça
  // apparaît 0,1 s puis ça disparaît »). La zone de survol reste donc rigoureusement fixe.
  const lift = smapEl("span", { class: "smap-lift" });
  lift.appendChild(buildStoreObject(store, index));
  lift.appendChild(smapEl("span", { class: "smap-name" }, [store.name]));
  open.appendChild(lift);
  open.setAttribute("aria-label", `${store.name} : ouvrir la documentation de ce magasin`);
  tapToReveal(item, open, () => opts.onOpen(store.mode, null));
  item.appendChild(open);

  // Au clavier, `:hover` ne joue pas : le focus sur l'objet ouvre le panneau par une classe, et
  // la referme quand le focus quitte l'ensemble (objet + panneau).
  open.addEventListener("focus", () => item.classList.add("open"));
  item.addEventListener("focusout", (e) => {
    if (!item.contains(e.relatedTarget)) item.classList.remove("open");
  });

  const panel = buildStorePanel(store, zone, opts, seen);
  item.appendChild(panel);
  const scene = () => item.closest(".map-pane");
  item.addEventListener("mouseenter", () => {
    fitPanel(item, panel);
    highlightLanes(scene(), store.mode);
  });
  item.addEventListener("mouseleave", () => highlightLanes(scene(), null));
  open.addEventListener("focus", () => {
    fitPanel(item, panel);
    highlightLanes(scene(), store.mode);
  });
  open.addEventListener("blur", () => highlightLanes(scene(), null));
  // Survoler une ligne de contenu ouvre son info-bulle : le panneau doit alors tenir jusqu'à ce
  // que le pointeur ait quitté les deux.
  panel.addEventListener("mouseover", (e) => {
    if (e.target.closest && e.target.closest(".smap-hold")) holdSticky(item);
  });
  return item;
}

// --- Les routes entre magasins ----------------------------------------------------------------
// Des lignes courbes qui relient les objets, dans l'esprit des routes d'une carte spatiale : on
// voit d'un coup que les magasins ne sont pas quatre sujets indépendants mais un réseau, et
// chaque route dit au survol ce qui circule réellement entre les deux (demande du 11 décembre
// 2026). La géométrie est calculée en pixels à partir des places en pourcentage, et refaite à
// chaque redimensionnement : une courbe tracée en pourcentages se déformerait avec la fenêtre.
const LANE_GAP = 86; // distance gardée libre autour de chaque objet, en pixels
let laneObserver = null;
let laneSeq = 0;

function lanePoint(pos, w, h) {
  return { x: (pos.x / 100) * w, y: (pos.y / 100) * h };
}

// Courbe de Bézier quadratique, écartée de la droite pour contourner les objets intermédiaires,
// et raccourcie à chaque bout pour ne pas passer sous l'objet lui-même.
function laneGeometry(a, b, bow) {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const len = Math.hypot(dx, dy) || 1;
  const ux = dx / len;
  const uy = dy / len;
  const gap = Math.min(LANE_GAP, len / 3);
  const p0 = { x: a.x + ux * gap, y: a.y + uy * gap };
  const p1 = { x: b.x - ux * gap, y: b.y - uy * gap };
  const nx = -uy;
  const ny = ux;
  const amount = (bow == null ? 1 : bow) * len * 0.16;
  const c = { x: (p0.x + p1.x) / 2 + nx * amount, y: (p0.y + p1.y) / 2 + ny * amount };
  return `M${p0.x.toFixed(1)},${p0.y.toFixed(1)} Q${c.x.toFixed(1)},${c.y.toFixed(1)} ${p1.x.toFixed(1)},${p1.y.toFixed(1)}`;
}

function renderLanes(layer, map, opts) {
  const w = layer.clientWidth;
  const h = layer.clientHeight;
  layer.innerHTML = "";
  if (!w || !h) return;
  const svg = svgEl("svg", { class: "smap-lanes-svg", width: w, height: h, viewBox: `0 0 ${w} ${h}` });
  const defs = svgEl("defs");
  svg.appendChild(defs);

  for (const link of map.links || []) {
    const from = map.stores[link.from];
    const to = map.stores[link.to];
    // Un élément de nature « overlay » n'a pas de place dans la scène : aucune route ne peut
    // partir de lui ni y arriver (§19.2). Le test l'interdit déjà, ce garde-fou évite un NaN.
    if (!from || !to || !from.pos || !to.pos) continue;
    const id = `lane-${laneSeq++}`;
    const a = lanePoint(from.pos, w, h);
    const b = lanePoint(to.pos, w, h);
    const d = laneGeometry(a, b, link.bow);

    // La route prend la couleur des deux magasins qu'elle relie, de l'un à l'autre : elle
    // n'introduit aucune teinte nouvelle (§4.1), elle emprunte celles des deux extrémités.
    const grad = svgEl("linearGradient", {
      id: `${id}-grad`,
      gradientUnits: "userSpaceOnUse",
      x1: a.x.toFixed(1),
      y1: a.y.toFixed(1),
      x2: b.x.toFixed(1),
      y2: b.y.toFixed(1),
    });
    grad.appendChild(svgEl("stop", { offset: "0", "stop-color": opts.accentFor(from.mode) }));
    grad.appendChild(svgEl("stop", { offset: "1", "stop-color": opts.accentFor(to.mode) }));
    defs.appendChild(grad);

    const g = svgEl("g", { class: "smap-lane" });
    g.dataset.a = from.mode;
    g.dataset.b = to.mode;
    const path = svgEl("path", { id, class: "lane-line", d, fill: "none", stroke: `url(#${id}-grad)` });
    g.appendChild(path);

    // Un convoi par route : un point qui parcourt la courbe, comme un vaisseau sur sa ligne.
    if (!prefersReducedMotion()) {
      const dot = svgEl("circle", { class: "lane-dot", r: 3, fill: opts.accentFor(to.mode), color: opts.accentFor(to.mode) });
      const motion = svgEl("animateMotion", {
        dur: `${(9 + (laneSeq % 4) * 2.5).toFixed(1)}s`,
        repeatCount: "indefinite",
        rotate: "auto",
      });
      const mpath = document.createElementNS(SVG_NS, "mpath");
      mpath.setAttribute("href", `#${id}`);
      mpath.setAttributeNS("http://www.w3.org/1999/xlink", "xlink:href", `#${id}`);
      motion.appendChild(mpath);
      dot.appendChild(motion);
      g.appendChild(dot);
    }

    // Trait large et transparent : la zone de survol d'une courbe fine serait introuvable.
    const hit = svgEl("path", { class: "lane-hit", d, fill: "none" });
    attachTooltip(hit, () => ({
      what: link.label,
      crypto: link.note,
      why: `${from.name} et ${to.name}.`,
      color: opts.accentFor(from.mode),
    }));
    g.appendChild(hit);
    svg.appendChild(g);
  }
  layer.appendChild(svg);
}

function prefersReducedMotion() {
  return typeof window !== "undefined" && window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

// Met en avant les routes qui touchent un magasin : survoler un objet montre ce à quoi il tient.
function highlightLanes(container, mode) {
  for (const lane of container.querySelectorAll(".smap-lane")) {
    const on = mode && (lane.dataset.a === mode || lane.dataset.b === mode);
    lane.classList.toggle("lane--on", Boolean(on));
    lane.classList.toggle("lane--off", Boolean(mode) && !on);
  }
}

// --- Le fond de la scène ----------------------------------------------------------------------
// Une nappe de lumière par magasin, centrée sur lui et teintée de sa couleur de repère, plus
// quelques poussières qui dérivent : de quoi donner de la profondeur et poser les objets dans un
// espace, sans rien dire de plus que ce que la scène dit déjà (§16.2, même parti pris que le ciel
// de l'accueil, mais ici dans les deux thèmes).
function smapRandom(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

const SMAP_MOTES = 22;

function buildSceneBackdrop(map, opts) {
  const sky = smapEl("div", { class: "smap-sky", "aria-hidden": "true" });
  for (const store of Object.values(map.stores)) {
    const pos = store.pos || { x: 50, y: 50 };
    const glow = smapEl("div", { class: "smap-glow" });
    glow.style.setProperty("--store-accent", opts.accentFor(store.mode));
    glow.style.left = `${pos.x}%`;
    glow.style.top = `${pos.y}%`;
    sky.appendChild(glow);
  }
  // Graine fixe : une poussière qui saute d'un rendu à l'autre (changement de thème, retour à la
  // carte) attirerait l'œil pour rien.
  const rnd = smapRandom(20261211);
  for (let i = 0; i < SMAP_MOTES; i++) {
    const mote = smapEl("div", { class: "smap-mote" });
    mote.style.left = `${(rnd() * 100).toFixed(2)}%`;
    mote.style.top = `${(rnd() * 100).toFixed(2)}%`;
    const size = 2 + rnd() * 3;
    mote.style.width = `${size.toFixed(1)}px`;
    mote.style.height = `${size.toFixed(1)}px`;
    mote.style.setProperty("--drift", `${(14 + rnd() * 16).toFixed(1)}s`);
    mote.style.setProperty("--drift-delay", `${(-rnd() * 20).toFixed(1)}s`);
    mote.style.opacity = (0.12 + rnd() * 0.22).toFixed(2);
    sky.appendChild(mote);
  }
  return sky;
}

// Rend la scène entière. `opts` :
//   accentFor(mode)     couleur de repère du magasin (§5.10)
//   scenariosFor(mode)  situations de ce magasin, dans l'ordre du registre
//   onOpen(mode, id)    ouvre le schéma (id null = situation par défaut du magasin)
//   focusMode           magasin dont l'objet reçoit le focus (retour depuis un schéma)
// Le bandeau « Protections » (§19.2) : même comportement de survol et de focus que les objets,
// mais ni forme 3D, ni place, ni routes. Son panneau dit ce que la couche recouvre, là où celui
// d'un magasin dit ce qu'il contient.
function buildOverlayItem(store, map, opts, seen) {
  const item = smapEl("div", { class: "smap-item smap-overlay" });
  item.dataset.mode = store.mode;
  item.style.setProperty("--store-accent", opts.accentFor(store.mode));

  const open = smapEl("button", { class: "smap-overlay-open", type: "button" });
  // Pictogramme Unicode comme les titres du mode (§19.1), avec repli sur l'icône SVG du bouclier
  // si les données n'en déclarent pas.
  const icon = smapEl("span", { class: "smap-overlay-icon" });
  if (store.emoji) icon.appendChild(smapEl("span", { class: "smap-overlay-emoji", "aria-hidden": "true" }, [store.emoji]));
  else icon.appendChild(shieldIcon("currentColor", 26));
  open.appendChild(icon);
  const text = smapEl("span", { class: "smap-overlay-text" });
  text.appendChild(smapEl("span", { class: "smap-overlay-name" }, [store.name]));
  text.appendChild(smapEl("span", { class: "smap-overlay-tagline" }, [store.tagline || ""]));
  open.appendChild(text);
  open.appendChild(smapEl("span", { class: "smap-overlay-go", "aria-hidden": "true" }, ["→"]));
  open.setAttribute("aria-label", `${store.name} : ouvrir les fiches de protection`);
  tapToReveal(item, open, () => opts.onOpen(store.mode, null));
  item.appendChild(open);

  open.addEventListener("focus", () => item.classList.add("open"));
  item.addEventListener("focusout", (e) => {
    if (!item.contains(e.relatedTarget)) item.classList.remove("open");
  });

  const panel = smapEl("div", { class: "smap-panel" });
  const head = smapEl("div", { class: "smap-panel-head" });
  head.appendChild(smapEl("h2", { class: "smap-panel-title" }, [store.name]));
  panel.appendChild(head);
  const subtitle = smapEl("p", { class: "smap-subtitle" });
  subtitle.innerHTML = resolveLinks(store.subtitle, seen);
  panel.appendChild(subtitle);
  const where = smapEl("p", { class: "smap-where" });
  where.innerHTML = `<span class="smap-where-label">Emplacement :</span> ${resolveLinks(store.where, seen)}`;
  panel.appendChild(where);

  // « Ce que ça recouvre » prend la place de « Ce qu'il contient » : la couche ne garde rien.
  panel.appendChild(smapEl("h3", { class: "smap-heading" }, ["Ce que ça recouvre"]));
  const list = smapEl("ul", { class: "smap-holds" });
  for (const id of store.covers || []) {
    const covered = map.stores[id];
    if (!covered) continue;
    list.appendChild(
      buildHoldItem({ label: covered.name, keyId: null, note: covered.subtitle }, opts.accentFor(covered.mode))
    );
  }
  panel.appendChild(list);
  item.appendChild(panel);

  // Le panneau se mesure et se recale dans la scène comme celui d'un objet, et il tient quand le
  // pointeur entre dans une ligne pour lire son info-bulle (§17.2). Pas de mise en évidence de
  // routes en revanche : la couche recouvre les quatre magasins, allumer toutes les routes à la
  // fois ne dirait rien.
  item.addEventListener("mouseenter", () => fitPanel(item, panel));
  open.addEventListener("focus", () => fitPanel(item, panel));
  panel.addEventListener("mouseover", (e) => {
    if (e.target.closest && e.target.closest(".smap-hold")) holdSticky(item);
  });
  return item;
}

export function renderStoreMap(container, map, opts) {
  releaseSticky(); // la scène précédente disparaît : son éventuel panneau maintenu ouvert aussi
  if (laneObserver) {
    laneObserver.disconnect();
    laneObserver = null;
  }
  container.innerHTML = "";
  // Un seul Set de liens pour toute la carte : seule la première occurrence d'un terme est un
  // lien, la carte compte comme un panneau (§5.6).
  const seen = new Set();

  container.appendChild(buildSceneBackdrop(map, opts));

  // Les routes vivent entre le fond et les objets : elles passent derrière eux, comme les
  // lignes d'une carte passent derrière les planètes.
  const laneLayer = smapEl("div", { class: "smap-lanes" });
  container.appendChild(laneLayer);

  const field = smapEl("div", { class: "smap-field" });
  let index = 0;
  for (const zone of map.zones || []) {
    for (const storeId of zone.stores || []) {
      const store = map.stores[storeId];
      if (!store) continue;
      field.appendChild(buildStoreItem(store, zone, index++, opts, seen));
    }
  }
  // Les éléments de nature « overlay » ne sont dans aucune zone et ne portent aucune route :
  // ils se posent sur la scène, après les objets, donc au-dessus d'eux (§19.2).
  for (const store of Object.values(map.stores || {})) {
    if (store.kind === "overlay") field.appendChild(buildOverlayItem(store, map, opts, seen));
  }
  container.appendChild(field);

  // Les panneaux se calent une fois, avant tout survol. Sans cela, le premier survol d'un objet
  // les déplaçait sous le pointeur : le CSS les place au centre de l'objet, `fitPanel` les ramène
  // ensuite dans la scène, donc la ligne visée pouvait glisser hors du pointeur et son info-bulle
  // disparaître aussitôt (seconde moitié de l'instabilité signalée le 12 décembre 2026). Les
  // mesures se font panneau caché : `visibility: hidden` le garde dans le flux, donc mesurable.
  const refitPanels = () => {
    for (const item of container.querySelectorAll(".smap-item")) {
      const panel = item.querySelector(".smap-panel");
      if (panel) fitPanel(item, panel);
    }
  };
  refitPanels();

  // La géométrie des routes est en pixels : elle se refait à chaque changement de taille de la
  // scène (fenêtre redimensionnée, barre du haut qui passe à la ligne). Le calcul est court,
  // cinq courbes, et c'est la seule façon de garder des courbes justes.
  if (laneObserver) laneObserver.disconnect();
  renderLanes(laneLayer, map, opts);
  if (typeof ResizeObserver !== "undefined") {
    laneObserver = new ResizeObserver(() => {
      renderLanes(laneLayer, map, opts);
      refitPanels();
    });
    laneObserver.observe(container);
  }

  // Retour depuis un schéma : le focus revient sur le magasin qu'on quittait, pas en haut de la
  // page (§5.8, le focus doit rester là où on était).
  if (opts.focusMode) {
    const btn = container.querySelector(`.smap-item[data-mode="${opts.focusMode}"] .smap-open`);
    if (btn) btn.focus();
  }
}
