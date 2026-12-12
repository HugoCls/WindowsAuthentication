// Page d'accueil (§16) : une constellation où chaque documentation est une planète détaillée.
// Le but reste de choisir où aller, pas de contenu technique ici, pas de KaTeX, pas de moteur de
// scène. Tout est construit depuis ENDPOINT_REGISTRY (§15) : ajouter une documentation ajoute une
// planète, sans toucher à ce fichier.
//
// Rendu : un seul <svg>, aucune image, aucune bibliothèque. Les mouvements (rotation du globe,
// anneaux, lunes) sont des animations SVG natives (animateTransform / animateMotion) émises
// seulement si le visiteur n'a pas demandé moins d'animations ; les scintillements et les étoiles
// filantes sont des animations CSS, coupées par la même requête média (§16).
import { ENDPOINT_REGISTRY } from "../shared/endpoints.js";
import { svgEl, SVG_NS } from "../shared/engine/svg.js";
import { orbitIcon } from "../shared/engine/icons.js";

// Largeur du repère. 1000 sur un écran ordinaire ; 520 sur un téléphone en portrait (passe
// mobile du 12 décembre 2026), ce qui double la taille rendue des planètes : à 1000 unités pour
// 390 px d'écran, une planète faisait 30 px de large et ses anneaux sortaient du cadre. La valeur
// est recalculée à chaque rendu, comme la hauteur.
let viewW = 1000;
// Hauteur du repère, recalculée à chaque rendu d'après le format réel de la fenêtre : le viewBox
// épouse ainsi l'écran, et le ciel le remplit sans bande vide ni rognage (§16, plein écran).
let viewH = 560;
const STAR_COUNT = 190;
const SHOOTING_STARS = 4; // traînées courtes, qui filent sur une portion du ciel
const CROSSING_STARS = 3; // traînées longues, qui traversent tout le ciel
const PLANET_R = 38;
const ORBIT_RX = 112;
const ORBIT_RY = 38;
const ORBIT_TILT = -18; // degrés : inclinaison commune des orbites et des anneaux
const KEEP_CLEAR = 118; // rayon sans étoile autour d'une planète (anneaux compris)

const REDUCED_MOTION = typeof window !== "undefined" && window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

// PRNG à graine, pour que le ciel soit toujours le même d'un chargement à l'autre (une étoile qui
// saute d'un rechargement au suivant se remarque, et distrait du choix à faire).
function hubRandom(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Format de la fenêtre → hauteur du repère. Bornée : sur un écran très large comme très étroit,
// la mise en page des planètes reste lisible.
// Téléphone en portrait : le repère rétrécit (donc les planètes grossissent) et elles se rangent
// en colonne plutôt qu'en ligne, parce qu'une ligne de planètes sur un écran étroit les réduit à
// des billes avec du vide au-dessus et en dessous.
function isPortraitPhone() {
  const w = window.innerWidth || 1280;
  const h = window.innerHeight || 720;
  return w <= 700 && h > w;
}

function computeViewW() {
  return isPortraitPhone() ? 520 : 1000;
}

function computeViewH() {
  const w = window.innerWidth || 1280;
  const h = window.innerHeight || 720;
  return Math.round(Math.max(420, Math.min(1500, (viewW * h) / w)));
}

function elh(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const c of children) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  return e;
}

// --- Couleurs ---------------------------------------------------------------------------------
// Les planètes sont éclairées, donc il faut des nuances de leur couleur de repère : calculées ici
// par mélange avec du blanc ou du noir, plutôt qu'ajoutées au registre, ce sont des valeurs de
// rendu, pas des couleurs porteuses de sens (§4.1 réserve la teinte aux clés).
function hexToRgb(hex) {
  const h = hex.replace("#", "");
  return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
}

function rgbToHex([r, g, b]) {
  return "#" + [r, g, b].map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, "0")).join("");
}

function mix(hex, target, ratio) {
  const a = hexToRgb(hex);
  const b = hexToRgb(target);
  return rgbToHex(a.map((v, i) => v * (1 - ratio) + b[i] * ratio));
}

const lighten = (hex, r) => mix(hex, "#ffffff", r);
const darken = (hex, r) => mix(hex, "#0a0d13", r);

// --- Animations natives SVG ------------------------------------------------------------------
function addDrift(target, dx, dur) {
  if (REDUCED_MOTION) return;
  target.appendChild(
    svgEl("animateTransform", {
      attributeName: "transform",
      attributeType: "XML",
      type: "translate",
      from: "0 0",
      to: `${dx} 0`,
      dur: `${dur}s`,
      repeatCount: "indefinite",
    })
  );
}

// --- Ciel ------------------------------------------------------------------------------------
function buildSkyDefs() {
  const defs = svgEl("defs");

  // Halo des étoiles : un dégradé radial, pas un disque uni ni des traits. C'est ce qui donne
  // l'impression de lumière diffuse ; une croix de diffraction dessinée au trait, elle, ressemble
  // à un réticule de visée (défaut signalé le 5 décembre 2026, supprimé).
  for (const [id, peak] of [["hub-bloom", 0.26], ["hub-bloom-strong", 0.42]]) {
    const bloom = svgEl("radialGradient", { id });
    bloom.appendChild(svgEl("stop", { offset: "0%", "stop-color": "#ffffff", "stop-opacity": String(peak) }));
    bloom.appendChild(svgEl("stop", { offset: "35%", "stop-color": "#ffffff", "stop-opacity": String(peak * 0.35) }));
    bloom.appendChild(svgEl("stop", { offset: "100%", "stop-color": "#ffffff", "stop-opacity": "0" }));
    defs.appendChild(bloom);
  }

  // Nébuleuses : de grandes nappes très douces, l'une neutre, les autres teintées par les
  // couleurs des documentations, comme si leur lumière éclairait la poussière autour. Opacité
  // très basse : le fond cesse d'être uniforme sans jamais attirer l'œil.
  const nebulae = [["hub-nebula-neutral", "#aebdd4", 0.1]].concat(
    ENDPOINT_REGISTRY.map((e, i) => [`hub-nebula-${i}`, e.accent, 0.12])
  );
  for (const [id, color, peak] of nebulae) {
    const neb = svgEl("radialGradient", { id });
    neb.appendChild(svgEl("stop", { offset: "0%", "stop-color": color, "stop-opacity": String(peak) }));
    neb.appendChild(svgEl("stop", { offset: "45%", "stop-color": color, "stop-opacity": String(peak * 0.45) }));
    neb.appendChild(svgEl("stop", { offset: "100%", "stop-color": color, "stop-opacity": "0" }));
    defs.appendChild(neb);
  }

  ENDPOINT_REGISTRY.forEach((endpoint, i) => {
    const accent = endpoint.accent;

    // Halo : la planète éclaire le ciel autour d'elle.
    const glow = svgEl("radialGradient", { id: `hub-glow-${i}` });
    glow.appendChild(svgEl("stop", { offset: "0%", "stop-color": accent, "stop-opacity": "0.5" }));
    glow.appendChild(svgEl("stop", { offset: "45%", "stop-color": accent, "stop-opacity": "0.16" }));
    glow.appendChild(svgEl("stop", { offset: "100%", "stop-color": accent, "stop-opacity": "0" }));
    defs.appendChild(glow);

    // Corps : lumière en haut à gauche, assombrissement vers le limbe opposé.
    const body = svgEl("radialGradient", { id: `hub-body-${i}`, cx: "34%", cy: "28%", r: "82%" });
    body.appendChild(svgEl("stop", { offset: "0%", "stop-color": lighten(accent, 0.55) }));
    body.appendChild(svgEl("stop", { offset: "42%", "stop-color": accent }));
    body.appendChild(svgEl("stop", { offset: "100%", "stop-color": darken(accent, 0.62) }));
    defs.appendChild(body);

    // Terminateur : l'ombre de la nuit, décalée à l'opposé de la source de lumière.
    const shade = svgEl("radialGradient", { id: `hub-shade-${i}`, cx: "70%", cy: "74%", r: "78%" });
    shade.appendChild(svgEl("stop", { offset: "0%", "stop-color": "#05070b", "stop-opacity": "0.62" }));
    shade.appendChild(svgEl("stop", { offset: "55%", "stop-color": "#05070b", "stop-opacity": "0.14" }));
    shade.appendChild(svgEl("stop", { offset: "100%", "stop-color": "#05070b", "stop-opacity": "0" }));
    defs.appendChild(shade);

    // Atmosphère : un liseré lumineux juste au-dessus de la surface.
    const atmo = svgEl("radialGradient", { id: `hub-atmo-${i}` });
    atmo.appendChild(svgEl("stop", { offset: "72%", "stop-color": accent, "stop-opacity": "0" }));
    atmo.appendChild(svgEl("stop", { offset: "88%", "stop-color": lighten(accent, 0.4), "stop-opacity": "0.33" }));
    atmo.appendChild(svgEl("stop", { offset: "100%", "stop-color": lighten(accent, 0.4), "stop-opacity": "0" }));
    defs.appendChild(atmo);

    // Anneaux : plus clairs du côté éclairé, plus sombres de l'autre.
    const ring = svgEl("linearGradient", { id: `hub-ring-${i}`, x1: "0%", y1: "0%", x2: "100%", y2: "0%" });
    ring.appendChild(svgEl("stop", { offset: "0%", "stop-color": darken(accent, 0.45) }));
    ring.appendChild(svgEl("stop", { offset: "35%", "stop-color": lighten(accent, 0.5) }));
    ring.appendChild(svgEl("stop", { offset: "70%", "stop-color": accent }));
    ring.appendChild(svgEl("stop", { offset: "100%", "stop-color": darken(accent, 0.55) }));
    defs.appendChild(ring);

    // Détourage du globe : les détails de surface qui en sortent disparaissent, ce qui donne la
    // rotation. Coordonnées locales (0,0) : le groupe qui s'en sert vit dans le repère translaté
    // de la planète.
    const clip = svgEl("clipPath", { id: `hub-clip-${i}` });
    clip.appendChild(svgEl("circle", { cx: 0, cy: 0, r: PLANET_R }));
    defs.appendChild(clip);

    // Moitié avant des anneaux : ce qui passe devant le globe (la moitié basse, dans le repère
    // de la planète, le groupe qui s'en sert ne porte aucune transformation, §16.3).
    const half = svgEl("clipPath", { id: `hub-ringfront-${i}` });
    half.appendChild(svgEl("rect", { x: -200, y: 0, width: 400, height: 200 }));
    defs.appendChild(half);

    // Ombre de la planète projetée sur ses anneaux. Elle **éteint les anneaux** dans le cône
    // d'ombre au lieu d'y poser un aplat sombre : un aplat noircissait aussi le ciel entre les
    // bandes, et donnait un grand coin noir sous chaque planète (défaut signalé le 11 décembre
    // 2026). Un masque ne peut que retirer de l'opacité, et c'est exactement ce que fait une
    // ombre sur un anneau vu sur fond de nuit : la matière cesse d'être éclairée.
    // Deux cônes, l'un dans l'autre : pénombre large et discrète, puis ombre franche.
    const shadowMask = svgEl("mask", {
      id: `hub-ringshade-${i}`,
      maskUnits: "userSpaceOnUse",
      x: -220,
      y: -220,
      width: 440,
      height: 440,
    });
    shadowMask.appendChild(svgEl("rect", { x: -220, y: -220, width: 440, height: 440, fill: "#ffffff" }));
    const cone = (from, to, grey) => {
      const r = PLANET_R * 3;
      const a1 = (from * Math.PI) / 180;
      const a2 = (to * Math.PI) / 180;
      return svgEl("path", {
        d: `M0,0 L${(r * Math.cos(a1)).toFixed(1)},${(r * Math.sin(a1)).toFixed(1)} A${r.toFixed(1)},${r.toFixed(1)} 0 0,1 ${(r * Math.cos(a2)).toFixed(1)},${(r * Math.sin(a2)).toFixed(1)} Z`,
        fill: grey,
      });
    };
    shadowMask.appendChild(cone(18, 70, "#8c8c8c"));
    shadowMask.appendChild(cone(27, 61, "#2b2b2b"));
    // Le globe lui-même n'est pas concerné : il est dessiné après les anneaux arrière et avant
    // ce masque n'agit que sur les anneaux.
    defs.appendChild(shadowMask);

    // Traînée d'une étoile filante : transparente à la queue, vive à la tête. En coordonnées
    // utilisateur (et non sur la boîte englobante) : un trait parfaitement horizontal a une boîte
    // de hauteur nulle, ce qui rend un dégradé en unités de boîte imprévisible.
    for (const [suffix, len] of [["short", 170], ["long", 420]]) {
      const trail = svgEl("linearGradient", {
        id: `hub-trail-${suffix}`,
        gradientUnits: "userSpaceOnUse",
        x1: -len,
        y1: 0,
        x2: 0,
        y2: 0,
      });
      trail.appendChild(svgEl("stop", { offset: "0%", "stop-color": "currentColor", "stop-opacity": "0" }));
      trail.appendChild(svgEl("stop", { offset: "55%", "stop-color": "currentColor", "stop-opacity": "0.35" }));
      trail.appendChild(svgEl("stop", { offset: "100%", "stop-color": "currentColor", "stop-opacity": "1" }));
      if (i === 0) defs.appendChild(trail); // une seule paire de dégradés pour tout le ciel
    }
  });

  return defs;
}

// Planètes réparties sur la largeur, légèrement décalées en hauteur d'une planète à l'autre pour
// que la ligne de constellation qui les relie ne soit pas horizontale. Le bloc qui apparaît au
// survol descend jusqu'à ~210 unités sous le centre : la hauteur est choisie pour qu'il tienne.
function planetPositions(count) {
  const out = [];
  // En colonne sur un téléphone en portrait : une planète par étage, le bloc de présentation de
  // la première ayant la place de s'ouvrir au-dessus de la suivante.
  if (isPortraitPhone()) {
    const top = 260;
    const span = Math.max(300, (viewH - top - 180) / Math.max(1, count - 1));
    for (let i = 0; i < count; i++) {
      out.push({ x: viewW / 2 + (i % 2 === 0 ? -12 : 12), y: Math.round(top + i * span) });
    }
    return out;
  }
  const mid = viewH / 2 - 40;
  for (let i = 0; i < count; i++) {
    const x = (viewW * (i + 1)) / (count + 1);
    const y = Math.max(190, Math.min(viewH - 230, mid + (i % 2 === 0 ? 26 : -38)));
    out.push({ x, y });
  }
  return out;
}

function buildNebulae(svg, positions) {
  const g = svgEl("g", { class: "nebulae" });
  // Deux nappes neutres en diagonale, puis une nappe par documentation, centrée près de sa
  // planète : la couleur de la page vient donc de la page elle-même.
  const blobs = [
    { fill: "url(#hub-nebula-neutral)", cx: 300, cy: viewH * 0.3, rx: 560, ry: viewH * 0.3, rot: -16 },
    { fill: "url(#hub-nebula-neutral)", cx: 760, cy: viewH * 0.72, rx: 480, ry: viewH * 0.24, rot: -8 },
  ];
  positions.forEach((p, i) => {
    blobs.push({ fill: `url(#hub-nebula-${i})`, cx: p.x + (i % 2 ? -90 : 110), cy: p.y + 40, rx: 330, ry: 190, rot: i % 2 ? 14 : -12 });
  });
  for (const b of blobs) {
    g.appendChild(
      svgEl("ellipse", {
        class: "nebula",
        cx: b.cx.toFixed(0),
        cy: b.cy.toFixed(0),
        rx: b.rx.toFixed(0),
        ry: b.ry.toFixed(0),
        fill: b.fill,
        transform: `rotate(${b.rot} ${b.cx.toFixed(0)} ${b.cy.toFixed(0)})`,
      })
    );
  }
  svg.appendChild(g);
}

// Étoiles en trois plans de profondeur, comme sur une vraie photographie de ciel : beaucoup de
// très petits points fixes au fond, quelques points moyens qui respirent, et une poignée de
// points vifs avec un halo lumineux. Le halo est un dégradé radial, jamais un trait : une croix
// de diffraction dessinée au trait ressemblait à un réticule de visée (défaut du 5 décembre
// 2026). Aucun filtre de flou : coûteux à animer, et inutile ici.
const STAR_LAYERS = [
  { name: "far", share: 0.64, rMin: 0.35, rMax: 0.85, opMin: 0.16, opMax: 0.42, bloom: 0, twinkle: null },
  { name: "mid", share: 0.27, rMin: 0.7, rMax: 1.25, opMin: 0.4, opMax: 0.72, bloom: 3.4, twinkle: [7, 13] },
  { name: "near", share: 0.09, rMin: 1.25, rMax: 2.1, opMin: 0.74, opMax: 1, bloom: 5.2, twinkle: [4.5, 8] },
];

function buildStars(svg, positions) {
  const rnd = hubRandom(20261205);
  const stars = [];
  const g = svgEl("g", { class: "starfield" });
  for (let i = 0; i < STAR_COUNT; i++) {
    const x = rnd() * viewW;
    const y = rnd() * viewH;
    if (positions.some((p) => Math.hypot(p.x - x, p.y - y) < KEEP_CLEAR)) continue;

    // Tirage du plan : la part de chaque couche fait la densité du ciel (beaucoup de lointaines).
    const roll = rnd();
    let acc = 0;
    const layer = STAR_LAYERS.find((l) => (acc += l.share) >= roll) || STAR_LAYERS[0];
    const r = layer.rMin + rnd() * (layer.rMax - layer.rMin);
    const opacity = layer.opMin + rnd() * (layer.opMax - layer.opMin);
    const duration = layer.twinkle ? `${(layer.twinkle[0] + rnd() * (layer.twinkle[1] - layer.twinkle[0])).toFixed(1)}s` : null;
    const delay = `${(rnd() * 11).toFixed(2)}s`;
    const dip = (layer.name === "near" ? 0.3 + rnd() * 0.3 : 0.55 + rnd() * 0.3).toFixed(2);

    if (layer.bloom) {
      const bloom = svgEl("circle", {
        class: `star-bloom star-bloom--${layer.name}`,
        cx: x.toFixed(1),
        cy: y.toFixed(1),
        r: (r * layer.bloom).toFixed(2),
        fill: layer.name === "near" ? "url(#hub-bloom-strong)" : "url(#hub-bloom)",
      });
      bloom.style.setProperty("--star-opacity", (opacity * 0.9).toFixed(2));
      bloom.style.setProperty("--twinkle-dip", dip);
      if (duration) {
        bloom.style.animationDuration = duration;
        bloom.style.animationDelay = delay;
      }
      g.appendChild(bloom);
    }

    const star = svgEl("circle", { class: `star star--${layer.name}`, cx: x.toFixed(1), cy: y.toFixed(1), r: r.toFixed(2) });
    star.style.setProperty("--star-opacity", opacity.toFixed(2));
    star.style.setProperty("--twinkle-dip", dip);
    if (duration) {
      star.style.animationDuration = duration;
      star.style.animationDelay = delay;
    }
    g.appendChild(star);
    stars.push({ x, y, el: star });
  }
  svg.appendChild(g);
  return stars;
}

// Une traînée : un trait dégradé (transparent à la queue, vif à la tête) et une tête lumineuse.
function trailGroup(len, kind) {
  const trail = svgEl("g", { class: `${kind}-inner` });
  trail.appendChild(svgEl("path", { class: "shooting-trail", d: `M0,0 H${(-len).toFixed(1)}`, stroke: `url(#hub-trail-${kind === "crossing-star" ? "long" : "short"})` }));
  trail.appendChild(svgEl("circle", { class: "shooting-head", cx: 0, cy: 0, r: kind === "crossing-star" ? 2.1 : 1.6 }));
  return trail;
}

// Étoiles filantes. Deux familles, parce qu'un ciel n'en a pas qu'une :
//  - les courtes filent sur une portion du ciel, vives et brèves ;
//  - les longues traversent tout le champ de part en part, plus lentement, et c'est elles qui
//    donnent l'impression que le ciel circule.
// Chacune attend la fin d'un long cycle avant de repasser : un passage sporadique, jamais une
// pluie continue qui occuperait le regard.
function buildShootingStars(svg) {
  const rnd = hubRandom(777);
  const g = svgEl("g", { class: "shooting-stars" });

  for (let i = 0; i < SHOOTING_STARS; i++) {
    const x = 60 + rnd() * (viewW - 320);
    const y = 20 + rnd() * (viewH * 0.55);
    const angle = 16 + rnd() * 22; // vers le bas à droite, comme une pluie de météores
    const len = 90 + rnd() * 70;
    const travel = 260 + rnd() * 320;
    const star = svgEl("g", {
      class: "shooting-star",
      transform: `translate(${x.toFixed(1)},${y.toFixed(1)}) rotate(${angle.toFixed(1)})`,
    });
    const trail = trailGroup(len, "shooting-star");
    star.appendChild(trail);
    trail.style.setProperty("--travel", `${travel.toFixed(0)}px`);
    trail.style.animationDuration = `${(9 + rnd() * 11).toFixed(1)}s`;
    trail.style.animationDelay = `${(rnd() * 9).toFixed(1)}s`;
    g.appendChild(star);
  }

  // Traversées complètes : départ hors champ, arrivée hors champ, sur toute la diagonale.
  const diagonal = Math.hypot(viewW, viewH);
  for (let i = 0; i < CROSSING_STARS; i++) {
    // La traversée part toujours hors champ et file vers le bas : vers la droite, ou vers la
    // gauche en inversant l'angle (le déplacement se fait selon l'axe local x, donc l'angle
    // suffit à retourner la trajectoire).
    const rightToLeft = rnd() > 0.55;
    const slope = 10 + rnd() * 26;
    const angle = rightToLeft ? 180 - slope : slope;
    const startX = rightToLeft ? viewW + 120 : -120;
    const startY = 30 + rnd() * (viewH * 0.7);
    const star = svgEl("g", {
      class: "crossing-star",
      transform: `translate(${startX.toFixed(1)},${startY.toFixed(1)}) rotate(${angle.toFixed(1)})`,
    });
    const trail = trailGroup(300 + rnd() * 160, "crossing-star");
    star.appendChild(trail);
    trail.style.setProperty("--travel", `${(diagonal + 320).toFixed(0)}px`);
    trail.style.animationDuration = `${(17 + rnd() * 13).toFixed(1)}s`;
    trail.style.animationDelay = `${(rnd() * 14).toFixed(1)}s`;
    g.appendChild(star);
  }

  svg.appendChild(g);
}

// Lignes de constellation : le fil qui relie les documentations entre elles, puis deux étoiles
// proches par planète. Juste assez pour que l'œil lise une figure, sans faire un graphe.
function buildConstellation(svg, positions, stars) {
  const g = svgEl("g", { class: "constellation" });
  for (let i = 1; i < positions.length; i++) {
    const a = positions[i - 1];
    const b = positions[i];
    g.appendChild(svgEl("line", { class: "constellation-line", x1: a.x, y1: a.y, x2: b.x, y2: b.y }));
  }
  for (const p of positions) {
    const nearest = stars
      .map((s) => ({ s, d: Math.hypot(s.x - p.x, s.y - p.y) }))
      .sort((u, v) => u.d - v.d)
      .slice(0, 2);
    for (const { s } of nearest) {
      g.appendChild(
        svgEl("line", { class: "constellation-line faint", x1: p.x, y1: p.y, x2: s.x.toFixed(1), y2: s.y.toFixed(1) })
      );
    }
  }
  svg.appendChild(g);
}

// --- Détails de surface ----------------------------------------------------------------------
// Deux familles de surface, choisies par l'ordre de la planète : bandes nuageuses (géante
// gazeuse) et cratères (monde rocheux). Les motifs sont tirés d'un PRNG à graine, et dessinés
// deux fois côte à côte : le groupe dérive d'une largeur entière puis se répète, ce qui donne une
// rotation continue sans saut visible.
function bandSet(accent, rnd) {
  const g = svgEl("g");
  const count = 7;
  for (let i = 0; i < count; i++) {
    const y = -PLANET_R + ((i + 0.5) * (PLANET_R * 2)) / count + (rnd() - 0.5) * 3;
    const h = 3 + rnd() * 7;
    const dark = rnd() > 0.5;
    g.appendChild(
      svgEl("rect", {
        x: -PLANET_R * 2,
        y: y.toFixed(1),
        width: PLANET_R * 4,
        height: h.toFixed(1),
        rx: h / 2,
        fill: dark ? darken(accent, 0.3) : lighten(accent, 0.3),
        "fill-opacity": (0.3 + rnd() * 0.3).toFixed(2),
      })
    );
  }
  // Une tache ovale, façon tempête persistante, qui tourne avec le reste.
  g.appendChild(
    svgEl("ellipse", {
      cx: (-PLANET_R * 0.35).toFixed(1),
      cy: (PLANET_R * 0.22).toFixed(1),
      rx: 9,
      ry: 5.5,
      fill: lighten(accent, 0.45),
      "fill-opacity": "0.5",
      transform: "rotate(-8)",
    })
  );
  return g;
}

function craterSet(accent, rnd) {
  const g = svgEl("g");
  for (let i = 0; i < 16; i++) {
    const a = rnd() * Math.PI * 2;
    const d = rnd() * PLANET_R * 0.92;
    const cx = Math.cos(a) * d;
    const cy = Math.sin(a) * d * 0.9;
    const r = 1.6 + rnd() * 5.2;
    const crater = svgEl("g", { transform: `translate(${cx.toFixed(1)},${cy.toFixed(1)})` });
    crater.appendChild(svgEl("circle", { cx: 0, cy: 0, r: r.toFixed(2), fill: darken(accent, 0.42), "fill-opacity": "0.55" }));
    crater.appendChild(
      svgEl("path", {
        d: `M${(-r).toFixed(2)},0 A${r.toFixed(2)},${r.toFixed(2)} 0 0,1 ${r.toFixed(2)},0`,
        fill: "none",
        stroke: lighten(accent, 0.45),
        "stroke-opacity": "0.45",
        "stroke-width": 0.9,
      })
    );
    g.appendChild(crater);
  }
  // Deux « mers » sombres, pour casser la régularité des cratères.
  for (let i = 0; i < 2; i++) {
    g.appendChild(
      svgEl("ellipse", {
        cx: ((rnd() - 0.5) * PLANET_R).toFixed(1),
        cy: ((rnd() - 0.5) * PLANET_R * 0.8).toFixed(1),
        rx: (10 + rnd() * 8).toFixed(1),
        ry: (6 + rnd() * 5).toFixed(1),
        fill: darken(accent, 0.5),
        "fill-opacity": "0.32",
        transform: `rotate(${(rnd() * 60 - 30).toFixed(0)})`,
      })
    );
  }
  return g;
}

function buildSurface(accent, index) {
  // Deux copies identiques côte à côte (même graine, donc même motif) : la seconde prend
  // exactement la place de la première au bout de la dérive, sans saut visible.
  const drift = svgEl("g", { class: "planet-surface" });
  for (const offset of [0, PLANET_R * 2]) {
    const copy = svgEl("g", { transform: `translate(${offset},0)` });
    const seeded = hubRandom(1000 + index * 97);
    copy.appendChild(index % 2 === 0 ? bandSet(accent, seeded) : craterSet(accent, seeded));
    drift.appendChild(copy);
  }
  addDrift(drift, -PLANET_R * 2, 26 + index * 5);
  return drift;
}

// --- Anneaux ---------------------------------------------------------------------------------
// Un système d'anneaux par planète : plusieurs ellipses concentriques en pointillé irrégulier, qui
// tournent dans leur propre plan. La moitié qui passe devant le globe est dessinée après lui, la
// moitié arrière avant : c'est ce qui donne la profondeur.
// Zones du système d'anneaux, séparées par des divisions vides. Toutes les bandes partagent le
// même axe : une ellipse inclinée une fois pour toutes (ORBIT_TILT), jamais tournée
// individuellement, sans quoi les anneaux semblent partir dans tous les sens au lieu de former
// un seul plan (correction du 5 décembre 2026).
//
// Le mouvement ne vient donc pas d'une rotation du dessin, mais du **défilement de la matière le
// long de l'anneau** (`stroke-dashoffset` animé) : le plan reste fixe, les particules avancent.
// Chaque zone a sa propre vitesse, les intérieures plus rapides que les extérieures, comme des
// orbites réelles.
const RING_ZONES = [
  { from: 1.34, to: 1.62, bands: 11, flow: 26, baseWidth: 1.5 },
  { from: 1.68, to: 2.04, bands: 14, flow: 40, baseWidth: 2.1 },
  { from: 2.12, to: 2.46, bands: 10, flow: 58, baseWidth: 1.2 },
];

function ringSystem(accent, index, front) {
  // Trois niveaux, et dans cet ordre précis : le groupe extérieur ne porte aucune transformation
  // (le détourage de la moitié avant s'y résout donc sans ambiguïté, dans le repère de la
  // planète), puis l'inclinaison commune, puis les bandes elles-mêmes.
  const outer = svgEl("g", { class: front ? "ring-front" : "ring-back" });
  if (front) {
    outer.setAttribute("clip-path", `url(#hub-ringfront-${index})`);
    // L'ombre de la planète éteint les anneaux qui passent devant elle, du côté opposé à la
    // lumière (qui vient du haut à gauche).
    outer.setAttribute("mask", `url(#hub-ringshade-${index})`);
  }
  const tilt = svgEl("g", { transform: `rotate(${ORBIT_TILT})` });
  // Même graine pour la moitié avant et la moitié arrière : les deux dessinent exactement le même
  // système et défilent au même rythme, donc elles restent raccordées.
  const rnd = hubRandom(500 + index * 31);

  RING_ZONES.forEach((zone) => {
    const zoneGroup = svgEl("g", { class: "ring-zone" });
    const total = zone.bands + 2 + Math.floor(rnd() * 2);
    for (let b = 0; b < total; b++) {
      const isClump = b >= zone.bands;
      const t = zone.bands === 1 ? 0 : Math.min(1, b / (zone.bands - 1));
      const rx = isClump
        ? PLANET_R * (zone.from + (zone.to - zone.from) * rnd())
        : PLANET_R * (zone.from + (zone.to - zone.from) * t) + (rnd() - 0.5) * 1.6;
      const width = isClump ? 2.5 + rnd() * 3.5 : zone.baseWidth * (0.45 + rnd() * 1.3);
      // Longueur de motif variable : des bandes presque continues, d'autres très granuleuses, et
      // des concentrations isolées (vagues de densité). C'est ce grain qui rend le défilement
      // lisible sans faire tourner le dessin.
      const dash = isClump
        ? `${(5 + rnd() * 16).toFixed(1)} ${(70 + rnd() * 180).toFixed(1)}`
        : rnd() < 0.3
          ? `${(18 + rnd() * 40).toFixed(1)} ${(3 + rnd() * 6).toFixed(1)}`
          : `${(2 + rnd() * 7).toFixed(1)} ${(1.5 + rnd() * 4).toFixed(1)}`;
      const band = svgEl("ellipse", {
        class: `ring${isClump ? " ring--clump" : ""}`,
        cx: 0,
        cy: 0,
        rx: rx.toFixed(1),
        ry: (rx * 0.33).toFixed(1),
        fill: "none",
        stroke: `url(#hub-ring-${index})`,
        "stroke-width": width.toFixed(2),
        "stroke-opacity": (isClump ? 0.45 + rnd() * 0.45 : 0.18 + rnd() * 0.62).toFixed(2),
        "stroke-dasharray": dash,
      });
      // Phase de départ propre à chaque bande, et distance de défilement par cycle : un multiple
      // du motif, pour que la boucle soit invisible.
      const pattern = dash.split(" ").reduce((a, v) => a + parseFloat(v), 0);
      band.style.setProperty("--flow-start", `${(rnd() * pattern * 6).toFixed(1)}px`);
      band.style.setProperty("--flow", `${(-pattern * Math.round(6 + rnd() * 6)).toFixed(1)}px`);
      band.style.animationDuration = `${(zone.flow * (0.85 + rnd() * 0.3)).toFixed(1)}s`;
      zoneGroup.appendChild(band);
    }
    tilt.appendChild(zoneGroup);
  });

  outer.appendChild(tilt);
  return outer;
}

// --- Lunes -----------------------------------------------------------------------------------
// Une lune par mode de la documentation, sur l'orbite inclinée. Le mouvement suit exactement
// l'ellipse (animateMotion sur un chemin), donc la lune reste ronde, une rotation simple
// l'aurait fait tourner sur un cercle, pas sur l'orbite dessinée.
const ORBIT_PATH = `M${ORBIT_RX},0 A${ORBIT_RX},${ORBIT_RY} 0 1,1 ${-ORBIT_RX},0 A${ORBIT_RX},${ORBIT_RY} 0 1,1 ${ORBIT_RX},0`;

function buildMoons(accent, moons, index) {
  const tilt = svgEl("g", { class: "moons", transform: `rotate(${ORBIT_TILT})` });
  moons.forEach((moon, i) => {
    const dur = 26 + i * 7 + index * 3;
    const g = svgEl("g", { class: "moon" });
    g.appendChild(svgEl("circle", { class: "moon-body", cx: 0, cy: 0, r: (3.4 + (i % 2) * 1.3).toFixed(1), fill: lighten(accent, 0.62) }));
    g.appendChild(svgEl("circle", { class: "moon-shade", cx: 1.1, cy: 1.1, r: (3.4 + (i % 2) * 1.3).toFixed(1), fill: darken(accent, 0.35), "fill-opacity": "0.45" }));
    const title = svgEl("title");
    title.textContent = moon;
    g.appendChild(title);
    if (REDUCED_MOTION) {
      // Sans animation : les lunes sont réparties sur l'orbite, à des angles fixes.
      const t = (i / Math.max(1, moons.length)) * Math.PI * 2 + 0.6;
      g.setAttribute("transform", `translate(${(ORBIT_RX * Math.cos(t)).toFixed(1)},${(ORBIT_RY * Math.sin(t)).toFixed(1)})`);
    } else {
      g.appendChild(
        svgEl("animateMotion", {
          dur: `${dur}s`,
          repeatCount: "indefinite",
          path: ORBIT_PATH,
          begin: `${(-(i * dur) / Math.max(1, moons.length)).toFixed(1)}s`,
          rotate: "0",
        })
      );
    }
    tilt.appendChild(g);
  });
  return tilt;
}

// --- Planète ---------------------------------------------------------------------------------
function buildPlanet(endpoint, pos, index) {
  const accent = endpoint.accent;
  const link = svgEl("a", { class: "planet", href: endpoint.file, "aria-label": `${endpoint.title}, ${endpoint.subtitle}` });
  link.style.setProperty("--planet-accent", accent);

  const g = svgEl("g", { transform: `translate(${pos.x.toFixed(1)},${pos.y.toFixed(1)})` });

  g.appendChild(svgEl("circle", { class: "planet-glow", cx: 0, cy: 0, r: 104, fill: `url(#hub-glow-${index})` }));
  // Trace de l'orbite des lunes, derrière tout le reste.
  g.appendChild(
    svgEl("ellipse", {
      class: "planet-orbit",
      cx: 0,
      cy: 0,
      rx: ORBIT_RX,
      ry: ORBIT_RY,
      fill: "none",
      // Filet continu et très discret : en pointillé, l'ellipse d'orbite croisant le globe
      // donnait une impression de cible (défaut du 5 décembre 2026).
      transform: `rotate(${ORBIT_TILT})`,
    })
  );

  g.appendChild(ringSystem(accent, index, false));

  const sphere = svgEl("g", { class: "planet-sphere" });
  sphere.appendChild(svgEl("circle", { class: "planet-body", cx: 0, cy: 0, r: PLANET_R, fill: `url(#hub-body-${index})` }));
  const surface = svgEl("g", { "clip-path": `url(#hub-clip-${index})` });
  surface.appendChild(buildSurface(accent, index));
  sphere.appendChild(surface);
  // Terminateur, puis liseré d'atmosphère, puis reflet spéculaire : trois couches posées sur le
  // globe, dans cet ordre, pour que la lumière reste cohérente.
  sphere.appendChild(svgEl("circle", { class: "planet-shade", cx: 0, cy: 0, r: PLANET_R, fill: `url(#hub-shade-${index})` }));
  sphere.appendChild(svgEl("circle", { class: "planet-atmo", cx: 0, cy: 0, r: PLANET_R + 7, fill: `url(#hub-atmo-${index})` }));
  sphere.appendChild(
    svgEl("circle", { class: "planet-limb", cx: 0, cy: 0, r: PLANET_R, fill: "none", stroke: lighten(accent, 0.55), "stroke-opacity": "0.45", "stroke-width": 1 })
  );
  sphere.appendChild(svgEl("ellipse", { class: "planet-shine", cx: -13, cy: -15, rx: 9, ry: 6.5, fill: "#ffffff", "fill-opacity": "0.26", transform: "rotate(-28 -13 -15)" }));
  g.appendChild(sphere);

  g.appendChild(ringSystem(accent, index, true));
  g.appendChild(buildMoons(accent, endpoint.moons || [], index));

  const name = svgEl("text", { class: "planet-name", x: 0, y: 108, "text-anchor": "middle" });
  name.textContent = endpoint.title;
  g.appendChild(name);
  const sub = svgEl("text", { class: "planet-sub", x: 0, y: 128, "text-anchor": "middle" });
  sub.textContent = endpoint.subtitle;
  g.appendChild(sub);

  // Ce que contient la documentation, affiché au survol juste sous la planète (§16, révisé) :
  // une ligne de présentation, la liste des modes, et l'invitation à ouvrir. Petit et sobre, 
  // c'est un repère avant le clic, pas un panneau de lecture.
  g.appendChild(buildPlanetInfo(endpoint));

  link.appendChild(g);
  return link;
}

// Découpe une phrase en lignes courtes : SVG ne sait pas faire de retour à la ligne, et deux
// lignes de 38 caractères tiennent sous une planète sans empiéter sur sa voisine.
function wrapLabel(text, maxChars = 38, maxLines = 2) {
  const words = text.split(" ");
  const lines = [];
  let current = "";
  for (const word of words) {
    const candidate = current ? `${current} ${word}` : word;
    if (candidate.length > maxChars && current) {
      lines.push(current);
      current = word;
      if (lines.length === maxLines) break;
    } else {
      current = candidate;
    }
  }
  if (lines.length < maxLines && current) lines.push(current);
  return lines.slice(0, maxLines);
}

function buildPlanetInfo(endpoint) {
  const info = svgEl("g", { class: "planet-info", "aria-hidden": "true" });
  let y = 152;
  for (const line of wrapLabel(endpoint.tagline || endpoint.subtitle)) {
    const t = svgEl("text", { class: "planet-info-line", x: 0, y, "text-anchor": "middle" });
    t.textContent = line;
    info.appendChild(t);
    y += 17;
  }
  const modes = svgEl("text", { class: "planet-info-modes", x: 0, y: y + 3, "text-anchor": "middle" });
  modes.textContent = (endpoint.moons || []).join(" · ");
  info.appendChild(modes);
  const open = svgEl("text", { class: "planet-info-open", x: 0, y: y + 26, "text-anchor": "middle" });
  open.textContent = "Ouvrir →";
  info.appendChild(open);
  return info;
}

// --- Page ------------------------------------------------------------------------------------
function buildHub() {
  viewW = computeViewW();
  viewH = computeViewH();
  const root = document.getElementById("app");
  root.innerHTML = "";
  const hub = elh("div", { class: "hub" });

  const sky = document.createElementNS(SVG_NS, "svg");
  sky.setAttribute("class", "sky");
  sky.setAttribute("viewBox", `0 0 ${viewW} ${viewH}`);
  // « slice » plutôt que « meet » : le ciel couvre tout l'écran, quitte à rogner les bords, au
  // lieu de laisser des bandes vides autour (§16, plein écran sans bordure).
  sky.setAttribute("preserveAspectRatio", "xMidYMid slice");
  sky.setAttribute("role", "navigation");
  sky.setAttribute("aria-label", "Documentations disponibles");

  const positions = planetPositions(ENDPOINT_REGISTRY.length);
  sky.appendChild(buildSkyDefs());
  buildNebulae(sky, positions);
  const stars = buildStars(sky, positions);
  buildShootingStars(sky);
  buildConstellation(sky, positions, stars);

  ENDPOINT_REGISTRY.forEach((endpoint, i) => {
    sky.appendChild(buildPlanet(endpoint, positions[i], i));
  });

  // Coin haut gauche : un tout petit logo (la planète et son orbite), puis la bascule de thème
  // juste en dessous, à la même taille (§16.1, révisé le 5 décembre 2026). Aucun titre écrit :
  // le ciel et les planètes se présentent tout seuls.
  // Pas de bascule de thème ici : l'accueil est un ciel de nuit, quel que soit le thème choisi
  // dans les documentations (demande du 5 décembre 2026). Son texte et son logo ont donc leurs
  // propres couleurs, indépendantes des jetons de thème (hub.css).
  const corner = elh("div", { class: "hub-corner" });
  const logo = elh("span", { class: "hub-logo", title: "Anatomie de Windows", role: "img", "aria-label": "Anatomie de Windows" });
  const logoSvg = document.createElementNS(SVG_NS, "svg");
  logoSvg.setAttribute("viewBox", "0 0 24 24");
  logoSvg.setAttribute("width", "17");
  logoSvg.setAttribute("height", "17");
  logoSvg.appendChild(orbitIcon("currentColor", 24));
  logo.appendChild(logoSvg);
  corner.appendChild(logo);

  hub.appendChild(sky);
  hub.appendChild(corner);
  root.appendChild(hub);
}

export function startHub() {
  const run = () => {
    buildHub();
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run);
  else run();

  // Redimensionnement : le repère épouse le format de la fenêtre, donc on reconstruit le ciel
  // (quelques centaines d'éléments, et les mêmes graines : la même constellation, remise en page).
  let resizeTimer = null;
  window.addEventListener("resize", () => {
    if (resizeTimer) clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      resizeTimer = null;
      if (document.getElementById("app")) buildHub();
    }, 160);
  });
}
