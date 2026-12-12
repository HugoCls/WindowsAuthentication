// Bibliothèque d'icônes SVG plates, dans l'esprit des schémas de Hackndo (clé, cadenas,
// machines) : silhouettes simples, une seule couleur, pensées pour être recolorées dynamiquement
// selon le propriétaire (§4, §5.2). Toutes les icônes sont dessinées dans un repère local 0..24.
import { svgEl } from "./svg.js";

// Clé façon « clé de dessin animé » : anneau (bow) + tige + dents en zigzag, remplissage plein.
export function keyIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-key", transform: `scale(${s})` });
  const path = svgEl("path", {
    d:
      "M9 2a6 6 0 0 0 -4.2 10.3l-3.6 3.6a1 1 0 0 0 -0.2 .4v2a1 1 0 0 0 1 1h2a1 1 0 0 0 1 -1v-1h1a1 1 0 0 0 1 -1v-1h1a1 1 0 0 0 .7 -.3l.9 -.9a6 6 0 1 0 4.4 -12.1zm0 2.5a3.5 3.5 0 1 1 0 7a3.5 3.5 0 0 1 0 -7z",
    fill: color,
  });
  g.appendChild(path);
  return g;
}

// Cadenas : corps arrondi + anse en arc. `open` bascule l'anse de côté.
export function lockIcon(color, size = 24, open = false) {
  const s = size / 24;
  const g = svgEl("g", { class: `icon icon-lock${open ? " icon-lock--open" : ""}`, transform: `scale(${s})` });
  const shackle = open
    ? svgEl("path", {
        d: "M8 10V7.5a4 4 0 0 1 7.3 -2.3",
        stroke: color,
        "stroke-width": 2.2,
        "stroke-linecap": "round",
        fill: "none",
      })
    : svgEl("path", {
        d: "M7 10V7a5 5 0 0 1 10 0v3",
        stroke: color,
        "stroke-width": 2.2,
        "stroke-linecap": "round",
        fill: "none",
      });
  g.appendChild(shackle);
  g.appendChild(svgEl("rect", { x: 4, y: 10, width: 16, height: 12, rx: 2.5, fill: color }));
  g.appendChild(svgEl("circle", { cx: 12, cy: 15.2, r: 1.6, fill: "var(--bg)" }));
  g.appendChild(svgEl("rect", { x: 11.1, y: 15.5, width: 1.8, height: 3.2, rx: 0.6, fill: "var(--bg)" }));
  return g;
}

// Information : un disque plein dans lequel un « i » est évidé (point + barre en couleur de
// fond), même procédé que le trou de serrure du cadenas ci-dessus. Sert aux notes du mode
// « Protections » (§19.1), là où une icône de paramètre ne conviendrait pas.
export function infoIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-info", transform: `scale(${s})` });
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 10, fill: color }));
  g.appendChild(svgEl("circle", { cx: 12, cy: 7.6, r: 1.5, fill: "var(--bg)" }));
  g.appendChild(svgEl("rect", { x: 10.8, y: 10.4, width: 2.4, height: 7.2, rx: 1.1, fill: "var(--bg)" }));
  return g;
}

// Poste client : écran + socle, dans l'esprit d'un ordinateur portable simplifié.
export function computerIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-computer", transform: `scale(${s})` });
  g.appendChild(svgEl("rect", { x: 3, y: 4, width: 18, height: 12, rx: 1.5, fill: color }));
  g.appendChild(svgEl("rect", { x: 5.5, y: 6.3, width: 13, height: 7.4, rx: 0.6, fill: "var(--bg)" }));
  g.appendChild(svgEl("path", { d: "M2 19.5a2 2 0 0 1 2 -2h16a2 2 0 0 1 2 2z", fill: color }));
  return g;
}

// Serveur / contrôleur de domaine : tour avec baies de disques.
export function serverIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-server", transform: `scale(${s})` });
  g.appendChild(svgEl("rect", { x: 4, y: 2.5, width: 16, height: 19, rx: 1.5, fill: color }));
  for (const y of [6, 10.3, 14.6]) {
    g.appendChild(svgEl("rect", { x: 6.2, y, width: 11.6, height: 2.6, rx: 0.6, fill: "var(--bg)" }));
    g.appendChild(svgEl("circle", { cx: 15.7, cy: y + 1.3, r: 0.55, fill: color }));
  }
  g.appendChild(svgEl("rect", { x: 6.2, y: 18.3, width: 6, height: 1.4, rx: 0.5, fill: "var(--bg)" }));
  return g;
}

// Autorité de certification : bouclier.
export function shieldIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-shield", transform: `scale(${s})` });
  g.appendChild(
    svgEl("path", {
      d: "M12 2.5l7 2.6v5.4c0 5 -3 8.9 -7 10.9c-4 -2 -7 -5.9 -7 -10.9V5.1z",
      fill: color,
    })
  );
  g.appendChild(
    svgEl("path", {
      d: "M8.6 12.2l2.3 2.3l4.5 -4.6",
      fill: "none",
      stroke: "var(--bg)",
      "stroke-width": 1.7,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  return g;
}

// Document / certificat : feuille avec un ruban.
export function certificateIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-certificate", transform: `scale(${s})` });
  g.appendChild(svgEl("rect", { x: 3.5, y: 2.5, width: 17, height: 13, rx: 1.3, fill: color }));
  for (const y of [6, 8.3, 10.6]) {
    g.appendChild(svgEl("rect", { x: 5.8, y, width: 12.4, height: 1.3, rx: 0.5, fill: "var(--bg)" }));
  }
  g.appendChild(svgEl("circle", { cx: 9, cy: 18.5, r: 3, fill: color }));
  g.appendChild(svgEl("path", { d: "M7.3 20.6l-1.1 3l2.8 -1.2l2.8 1.2l-1.1 -3", fill: color }));
  g.appendChild(svgEl("path", { d: "M7.6 18.6l1 1l1.8 -1.9", stroke: "var(--bg)", "stroke-width": 1.1, fill: "none", "stroke-linecap": "round", "stroke-linejoin": "round" }));
  return g;
}

// Enveloppe fermée : utilisée pour les messages/blobs chiffrés quand un pictogramme suffit.
export function envelopeIcon(color, size = 24, opened = false) {
  const s = size / 24;
  const g = svgEl("g", { class: `icon icon-envelope${opened ? " icon-envelope--open" : ""}`, transform: `scale(${s})` });
  g.appendChild(svgEl("rect", { x: 2.5, y: 5.5, width: 19, height: 13, rx: 1.6, fill: "none", stroke: color, "stroke-width": 1.6 }));
  g.appendChild(
    svgEl("path", {
      d: opened ? "M3.5 7 L12 13 L20.5 7" : "M3 6.3 L12 13 L21 6.3",
      fill: "none",
      stroke: color,
      "stroke-width": 1.6,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  return g;
}

export const ACTOR_ICONS = {
  client: computerIcon,
  server: serverIcon,
  ca: shieldIcon,
  // Un objet d'annuaire est une liste d'attributs : l'icône de liste le dit mieux qu'un serveur
  // (ajoutée le 11 décembre 2026, pour faire apparaître la structure de NTDS.dit, §15.4).
  object: listIcon,
};

// Icônes de paramètre (barre du haut, §5.16) : une par concept d'interrupteur ou de sélecteur,
// pour qu'on reconnaisse un réglage sans lire son titre. Toutes acceptent "currentColor" comme
// les icônes soleil/lune (§5.12), pour suivre la couleur CSS de leur conteneur plutôt qu'une
// couleur de clé (§4.1, §5.2 réservent la teinte à « à qui appartient la clé » : ces pictogrammes
// restent donc délibérément monochromes, jamais teintés par une famille de clé).

// Horloge : cadran + aiguilles, pour les réglages liés au temps (horodatage, tolérance d'horloge).
export function clockIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-clock", transform: `scale(${s})` });
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 9, fill: "none", stroke: color, "stroke-width": 2 }));
  g.appendChild(
    svgEl("path", {
      d: "M12 7v5.2l3.6 2.1",
      fill: "none",
      stroke: color,
      "stroke-width": 2,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  return g;
}

// Cible : deux cercles concentriques + centre, pour le choix de la cible (nom DNS, IP, SPN).
export function targetIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-target", transform: `scale(${s})` });
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 9, fill: "none", stroke: color, "stroke-width": 2 }));
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 5, fill: "none", stroke: color, "stroke-width": 2 }));
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 1.7, fill: color }));
  return g;
}

// Jauge : demi-cercle + aiguille, pour un réglage à plusieurs niveaux (ex. LmCompatibilityLevel).
export function gaugeIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-gauge", transform: `scale(${s})` });
  g.appendChild(
    svgEl("path", { d: "M3.5 17a8.5 8.5 0 1 1 17 0", fill: "none", stroke: color, "stroke-width": 2, "stroke-linecap": "round" })
  );
  g.appendChild(svgEl("path", { d: "M12 17l5 -6.2", stroke: color, "stroke-width": 2, "stroke-linecap": "round" }));
  g.appendChild(svgEl("circle", { cx: 12, cy: 17, r: 1.8, fill: color }));
  return g;
}

// Trou de serrure : pour les réglages qui tournent autour d'un mot de passe ou d'une preuve
// d'identité, distinct de la clé façon dessin animé (keyIcon) réservée aux clés du registre (§4.2).
export function keyholeIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-keyhole", transform: `scale(${s})` });
  g.appendChild(svgEl("circle", { cx: 12, cy: 9, r: 3.6, fill: color }));
  g.appendChild(svgEl("path", { d: "M9.8 11.8h4.4l1.5 9.4h-7.4z", fill: color }));
  return g;
}

// Sceau à ruban : pour une garantie d'intégrité ou de lien fort (MIC, mapping certificat ↔ compte).
export function sealIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-seal", transform: `scale(${s})` });
  g.appendChild(svgEl("path", { d: "M8.6 17l-1.3 5l3.2 -1.6l1.5 1.6l0.7 -5.2z", fill: color }));
  g.appendChild(svgEl("path", { d: "M15.4 17l1.3 5l-3.2 -1.6l-1.5 1.6l-0.7 -5.2z", fill: color }));
  g.appendChild(svgEl("circle", { cx: 12, cy: 11, r: 8, fill: color }));
  g.appendChild(
    svgEl("path", {
      d: "M8.4 11.3l2.3 2.3l4.7 -4.9",
      fill: "none",
      stroke: "var(--bg)",
      "stroke-width": 1.8,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  return g;
}

// Bouclier avec une silhouette de personne, pour un statut de compte protégé (Protected Users) :
// distinct du bouclier à coche (shieldIcon) déjà utilisé pour une CA ou une confiance vérifiée.
export function shieldPersonIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-shield-person", transform: `scale(${s})` });
  g.appendChild(svgEl("path", { d: "M12 2.5l7 2.6v5.4c0 5 -3 8.9 -7 10.9c-4 -2 -7 -5.9 -7 -10.9V5.1z", fill: color }));
  g.appendChild(svgEl("circle", { cx: 12, cy: 9.3, r: 2, fill: "var(--bg)" }));
  g.appendChild(svgEl("path", { d: "M8.3 15.2c0 -2.2 1.7 -3.5 3.7 -3.5s3.7 1.3 3.7 3.5", fill: "var(--bg)" }));
  return g;
}

// Deux anneaux entrelacés, pour une liaison entre deux éléments (EPA : réponse liée au canal TLS).
export function chainLinkIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-chain", transform: `scale(${s})` });
  g.appendChild(
    svgEl("rect", {
      x: 2.5,
      y: 8.5,
      width: 10,
      height: 7,
      rx: 3.5,
      fill: "none",
      stroke: color,
      "stroke-width": 2.1,
      transform: "rotate(-28 7.5 12)",
    })
  );
  g.appendChild(
    svgEl("rect", {
      x: 11.5,
      y: 8.5,
      width: 10,
      height: 7,
      rx: 3.5,
      fill: "none",
      stroke: color,
      "stroke-width": 2.1,
      transform: "rotate(-28 16.5 12)",
    })
  );
  return g;
}

// Plume + ligne de signature, pour un réglage de signature (signature SMB).
export function signatureIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-signature", transform: `scale(${s})` });
  g.appendChild(
    svgEl("path", {
      d: "M3 17.5c2 -4.3 3.3 -4.3 4.3 -1.7c0.8 1.9 2 1.5 2.8 -0.6c0.9 -2.4 2.1 -2.4 3 0c0.7 1.9 1.8 2.2 2.6 0.4c0.8 -1.6 1.8 -1.8 2.6 -0.4",
      fill: "none",
      stroke: color,
      "stroke-width": 1.7,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  g.appendChild(svgEl("path", { d: "M14.9 3.3l4.6 4.6l-8.9 8.9l-4.9 1.1l1.1 -4.9z", fill: color }));
  return g;
}

// Crayon, pour un champ librement rempli par le demandeur (sujet fourni dans une CSR, ESC1).
export function pencilIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-pencil", transform: `scale(${s})` });
  g.appendChild(svgEl("path", { d: "M4 20l4.3 -0.9l-3.4 -3.4z", fill: color, opacity: 0.55 }));
  g.appendChild(svgEl("path", { d: "M4.9 15.7l11 -11l3.4 3.4l-11 11z", fill: color }));
  return g;
}

// Trois curseurs à hauteur variable, pour le sélecteur de variante cryptographique.
export function tuneIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-tune", transform: `scale(${s})` });
  for (const [x, knob] of [[6, 9], [12, 16], [18, 7]]) {
    g.appendChild(svgEl("line", { x1: x, y1: 5, x2: x, y2: 19, stroke: color, "stroke-width": 2, "stroke-linecap": "round" }));
    g.appendChild(svgEl("circle", { cx: x, cy: knob, r: 2.4, fill: color }));
  }
  return g;
}

// Un nœud qui se divise en deux, pour le sélecteur de situation (un chemin choisi parmi d'autres).
export function routeIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-route", transform: `scale(${s})` });
  g.appendChild(
    svgEl("path", {
      d: "M12 4v6M12 10l-5 5M12 10l5 5",
      fill: "none",
      stroke: color,
      "stroke-width": 2,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  g.appendChild(svgEl("circle", { cx: 12, cy: 4, r: 2, fill: color }));
  g.appendChild(svgEl("circle", { cx: 7, cy: 15, r: 2, fill: color }));
  g.appendChild(svgEl("circle", { cx: 17, cy: 15, r: 2, fill: color }));
  return g;
}

// Deux silhouettes et une flèche de l'une vers l'autre, pour un réglage de délégation : une
// identité reprise par quelqu'un d'autre (délégation non contrainte).
export function delegateIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-delegate", transform: `scale(${s})` });
  for (const cx of [5, 19]) {
    g.appendChild(svgEl("circle", { cx, cy: 6.5, r: 2.7, fill: color }));
    g.appendChild(svgEl("path", { d: `M${cx - 4.2} 15.5c0 -2.6 1.9 -4.2 4.2 -4.2s4.2 1.6 4.2 4.2z`, fill: color }));
  }
  g.appendChild(
    svgEl("path", { d: "M8 19.5h6.6", fill: "none", stroke: color, "stroke-width": 1.9, "stroke-linecap": "round" })
  );
  g.appendChild(svgEl("path", { d: "M14 17.2l3.2 2.3l-3.2 2.3z", fill: color }));
  return g;
}

// Deux flèches en sens opposés, pour un réglage de transition entre deux protocoles
// (délégation contrainte : tout protocole, ou Kerberos uniquement).
export function switchIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-switch", transform: `scale(${s})` });
  g.appendChild(
    svgEl("path", { d: "M3.5 8.5h14M6.5 15.5h14", fill: "none", stroke: color, "stroke-width": 2, "stroke-linecap": "round" })
  );
  g.appendChild(svgEl("path", { d: "M16.5 5.6l4 2.9l-4 2.9z", fill: color }));
  g.appendChild(svgEl("path", { d: "M7.5 12.6l-4 2.9l4 2.9z", fill: color }));
  return g;
}

// Liste à puces, pour un réglage qui dépend d'une liste d'autorisation explicite
// (msDS-AllowedToDelegateTo : les SPN vers lesquels un service peut déléguer).
export function listIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-list", transform: `scale(${s})` });
  for (const y of [6.5, 12, 17.5]) {
    g.appendChild(svgEl("circle", { cx: 5, cy: y, r: 1.8, fill: color }));
    g.appendChild(
      svgEl("path", { d: `M9.5 ${y}h10`, fill: "none", stroke: color, "stroke-width": 2, "stroke-linecap": "round" })
    );
  }
  return g;
}

// Étiquette percée d'un œillet, pour un réglage porté par un attribut d'objet AD
// (msDS-AllowedToActOnBehalfOfOtherIdentity, posé sur la ressource).
export function tagIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-tag", transform: `scale(${s})` });
  g.appendChild(svgEl("path", { d: "M11.2 3.2H20a1 1 0 011 1v8.8l-9.9 9.9a1 1 0 01-1.4 0L2.1 14.8a1 1 0 010 -1.4z", fill: color }));
  g.appendChild(svgEl("circle", { cx: 17.1, cy: 7.1, r: 1.9, fill: "var(--bg)" }));
  return g;
}

// Chevron vers le bas, pour le sélecteur de situation déroulant (§5.18) : un simple trait coudé,
// qui pivote vers le haut en CSS quand le menu est ouvert.
export function chevronIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-chevron", transform: `scale(${s})` });
  g.appendChild(
    svgEl("path", {
      d: "M5 9l7 7l7 -7",
      fill: "none",
      stroke: color,
      "stroke-width": 2.4,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  return g;
}

// Coche, pour marquer l'entrée courante d'un menu (§5.18). Distincte du bouclier à coche
// (shieldIcon), qui garde son sens d'autorité de confiance.
export function checkIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-check", transform: `scale(${s})` });
  g.appendChild(
    svgEl("path", {
      d: "M4.5 12.5l5 5l10 -11",
      fill: "none",
      stroke: color,
      "stroke-width": 2.6,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  return g;
}

// Planète et son orbite, pour le retour à la page d'accueil en constellation (§15, §16) : un
// disque plein, une ellipse inclinée, un satellite dessus.
export function orbitIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-orbit", transform: `scale(${s})` });
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 4.2, fill: color }));
  g.appendChild(
    svgEl("ellipse", {
      cx: 12,
      cy: 12,
      rx: 10,
      ry: 4.4,
      fill: "none",
      stroke: color,
      "stroke-width": 1.6,
      opacity: 0.75,
      transform: "rotate(-24 12 12)",
    })
  );
  g.appendChild(svgEl("circle", { cx: 20.3, cy: 8.2, r: 1.9, fill: color }));
  return g;
}

// Soleil : disque plein + rayons, pour le bouton de bascule de thème (§5.12).
export function sunIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-sun", transform: `scale(${s})` });
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 5, fill: color }));
  for (let deg = 0; deg < 360; deg += 45) {
    const rad = (deg * Math.PI) / 180;
    g.appendChild(
      svgEl("line", {
        x1: 12 + Math.cos(rad) * 7.5,
        y1: 12 + Math.sin(rad) * 7.5,
        x2: 12 + Math.cos(rad) * 10.5,
        y2: 12 + Math.sin(rad) * 10.5,
        stroke: color,
        "stroke-width": 1.8,
        "stroke-linecap": "round",
      })
    );
  }
  return g;
}

let moonMaskCounter = 0;

// Lune : croissant obtenu en masquant un disque par un second disque décalé (§5.12), construction
// à partir de formes simples, pas un pictogramme copié d'une bibliothèque d'icônes.
export function moonIcon(color, size = 24) {
  const s = size / 24;
  const maskId = `moon-cutout-${moonMaskCounter++}`;
  const g = svgEl("g", { class: "icon icon-moon", transform: `scale(${s})` });
  const mask = svgEl("mask", { id: maskId });
  mask.appendChild(svgEl("rect", { x: 0, y: 0, width: 24, height: 24, fill: "white" }));
  mask.appendChild(svgEl("circle", { cx: 15.5, cy: 8.5, r: 6.5, fill: "black" }));
  g.appendChild(mask);
  g.appendChild(svgEl("circle", { cx: 11, cy: 12.5, r: 8, fill: color, mask: `url(#${maskId})` }));
  return g;
}

// Cube en projection isométrique (trois faces pleines), pour le bouton qui ramène à la carte 3D
// des magasins (§17). Trois parallélogrammes, chacun d'une opacité différente, c'est la même
// grammaire d'éclairage que les objets de la carte : face du dessus la plus claire, flanc droit
// le plus sombre.
export function cubeIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-cube", transform: `scale(${s})` });
  g.appendChild(svgEl("path", { d: "M12 2 22 7.6 12 13.2 2 7.6z", fill: color, opacity: 0.55 }));
  g.appendChild(svgEl("path", { d: "M2 7.6 12 13.2V22.6L2 17z", fill: color, opacity: 0.85 }));
  g.appendChild(svgEl("path", { d: "M22 7.6 12 13.2V22.6L22 17z", fill: color }));
  return g;
}
