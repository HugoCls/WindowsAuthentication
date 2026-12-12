// Interrupteurs (§8) : titre court, deux à quatre états, un clic fait défiler les états.
// Depuis §5.16, chaque interrupteur porte aussi une icône dédiée (par id de réglage, ci-dessous)
// pour qu'on reconnaisse de quoi il s'agit sans lire le titre, et son état s'affiche sur sa propre
// ligne (plus gros, en gras) plutôt qu'accolé au titre sur une seule ligne.
import { attachTooltip } from "./tooltip.js";
import { svgEl, SVG_NS } from "./svg.js";
import {
  shieldIcon,
  shieldPersonIcon,
  keyholeIcon,
  clockIcon,
  targetIcon,
  gaugeIcon,
  signatureIcon,
  sealIcon,
  chainLinkIcon,
  pencilIcon,
  certificateIcon,
  lockIcon,
  delegateIcon,
  switchIcon,
  listIcon,
  tagIcon,
} from "./icons.js";

// Icône par id de réglage, partagée entre toutes les situations qui le proposent (un même id,
// « horloge », « preauth »…, porte toujours le même sens, §6). Deux concepts voisins qui
// pourraient se confondre visuellement (preauth/protecteduser dans « Obtention du TGT »,
// mic/mappingfort jamais affichés ensemble) ont volontairement des icônes distinctes.
const TOGGLE_ICONS = {
  preauth: shieldIcon,
  motdepasse: keyholeIcon,
  forcemotdepasse: keyholeIcon,
  etypesvc: lockIcon,
  horloge: clockIcon,
  cible: targetIcon,
  protecteduser: shieldPersonIcon,
  lmlevel: gaugeIcon,
  smbsign: signatureIcon,
  mic: sealIcon,
  epa: chainLinkIcon,
  sujetfourni: pencilIcon,
  eku: certificateIcon,
  mappingfort: sealIcon,
  ntauth: shieldIcon,
  // Situations de délégation (§6, P3) : un pictogramme par mécanisme d'autorisation.
  // `comptesensible` reprend shieldPersonIcon, comme `protecteduser` (même idée : une propriété
  // du compte utilisateur qui le met hors de portée), les deux ne sont jamais affichés ensemble.
  delegation: delegateIcon,
  comptesensible: shieldPersonIcon,
  transition: switchIcon,
  // DPAPI de la machine (§15.3) : le contexte choisi pour DPAPI_SYSTEM, machine ou utilisateur de
  // SYSTEM. Un aiguillage, d'où switchIcon, jamais affiché en même temps que l'interrupteur
  // « Transition de protocole » qui l'emploie aussi (autre endpoint).
  contexte: switchIcon,
  allowedtodelegateto: listIcon,
  rbcdattribut: tagIcon,
};

// Repli neutre (anneau + point) si un futur réglage oublie de déclarer une icône connue : mieux
// qu'un pictogramme manquant, sans prétendre représenter un concept précis.
function fallbackIcon(color, size = 24) {
  const s = size / 24;
  const g = svgEl("g", { class: "icon icon-fallback", transform: `scale(${s})` });
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 8, fill: "none", stroke: color, "stroke-width": 2 }));
  g.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 2.2, fill: color }));
  return g;
}

function buildIconBadge(toggleId) {
  const badge = document.createElement("span");
  badge.className = "toggle-icon";
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "17");
  svg.setAttribute("height", "17");
  svg.appendChild((TOGGLE_ICONS[toggleId] || fallbackIcon)("currentColor", 24));
  badge.appendChild(svg);
  return badge;
}

export function defaultToggleState(toggles) {
  const state = {};
  for (const t of toggles) state[t.id] = t.default;
  return state;
}

export function renderToggles(container, toggles, state, onChange) {
  container.innerHTML = "";
  for (const toggle of toggles) {
    const btn = document.createElement("button");
    btn.className = "toggle";
    btn.type = "button";
    const currentId = state[toggle.id];
    const current = toggle.states.find((s) => s.id === currentId) || toggle.states[0];

    btn.appendChild(buildIconBadge(toggle.id));
    const text = document.createElement("span");
    text.className = "toggle-text";
    const titleEl = document.createElement("span");
    titleEl.className = "toggle-title";
    titleEl.textContent = toggle.title;
    const stateEl = document.createElement("span");
    stateEl.className = "toggle-state";
    stateEl.textContent = current.label;
    text.appendChild(titleEl);
    text.appendChild(stateEl);
    btn.appendChild(text);

    btn.addEventListener("click", () => {
      const idx = toggle.states.findIndex((s) => s.id === state[toggle.id]);
      const next = toggle.states[(idx + 1) % toggle.states.length];
      state[toggle.id] = next.id;
      onChange(toggle.id, next.id);
    });
    // `expansion` développe un sigle dans l'intitulé lui-même (« EPA (Extended Protection for
    // Authentication) ») plutôt que de le répéter dans `note` (§5.17, correction d'un doublon
    // relevé en session) : `note` ne porte alors que le mécanisme, jamais le sigle en toutes lettres.
    attachTooltip(btn, () => ({
      what: toggle.expansion ? `${toggle.title} (${toggle.expansion})` : toggle.title,
      crypto: current.effect || "",
      why: [toggle.note, toggle.doc ? `Voir [[${toggle.doc}|la documentation]].` : ""].filter(Boolean).join(" "),
    }));
    container.appendChild(btn);
  }
}
