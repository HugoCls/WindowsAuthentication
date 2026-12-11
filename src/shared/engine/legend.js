// Légende limitée à l'étape courante (§5.5) : survoler une clé met en évidence tous ses usages
// (scène, formule, arbre, calculs) et estompe le reste. Depuis le 3 décembre 2026 (§5.15), un
// clic épingle cette clé : la mise en évidence survit au survol d'ailleurs, pour suivre un fil
// (`drawKeyThread`, scene.js) pendant qu'on défile dans toute la timeline.
import { KEY_REGISTRY } from "../model/keys.js";
import { keyColor, SVG_NS } from "./scene.js";
import { keyIcon } from "./icons.js";
import { attachTooltip } from "./tooltip.js";

const NATURE_LABELS = {
  symmetric: "symétrique",
  private: "privée",
  ephemeral: "éphémère",
  password: "humaine",
  stored: "stockée",
};

function miniGlyph(color) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "18");
  svg.setAttribute("height", "18");
  svg.appendChild(keyIcon(color, 24));
  return svg;
}

export function highlightKey(id) {
  const all = document.querySelectorAll('#app [class*="key--"]');
  for (const el of all) {
    el.classList.toggle("dimmed", !el.classList.contains(`key--${id}`));
  }
}

export function clearHighlight() {
  const all = document.querySelectorAll('#app [class*="key--"].dimmed');
  for (const el of all) el.classList.remove("dimmed");
}

// `pinnedId` : clé actuellement épinglée (ou null). `onTogglePin(id)` : appelé au clic ou à
// l'activation clavier (Entrée/Espace) d'un chip, pour épingler/désépingler cette clé (§5.15).
export function renderLegend(container, keyIds, pinnedId, onTogglePin) {
  container.innerHTML = "";
  for (const id of keyIds) {
    const key = KEY_REGISTRY[id];
    if (!key) continue;
    const color = keyColor(id);
    const isPinned = id === pinnedId;
    const chip = document.createElement("span");
    chip.className = `legend-chip key key--${id}${isPinned ? " pinned" : ""}`;
    chip.tabIndex = 0;
    chip.setAttribute("role", "button");
    chip.setAttribute("aria-pressed", isPinned ? "true" : "false");
    chip.style.borderColor = color;
    // Aplat teinté comme les cartes d'acteur et les enveloppes (§5.2, §5.9) : jusqu'ici, seul
    // le petit disque (legend-dot) portait la couleur, le chip restait sur le fond neutre.
    chip.style.background = `color-mix(in srgb, ${color} 12%, var(--surface))`;
    const dot = document.createElement("span");
    dot.className = "legend-dot";
    dot.style.background = `color-mix(in srgb, ${color} 22%, transparent)`;
    dot.appendChild(miniGlyph(color));
    chip.appendChild(dot);
    chip.appendChild(document.createTextNode(key.name));
    // Relation au secret racine, affichée à côté du nom plutôt que réservée au survol (§5.19) :
    // « du mot de passe (MD4) », « aléatoire (KDC) »… C'est le message central du projet (§7.1 :
    // un mot de passe donne plusieurs clés, les clés de session n'en viennent d'aucun).
    if (key.fromSecret) {
      const origin = document.createElement("span");
      origin.className = "legend-origin";
      origin.textContent = key.fromSecret;
      chip.appendChild(origin);
    }
    attachTooltip(chip, () => ({
      what: `${key.name}, ${key.size}, clé ${NATURE_LABELS[key.nature] || key.nature}.`,
      crypto: key.origin ? `Origine : ${key.origin}.` : "",
      why: key.secret || "",
      color,
    }));
    // Au survol/focus : met en évidence cette clé-ci. En quittant : revient à la clé épinglée
    // (s'il y en a une) plutôt que de tout effacer, le fil pointé reste visible pendant qu'on
    // explore les autres clés de la légende.
    chip.addEventListener("mouseenter", () => highlightKey(id));
    chip.addEventListener("focus", () => highlightKey(id));
    const restore = () => (pinnedId ? highlightKey(pinnedId) : clearHighlight());
    chip.addEventListener("mouseleave", restore);
    chip.addEventListener("blur", restore);
    if (onTogglePin) {
      chip.style.cursor = "pointer";
      chip.addEventListener("click", () => onTogglePin(id));
      chip.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onTogglePin(id);
        }
      });
    }
    container.appendChild(chip);
  }
}
