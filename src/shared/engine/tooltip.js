// Cadres dédiés qui s'affichent dynamiquement au survol ou au focus clavier (§5.8) : restent
// ouverts quand le pointeur y entre, pour pouvoir cliquer les liens qu'ils contiennent.
import { resolveLinks } from "../model/docs.js";

let popover = null;
let hideTimer = null;
let currentTarget = null;

export function initTooltips() {
  if (popover) return popover;
  popover = document.createElement("div");
  popover.className = "tooltip-popover";
  popover.setAttribute("role", "tooltip");
  popover.hidden = true;
  popover.addEventListener("mouseenter", cancelHide);
  popover.addEventListener("mouseleave", scheduleHide);
  document.body.appendChild(popover);
  return popover;
}

function cancelHide() {
  if (hideTimer) {
    clearTimeout(hideTimer);
    hideTimer = null;
  }
}

function scheduleHide() {
  cancelHide();
  hideTimer = setTimeout(() => {
    popover.hidden = true;
    currentTarget = null;
  }, 150);
}

// entry : { what, crypto, storage?, why, color? } (§5.8, 80 mots au plus), chaque champ peut
// contenir [[id|texte]]. `storage` dit où la chose survolée est stockée (§9, nœuds de l'arbre).
function renderEntryHtml(entry) {
  const seen = new Set();
  const parts = [entry.what, entry.crypto, entry.storage, entry.why].filter(Boolean);
  return parts.map((p) => `<p>${resolveLinks(p, seen)}</p>`).join("");
}

function position(el) {
  const rect = el.getBoundingClientRect();
  const pw = popover.offsetWidth || 320;
  const ph = popover.offsetHeight || 80;
  let left = rect.left + rect.width / 2 - pw / 2;
  if (left + pw > window.innerWidth - 8) left = window.innerWidth - pw - 8;
  if (left < 8) left = 8;
  const below = rect.bottom + 10;
  const above = rect.top - ph - 10;
  const flip = below + ph > window.innerHeight - 8 && above > 0;
  popover.style.left = `${left}px`;
  popover.style.top = `${flip ? above : below}px`;
  popover.classList.toggle("tooltip-popover--above", flip);
  const arrowLeft = Math.max(12, Math.min(pw - 12, rect.left + rect.width / 2 - left));
  popover.style.setProperty("--arrow-left", `${arrowLeft}px`);
}

function show(el, entry) {
  initTooltips();
  popover.innerHTML = renderEntryHtml(entry);
  popover.style.setProperty("--accent", entry.color || "var(--ink-2)");
  popover.hidden = false;
  currentTarget = el;
  position(el);
}

// Attache un cadre dédié à `el`. `entryProvider` est appelé à l'ouverture (contenu dynamique
// possible, ex. valeur en direct) et doit renvoyer { what, crypto, storage?, why, color? }.
export function attachTooltip(el, entryProvider) {
  initTooltips();
  el.tabIndex = el.tabIndex ?? 0;
  const open = () => show(el, entryProvider());
  el.addEventListener("mouseenter", open);
  el.addEventListener("focus", open);
  el.addEventListener("mouseleave", scheduleHide);
  el.addEventListener("blur", scheduleHide);
}

export function closeAllTooltips() {
  if (popover) popover.hidden = true;
  currentTarget = null;
}
