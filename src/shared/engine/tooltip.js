// Cadres dédiés qui s'affichent dynamiquement au survol ou au focus clavier (§5.8) : restent
// ouverts quand le pointeur y entre, pour pouvoir cliquer les liens qu'ils contiennent.
import { resolveLinks } from "../model/docs.js";

let popover = null;
let hideTimer = null;
let currentTarget = null;
// Écran tactile (pas de survol possible) : une seule déclaration pour tout le projet, les noms
// de premier niveau devant être uniques dans le bundle (§3).
export const COARSE_POINTER =
  typeof window !== "undefined" && window.matchMedia ? window.matchMedia("(hover: none)") : { matches: false };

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
  // Un affichage annule une fermeture déjà programmée : sans cela, le `mouseleave` d'un survol
  // précédent (ou d'un passage rapide sur la ligne) laissait un minuteur en attente, qui cachait
  // la nouvelle info-bulle ~150 ms après son ouverture, pointeur pourtant resté sur l'élément.
  // C'est ce qui rendait l'affichage des détails instable sur les lignes de la carte (§17.2).
  cancelHide();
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
  if (!COARSE_POINTER.matches) {
    el.addEventListener("mouseenter", open);
    el.addEventListener("focus", open);
    el.addEventListener("mouseleave", scheduleHide);
    el.addEventListener("blur", scheduleHide);
  }
  // Écran tactile : il n'y a pas de survol, et le focus au doigt n'est pas garanti d'un
  // navigateur à l'autre. Un appui ouvre donc le cadre, un second le referme, et un appui
  // ailleurs aussi (demande du 12 décembre 2026, passe mobile). La requête média `hover: none`
  // est fausse sur un bureau : la vue PC ne change pas.
  if (COARSE_POINTER.matches) {
    // Écran tactile : aucun gestionnaire de survol, et c'est l'appui seul qui commande. Un appui
    // sur un écran tactile produit malgré tout une séquence de compatibilité souris qui se
    // termine par un `mouseleave` : branchés comme sur bureau, le focus ouvrait le cadre et ce
    // `mouseleave` le refermait 150 ms plus tard, si bien que rien ne restait affiché (mesuré au
    // protocole DevTools le 12 décembre 2026). L'état est en plus relevé au `pointerdown`, donc
    // avant le `focus` que l'appui provoque, pour qu'un second appui referme vraiment.
    let wasOpen = false;
    el.addEventListener("pointerdown", () => {
      wasOpen = currentTarget === el && !popover.hidden;
    });
    el.addEventListener("click", () => {
      cancelHide();
      if (wasOpen) {
        popover.hidden = true;
        currentTarget = null;
      } else {
        open();
      }
    });
  }
}

// Un appui en dehors referme le cadre ouvert au doigt.
if (typeof document !== "undefined") {
  document.addEventListener(
    "click",
    (e) => {
      if (!COARSE_POINTER.matches || !popover || popover.hidden) return;
      if (currentTarget && (currentTarget === e.target || currentTarget.contains(e.target))) return;
      if (popover.contains(e.target)) return;
      popover.hidden = true;
      currentTarget = null;
    },
    true
  );
}

export function closeAllTooltips() {
  cancelHide();
  if (popover) popover.hidden = true;
  currentTarget = null;
}
