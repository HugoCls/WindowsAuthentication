// Petit utilitaire SVG partagé par icons.js, scene.js, tree.js et legend.js (évite un cycle
// d'imports entre scene.js et icons.js).
export const SVG_NS = "http://www.w3.org/2000/svg";

export function svgEl(tag, attrs = {}, children = []) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  for (const c of children) el.appendChild(c);
  return el;
}
