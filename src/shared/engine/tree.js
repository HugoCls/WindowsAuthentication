// Arbre de dérivation des clés (§9). La structure (nœuds, positions, arêtes) est fournie par
// le scénario (scenario.keyTree) ; ce module ne fait que la mettre en forme et gérer l'estompage.
import { KEY_REGISTRY } from "../model/keys.js";
import { keyColor, svgEl } from "./scene.js";
import { keyIcon } from "./icons.js";
import { attachTooltip } from "./tooltip.js";

const TREE_NATURE = {
  symmetric: "symétrique",
  private: "privée",
  ephemeral: "éphémère",
  password: "humaine",
  stored: "stockée",
};

const ROW_HEIGHT = 76;
const TOP_MARGIN = 36;
const COL_MARGIN = 8; // marge horizontale à l'intérieur de chaque colonne
const NODE_HALF_HEIGHT = 18; // nœud sur 2 lignes (§9 révisé) : plus grand que l'ancien nœud 1 ligne (14)
const LINE_HEIGHT = 13;

// Position en grille logique (col, row) plutôt qu'en pixels fixes : la largeur réelle du
// panneau (§5.8, 320px) varie peu mais les libellés sont longs, donc la mise en page se calcule
// à partir de la largeur disponible pour ne jamais chevaucher ni déborder.
function layoutPositions(nodes, width) {
  const numCols = Math.max(1, ...nodes.map((n) => (n.col || 0) + 1));
  const colWidth = width / numCols;
  const positions = new Map();
  for (const node of nodes) {
    const col = node.col || 0;
    const row = node.row || 0;
    positions.set(node.id, {
      cx: colWidth * col + colWidth / 2,
      cy: TOP_MARGIN + row * ROW_HEIGHT,
      w: colWidth - COL_MARGIN * 2,
    });
  }
  return positions;
}

// Avant §9 (révisé) : un nœud trop étroit pour son libellé le tronquait sur une seule ligne
// (« Mot de passe d'a… »), illisible sans survoler longuement pour voir le <title> complet.
// Un nœud peut désormais occuper jusqu'à deux lignes ; au-delà, seule la dernière est tronquée.
function wrapLines(text, maxWidth, maxLines = 2) {
  const maxChars = Math.max(6, Math.floor((maxWidth - 44) / 6.3));
  if (text.length <= maxChars) return [text];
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
  if (lines.join(" ").length < text.length) {
    const last = lines[lines.length - 1];
    lines[lines.length - 1] = last.length > 1 ? last.slice(0, Math.max(1, maxChars - 1)) + "…" : last;
  }
  return lines.slice(0, maxLines);
}

// `treeCtx` (facultatif) permet à un scénario de déclarer son arbre sous forme de fonction, pour
// que les nœuds suivent la variante choisie (la clé d'alice est NT, AES128 ou AES256 selon
// l'etype, et l'arbre affichait jusqu'au 11 décembre 2026 une nuance figée, donc fausse pour
// deux des trois variantes).
export function renderTree(container, scenario, activeKeyIds, treeCtx, onNodeClick) {
  container.innerHTML = "";
  const tree = typeof scenario.keyTree === "function" ? scenario.keyTree(treeCtx) : scenario.keyTree;
  if (!tree) {
    container.textContent = "Arbre non disponible pour cette situation.";
    return;
  }
  const width = Math.max(container.clientWidth || 280, 240);
  const positions = layoutPositions(tree.nodes, width);
  const maxRow = Math.max(0, ...tree.nodes.map((n) => n.row || 0));
  const height = TOP_MARGIN + maxRow * ROW_HEIGHT + 32;
  const svg = svgEl("svg", { class: "key-tree", viewBox: `0 0 ${width} ${height}`, width, height });

  const active = new Set(activeKeyIds);

  for (const edge of tree.edges) {
    const from = positions.get(edge.from);
    const to = positions.get(edge.to);
    if (!from || !to) continue;
    // Deux relations à ne pas confondre (§9) : une arête pleine dit « dérive de », une arête en
    // pointillé dit « est scellée sous » (la clé cible est aléatoire, elle est seulement rangée
    // chiffrée sous la clé source : hbootkey, clé LSA, PEK, secrets LSA).
    const isWrap = edge.kind === "wrap";
    const line = svgEl("line", {
      x1: from.cx,
      y1: from.cy + NODE_HALF_HEIGHT,
      x2: to.cx,
      y2: to.cy - NODE_HALF_HEIGHT,
      stroke: "var(--line)",
      "stroke-width": 1,
      ...(isWrap ? { "stroke-dasharray": "4 3" } : {}),
    });
    svg.appendChild(line);
    if (edge.label) {
      const label = svgEl("text", {
        class: "tree-edge-label",
        x: (from.cx + to.cx) / 2 + 6,
        y: (from.cy + to.cy) / 2,
      });
      label.textContent = edge.label;
      svg.appendChild(label);
    }
  }

  for (const node of tree.nodes) {
    const key = KEY_REGISTRY[node.keyId];
    const color = key ? keyColor(node.keyId) : "var(--ink-2)";
    const isActive = active.has(node.keyId);
    const labelText = node.label || (key ? key.name : node.keyId);
    const pos = positions.get(node.id);
    const g = svgEl("g", {
      class: `key-node-group key key--${node.keyId}${isActive ? "" : " dimmed"}`,
      transform: `translate(${pos.cx},${pos.cy})`,
    });
    const w = pos.w;
    g.appendChild(
      svgEl("rect", {
        class: "key-node",
        x: -w / 2,
        y: -NODE_HALF_HEIGHT,
        width: w,
        height: NODE_HALF_HEIGHT * 2,
        rx: 5,
        fill: color,
        "fill-opacity": 0.14,
        stroke: color,
      })
    );
    const glyphG = keyIcon(color, 18);
    glyphG.setAttribute("transform", `translate(${-w / 2 + 6},-9)`);
    g.appendChild(glyphG);
    const lines = wrapLines(labelText, w, 2);
    const label = svgEl("text", { class: "key-node-label", x: -w / 2 + 28, "text-anchor": "start" });
    const startY = lines.length === 1 ? 4 : 4 - LINE_HEIGHT / 2;
    lines.forEach((line, i) => {
      const tspan = svgEl("tspan", { x: -w / 2 + 28, y: startY + i * LINE_HEIGHT });
      tspan.textContent = line;
      label.appendChild(tspan);
    });
    g.appendChild(label);
    if (lines.some((line) => line.endsWith("…"))) {
      const titleEl = svgEl("title");
      titleEl.textContent = labelText;
      g.appendChild(titleEl);
    }
    // Chaque nœud dit au survol ce qu'il est par rapport au secret racine (§5.19) : c'est le sens
    // même de cet arbre (§9, un mot de passe donne plusieurs clés, les clés de session aucune).
    // Et depuis le 5 décembre 2026, où cette clé est stockée (demande en session) : c'est l'autre
    // question qu'on se pose devant un arbre de clés, « celle-là, je la trouve où ? ». La réponse
    // est souvent « nulle part », et c'est justement ce qu'il faut savoir.
    if (key) {
      attachTooltip(g, () => ({
        what: `${key.name}, ${key.size}, clé ${TREE_NATURE[key.nature] || key.nature}.`,
        crypto: key.origin ? `Origine : ${key.origin}.` : "",
        storage: key.storage ? `Stockage : ${key.storage}` : "",
        why: key.secret || "",
        color,
      }));
    }
    if (onNodeClick) {
      g.style.cursor = "pointer";
      g.addEventListener("click", () => onNodeClick(node));
    }
    svg.appendChild(g);
  }

  container.appendChild(svg);
}
