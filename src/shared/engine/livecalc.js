// Calculs en direct (§10) : affichage des valeurs réelles calculées à partir des entrées du
// scénario, au format octets abrégés (§5.4), avec bouton Copier et survol pour la valeur complète.
import { bytesToHex } from "../crypto/bytes.js";
import { attachTooltip } from "./tooltip.js";
import { keyColor } from "./scene.js";

export function formatBytesAbbrev(bytes) {
  const hex = bytesToHex(bytes);
  const grouped = hex.replace(/(..)(?=(..)+$)/g, "$1 ").trim();
  if (bytes.length <= 8) return grouped;
  const groups = grouped.split(" ");
  return `${groups.slice(0, 2).join(" ")} … ${groups.slice(-2).join(" ")}`;
}

function copyToClipboard(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).catch(() => {});
  }
}

// field : { label, bytes: Uint8Array, keyId?: string, note?: string }
function renderField(container, field) {
  const wrap = document.createElement("div");
  wrap.className = "calc-field";
  const label = document.createElement("span");
  label.className = "calc-label";
  label.textContent = field.label;
  wrap.appendChild(label);

  const value = document.createElement("span");
  value.className = "bytes-abbrev calc-value";
  if (field.keyId) {
    value.classList.add("key", `key--${field.keyId}`);
    value.style.color = keyColor(field.keyId);
  }
  value.textContent = formatBytesAbbrev(field.bytes);
  attachTooltip(value, () => ({
    what: `Valeur complète (${field.bytes.length} octets) :`,
    crypto: bytesToHex(field.bytes),
    why: field.note || "",
  }));
  wrap.appendChild(value);

  const size = document.createElement("span");
  size.className = "calc-size";
  size.textContent = `${field.bytes.length} o`;
  wrap.appendChild(size);

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "copy-btn";
  copyBtn.textContent = "Copier";
  copyBtn.addEventListener("click", () => copyToClipboard(bytesToHex(field.bytes)));
  wrap.appendChild(copyBtn);

  container.appendChild(wrap);
}

export function renderCalcPanel(container, step, ctx) {
  container.innerHTML = "";
  if (!step.compute) {
    container.textContent = "Aucun calcul pour cette étape.";
    return;
  }
  const fields = step.compute(ctx) || [];
  for (const field of fields) renderField(container, field);
}
