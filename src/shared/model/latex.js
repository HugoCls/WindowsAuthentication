// Préprocesseur \key et macros KaTeX (§5.3).
import { KEY_REGISTRY } from "./keys.js";

export const KATEX_MACROS = {
  "\\cat": "\\mathbin{\\Vert}",
};

// `trust` limité à \htmlClass (seule commande HTML utilisée, pour la couleur des clés).
export function katexTrust(context) {
  return context.command === "\\htmlClass";
}

// \htmlClass déclenche un avertissement "strict" même quand `trust` l'autorise (KaTeX lie
// l'extension HTML au mode strict) ; on l'ignore spécifiquement sans désactiver les autres
// vérifications strictes.
export function katexStrict(errorCode) {
  return errorCode === "htmlExtension" ? "ignore" : "warn";
}

const KEY_MACRO_RE = /\\key\{([a-z0-9_]+)\}/g;

// Remplace \key{id} par \htmlClass{key key--id}{symbole}, symbole venant du registre §4.2.
export function preprocessLatex(source) {
  return source.replace(KEY_MACRO_RE, (_match, id) => {
    const key = KEY_REGISTRY[id];
    if (!key) throw new Error(`preprocessLatex: clé inconnue '${id}'`);
    return `\\htmlClass{key key--${id}}{${key.latex}}`;
  });
}

// Rend une formule LaTeX en HTML via KaTeX (déjà chargé en global par dist/index.html,
// ou importé explicitement sous Node pour les tests, voir tests/scenarios.test.mjs).
export function renderLatex(katexLib, source, displayMode = false) {
  return katexLib.renderToString(preprocessLatex(source), {
    displayMode,
    trust: katexTrust,
    macros: { ...KATEX_MACROS },
    strict: katexStrict,
  });
}
