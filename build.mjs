#!/usr/bin/env node
// Assemble src/ et vendor/ en pages autonomes dans dist/ (§3, §15) : une page d'accueil en
// constellation et une page par endpoint (documentation). Zéro dépendance npm, aucune requête
// réseau à l'exécution.
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { join, dirname, extname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(fileURLToPath(import.meta.url));
const SRC = join(ROOT, "src");
const VENDOR = join(ROOT, "vendor");
const DIST = join(ROOT, "dist");

function read(path) {
  return readFileSync(path, "utf8");
}

function walk(dir, exts) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...walk(full, exts));
    else if (exts.includes(extname(entry))) out.push(full);
  }
  return out;
}

// Retire les lignes import/export (build.mjs les concatène, §3). Les lignes `export function`,
// `export const`, `export { ... }`, multi-lignes import { ... } from "..." sont gérées.
function stripModuleSyntax(code) {
  // import { a, b,\n  c } from "...";  (import multi-lignes)
  code = code.replace(/^import\s*\{[^}]*\}\s*from\s*["'][^"']*["'];?\s*$/gm, "");
  code = code.replace(/^import\s+[^\n;]+;?\s*$/gm, "");
  code = code.replace(/^export\s+\{[^}]*\};?\s*$/gm, "");
  code = code.replace(/^export\s+(function|class|const|let|var)\s+/gm, "$1 ");
  return code;
}

// --- Ordres de concaténation (dépendances d'abord) --------------------------------------------
// Les noms exportés sont uniques dans tout le projet, vérifié par tests/scenarios.test.mjs et par
// la revue manuelle : deux pages peuvent partager shared/, mais une même page ne doit jamais
// concaténer deux fois le même nom.
const SHARED_CRYPTO = [
  "shared/crypto/bytes.js",
  "shared/crypto/crc32.js",
  "shared/crypto/md4.js",
  "shared/crypto/md5.js",
  "shared/crypto/sha1.js",
  "shared/crypto/sha256.js",
  "shared/crypto/sha512.js",
  "shared/crypto/hmac.js",
  "shared/crypto/rc4.js",
  "shared/crypto/des.js",
  "shared/crypto/des3.js",
  "shared/crypto/aes.js",
  "shared/crypto/pbkdf2.js",
  "shared/crypto/dh.js",
  "shared/crypto/rsa.js",
  "shared/crypto/prng.js",
  "shared/crypto/kerberos.js",
  "shared/crypto/ntlm.js",
  "shared/crypto/winstores.js",
  "shared/crypto/winlsa.js",
  "shared/crypto/windpapi.js",
];

const SHARED_MODEL = [
  "shared/model/keys.js",
  "shared/model/demoKeys.js",
  "shared/model/docs.js",
  "shared/model/glossary.js",
  "shared/model/latex.js",
];

// Partie partagée par la page d'accueil et par les endpoints : registre des endpoints, utilitaire
// SVG et icônes. La page d'accueil n'a besoin de rien d'autre (ni KaTeX, ni moteur, ni thème :
// elle est en ciel de nuit quoi qu'il arrive depuis le 5 décembre 2026, §16).
const SHARED_HUB = ["shared/endpoints.js", "shared/engine/svg.js", "shared/engine/icons.js"];

const SHARED_ENGINE = [
  "shared/engine/tooltip.js",
  "shared/engine/scene.js",
  "shared/engine/legend.js",
  "shared/engine/tree.js",
  "shared/engine/toggles.js",
  "shared/engine/picker.js",
  "shared/engine/livecalc.js",
  "shared/engine/storemap.js",
  "shared/engine/cards.js",
];

const SHARED_APP = [...SHARED_CRYPTO, ...SHARED_MODEL, ...SHARED_HUB, "shared/theme.js", "shared/scenarioUtils.js", ...SHARED_ENGINE, "shared/app.js"];

const ENDPOINT_JS = {
  authentification: [
    "endpoints/authentification/scenarios/kerberos/variants.js",
    "endpoints/authentification/scenarios/kerberos/delegation-common.js",
    "endpoints/authentification/scenarios/kerberos/smb-access.js",
    "endpoints/authentification/scenarios/kerberos/tgt-logon.js",
    "endpoints/authentification/scenarios/kerberos/kerberoasting.js",
    "endpoints/authentification/scenarios/kerberos/asrep-roasting.js",
    "endpoints/authentification/scenarios/kerberos/unconstrained-delegation.js",
    "endpoints/authentification/scenarios/kerberos/constrained-delegation.js",
    "endpoints/authentification/scenarios/kerberos/rbcd.js",
    "endpoints/authentification/scenarios/ntlm/smb-domain.js",
    "endpoints/authentification/scenarios/ntlm/smb-local.js",
    "endpoints/authentification/scenarios/ntlm/pass-the-hash.js",
    "endpoints/authentification/scenarios/certs/enrollment.js",
    "endpoints/authentification/scenarios/certs/pkinit-logon.js",
    "endpoints/authentification/scenarios/index.js",
    "endpoints/authentification/endpoint.js",
  ],
  secrets: [
    "endpoints/secrets/map.js",
    "endpoints/secrets/protections.js",
    "endpoints/secrets/scenarios/sam/stockage-local.js",
    "endpoints/secrets/scenarios/lsa/secrets-lsa.js",
    "endpoints/secrets/scenarios/lsa/cache-domaine.js",
    "endpoints/secrets/scenarios/dpapi/master-key.js",
    "endpoints/secrets/scenarios/dpapi/system-keys.js",
    "endpoints/secrets/scenarios/ntds/ntds-common.js",
    "endpoints/secrets/scenarios/ntds/ntds-file.js",
    "endpoints/secrets/scenarios/ntds/ntds-dcsync.js",
    "endpoints/secrets/scenarios/ntds/ntds-laps.js",
    "endpoints/secrets/scenarios/index.js",
    "endpoints/secrets/endpoint.js",
  ],
};

// Une page = un fichier autonome de dist/. `boot` est l'amorce ajoutée après le bundle : c'est
// elle qui dit au moteur partagé quelle documentation rendre (§15).
const PAGES = [
  {
    out: "index.html",
    title: "Anatomie de Windows, documentations",
    js: [...SHARED_HUB, "hub/hub.js"],
    boot: "startHub();",
    css: ["shared/styles/tokens.css", "hub/hub.css"],
    katex: false,
  },
  {
    out: "authentification.html",
    title: "Anatomie de l'authentification AD",
    js: [...SHARED_APP, ...ENDPOINT_JS.authentification],
    boot: "startApp(ENDPOINT_AUTHENTIFICATION);",
    css: ["shared/styles/tokens.css", "shared/styles/layout.css", "shared/styles/components.css", "shared/styles/storemap.css", "shared/styles/cards.css"],
    katex: true,
  },
  {
    out: "secrets.html",
    title: "Anatomie des secrets dans Windows",
    js: [...SHARED_APP, ...ENDPOINT_JS.secrets],
    boot: "startApp(ENDPOINT_SECRETS);",
    css: ["shared/styles/tokens.css", "shared/styles/layout.css", "shared/styles/components.css", "shared/styles/storemap.css", "shared/styles/cards.css"],
    katex: true,
  },
];

// Vérifie que chaque .js de src/ est utilisé par au moins une page, et qu'aucune page ne
// concatène deux fois le même fichier : un fichier oublié casse le bundle (référence non
// définie), un doublon le casse aussi (redéclaration), sans erreur visible au build.
function checkJsListsComplete() {
  const onDisk = walk(SRC, [".js"])
    .map((p) => p.slice(SRC.length + 1))
    .sort();
  const used = new Set();
  for (const page of PAGES) {
    const dupes = page.js.filter((f, i) => page.js.indexOf(f) !== i);
    if (dupes.length) throw new Error(`build.mjs : doublons dans la page ${page.out}, ${dupes.join(", ")}`);
    for (const f of page.js) {
      if (!onDisk.includes(f)) throw new Error(`build.mjs : page ${page.out} liste ${f}, absent du disque`);
      used.add(f);
    }
  }
  const unused = onDisk.filter((f) => !used.has(f));
  if (unused.length) throw new Error(`build.mjs : fichiers de src/ utilisés par aucune page, ${unused.join(", ")}`);
}

// Les modules d'une page finissent concaténés dans un seul script : deux déclarations de premier
// niveau du même nom et tout s'arrête au chargement, page entièrement blanche. C'est arrivé le
// 5 décembre 2026 (un `const K` dans sha512.js, déjà pris par sha256.js), d'où ce garde-fou :
// le build échoue au lieu de produire une page cassée.
function checkUniqueTopLevelNames(page, script) {
  const re = /^(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)/gm;
  const seen = new Set();
  const dupes = new Set();
  let m;
  while ((m = re.exec(script))) {
    if (seen.has(m[1])) dupes.add(m[1]);
    seen.add(m[1]);
  }
  if (dupes.size) {
    throw new Error(
      `build.mjs : noms de premier niveau déclarés deux fois dans ${page.out} : ${[...dupes].join(", ")}. ` +
        "Les noms doivent être uniques dans tout le projet (§3)."
    );
  }
}

function buildPageScript(page) {
  const parts = page.js.map((rel) => {
    const path = join(SRC, rel);
    if (!existsSync(path)) throw new Error(`build.mjs : fichier manquant ${rel}`);
    return `// --- ${rel} ---\n` + stripModuleSyntax(read(path));
  });
  const script = parts.join("\n\n") + `\n\n// --- amorce de page ---\n${page.boot}\n`;
  checkUniqueTopLevelNames(page, script);
  return script;
}

function toBase64(path) {
  return readFileSync(path).toString("base64");
}

// Réécrit katex.min.css : ne conserve que les @font-face pour lesquelles un .woff2 est présent
// dans vendor/katex/fonts/, en les intégrant en base64 (aucune requête réseau, §3).
function buildKatexCss() {
  const css = read(join(VENDOR, "katex", "katex.min.css"));
  const fontsDir = join(VENDOR, "katex", "fonts");
  const available = new Set(readdirSync(fontsDir).map((f) => f.replace(/\.woff2$/, "")));

  return css.replace(/@font-face\{[^}]*\}/g, (block) => {
    const m = block.match(/url\(fonts\/([^)]+?)\.woff2\)/);
    if (!m || !available.has(m[1])) return ""; // police non embarquée : on retire la règle
    const b64 = toBase64(join(fontsDir, `${m[1]}.woff2`));
    const newSrc = `src:url(data:font/woff2;base64,${b64}) format("woff2")`;
    return block.replace(/src:url\([^)]*\)[^;}]*(;url\([^)]*\)[^;}]*)*/, newSrc);
  });
}

function buildAtkinsonFontsCss() {
  const nextB64 = toBase64(join(VENDOR, "fonts", "AtkinsonHyperlegibleNext.woff2"));
  const monoB64 = toBase64(join(VENDOR, "fonts", "AtkinsonHyperlegibleMono.woff2"));
  // Police variable (axe wght 200-800) : une seule ressource, deux règles @font-face
  // (400 et 600) qui pointent vers la même donnée, le navigateur choisit l'instance (§5.3).
  return `
@font-face{font-family:"Atkinson Hyperlegible Next";font-weight:400;font-style:normal;src:url(data:font/woff2;base64,${nextB64}) format("woff2")}
@font-face{font-family:"Atkinson Hyperlegible Next";font-weight:600;font-style:normal;src:url(data:font/woff2;base64,${nextB64}) format("woff2")}
@font-face{font-family:"Atkinson Hyperlegible Mono";font-weight:400;font-style:normal;src:url(data:font/woff2;base64,${monoB64}) format("woff2")}
@font-face{font-family:"Atkinson Hyperlegible Mono";font-weight:600;font-style:normal;src:url(data:font/woff2;base64,${monoB64}) format("woff2")}
`;
}

// Génère les variables CSS --id (id avec _ -> -) pour chaque clé du registre (§4.2), à partir
// de keys.js (source de vérité), pour les deux thèmes.
async function buildKeyColorVars() {
  const { KEY_REGISTRY } = await import(join(SRC, "shared", "model", "keys.js"));
  const light = [];
  const dark = [];
  for (const [id, key] of Object.entries(KEY_REGISTRY)) {
    const varName = `--${id.replace(/_/g, "-")}`;
    light.push(`    ${varName}: ${key.light};`);
    dark.push(`    ${varName}: ${key.dark};`);
  }
  return { light: light.join("\n"), dark: dark.join("\n") };
}

async function buildCss(page) {
  const { light, dark } = await buildKeyColorVars();
  const sheets = page.css.map((rel) => read(join(SRC, rel)));
  const filled = sheets.map((css) =>
    css
      .replace("/* __KEY_COLORS_LIGHT__ */", light)
      .replace("/* __KEY_COLORS_DARK__ */", dark)
      .replace("/* __KEY_COLORS_DARK_MANUAL__ */", dark)
  );
  const extras = [buildAtkinsonFontsCss()];
  if (page.katex) extras.push(buildKatexCss());
  return [...filled, ...extras].join("\n\n");
}

async function main() {
  checkJsListsComplete();
  const template = read(join(SRC, "index.template.html"));
  const katexJs = read(join(VENDOR, "katex", "katex.min.js"));

  if (!existsSync(DIST)) {
    const { mkdirSync } = await import("node:fs");
    mkdirSync(DIST, { recursive: true });
  }

  for (const page of PAGES) {
    const html = template
      .replace("__TITLE__", page.title)
      .replace("/* __CSS__ */", await buildCss(page))
      .replace("/* __KATEX_JS__ */", page.katex ? katexJs : "")
      .replace("/* __APP_JS__ */", buildPageScript(page));
    const outPath = join(DIST, page.out);
    writeFileSync(outPath, html, "utf8");
    const sizeMb = (statSync(outPath).size / (1024 * 1024)).toFixed(2);
    console.log(`dist/${page.out} généré (${sizeMb} Mo).`);
    if (Number(sizeMb) > 2) console.warn(`Attention : ${page.out} dépasse 2 Mo, au-delà de la cible du §3.`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
