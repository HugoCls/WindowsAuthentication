// Bascule clair/sombre manuelle (§5.12), partagée par la page d'accueil et par les endpoints
// (§15) : l'emporte sur prefers-color-scheme dans les deux sens (voir tokens.css, data-theme).
// null = suit le système. Le choix est mémorisé dans localStorage, avec repli silencieux si le
// stockage est indisponible (ouverture en file://, navigation privée) : la bascule reste alors
// active pour la session mais ne survit pas à un rechargement.
let manualTheme = loadSavedTheme();

function loadSavedTheme() {
  try {
    const v = localStorage.getItem("theme-override");
    return v === "dark" || v === "light" ? v : null;
  } catch {
    return null;
  }
}

function saveTheme(v) {
  try {
    if (v) localStorage.setItem("theme-override", v);
    else localStorage.removeItem("theme-override");
  } catch {
    /* pas de persistance possible */
  }
}

export function effectiveTheme() {
  if (manualTheme) return manualTheme;
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function applyThemeAttr() {
  if (manualTheme) document.documentElement.setAttribute("data-theme", manualTheme);
  else document.documentElement.removeAttribute("data-theme");
}

// Bascule vers l'autre thème et renvoie celui qui s'applique désormais.
export function toggleManualTheme() {
  manualTheme = effectiveTheme() === "dark" ? "light" : "dark";
  saveTheme(manualTheme);
  applyThemeAttr();
  return manualTheme;
}
