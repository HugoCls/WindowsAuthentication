// Sélecteur de situation (§5.18) : un menu déroulant maison, à la place du <select> nu, pour que
// le choix d'une situation montre ce qu'on choisit, sections nommées (groupes, §5.18), titre,
// phrase de description et priorité par entrée, et aperçu en français courant dans la colonne de
// droite au survol d'une entrée, avant même de l'ouvrir.
//
// Motif ARIA listbox : bouton (aria-haspopup="listbox", aria-expanded) + conteneur role="listbox"
// contenant des role="group" nommés et des role="option". Le focus se déplace sur les options
// (tabindex -1 + focus()), jamais une liste parcourue « au clavier virtuel » seulement.
import { SVG_NS } from "./svg.js";
import { chevronIcon, checkIcon } from "./icons.js";

function iconSvg(iconFn, size = 16) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.appendChild(iconFn("currentColor", 24));
  return svg;
}

function elp(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const c of children) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  return e;
}

let pickerSeq = 0;

// `config` : { groups, currentId, onSelect(id), onPreview(scenario), onPreviewEnd() }.
// Retourne l'élément racine, à insérer dans un champ de la barre du haut (§5.16).
export function renderScenarioPicker(config) {
  const { groups, currentId, onSelect, onPreview, onPreviewEnd } = config;
  const uid = `picker-${++pickerSeq}`;
  const all = groups.flatMap((g) => g.scenarios);
  const current = all.find((s) => s.id === currentId) || all[0];

  const root = elp("div", { class: "picker" });
  const trigger = elp("button", {
    class: "picker-trigger",
    type: "button",
    id: `${uid}-trigger`,
    "aria-haspopup": "listbox",
    "aria-expanded": "false",
    "aria-controls": `${uid}-menu`,
  });
  const valueEl = elp("span", { class: "picker-value" }, [current ? current.title : ", "]);
  trigger.appendChild(valueEl);
  // Le groupe de la situation courante s'affiche à côté de la légende « Situation » du champ
  // (buildField dans main.js), pas dans ce bouton : le bouton ne porte que le titre (§5.18).
  trigger.appendChild(elp("span", { class: "picker-chevron" }, [iconSvg(chevronIcon, 14)]));
  root.appendChild(trigger);
  // Le <label> du champ (§5.16) doit pointer sur un élément étiquetable : le bouton, pas la div.
  root.dataset.labelFor = trigger.id;

  const menu = elp("div", { class: "picker-menu", id: `${uid}-menu`, role: "listbox", "aria-label": "Situation" });
  menu.hidden = true;
  const options = [];

  for (const group of groups) {
    const section = elp("div", { class: "picker-group", role: "group", "aria-label": group.label });
    const head = elp("div", { class: "picker-group-head" });
    head.appendChild(elp("span", { class: "picker-group-label" }, [group.label]));
    if (group.hint) head.appendChild(elp("span", { class: "picker-group-hint" }, [group.hint]));
    section.appendChild(head);

    for (const s of group.scenarios) {
      const selected = s.id === current?.id;
      const opt = elp("div", {
        class: `picker-option${selected ? " selected" : ""}`,
        role: "option",
        tabindex: "-1",
        "aria-selected": selected ? "true" : "false",
      });
      const headRow = elp("div", { class: "picker-option-head" });
      headRow.appendChild(elp("span", { class: "picker-option-title" }, [s.title]));
      headRow.appendChild(elp("span", { class: "picker-prio" }, [s.priority]));
      opt.appendChild(headRow);
      if (s.description) opt.appendChild(elp("span", { class: "picker-option-desc" }, [s.description]));
      const mark = elp("span", { class: "picker-check" }, [iconSvg(checkIcon, 14)]);
      opt.appendChild(mark);

      opt.addEventListener("click", () => choose(s));
      // Survoler une entrée montre son aperçu dans la colonne de droite (§5.18) : on lit ce que
      // fait une situation avant de la choisir, sans perdre celle qu'on regardait si on renonce.
      opt.addEventListener("mouseenter", () => {
        focusOption(options.indexOf(opt), false);
        if (onPreview) onPreview(s);
      });
      opt.addEventListener("focus", () => {
        if (onPreview) onPreview(s);
      });
      options.push(opt);
      opt.dataset.scenarioId = s.id;
      section.appendChild(opt);
    }
    menu.appendChild(section);
  }

  // Les pastilles P1/P2/P3 ne parlent pas d'elles-mêmes : une ligne en pied de menu dit ce
  // qu'elles signifient (retour utilisateur du 5 décembre 2026, §5.18). C'est l'ordre de
  // construction du projet (§6), qui fait aussi un ordre de lecture conseillé.
  menu.appendChild(
    elp("div", { class: "picker-legend" }, [
      "P1 à P3 : ordre de lecture conseillé, P1 les échanges de base, P2 les attaques courantes, P3 les cas avancés.",
    ])
  );
  root.appendChild(menu);

  function focusOption(index, moveFocus = true) {
    if (index < 0 || index >= options.length) return;
    for (const [i, o] of options.entries()) o.classList.toggle("active", i === index);
    if (moveFocus) options[index].focus();
  }

  function activeIndex() {
    const i = options.findIndex((o) => o.classList.contains("active"));
    if (i >= 0) return i;
    return Math.max(0, options.findIndex((o) => o.getAttribute("aria-selected") === "true"));
  }

  function open() {
    if (!menu.hidden) return;
    menu.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    root.classList.add("open");
    focusOption(activeIndex());
    // Ajouté au prochain tour de boucle : sinon le clic qui vient d'ouvrir le menu le refermerait.
    // Le menu peut déjà avoir été refermé d'ici là (clavier) : on ne pose rien dans ce cas.
    setTimeout(() => {
      if (!menu.hidden) document.addEventListener("pointerdown", onOutside, true);
    }, 0);
  }

  function close(focusTrigger = true) {
    if (menu.hidden) return;
    menu.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
    root.classList.remove("open");
    document.removeEventListener("pointerdown", onOutside, true);
    if (onPreviewEnd) onPreviewEnd();
    if (focusTrigger) trigger.focus();
  }

  function onOutside(e) {
    // Le menu peut avoir été détruit avec la barre du haut pendant qu'il était ouvert : on retire
    // alors l'écouteur plutôt que de garder une référence à un élément hors du document.
    if (!root.isConnected) {
      document.removeEventListener("pointerdown", onOutside, true);
      return;
    }
    if (!root.contains(e.target)) close(false);
  }

  function choose(s) {
    menu.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
    root.classList.remove("open");
    document.removeEventListener("pointerdown", onOutside, true);
    if (s.id !== current?.id) onSelect(s.id);
    else if (onPreviewEnd) onPreviewEnd();
  }

  // Repasser sur le bouton après avoir survolé une entrée rend l'aperçu à la situation courante
  // (c'est `onPreviewEnd` qui décide : voir restoreSituationPanel dans main.js).
  trigger.addEventListener("mouseenter", () => {
    if (onPreviewEnd) onPreviewEnd();
  });
  trigger.addEventListener("click", () => (menu.hidden ? open() : close()));
  trigger.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      open();
    }
  });

  menu.addEventListener("keydown", (e) => {
    const i = activeIndex();
    if (e.key === "ArrowDown") {
      e.preventDefault();
      focusOption(Math.min(options.length - 1, i + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      focusOption(Math.max(0, i - 1));
    } else if (e.key === "Home") {
      e.preventDefault();
      focusOption(0);
    } else if (e.key === "End") {
      e.preventDefault();
      focusOption(options.length - 1);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      const id = options[i] && options[i].dataset.scenarioId;
      const s = all.find((x) => x.id === id);
      if (s) choose(s);
    } else if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if (e.key === "Tab") {
      close(false);
    }
  });
  // Quitter le menu à la souris rend la colonne de droite à l'étape survolée (§5.17), comme
  // quitter le champ Situation lui-même.
  menu.addEventListener("mouseleave", () => {
    if (!menu.hidden && onPreviewEnd) onPreviewEnd();
  });

  return root;
}
