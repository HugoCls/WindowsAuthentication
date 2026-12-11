// Secrets, NTDS.dit : première voie d'accès, le fichier copié hors ligne (§15.4). Il faut deux
// pièces, la base NTDS.dit et la ruche SYSTEM du contrôleur (qui porte le bootkey), puis toute la
// chaîne se refait localement : bootkey, PEK, deux couches, attribut. C'est la voie d'une
// sauvegarde, d'un cliché de volume (VSS) ou d'une copie à froid.
import {
  NTDS_TOGGLES,
  NTDS_KEY_TREE,
  PHASE_NTDS_ECRITURE,
  PHASE_NTDS_GEN,
  PHASE_NTDS_LECTURE,
  ntdsContext,
  ntdsStepAttributeContent,
  ntdsStepBootkeyDc,
  ntdsStepDirectory,
  ntdsStepBootkeyLevel1,
  ntdsStepKrbtgt,
  ntdsStepPekRandom,
  ntdsStepPekSealed,
  ntdsStepPekUnderBootkey,
  ntdsStepReversible,
  ntdsStepTwoLayers,
} from "./ntds-common.js";

export const scenarioNtdsFile = {
  id: "secrets-ntds-fichier",
  mode: "ntds",
  title: "Accès au fichier NTDS.dit",
  description: "Le fichier copié hors ligne : NTDS.dit et la ruche SYSTEM, puis tout se déchiffre en local.",
  priority: "P1",
  group: "aurepos",
  isDefault: true,
  overview: {
    intro:
      "Première façon d'obtenir les secrets du domaine : copier la base elle-même. Mais le fichier NTDS.dit ne suffit pas, il faut aussi la ruche SYSTEM du contrôleur, car c'est elle qui porte le bootkey. Avec les deux, toute la chaîne de déchiffrement se rejoue ailleurs, sans le contrôleur d'origine.",
    steps: [
      "Il faut réunir deux pièces : la base NTDS.dit et la ruche SYSTEM du DC (sauvegarde, cliché de volume, copie à froid).",
      "La ruche SYSTEM donne le bootkey, qui déchiffre le PEK, la clé unique du domaine.",
      "Chaque attribut de compte se déchiffre alors en deux couches, PEK puis DES par RID.",
      "On obtient le NT hash, l'historique ou les clés Kerberos, selon l'attribut.",
      "Rien ne dépend du matériel d'origine : la copie s'ouvre n'importe où, n'importe quand.",
    ],
  },

  // La structure de l'annuaire est rendue visible par les acteurs : la base, puis les deux objets
  // qui portent les attributs dont on a besoin (§15.4, demande du 11 décembre 2026).
  actors: [
    { id: "system", label: "Ruche SYSTEM (DC)", family: "machine", icon: "server" },
    { id: "ntds", label: "NTDS.dit (annuaire)", family: "dc", icon: "server" },
    { id: "objdomaine", label: "Objet DC=corp,DC=local", family: "dc", icon: "object" },
    { id: "objcompte", label: "Objet CN=alice", family: "dc", icon: "object" },
    { id: "analyse", label: "Poste d'analyse", family: "alice", icon: "client" },
  ],

  variants: [
    { id: "legacy", label: "RC4 (héritage)" },
    { id: "modern", label: "AES (2016+)" },
  ],
  defaultVariant: "modern",

  toggles: NTDS_TOGGLES,
  keyTree: NTDS_KEY_TREE,

  buildSteps(ctx) {
    const c = ntdsContext(ctx);
    const steps = [];

    steps.push(ntdsStepDirectory(c, "Prérequis"));

    steps.push({
      title: "Deux pièces à réunir",
      phase: "Prérequis",
      phrase:
        "Pour dumper la base hors ligne, il faut deux fichiers : NTDS.dit, et la ruche SYSTEM du contrôleur qui porte son bootkey.",
      detail:
        "La base est verrouillée tant que le service d'annuaire tourne, mais une [[ms_syskey|sauvegarde]], un cliché de volume (VSS) ou une copie à froid la rendent lisible. Le bootkey, lui, n'est pas dans NTDS.dit : il vit dans la ruche SYSTEM, dispersé en clair. Les outils comme secretsdump demandent donc les deux à la fois, une seule pièce ne vaut rien.",
      formula: "\\text{dump hors ligne} \\;=\\; \\mathsf{NTDS.dit} \\;+\\; \\mathsf{ruche\\ SYSTEM}",
      actors: ["system", "ntds"],
      message: null,
      envelopes: [],
      keys: ["bootkey"],
    });

    // Même grammaire que la SAM et le LSA : le secret aléatoire qui préexiste, son scellement,
    // l'écriture de l'attribut, puis la relecture niveau par niveau (§15.1, §15.2).
    steps.push(ntdsStepPekRandom(c, PHASE_NTDS_GEN));
    steps.push(ntdsStepBootkeyDc(c, PHASE_NTDS_GEN));
    steps.push(ntdsStepPekSealed(c, PHASE_NTDS_GEN));
    steps.push(ntdsStepTwoLayers(c, PHASE_NTDS_ECRITURE));
    steps.push(ntdsStepBootkeyLevel1(c, PHASE_NTDS_LECTURE));
    steps.push(ntdsStepPekUnderBootkey(c, PHASE_NTDS_LECTURE));
    steps.push(ntdsStepAttributeContent(c, PHASE_NTDS_LECTURE, { level: true }));
    if (c.reversible) steps.push(ntdsStepReversible(c, PHASE_NTDS_LECTURE));

    steps.push({
      title: "Trois niveaux, deux fichiers",
      phase: PHASE_NTDS_LECTURE,
      phrase:
        "Le premier niveau vient de la ruche SYSTEM, les deux autres du fichier de base. Séparés, ils ne valent rien.",
      detail:
        "Exactement la structure de la SAM sur un poste, avec un magasin cent fois plus précieux : le PEK remplace la clé du magasin, et un seul secret couvre tous les comptes du domaine au lieu des comptes locaux d'une machine. La protection est la même, et elle est structurelle : réunir les deux pièces suffit, il n'y a rien à casser.",
      formula:
        "\\begin{aligned} \\mathsf{SYSTEM}\\ \\text{du DC} &\\rightarrow \\key{bootkey} \\\\ \\mathsf{NTDS.dit},\\ \\mathsf{pekList} &\\rightarrow \\key{pek} \\\\ \\mathsf{NTDS.dit},\\ \\mathsf{attribut} &\\rightarrow \\key{nt_alice} \\end{aligned}",
      actors: ["analyse", "system", "objdomaine", "objcompte"],
      message: null,
      envelopes: [],
      keys: ["bootkey", "pek", "nt_alice"],
    });

    steps.push(ntdsStepKrbtgt("Conséquences"));
    return steps;
  },
};
