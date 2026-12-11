// Secrets, NTDS.dit : première voie d'accès, le fichier copié hors ligne (§15.4). Il faut deux
// pièces, la base NTDS.dit et la ruche SYSTEM du contrôleur (qui porte le bootkey), puis toute la
// chaîne se refait localement : bootkey, PEK, deux couches, attribut. C'est la voie d'une
// sauvegarde, d'un cliché de volume (VSS) ou d'une copie à froid.
import {
  NTDS_TOGGLES,
  NTDS_KEY_TREE,
  ntdsContext,
  ntdsStepPekRandom,
  ntdsStepPekUnderBootkey,
  ntdsStepTwoLayers,
  ntdsStepAttributeContent,
  ntdsStepReversible,
  ntdsStepKrbtgt,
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

  actors: [
    { id: "system", label: "Ruche SYSTEM (DC)", family: "machine", icon: "server" },
    { id: "ntds", label: "NTDS.dit", family: "dc", icon: "server" },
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

    steps.push(ntdsStepPekRandom(c, "Clé du domaine"));
    steps.push(ntdsStepPekUnderBootkey(c, "Clé du domaine"));
    steps.push(ntdsStepTwoLayers(c, "Au repos"));
    steps.push(ntdsStepAttributeContent(c, "Au repos"));
    if (c.reversible) steps.push(ntdsStepReversible(c, "Au repos"));

    steps.push({
      title: "Le fichier s'ouvre ailleurs",
      phase: "Lecture",
      phrase:
        "Avec les deux pièces copiées, la lecture se fait sur un poste d'analyse : bootkey depuis SYSTEM, puis PEK, puis chaque attribut.",
      detail:
        "Rien dans cette chaîne ne dépend du contrôleur d'origine : ni son matériel, ni un TPM, ni son horloge. Une base copiée aujourd'hui s'ouvre dans dix ans, tant que la ruche SYSTEM l'accompagne, ce qui distingue NTDS.dit d'un secret lié au matériel. C'est aussi pourquoi une sauvegarde qui emporte les deux fichiers vaut le domaine entier.",
      formula:
        "\\key{nt_alice} = \\operatorname{DES}^{-1}_{\\mathrm{RID}}\\big(\\operatorname{" +
        c.cipherOp +
        "}^{-1}(\\key{pek},\\ \\mathsf{attribut})\\big)",
      actors: ["ntds", "analyse"],
      message: { from: "ntds", to: "analyse", label: "base + SYSTEM copiées" },
      envelopes: [
        { key: "pek", label: `${c.attributeLabel} (${c.user})`, opened: true, fn: c.cipherName, fields: [`RID ${c.rid}`, { key: "nt_alice", label: "NT hash" }] },
      ],
      keys: ["bootkey", "pek", "nt_alice"],
    });

    steps.push(ntdsStepKrbtgt("Conséquences"));
    return steps;
  },
};
