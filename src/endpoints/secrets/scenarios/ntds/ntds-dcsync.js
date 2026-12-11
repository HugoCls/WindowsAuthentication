// Secrets, NTDS.dit : deuxième voie d'accès, la réplication (DCSync) (§15.4). Pas de fichier, pas
// de bootkey ni de PEK entre les mains de l'attaquant : un compte qui a le droit de répliquer
// demande les attributs au service d'annuaire (MS-DRSR, GetNCChanges), et c'est le contrôleur qui
// les déchiffre côté serveur avant de les renvoyer protégés par la clé de session de la réplication.
// C'est la voie de nxc / secretsdump en mode réplication, la plus courante en pratique.
import { CRC32_NOTE } from "../../../../shared/model/glossary.js";
import {
  NTDS_TOGGLES,
  NTDS_KEY_TREE,
  ntdsContext,
  ntdsStepPekRandom,
  ntdsStepTwoLayers,
  ntdsStepAttributeContent,
  ntdsStepDirectory,
  ntdsStepReversible,
  ntdsStepKrbtgt,
} from "./ntds-common.js";

export const scenarioNtdsDcsync = {
  id: "secrets-ntds-dcsync",
  mode: "ntds",
  title: "Accès à la base NTDS via DCSync",
  description: "La réplication rend les mêmes secrets sans toucher au disque, à qui a le droit de répliquer.",
  priority: "P1",
  group: "aurepos",
  overview: {
    intro:
      "Deuxième façon d'obtenir les secrets du domaine, et la plus courante : ne rien copier du tout. Un compte autorisé à répliquer demande les attributs au contrôleur, qui les déchiffre lui-même et les renvoie. On ne voit jamais ni le bootkey ni le PEK : c'est le contrôleur qui fait le travail, pour un compte qui en a le droit.",
    steps: [
      "Il faut un compte qui possède les droits de réplication de l'annuaire (DCSync).",
      "Au repos, la base reste protégée par le PEK et ses deux couches, comme dans le fichier.",
      "Le compte demande les attributs d'un objet au service d'annuaire (GetNCChanges).",
      "Le contrôleur retire la couche du PEK et renvoie les attributs sous la clé de session.",
      "On obtient les mêmes secrets qu'avec le fichier, sans jamais voir le bootkey ni le PEK.",
    ],
  },

  // Mêmes objets d'annuaire que pour la voie fichier (§15.4) : ce sont les mêmes attributs des
  // mêmes objets qui sont demandés, c'est précisément ce qui rend les deux voies équivalentes.
  actors: [
    { id: "ntds", label: "NTDS.dit (annuaire)", family: "dc", icon: "server" },
    { id: "objdomaine", label: "Objet DC=corp,DC=local", family: "dc", icon: "object" },
    { id: "objcompte", label: "Objet CN=alice", family: "dc", icon: "object" },
    { id: "dc01", label: "DC01 (service d'annuaire)", family: "dc", icon: "server" },
    { id: "client", label: "Compte autorisé", family: "alice", icon: "client" },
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
      title: "Les droits de réplication",
      phase: "Prérequis",
      phrase:
        "DCSync n'exige aucun fichier, mais un compte qui a le droit de répliquer l'annuaire : c'est tout le prérequis.",
      detail:
        "Deux droits étendus suffisent sur la tête de domaine : DS-Replication-Get-Changes et DS-Replication-Get-Changes-All. Les détiennent par défaut les Domain Admins, les Enterprise Admins et les comptes d'ordinateur des contrôleurs ; mais une ACE posée sur un compte quelconque les lui délègue, souvent sans qu'on y pense. Qui a ces droits peut lire toute la base.",
      formula:
        "\\text{DCSync} \\;=\\; \\mathsf{DS\\text{-}Replication\\text{-}Get\\text{-}Changes} \\;+\\; \\mathsf{\\text{-}Get\\text{-}Changes\\text{-}All}",
      actors: ["client", "dc01"],
      message: null,
      envelopes: [],
      keys: [],
    });

    steps.push(ntdsStepPekRandom(c, "La base, au repos"));
    steps.push(ntdsStepTwoLayers(c, "La base, au repos"));

    steps.push({
      title: "La requête de réplication",
      phase: "Réplication",
      phrase:
        "Le compte autorisé demande au contrôleur les attributs d'un objet, comme le ferait un autre contrôleur qui se synchronise.",
      detail:
        "La [[ms_drsr|réplication]] (GetNCChanges, du protocole MS-DRSR) existe pour que deux contrôleurs gardent la même base. Rien ne distingue, côté protocole, une vraie synchronisation d'un dump : c'est la même requête, et elle transporte naturellement les attributs secrets. Aucun accès au fichier ni au disque du contrôleur n'est nécessaire.",
      formula: "\\mathsf{GetNCChanges}(\\mathsf{objet} = " + c.user + ")",
      actors: ["client", "dc01"],
      message: { from: "client", to: "dc01", label: "GetNCChanges" },
      envelopes: [],
      keys: [],
    });

    steps.push({
      title: "Le contrôleur déchiffre pour toi",
      phase: "Réplication",
      phrase:
        "C'est le contrôleur qui ouvre ses propres secrets avec son bootkey et son PEK, puis renvoie les attributs sous la clé de session.",
      detail:
        "Point essentiel : dans cette voie, l'attaquant ne voit jamais ni le bootkey ni le PEK. Le contrôleur retire lui-même la couche du PEK, puis re-chiffre les attributs sous K_session, la clé de session de la connexion RPC, négociée par Kerberos ou par NTLM selon l'authentification employée et connue des deux côtés. Reste une seule couche à retirer côté client, celle du DES par RID : c'est la différence de fond avec la voie hors ligne, où il faut rejouer la chaîne entière.",
      formula:
        "\\mathsf{payload} = \\mathsf{sel} \\cat \\operatorname{RC4}\\big(\\operatorname{MD5}(\\key{sk_drs} \\cat \\mathsf{sel}),\\ \\mathsf{CRC32} \\cat \\operatorname{DES}_{\\mathrm{RID}}(\\key{nt_alice})\\big)",
      actors: ["ntds", "dc01", "client"],
      message: { from: "dc01", to: "client", label: "attributs (clé de session)" },
      // L'enveloppe est scellée par la clé de session de la connexion de réplication, pas par le
      // NT hash qu'elle transporte (corrigé le 11 décembre 2026 : le cadenas désignait la
      // mauvaise clé). C'est la clé de session Kerberos du service d'annuaire, donc sk_svc.
      envelopes: [
        {
          key: "sk_drs",
          label: "attributs renvoyés par le DC",
          opened: false,
          fn: "RC4 (clé de session)",
          fields: ["sel (16 o, en clair)", "CRC32", { key: "nt_alice", label: "NT hash, encore sous DES par RID" }],
        },
      ],
      keys: ["sk_drs", "nt_alice"],
      compute: () => [
        { label: "Sel de la valeur renvoyée (en clair sur le fil)", bytes: c.f.drsSalt },
        {
          label: "Attribut tel qu'il arrive, chiffré sous la clé de session",
          bytes: c.wirePayload,
          keyId: "sk_drs",
          note: `Le PEK a déjà été retiré par le contrôleur : cette valeur n'est plus chiffrée sous lui, et la couche DES par RID est encore en place. Structure simplifiée (§10.2). ${CRC32_NOTE}`,
        },
      ],
    });

    // Le client n'ouvre pas ce qui était sous le PEK, mais ce qui est arrivé sous la clé de
    // session : `viaSession` change la formule, l'enveloppe et le calcul (§15.4).
    steps.push(ntdsStepAttributeContent(c, "Ce que tu obtiens", { viaSession: true }));
    if (c.reversible) steps.push(ntdsStepReversible(c, "Ce que tu obtiens"));

    steps.push({
      title: "Deux voies, deux chaînes",
      phase: "Ce que tu obtiens",
      phrase:
        "La voie fichier descend trois niveaux sur le poste d'analyse. Ici, les deux premiers sont faits par le contrôleur.",
      detail:
        "C'est la comparaison à retenir entre les deux situations de ce magasin. Hors ligne, il faut les deux pièces et on rejoue toute la chaîne, bootkey compris. Par la réplication, on ne voit jamais ni le bootkey ni le PEK : le contrôleur retire lui-même cette couche et renvoie les attributs sous la clé de session, il ne reste que la couche DES par RID à défaire. Ce qui protège ce chemin n'est donc pas un secret cryptographique, mais une liste de droits sur l'annuaire, ce qui s'audite au lieu de se casser.",
      formula:
        "\\begin{aligned} \\text{hors ligne} :\\ & \\key{bootkey} \\rightarrow \\key{pek} \\rightarrow \\mathsf{attribut} \\\\ \\text{réplication} :\\ & \\text{droits} \\rightarrow \\text{clé de session} \\rightarrow \\mathsf{attribut} \\end{aligned}",
      actors: ["client", "dc01", "objcompte"],
      message: null,
      envelopes: [],
      keys: ["bootkey", "pek", "sk_drs", "nt_alice"],
    });

    steps.push(ntdsStepKrbtgt("Conséquences"));
    return steps;
  },
};
