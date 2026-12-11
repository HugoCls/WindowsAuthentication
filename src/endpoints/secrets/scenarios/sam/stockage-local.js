// Secrets, SAM : stockage d'un compte local (§15.1). Du mot de passe au condensat, du condensat
// aux deux couches de chiffrement, et pourquoi une seule ruche ne suffit jamais.
import { bytesToHex, utf16leToBytes } from "../../../../shared/crypto/bytes.js";
import { lmHash, ntHash } from "../../../../shared/crypto/ntlm.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import {
  decryptRidHashLegacy,
  decryptRidHashModern,
  decryptStoreKeyLegacy,
  decryptStoreKeyModern,
  descrambleBootkey,
  encryptRidHashLegacy,
  encryptRidHashModern,
  encryptStoreKeyLegacy,
  encryptStoreKeyModern,
} from "../../../../shared/crypto/winstores.js";
import { SAM_FV_NOTE, SAM_QN_NOTE } from "../../../../shared/model/glossary.js";

// Valeurs fictives mais stables : la ruche SYSTEM d'une machine donnée ne change pas d'un
// chargement à l'autre, donc tout est tiré d'un PRNG à graine (§10, §3).
function samFixtures(seed, variant) {
  const prng = createPrng(seed);
  const jd = prng.nextBytes(4);
  const skew1 = prng.nextBytes(4);
  const gbg = prng.nextBytes(4);
  const data = prng.nextBytes(4);
  const bootkey = descrambleBootkey(jd, skew1, gbg, data);
  const samSalt = prng.nextBytes(16);
  const hbootkey = prng.nextBytes(16);
  const recordSalt = prng.nextBytes(16);
  const recordSaltLm = prng.nextBytes(16); // chaque condensat a son propre sel dans l'enregistrement
  const storedStoreKey =
    variant === "legacy"
      ? encryptStoreKeyLegacy(bootkey, samSalt, hbootkey)
      : encryptStoreKeyModern(bootkey, samSalt, hbootkey);
  return { jd, skew1, gbg, data, bootkey, samSalt, hbootkey, recordSalt, recordSaltLm, storedStoreKey };
}

// Les trois temps de la situation, affichés en bandes de phase dans la timeline (§5.15) :
// d'abord les secrets qui existaient avant toute saisie de mot de passe, ensuite l'écriture du
// compte, enfin la relecture niveau par niveau. Mêmes intitulés explicites que pour DPAPI.
const PHASE_CLE = "Génération de la clé de la SAM";
const PHASE_ENREGISTREMENT = "Enregistrement du hash du compte";
const PHASE_RELECTURE = "Déchiffrement du NT hash";

export const scenarioSamStockageLocal = {
  id: "secrets-sam-stockage",
  mode: "sam",
  title: "Stockage d'un compte local",
  description: "Les trois niveaux de la ruche SAM : bootkey, clé du magasin, puis NT hash.",
  priority: "P1",
  group: "aurepos",
  isDefault: true,
  overview: {
    intro:
      "Un compte local ne garde jamais le mot de passe : il garde un condensat, lui-même chiffré deux fois avant d'atterrir sur le disque. Cette situation suit le chemin complet, et montre pourquoi copier la base des comptes ne suffit pas à la lire.",
    steps: [
      "Windows tire au hasard une clé propre à la base des comptes, avant toute saisie de mot de passe.",
      "Il la range chiffrée sous sa clé de démarrage, qui est cachée en clair dans une autre ruche.",
      "Le mot de passe d'Alice est condensé en un NT hash de 16 octets, sans sel.",
      "Ce hash est chiffré deux fois, par le numéro du compte puis par la clé de la base.",
      "Pour le relire, on redescend les trois niveaux, et il faut les deux ruches réunies.",
    ],
  },

  actors: [
    { id: "alice", label: "alice (mot de passe)", family: "alice", icon: "client" },
    { id: "system", label: "Ruche SYSTEM", family: "machine", icon: "server" },
    { id: "sam", label: "Ruche SAM", family: "machine", icon: "server" },
    { id: "analyse", label: "Lecture hors ligne", family: "machine", icon: "client" },
  ],

  // La génération de chiffrement du magasin change les fonctions et les tailles : c'est bien une
  // variante cryptographique (§6), pas un interrupteur.
  variants: [
    { id: "legacy", label: "RC4 (≤ 1511)" },
    { id: "modern", label: "AES (1607+)" },
  ],
  defaultVariant: "modern",

  toggles: [
    {
      id: "hashstocke",
      title: "Hash stockés",
      doc: "ms_prevent_lm",
      note: "Windows a longtemps stocké deux condensats par compte : le LM, très faible, à côté du NT. Le LM n'est plus calculé par défaut depuis Windows Vista, mais une vieille base peut encore en contenir.",
      default: "nt",
      states: [
        { id: "nt", label: "NT seul", effect: "Un seul condensat stocké : le NT hash (MD4), le comportement par défaut." },
        { id: "nt_lm", label: "NT + LM", effect: "Le LM hash s'ajoute : deux moitiés de 7 caractères, cassables indépendamment." },
      ],
    },
    {
      id: "acces",
      title: "Accès",
      doc: "ms_account_database",
      note: "La ruche SAM est verrouillée par le noyau pendant que Windows tourne : on y accède en copiant les ruches (sauvegarde, cliché de volume) pour les lire ailleurs, ou en passant par un processus qui a déjà les droits SYSTEM.",
      default: "hors_ligne",
      states: [
        { id: "hors_ligne", label: "ruches copiées", effect: "SAM et SYSTEM copiées puis lues ailleurs : rien ne dépend du système d'origine." },
        { id: "en_ligne", label: "processus SYSTEM", effect: "Lecture directe des deux ruches depuis un processus privilégié de la machine." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
      { id: "nt", keyId: "nt_alice", col: 0, row: 1, label: "NT hash (MD4)" },
      { id: "lm", keyId: "lm_alice", col: 0, row: 2, label: "LM hash (héritage)" },
      { id: "boot", keyId: "bootkey", col: 1, row: 0, label: "bootkey (ruche SYSTEM)" },
      { id: "store", keyId: "store_key_sam", col: 1, row: 1, label: "Clé de la SAM" },
    ],
    // Le LM hash ne dérive PAS du NT hash (correction du 11 décembre 2026) : les deux sortent
    // du mot de passe par deux chemins indépendants. La clé de la SAM, elle, n'est pas dérivée
    // du bootkey : elle est tirée au hasard et seulement scellée sous lui, d'où `kind: "wrap"`.
    edges: [
      { from: "pwd", to: "nt", label: "MD4 ∘ UTF-16LE" },
      { from: "pwd", to: "lm", label: "DES (majuscules, 14 o)" },
      { from: "boot", to: "store", label: "scelle (RC4-MD5 ou AES-CBC)", kind: "wrap" },
    ],
  },

  buildSteps(ctx) {
    const variant = ctx.variant === "legacy" ? "legacy" : "modern";
    const legacy = variant === "legacy";
    const { password, user, rid } = ctx.inputs;
    const t = ctx.toggles;
    const f = samFixtures(ctx.inputs.seed, variant);
    const cipherName = legacy ? "RC4-MD5" : "AES-128-CBC";
    const cipherOp = legacy ? "RC4" : "AES\\text{-}CBC";

    const nt = ntHash(password);
    const lm = lmHash(password);
    const withLm = t.hashstocke === "nt_lm";
    const storedNt = legacy
      ? encryptRidHashLegacy(f.hbootkey, rid, nt, true)
      : encryptRidHashModern(f.hbootkey, rid, nt, f.recordSalt);
    const storedLm = legacy
      ? encryptRidHashLegacy(f.hbootkey, rid, lm, false)
      : encryptRidHashModern(f.hbootkey, rid, lm, f.recordSaltLm);

    const steps = [];

    // --- 1. Les secrets qui existaient avant tout ----------------------------------------
    steps.push({
      title: "Une clé de magasin aléatoire",
      phase: PHASE_CLE,
      phrase:
        "La clé de la SAM (hbootkey) est tirée au hasard, seize octets. Elle ne se calcule pas depuis le bootkey.",
      detail:
        "Le nom « hbootkey », pour hashed bootkey, induit en erreur : cette clé n'est pas un condensat du bootkey, c'est une valeur aléatoire que Windows a générée une fois pour cette base de comptes. Le bootkey ne servira qu'à la ranger à l'abri. Deux indices : la ruche doit conserver sa valeur chiffrée, et une somme de contrôle l'accompagne pour vérifier qu'on l'a bien déchiffrée. On ne vérifierait rien de tel si elle se recalculait.",
      formula: "\\key{store_key_sam} \\xleftarrow{\\ \\text{aléatoire, 16 o}\\ } \\text{création de la base de comptes}",
      actors: ["sam"],
      message: null,
      envelopes: [],
      keys: ["store_key_sam"],
      compute: () => [
        {
          label: "hbootkey en clair (valeur fictive, 16 o)",
          bytes: f.hbootkey,
          keyId: "store_key_sam",
          note: "Tirée au hasard : c'est elle qui chiffrera tous les condensats des comptes locaux.",
        },
      ],
    });

    steps.push({
      title: "Le bootkey dort dans SYSTEM",
      phase: PHASE_CLE,
      phrase:
        "Quatre sous-clés de la ruche SYSTEM cachent seize octets dans leurs noms de classe. Une permutation fixe les remet en ordre.",
      detail:
        "Ce n'est pas de la cryptographie, c'est de l'obscurcissement : le [[syskey_wiki|bootkey]] est en clair dans la ruche, simplement dispersé entre JD, Skew1, GBG et Data, sous HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa. Compare les deux valeurs calculées : ce sont les mêmes octets, dans un autre ordre. Qui lit cette ruche obtient donc le bootkey sans rien casser.",
      formula:
        "\\key{bootkey} = \\operatorname{descramble}(\\mathsf{JD} \\cat \\mathsf{Skew1} \\cat \\mathsf{GBG} \\cat \\mathsf{Data})",
      actors: ["system"],
      message: null,
      envelopes: [],
      keys: ["bootkey"],
      compute: () => [
        { label: "JD ‖ Skew1 ‖ GBG ‖ Data (noms de classe)", bytes: new Uint8Array([...f.jd, ...f.skew1, ...f.gbg, ...f.data]) },
        { label: "bootkey", bytes: f.bootkey, keyId: "bootkey", note: "Les mêmes octets, dans l'ordre : aucune clé n'a été cassée, rien n'était chiffré." },
      ],
    });

    steps.push({
      title: "La clé du magasin scellée",
      phase: PHASE_CLE,
      phrase: legacy
        ? "Le bootkey et un sel de la ruche scellent la clé de la SAM en RC4, avec sa somme de contrôle, dans la valeur F."
        : "Le bootkey scelle la clé de la SAM en AES-128-CBC dans la valeur F, le sel de la ruche servant d'IV.",
      detail: legacy
        ? "Q et N sont deux chaînes constantes du code de Windows, publiques et sans rôle secret (survole la valeur pour les lire). La somme de contrôle, elle aussi en MD5, dit si on a déchiffré avec le bon bootkey : c'est le signal qu'un outil d'analyse utilise pour vérifier qu'il a la bonne paire de ruches. Noter le sens de la relation : le bootkey SCELLE cette clé, il ne la produit pas."
        : "Depuis Windows 10 1607 et Server 2016, c'est de l'AES-128-CBC. Le changement n'ajoute aucun secret : le bootkey reste lisible dans la ruche SYSTEM. Noter le sens de la relation : le bootkey SCELLE cette clé, il ne la produit pas, c'est pourquoi il faut à la fois la valeur F de la SAM et la ruche SYSTEM pour la retrouver.",
      formula: legacy
        ? "\\mathsf{F} \\ni \\operatorname{RC4}\\big(\\operatorname{MD5}(\\mathsf{sel} \\cat \\mathsf{Q} \\cat \\key{bootkey} \\cat \\mathsf{N}),\\ \\key{store_key_sam} \\cat \\mathsf{checksum}\\big)"
        : "\\mathsf{F} \\ni \\operatorname{AES\\text{-}CBC}(\\key{bootkey},\\ \\mathrm{IV} = \\mathsf{sel},\\ \\key{store_key_sam})",
      actors: ["system", "sam"],
      message: { from: "system", to: "sam", label: "bootkey" },
      envelopes: [
        {
          key: "store_key_sam",
          label: "F (valeur fixe du domaine)",
          opened: false,
          fn: cipherName,
          fields: ["sel de la ruche", legacy ? "somme de contrôle" : "IV = sel", { key: "store_key_sam", label: "hbootkey" }],
        },
      ],
      keys: ["bootkey", "store_key_sam"],
      compute: () => [
        {
          label: "F du domaine, tel que stocké (clé de la SAM chiffrée)",
          bytes: f.storedStoreKey,
          keyId: "store_key_sam",
          note: `${SAM_FV_NOTE} ${SAM_QN_NOTE}`,
        },
      ],
    });

    // --- 2. Le compte, du mot de passe à l'enregistrement --------------------------------
    steps.push({
      title: "MD4 du mot de passe",
      phase: PHASE_ENREGISTREMENT,
      phrase:
        "Le compte local ne garde pas le mot de passe : il garde son condensat NT, seize octets, sans sel ni itération.",
      detail:
        "[[md4|MD4]] appliqué au mot de passe en UTF-16LE, et c'est tout : aucun [[salt|sel]], aucune itération, aucune dépendance au nom du compte. Deux machines où alice a le même mot de passe stockent donc exactement le même condensat, et c'est ce qui rend les tables précalculées et le [[hackndo_pass_the_hash|Pass-the-Hash]] possibles.",
      formula: "\\key{nt_alice} = \\operatorname{MD4}(\\operatorname{UTF\\text{-}16LE}(\\key{pwd_alice}))",
      actors: ["alice"],
      message: null,
      envelopes: [],
      keys: ["pwd_alice", "nt_alice"],
      compute: () => {
        const fields = [
          { label: "Mot de passe en UTF-16LE", bytes: utf16leToBytes(password) },
          { label: "NT hash", bytes: nt, keyId: "nt_alice" },
        ];
        if (withLm) fields.push({ label: "LM hash (héritage)", bytes: lm, keyId: "lm_alice", note: "Mot de passe majusculé, coupé en deux blocs de 7 caractères, chacun chiffrant une constante en DES. Il ne dérive pas du NT hash : les deux sortent du mot de passe par deux chemins séparés." });
        return fields;
      },
    });

    steps.push({
      title: "Deux couches sur le hash",
      phase: PHASE_ENREGISTREMENT,
      phrase: legacy
        ? `Le hash passe d'abord dans DES avec deux clés tirées du RID ${rid}, puis dans RC4 sous une clé tirée de la clé de la SAM. Résultat rangé dans V.`
        : `Le hash passe dans DES avec deux clés tirées du RID ${rid}, puis dans AES-CBC sous la clé de la SAM. Résultat rangé dans V.`,
      detail:
        "Le RID est public : cette couche n'ajoute aucun secret, elle évite seulement que deux comptes au même mot de passe aient le même enregistrement. En version AES, le sel par enregistrement joue le même rôle, mieux : il change aussi quand le mot de passe ne change pas. Le secret réel, lui, reste la clé du magasin.",
      formula: legacy
        ? `\\mathsf{V} \\ni \\operatorname{RC4}\\big(\\operatorname{MD5}(\\key{store_key_sam} \\cat \\mathrm{RID} \\cat \\mathsf{NTPASSWORD}),\\ \\operatorname{DES}_{\\mathrm{RID}}(\\key{nt_alice})\\big)`
        : `\\mathsf{V} \\ni \\operatorname{AES\\text{-}CBC}\\big(\\key{store_key_sam},\\ \\mathrm{IV} = \\mathsf{sel},\\ \\operatorname{DES}_{\\mathrm{RID}}(\\key{nt_alice})\\big)`,
      actors: ["alice", "sam"],
      message: { from: "alice", to: "sam", label: "enregistrement écrit" },
      envelopes: [
        {
          key: "store_key_sam",
          label: "V (valeur variable du compte)",
          opened: false,
          fn: cipherName,
          fields: [`RID ${rid}`, { key: "nt_alice", label: "NT hash" }].concat(withLm ? [{ key: "lm_alice", label: "LM hash" }] : []),
        },
      ],
      keys: withLm ? ["store_key_sam", "nt_alice", "lm_alice"] : ["store_key_sam", "nt_alice"],
      compute: () => {
        const fields = [{ label: "NT hash chiffré, tel que stocké dans V", bytes: storedNt, keyId: "nt_alice", note: `Deux couches : DES par RID, puis ${cipherName} sous la clé de la SAM. ${SAM_FV_NOTE}` }];
        if (withLm) fields.push({ label: "LM hash chiffré", bytes: storedLm, keyId: "lm_alice" });
        return fields;
      },
    });

    // --- 3. La relecture, un niveau par étape -------------------------------------------
    steps.push({
      title: "SYSTEM rend le bootkey",
      phase: PHASE_RELECTURE,
      phrase:
        t.acces === "hors_ligne"
          ? "Les deux ruches copiées, la relecture commence par SYSTEM : premier niveau de la chaîne, le bootkey."
          : "Depuis un processus SYSTEM, les deux ruches sont lisibles sur place. Premier niveau de la chaîne : le bootkey.",
      detail:
        t.acces === "hors_ligne"
          ? "Rien dans cette chaîne ne dépend de la machine d'origine : ni matériel, ni TPM, ni horloge. Un enregistrement copié aujourd'hui s'ouvre dans dix ans, tant que la ruche SYSTEM l'accompagne, c'est ce qui distingue la SAM d'un magasin lié au matériel. Les trois niveaux qui suivent se déroulent sur le poste d'analyse."
          : "Le verrou du noyau sur la ruche SAM n'est pas une protection cryptographique : il empêche la lecture du fichier, pas la lecture des clés par un processus qui a déjà les droits. Tout compte capable de devenir SYSTEM obtient donc tous les condensats locaux, sans rien copier.",
      formula:
        "\\mathsf{SYSTEM} \\rightarrow \\key{bootkey} \\quad \\text{(en clair, dispersé)}",
      actors: t.acces === "hors_ligne" ? ["analyse", "system", "sam"] : ["system", "sam"],
      message: t.acces === "hors_ligne" ? { from: "sam", to: "analyse", label: "ruches copiées" } : null,
      envelopes: [],
      keys: ["bootkey"],
      compute: () => [{ label: "Niveau 1 : bootkey", bytes: f.bootkey, keyId: "bootkey" }],
    });

    steps.push({
      title: "Le bootkey ouvre F",
      phase: PHASE_RELECTURE,
      phrase:
        "Deuxième niveau : le bootkey et le sel de la ruche déchiffrent la valeur F, qui rend la clé de la SAM.",
      detail: legacy
        ? "La somme de contrôle rangée à côté de la clé confirme que le bootkey était le bon : si elle ne correspond pas, c'est qu'on a apparié deux ruches de machines différentes, ou que le démarrage était protégé par un mot de passe syskey. Un outil d'analyse s'arrête là plutôt que de rendre une clé fausse."
        : "Aucune somme de contrôle en version AES : c'est la suite de la chaîne qui révèle une erreur, le NT hash déchiffré étant alors incohérent. La clé obtenue ici ne protège que les comptes locaux de cette machine, jamais ceux du domaine, qui vivent dans NTDS.dit sous le PEK.",
      formula: legacy
        ? "\\mathsf{SAM},\\ \\mathsf{F} \\rightarrow \\key{store_key_sam} = \\operatorname{RC4}^{-1}\\big(\\operatorname{MD5}(\\mathsf{sel} \\cat \\mathsf{Q} \\cat \\key{bootkey} \\cat \\mathsf{N}),\\ \\mathsf{F}\\big)"
        : "\\mathsf{SAM},\\ \\mathsf{F} \\rightarrow \\key{store_key_sam} = \\operatorname{AES\\text{-}CBC}^{-1}(\\key{bootkey},\\ \\mathrm{IV} = \\mathsf{sel},\\ \\mathsf{F})",
      actors: ["system", "sam"],
      message: { from: "system", to: "sam", label: "bootkey" },
      envelopes: [
        {
          key: "store_key_sam",
          label: "F (valeur fixe du domaine)",
          opened: true,
          fn: cipherName,
          fields: ["sel de la ruche", legacy ? "somme de contrôle" : "IV = sel", { key: "store_key_sam", label: "hbootkey" }],
        },
      ],
      keys: ["bootkey", "store_key_sam"],
      compute: () => {
        const opened = legacy
          ? decryptStoreKeyLegacy(f.bootkey, f.samSalt, f.storedStoreKey)
          : { storeKey: decryptStoreKeyModern(f.bootkey, f.samSalt, f.storedStoreKey), checksumValid: true };
        const same = bytesToHex(opened.storeKey) === bytesToHex(f.hbootkey);
        return [
          { label: "F du domaine (clé de la SAM chiffrée)", bytes: f.storedStoreKey, keyId: "store_key_sam", note: SAM_FV_NOTE },
          {
            label: legacy ? "Niveau 2 : hbootkey (somme de contrôle valide)" : "Niveau 2 : hbootkey",
            bytes: opened.storeKey,
            keyId: "store_key_sam",
            note: same ? "Identique à la valeur aléatoire du départ : c'est bien une valeur stockée, pas un calcul." : "Différente : le bootkey ne correspond pas.",
          },
        ];
      },
    });

    steps.push({
      title: "hbootkey ouvre la valeur V",
      phase: PHASE_RELECTURE,
      phrase:
        "Troisième niveau : la clé de la SAM déchiffre la valeur V, puis la couche DES par RID tombe. Le NT hash est là.",
      detail:
        "La couche par RID se retire sans aucun secret, puisque le RID est public : il suffit de le lire dans le nom de la sous-clé du compte. C'est bien la clé du magasin qui faisait tout le travail. Idée reçue à corriger au passage : il n'y a jamais de mot de passe en clair sur le disque pour un compte local, seulement ce condensat doublement chiffré, ce qui n'empêche pas de s'authentifier avec le condensat lui-même.",
      formula: `\\mathsf{SAM},\\ \\mathsf{V} \\rightarrow \\key{nt_alice} = \\operatorname{DES}^{-1}_{\\mathrm{RID}}\\big(\\operatorname{${cipherOp}}^{-1}(\\key{store_key_sam},\\ \\mathsf{V})\\big)`,
      actors: t.acces === "hors_ligne" ? ["analyse", "sam"] : ["sam"],
      message: null,
      envelopes: [
        { key: "store_key_sam", label: "V (valeur variable du compte)", opened: true, fn: cipherName, fields: [`RID ${rid}`, { key: "nt_alice", label: "NT hash" }] },
      ],
      keys: ["store_key_sam", "nt_alice"],
      compute: () => {
        const recovered = legacy
          ? decryptRidHashLegacy(f.hbootkey, rid, storedNt, true)
          : decryptRidHashModern(f.hbootkey, rid, storedNt, f.recordSalt);
        const identical = bytesToHex(recovered) === bytesToHex(nt);
        return [
          { label: "Niveau 3 : NT hash retrouvé", bytes: recovered, keyId: "nt_alice" },
          {
            label: "NT hash d'origine, pour comparaison",
            bytes: nt,
            keyId: "nt_alice",
            note: identical
              ? "Identique au hash retrouvé : la chaîne entière est réversible avec les deux ruches."
              : "Différent : la clé du magasin ne correspond pas.",
          },
        ];
      },
    });

    steps.push({
      title: "Une ruche ne suffit pas",
      phase: PHASE_RELECTURE,
      phrase:
        "Les trois niveaux se répartissent sur deux fichiers : le premier dans SYSTEM, les deux autres dans SAM. Séparés, ils ne valent rien.",
      detail:
        "C'est la seule vraie protection de ce magasin, et elle est structurelle : une sauvegarde qui n'emporte qu'un seul fichier est inexploitable. La ruche SAM seule donne F et V, mais rien pour ouvrir F ; la ruche SYSTEM seule donne le bootkey, mais aucun condensat à déchiffrer. C'est exactement la même structure à trois niveaux que dans NTDS.dit, où le PEK prend la place de la clé de la SAM.",
      formula:
        "\\begin{aligned} \\mathsf{SYSTEM} &\\rightarrow \\key{bootkey} \\\\ \\mathsf{SAM},\\ \\mathsf{F} &\\rightarrow \\key{store_key_sam} \\\\ \\mathsf{SAM},\\ \\mathsf{V} &\\rightarrow \\key{nt_alice} \\end{aligned}",
      actors: ["system", "sam"],
      message: null,
      envelopes: [
        { key: "store_key_sam", label: "V (valeur variable du compte)", opened: false, fn: cipherName, fields: [`RID ${rid}`, { key: "nt_alice", label: "NT hash" }] },
      ],
      keys: ["bootkey", "store_key_sam", "nt_alice"],
    });

    steps.push({
      title: "Ce que ce hash permet",
      phase: PHASE_RELECTURE,
      phrase: `Le condensat de ${user} suffit à s'authentifier en NTLM sans jamais connaître son mot de passe, et se casse hors ligne sans limite d'essais.`,
      detail:
        "C'est le même objet que celui qui circule dans l'endpoint Authentification : le NT hash entre directement dans le calcul de la réponse au défi. Un mot de passe faible tombe en plus très vite hors ligne, puisque MD4 est rapide et qu'il n'y a ni sel ni itération pour ralentir l'essai suivant.",
      formula: null,
      actors: ["analyse"],
      message: null,
      envelopes: [],
      keys: ["nt_alice"],
    });

    return steps;
  },
};
