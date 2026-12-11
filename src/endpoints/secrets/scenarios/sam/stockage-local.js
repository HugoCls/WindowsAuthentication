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

export const scenarioSamStockageLocal = {
  id: "secrets-sam-stockage",
  mode: "sam",
  title: "Stockage d'un compte local",
  description: "Du mot de passe au hash chiffré dans la ruche SAM, en deux couches.",
  priority: "P1",
  group: "aurepos",
  isDefault: true,
  overview: {
    intro:
      "Un compte local ne garde jamais le mot de passe : il garde un condensat, lui-même chiffré deux fois avant d'atterrir sur le disque. Cette situation suit le chemin complet, et montre pourquoi copier la base des comptes ne suffit pas à la lire.",
    steps: [
      "Le mot de passe d'Alice est condensé en un NT hash de 16 octets, sans sel.",
      "La machine reconstitue sa clé de démarrage à partir de quatre morceaux cachés dans une autre ruche.",
      "Cette clé ouvre la clé de chiffrement propre à la base des comptes.",
      "Le hash est chiffré avec une clé dérivée du numéro du compte, puis rangé dans la base.",
      "Pour le relire, il faut les deux ruches réunies : la base des comptes et celle du système.",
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

    steps.push({
      title: "Le mot de passe condensé",
      phase: "Condensation",
      phrase:
        "Le compte local ne garde pas le mot de passe : il garde son condensat NT, seize octets, sans sel ni itération.",
      detail:
        "[[md4|MD4]] appliqué au mot de passe en UTF-16LE, et c'est tout : aucun [[salt|sel]], aucune itération, aucune dépendance au nom du compte. Deux machines où alice a le même mot de passe stockent donc exactement le même condensat, et c'est ce qui rend les tables précalculées et le [[hackndo_pass_the_hash|Pass-the-Hash]] possibles.",
      formula: "\\mathsf{NT} = \\operatorname{MD4}(\\operatorname{UTF\\text{-}16LE}(\\key{pwd_alice}))",
      actors: ["alice"],
      message: null,
      envelopes: [],
      keys: ["pwd_alice", "nt_alice"],
      compute: () => {
        const fields = [
          { label: "Mot de passe en UTF-16LE", bytes: utf16leToBytes(password) },
          { label: "NT hash", bytes: nt, keyId: "nt_alice" },
        ];
        if (withLm) fields.push({ label: "LM hash (héritage)", bytes: lm, keyId: "lm_alice", note: "Mot de passe majusculé, coupé en deux blocs de 7 caractères, chacun chiffrant une constante en DES." });
        return fields;
      },
    });

    steps.push({
      title: "Le bootkey sort de SYSTEM",
      phase: "Clés du magasin",
      phrase:
        "Quatre sous-clés de la ruche SYSTEM cachent seize octets dans leurs noms de classe. Une permutation fixe les remet en ordre.",
      detail:
        "Ce n'est pas de la cryptographie, c'est de l'obscurcissement : le [[syskey_wiki|bootkey]] est en clair dans la ruche, simplement dispersé entre JD, Skew1, GBG et Data. Qui lit la ruche SYSTEM obtient donc cette clé sans rien casser, d'où la règle : la ruche SAM seule ne vaut rien, les deux ensemble valent tous les comptes locaux.",
      formula:
        "\\key{bootkey} = \\operatorname{descramble}(\\mathsf{JD} \\cat \\mathsf{Skew1} \\cat \\mathsf{GBG} \\cat \\mathsf{Data})",
      actors: ["system"],
      message: null,
      envelopes: [],
      keys: ["bootkey"],
      compute: () => [
        { label: "JD ‖ Skew1 ‖ GBG ‖ Data (noms de classe)", bytes: new Uint8Array([...f.jd, ...f.skew1, ...f.gbg, ...f.data]) },
        { label: "bootkey", bytes: f.bootkey, keyId: "bootkey", note: "Les mêmes octets, dans l'ordre : aucune clé n'a été cassée." },
      ],
    });

    steps.push({
      title: "La clé du magasin s'ouvre",
      phase: "Clés du magasin",
      phrase: legacy
        ? "La clé de la SAM est stockée chiffrée en RC4, avec sa somme de contrôle : le bootkey et un sel de la ruche la rouvrent."
        : "La clé de la SAM est stockée chiffrée en AES-128-CBC : le bootkey sert de clé, le sel de la ruche d'IV.",
      detail: legacy
        ? "Q et N sont deux chaînes constantes du code de Windows, publiques et sans rôle secret (survole la valeur pour les lire). La somme de contrôle, elle aussi en MD5, dit si on a déchiffré avec le bon bootkey : c'est le signal qu'un outil d'analyse utilise pour vérifier qu'il a la bonne paire de ruches. Cette variante protège mal, non parce que RC4 est cassé ici, mais parce que tout ce qu'il faut pour la défaire est dans la ruche voisine."
        : "Depuis Windows 10 1607 et Server 2016, c'est de l'AES-128-CBC. Le changement n'ajoute aucun secret : le bootkey est toujours lisible dans la ruche SYSTEM, et la clé du magasin s'ouvre toujours avec lui. Ce qui change, c'est la résistance aux manipulations et la fin des faiblesses de clé de RC4. À noter : cette clé n'est pas calculée depuis le bootkey, elle est tirée au hasard et seulement rangée chiffrée sous lui, c'est pourquoi il faut bien les deux ruches.",
      formula: legacy
        ? "\\key{store_key_sam} \\cat \\mathsf{checksum} = \\operatorname{RC4}^{-1}\\big(\\operatorname{MD5}(\\mathsf{sel} \\cat \\mathsf{Q} \\cat \\key{bootkey} \\cat \\mathsf{N}),\\ \\mathsf{F}\\big)"
        : "\\key{store_key_sam} = \\operatorname{AES\\text{-}CBC}^{-1}(\\key{bootkey},\\ \\mathrm{IV} = \\mathsf{sel},\\ \\mathsf{F})",
      actors: ["system", "sam"],
      message: { from: "system", to: "sam", label: "bootkey" },
      envelopes: [
        {
          key: "store_key_sam",
          label: "F (valeur fixe du domaine)",
          opened: true,
          fn: cipherName,
          fields: ["sel de la ruche", legacy ? "somme de contrôle" : "IV = sel"],
        },
      ],
      keys: ["bootkey", "store_key_sam"],
      compute: () => {
        const opened = legacy
          ? decryptStoreKeyLegacy(f.bootkey, f.samSalt, f.storedStoreKey)
          : { storeKey: decryptStoreKeyModern(f.bootkey, f.samSalt, f.storedStoreKey), checksumValid: true };
        return [
          { label: "F du domaine (clé de la SAM chiffrée)", bytes: f.storedStoreKey, keyId: "store_key_sam", note: `${SAM_FV_NOTE} ${SAM_QN_NOTE}` },
          { label: legacy ? "Clé de la SAM déchiffrée (somme de contrôle valide)" : "Clé de la SAM déchiffrée", bytes: opened.storeKey, keyId: "store_key_sam" },
        ];
      },
    });

    steps.push({
      title: "Le hash chiffré par RID",
      phase: "Au repos",
      phrase: legacy
        ? `Le hash passe d'abord dans DES avec deux clés tirées du RID ${rid}, puis dans RC4 sous une clé dérivée de la clé de la SAM.`
        : `Le hash passe dans DES avec deux clés tirées du RID ${rid}, puis dans AES-CBC avec un sel propre à l'enregistrement.`,
      detail:
        "Le RID est public : cette couche n'ajoute aucun secret, elle évite seulement que deux comptes au même mot de passe aient le même enregistrement. En version AES, le sel par enregistrement joue le même rôle, mieux : il change aussi quand le mot de passe ne change pas. Le secret réel, lui, reste la clé du magasin.",
      formula: legacy
        ? `\\mathsf{NT}_{\\text{chiffré}} = \\operatorname{RC4}\\big(\\operatorname{MD5}(\\key{store_key_sam} \\cat \\mathrm{RID} \\cat \\mathsf{NTPASSWORD}),\\ \\operatorname{DES}_{\\mathrm{RID}}(\\key{nt_alice})\\big)`
        : `\\mathsf{NT}_{\\text{chiffré}} = \\operatorname{AES\\text{-}CBC}\\big(\\key{store_key_sam},\\ \\mathrm{IV} = \\mathsf{sel},\\ \\operatorname{DES}_{\\mathrm{RID}}(\\key{nt_alice})\\big)`,
      actors: ["sam"],
      message: null,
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
        const fields = [{ label: "NT hash chiffré, tel que stocké", bytes: storedNt, keyId: "nt_alice", note: `Stocké dans la valeur V du compte, en deux couches : DES par RID, puis ${cipherName}. ${SAM_FV_NOTE}` }];
        if (withLm) fields.push({ label: "LM hash chiffré", bytes: storedLm, keyId: "lm_alice" });
        return fields;
      },
    });

    steps.push({
      title: "Une ruche ne suffit pas",
      phase: "Au repos",
      phrase:
        "L'enregistrement vit dans la ruche SAM ; la clé qui l'ouvre vient de la ruche SYSTEM. Séparées, elles ne valent rien.",
      detail:
        "C'est la seule vraie protection de ce magasin, et elle est structurelle : une sauvegarde qui n'emporte qu'un seul fichier est inexploitable. Idée reçue à corriger : il n'y a jamais de mot de passe en clair sur le disque pour un compte local, seulement ce condensat doublement chiffré, ce qui n'empêche pas de s'authentifier avec le condensat lui-même.",
      formula:
        "\\begin{aligned} \\mathsf{NT}_{\\text{chiffré}}(\\mathrm{RID}) &\\in \\mathsf{SAM} \\\\ \\key{bootkey} &\\in \\mathsf{SYSTEM} \\end{aligned}",
      actors: ["system", "sam"],
      message: null,
      envelopes: [
        { key: "store_key_sam", label: "V (valeur variable du compte)", opened: false, fn: cipherName, fields: [`RID ${rid}`, { key: "nt_alice", label: "NT hash" }] },
      ],
      keys: ["bootkey", "store_key_sam", "nt_alice"],
    });

    steps.push({
      title: "La lecture refait le chemin",
      phase: "Lecture",
      phrase:
        t.acces === "hors_ligne"
          ? "Les deux ruches copiées (SAM et SYSTEM), on refait la chaîne sur un autre poste : le bootkey vient de SYSTEM, ouvre la clé du magasin, qui déchiffre enfin le NT hash."
          : "Depuis un processus SYSTEM, les deux ruches sont lisibles sur place : même chaîne (bootkey, clé du magasin, puis NT hash), sans rien copier.",
      detail:
        t.acces === "hors_ligne"
          ? "Rien dans cette chaîne ne dépend de la machine d'origine : ni matériel, ni TPM, ni horloge. Un enregistrement copié aujourd'hui s'ouvre dans dix ans, tant que la ruche SYSTEM l'accompagne, c'est ce qui distingue la SAM d'un magasin lié au matériel."
          : "Le verrou du noyau sur la ruche SAM n'est pas une protection cryptographique : il empêche la lecture du fichier, pas la lecture des clés par un processus qui a déjà les droits. Tout compte capable de devenir SYSTEM obtient donc tous les condensats locaux.",
      formula: `\\key{nt_alice} = \\operatorname{DES}^{-1}_{\\mathrm{RID}}\\big(\\operatorname{${cipherOp}}^{-1}(\\key{store_key_sam},\\ \\mathsf{V})\\big)`,
      actors: t.acces === "hors_ligne" ? ["analyse", "sam", "system"] : ["sam", "system"],
      message: t.acces === "hors_ligne" ? { from: "sam", to: "analyse", label: "ruches copiées" } : null,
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
          { label: "NT hash retrouvé", bytes: recovered, keyId: "nt_alice" },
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
      title: "Ce que ce hash permet",
      phase: "Lecture",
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
