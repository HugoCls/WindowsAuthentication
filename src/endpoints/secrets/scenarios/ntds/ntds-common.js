// Secrets, NTDS.dit : briques communes aux deux situations d'accès à la base du domaine (§15.4).
// Depuis le 5 décembre 2026, l'unique situation « Le PEK et ses deux couches » est scindée en deux,
// une par voie d'accès : le fichier copié hors ligne (ntds-file.js) et la réplication / DCSync
// (ntds-dcsync.js). Le chiffrement au repos (un PEK unique, deux couches par attribut) est le même
// dans les deux cas ; seuls changent le prérequis et qui fait le déchiffrement. Ce module porte les
// valeurs fictives, les interrupteurs partagés, l'arbre, et les étapes communes sous forme de
// fabriques prenant le nom de phase en paramètre (les deux situations n'ordonnent pas les phases
// de la même manière).
import { bytesToHex, utf16leToBytes } from "../../../../shared/crypto/bytes.js";
import { ntHash } from "../../../../shared/crypto/ntlm.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import {
  applyRidDesLayer,
  decryptPekLayerLegacy,
  decryptPekLayerModern,
  decryptStoreKeyModern,
  descrambleBootkey,
  encryptPekLayerLegacy,
  encryptPekLayerModern,
  encryptStoreKeyModern,
  removeRidDesLayer,
  sealStoreKeyRepeatMd5,
  unsealStoreKeyRepeatMd5,
} from "../../../../shared/crypto/winstores.js";

export function ntdsFixtures(seed, variant) {
  const prng = createPrng(seed);
  const bootkey = descrambleBootkey(prng.nextBytes(4), prng.nextBytes(4), prng.nextBytes(4), prng.nextBytes(4));
  const pekSalt = prng.nextBytes(16);
  const pek = prng.nextBytes(16);
  const recordSalt = prng.nextBytes(16);
  const storedPek =
    variant === "legacy"
      ? sealStoreKeyRepeatMd5(bootkey, pekSalt, pek)
      : encryptStoreKeyModern(bootkey, pekSalt, pek);
  return { bootkey, pekSalt, pek, recordSalt, storedPek };
}

// Interrupteurs partagés : l'attribut lu et le chiffrement réversible valent pour les deux voies
// d'accès (c'est la même base). La voie d'accès, elle, n'est plus un interrupteur mais la situation
// elle-même (une par voie), d'où la disparition de l'ancien interrupteur « Accès ».
export const NTDS_TOGGLES = [
  {
    id: "attribut",
    title: "Attribut lu",
    doc: "ms_account_database",
    note: "Un compte ne stocke pas qu'un hash NTLM : l'historique des anciens mots de passe et les clés Kerberos vivent dans d'autres attributs du même objet, protégés par la même clé de domaine.",
    default: "unicodepwd",
    states: [
      { id: "unicodepwd", label: "unicodePwd", effect: "Le NT hash courant du compte : l'attribut le plus demandé." },
      { id: "history", label: "ntPwdHistory", effect: "Les anciens NT hash du compte : de quoi étudier les habitudes de mot de passe." },
      { id: "supplemental", label: "supplementalCredentials", effect: "Les clés Kerberos AES du compte, et le mot de passe en clair si le chiffrement réversible est activé." },
    ],
  },
  {
    id: "reversible",
    title: "Chiffrement réversible",
    doc: "passwords_technical_overview",
    note: "Une option de compte fait stocker le mot de passe sous une forme réversible, pour les rares protocoles qui en ont besoin. Le mot de passe en clair se retrouve alors dans supplementalCredentials, protégé par la seule clé du domaine.",
    default: "non",
    states: [
      { id: "non", label: "désactivé", effect: "Aucun mot de passe en clair dans l'annuaire : seulement des condensats et des clés." },
      { id: "oui", label: "activé", effect: "Le mot de passe en clair est stocké dans supplementalCredentials, sous la même clé." },
    ],
  },
];

export const NTDS_KEY_TREE = {
  nodes: [
    { id: "boot", keyId: "bootkey", col: 0, row: 0, label: "bootkey du DC" },
    { id: "pek", keyId: "pek", col: 0, row: 1, label: "PEK (clé du domaine)" },
    { id: "nt", keyId: "nt_alice", col: 1, row: 2, label: "NT hash d'un compte" },
    { id: "krbtgt", keyId: "k_krbtgt", col: 0, row: 2, label: "Clé krbtgt" },
    { id: "aes", keyId: "aes256_alice", col: 1, row: 1, label: "Clés Kerberos AES" },
  ],
  // Le PEK est tiré au hasard : l'arête dit « scelle », pas « dérive » (§9).
  edges: [{ from: "boot", to: "pek", label: "scelle (sel ×1000 ou AES-CBC)", kind: "wrap" }],
};

// Contexte dérivé commun : valeurs fictives, variante, et l'attribut chiffré prêt à montrer.
export function ntdsContext(ctx) {
  const variant = ctx.variant === "legacy" ? "legacy" : "modern";
  const legacy = variant === "legacy";
  const { password, user, rid } = ctx.inputs;
  const t = ctx.toggles;
  const f = ntdsFixtures(ctx.inputs.seed, variant);
  const cipherName = legacy ? "RC4-MD5" : "AES-128-CBC";
  const cipherOp = legacy ? "RC4" : "AES\\text{-}CBC";
  const attribute = ["unicodepwd", "history", "supplemental"].includes(t.attribut) ? t.attribut : "unicodepwd";
  const reversible = t.reversible === "oui";
  const nt = ntHash(password);
  // Deux couches pour un condensat de 16 octets (unicodePwd, ntPwdHistory), une seule pour un
  // attribut de taille variable : supplementalCredentials n'a pas de couche DES par RID
  // (correction du 11 décembre 2026, le projet l'appliquait à tous les attributs).
  const ridLayer = attribute !== "supplemental";
  const attributeLabel =
    attribute === "unicodepwd" ? "unicodePwd" : attribute === "history" ? "ntPwdHistory" : "supplementalCredentials";
  // Valeur de démonstration de l'attribut : le condensat pour les deux premiers, une
  // sérialisation simplifiée des clés Kerberos pour le troisième (§10.2).
  const supplementalPlain = utf16leToBytes(
    `KerberosKeys{aes256=${bytesToHex(nt).slice(0, 8)}…; salt=CORP.LOCAL${user}}${reversible ? `; cleartext=${password}` : ""}`
  );
  const attributePlain = ridLayer ? nt : padTo16(supplementalPlain);
  const pekPayload = ridLayer ? applyRidDesLayer(rid, nt) : attributePlain;
  const storedNt = legacy
    ? encryptPekLayerLegacy(f.pek, f.recordSalt, pekPayload)
    : encryptPekLayerModern(f.pek, f.recordSalt, pekPayload);
  return {
    variant, legacy, password, user, rid, cipherName, cipherOp, attribute, attributeLabel,
    reversible, nt, storedNt, ridLayer, attributePlain, f,
  };
}

// AES-CBC sans bourrage : la valeur de démonstration est complétée à un multiple de bloc (§10.2).
function padTo16(bytes) {
  const out = new Uint8Array(Math.ceil(bytes.length / 16) * 16);
  out.set(bytes);
  return out;
}

// --- Étapes communes, chacune prenant son nom de phase (les deux situations ne les ordonnent pas
// de la même façon, cf. ntds-file.js et ntds-dcsync.js). -----------------------------------------

export function ntdsStepPekRandom(c, phase) {
  return {
    title: "Une clé pour le domaine",
    phase,
    phrase:
      "Le PEK est tiré au hasard à la création du domaine. C'est lui, et lui seul, qui protège les secrets de tous les comptes.",
    detail:
      "Rien ici ne dépend d'un mot de passe : le PEK est aléatoire, et il est le même pour l'annuaire entier. C'est ce qui rend la base du domaine si précieuse, un seul secret à obtenir pour tous les comptes, du stagiaire au compte krbtgt, alors qu'une machine isolée n'expose que ses propres comptes locaux.",
    formula: "\\key{pek} \\xleftarrow{\\ \\text{aléatoire}\\ } \\text{création du domaine}",
    actors: ["ntds"],
    message: null,
    envelopes: [],
    keys: ["pek"],
    compute: () => [{ label: "PEK (valeur fictive)", bytes: c.f.pek, keyId: "pek" }],
  };
}

export function ntdsStepPekUnderBootkey(c, phase) {
  const legacy = c.legacy;
  return {
    title: "Le PEK sous le bootkey",
    phase,
    phrase: legacy
      ? "Dans le fichier, le PEK est chiffré en RC4 sous un condensat du bootkey du contrôleur de domaine et du sel répété mille fois."
      : "Dans le fichier, le PEK est chiffré en AES-128-CBC avec le bootkey du contrôleur de domaine, le sel servant d'IV.",
    detail:
      "Même idée que la clé de la SAM sur un poste, et même endroit pour la clé qui l'ouvre, la ruche SYSTEM, mais pas la même fonction : le PEK suit la forme du LSA, le sel entrant mille fois dans le condensat. Surtout, le PEK n'est pas calculé depuis le bootkey, il est seulement rangé chiffré sous lui. D'où le prérequis à deux pièces : une copie de NTDS.dit sans la ruche SYSTEM du DC est inexploitable.",
    formula: legacy
      ? "\\key{pek} = \\operatorname{RC4}^{-1}\\big(\\operatorname{MD5}(\\key{bootkey} \\cat \\mathsf{sel}^{\\times 1000}),\\ \\mathsf{PEK}_{\\text{chiffré}}\\big)"
      : "\\key{pek} = \\operatorname{AES\\text{-}CBC}^{-1}(\\key{bootkey},\\ \\mathrm{IV} = \\mathsf{sel},\\ \\mathsf{PEK}_{\\text{chiffré}})",
    actors: ["system", "ntds"],
    message: { from: "system", to: "ntds", label: "bootkey du DC" },
    envelopes: [
      {
        key: "pek",
        label: "PEK stocké (attribut pekList)",
        opened: true,
        fn: legacy ? "RC4 (clé = MD5 ×1000)" : "AES-128-CBC",
        fields: ["sel", legacy ? "sel condensé 1000 fois" : "IV = sel"],
      },
    ],
    keys: ["bootkey", "pek"],
    compute: () => {
      const opened = legacy
        ? unsealStoreKeyRepeatMd5(c.f.bootkey, c.f.pekSalt, c.f.storedPek)
        : decryptStoreKeyModern(c.f.bootkey, c.f.pekSalt, c.f.storedPek);
      return [
        { label: "bootkey du DC", bytes: c.f.bootkey, keyId: "bootkey" },
        { label: "PEK chiffré, tel que stocké", bytes: c.f.storedPek, keyId: "pek", note: "Contenu simplifié, pas la structure exacte du fichier." },
        { label: "PEK déchiffré", bytes: opened, keyId: "pek" },
      ];
    },
  };
}

export function ntdsStepTwoLayers(c, phase) {
  const legacy = c.legacy;
  const ridLayer = c.ridLayer;
  // La clé de la couche PEK ne dépend ni du RID ni d'une constante de chaîne, contrairement à la
  // SAM : seulement du PEK et du sel de l'enregistrement (corrigé le 11 décembre 2026, la
  // formule affichée et la valeur calculée ne disaient pas la même chose).
  const payload = ridLayer ? `\\operatorname{DES}_{\\mathrm{RID}}(\\key{nt_alice})` : `\\text{clés Kerberos}`;
  return {
    title: ridLayer ? "Deux couches pour un condensat" : "Une seule couche pour cet attribut",
    phase,
    phrase: ridLayer
      ? legacy
        ? `L'attribut ${c.attributeLabel} passe d'abord dans DES avec deux clés tirées du RID ${c.rid}, puis dans RC4 sous une clé tirée du PEK et du sel.`
        : `L'attribut ${c.attributeLabel} passe d'abord dans DES avec deux clés tirées du RID ${c.rid}, puis dans AES-CBC sous le PEK, le sel servant d'IV.`
      : `L'attribut ${c.attributeLabel} n'est pas un condensat de 16 octets : il n'a pas de couche DES par RID, seulement la couche sous le PEK.`,
    detail: ridLayer
      ? "La couche par RID est la même que dans la SAM, et n'apporte pas plus de secret ici : le RID est public. La première couche, elle, fait tout le travail. Le sel par enregistrement évite que deux comptes au même mot de passe se repèrent au premier coup d'œil dans le fichier."
      : "La couche DES par RID ne s'applique qu'aux condensats de 16 octets, unicodePwd et ntPwdHistory. Un attribut de taille variable comme supplementalCredentials (clés Kerberos, leur sel, et le mot de passe en clair si le chiffrement réversible est actif) n'est protégé que par la couche sous le PEK. Une couche de moins, mais la même clé de domaine : cela ne change rien à qui peut le lire.",
    formula: legacy
      ? `\\mathsf{${c.attributeLabel}}_{\\text{chiffré}} = \\operatorname{RC4}\\big(\\operatorname{MD5}(\\key{pek} \\cat \\mathsf{sel}),\\ ${payload}\\big)`
      : `\\mathsf{${c.attributeLabel}}_{\\text{chiffré}} = \\operatorname{AES\\text{-}CBC}\\big(\\key{pek},\\ \\mathrm{IV} = \\mathsf{sel},\\ ${payload}\\big)`,
    actors: ["ntds"],
    message: null,
    envelopes: [
      {
        key: "pek",
        label: `${c.attributeLabel} (${c.user})`,
        opened: false,
        fn: c.cipherName,
        fields: ridLayer
          ? [`RID ${c.rid}`, { key: "nt_alice", label: c.attribute === "history" ? "anciens NT hash" : "NT hash" }]
          : ["sel de l'enregistrement", { key: "aes256_alice", label: "clés Kerberos AES" }],
      },
    ],
    keys: ridLayer ? ["pek", "nt_alice"] : ["pek", "aes256_alice"],
    compute: () => [
      {
        label: `${c.attributeLabel} chiffré`,
        bytes: c.storedNt,
        keyId: ridLayer ? "nt_alice" : "aes256_alice",
        note: ridLayer
          ? `Deux couches : DES par RID, puis ${c.cipherName} sous le PEK.`
          : `Une seule couche : ${c.cipherName} sous le PEK, sans DES par RID. Contenu simplifié (§10.2).`,
      },
    ],
  };
}

export function ntdsStepAttributeContent(c, phase) {
  const { attribute, reversible, legacy, cipherOp } = c;
  return {
    title: "Ce que l'attribut contient",
    phase,
    phrase:
      attribute === "unicodepwd"
        ? "Déchiffré, l'attribut rend le NT hash du compte : le même objet que dans la SAM d'un poste, utilisable de la même façon."
        : attribute === "history"
          ? "Déchiffré, l'attribut rend la liste des anciens NT hash du compte, dans l'ordre, jusqu'à la limite fixée par la stratégie."
          : reversible
            ? "Déchiffré, l'attribut rend les clés Kerberos du compte et, le chiffrement réversible étant activé, son mot de passe en clair."
            : "Déchiffré, l'attribut rend les clés Kerberos AES du compte, avec le sel qui a servi à les dériver.",
    detail:
      attribute === "unicodepwd"
        ? "C'est le hash qui entre dans NTLM et qui sert de clé RC4 à Kerberos : il permet de s'authentifier sans jamais connaître le mot de passe. Pour le compte krbtgt, c'est la clé qui signe tous les tickets du domaine, d'où le Golden Ticket, montré dans l'endpoint Authentification."
        : attribute === "history"
          ? "L'historique sert normalement à empêcher la réutilisation d'un ancien mot de passe. Récupéré, il raconte comment l'utilisateur construit ses mots de passe, Été2024!, Été2025!, et rend le suivant devinable. C'est une donnée de valeur, rarement considérée comme telle."
          : reversible
            ? "Le chiffrement réversible n'est presque jamais nécessaire, et son effet est exactement celui qu'on redoute : le mot de passe en clair finit dans l'annuaire, protégé par la seule clé du domaine. Une option de compte à chercher et à désactiver partout où elle traîne."
            : "Les clés Kerberos AES sont dérivées du mot de passe avec un sel (realm et nom de compte) et 4096 itérations. Les retrouver permet le Pass-the-Key : demander un TGT sans connaître le mot de passe, et sans jamais utiliser RC4.",
    formula: c.ridLayer
      ? `\\mathsf{clair} = \\operatorname{DES}^{-1}_{\\mathrm{RID}}\\big(\\operatorname{${cipherOp}}^{-1}(\\key{pek},\\ \\mathsf{attribut})\\big)`
      : `\\mathsf{clair} = \\operatorname{${cipherOp}}^{-1}(\\key{pek},\\ \\mathsf{attribut})`,
    actors: ["ntds"],
    message: null,
    envelopes: [
      {
        key: "pek",
        label: `${c.attributeLabel} (${c.user})`,
        opened: true,
        fn: c.cipherName,
        fields:
          attribute === "supplemental"
            ? reversible
              ? [{ key: "aes256_alice", label: "clés Kerberos AES" }, "mot de passe en clair"]
              : [{ key: "aes256_alice", label: "clés Kerberos AES" }, "sel Kerberos"]
            : [{ key: "nt_alice", label: attribute === "history" ? "anciens NT hash" : "NT hash" }],
      },
    ],
    keys: attribute === "supplemental" ? ["pek", "aes256_alice"] : ["pek", "nt_alice"],
    compute: () => {
      // On refait exactement le chemin inverse de celui qui a servi à ranger l'attribut : couche
      // PEK, puis couche DES par RID seulement s'il s'agit d'un condensat de 16 octets.
      const underPek = legacy
        ? decryptPekLayerLegacy(c.f.pek, c.f.recordSalt, c.storedNt)
        : decryptPekLayerModern(c.f.pek, c.f.recordSalt, c.storedNt);
      const recovered = c.ridLayer ? removeRidDesLayer(c.rid, underPek) : underPek;
      const fields = [
        { label: "Valeur déchiffrée", bytes: recovered, keyId: c.ridLayer ? "nt_alice" : "aes256_alice" },
      ];
      if (attribute === "unicodepwd") {
        fields.push({
          label: "NT hash recalculé depuis le mot de passe saisi",
          bytes: c.nt,
          keyId: "nt_alice",
          note: bytesToHex(recovered) === bytesToHex(c.nt) ? "Identique : la chaîne est bien réversible." : "Différent : mauvaise clé de domaine.",
        });
      }
      if (attribute === "supplemental" && reversible) {
        fields.push({ label: "Mot de passe en clair (chiffrement réversible)", bytes: utf16leToBytes(c.password), note: "Stocké tel quel dans l'annuaire : c'est l'effet de l'option." });
      }
      return fields;
    },
  };
}

export function ntdsStepReversible(c, phase) {
  const legacy = c.legacy;
  return {
    title: "Mot de passe en clair",
    phase,
    phrase:
      "L'option « chiffrement réversible » est activée sur ce compte : son mot de passe en clair est rangé dans l'annuaire, sous la même clé.",
    detail:
      "Cette option n'existe que pour quelques protocoles anciens qui ont besoin du mot de passe lui-même, et son effet est exactement celui qu'on redoute : le clair finit dans la base du domaine, protégé par le seul PEK. À chercher et à désactiver partout où elle traîne, un compte concerné rend inutile tout le travail de condensation.",
    formula:
      "\\operatorname{" +
      (legacy ? "RC4" : "AES\\text{-}CBC") +
      "}(\\key{pek},\\ \\text{mot de passe en clair}) \\in \\mathsf{supplementalCredentials}",
    actors: ["ntds"],
    message: null,
    envelopes: [
      { key: "pek", label: "supplementalCredentials", opened: true, fn: c.cipherName, fields: ["mot de passe en clair"] },
    ],
    keys: ["pek"],
    compute: () => [
      { label: "Mot de passe en clair, tel que stocké", bytes: utf16leToBytes(c.password), note: "Valeur fictive : c'est bien le mot de passe lui-même qui est dans l'annuaire." },
    ],
  };
}

export function ntdsStepKrbtgt(phase) {
  return {
    title: "Le compte krbtgt change tout",
    phase,
    phrase:
      "Parmi tous les comptes de cette base, un seul permet de forger des tickets pour le domaine entier : krbtgt.",
    detail:
      "Sa clé n'est qu'un attribut comme les autres dans ce fichier, protégé par le même PEK. Une fois obtenue, elle signe n'importe quel ticket, pour n'importe quel utilisateur, sans contact avec le contrôleur, c'est le Golden Ticket de l'endpoint Authentification, et la raison pour laquelle on change ce mot de passe deux fois après un incident.",
    formula: null,
    actors: ["ntds"],
    message: null,
    envelopes: [],
    keys: ["pek", "k_krbtgt"],
  };
}
