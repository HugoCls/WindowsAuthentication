// Secrets, LSA : les secrets de la machine au repos (§15.2). Clé LSA dérivée du bootkey, puis
// un secret par entrée : mot de passe du compte machine, DPAPI_SYSTEM, mots de passe de service.
import { asciiToBytes } from "../../../../shared/crypto/bytes.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { descrambleBootkey } from "../../../../shared/crypto/winstores.js";
import {
  decryptLsaKeyLegacy,
  decryptLsaKeyModern,
  decryptLsaSecretLegacy,
  decryptLsaSecretModern,
  lsaSecretKeyModern,
  encryptLsaKeyLegacy,
  encryptLsaKeyModern,
  encryptLsaSecretLegacy,
  encryptLsaSecretModern,
} from "../../../../shared/crypto/winlsa.js";

// Un secret par entrée de HKLM\SECURITY\Policy\Secrets. Les valeurs sont fictives, et de la
// longueur réelle du secret correspondant quand elle est connue (120 caractères pour un compte
// machine, 2 × 20 octets pour DPAPI_SYSTEM).
const LSA_SECRETS = {
  machine: {
    name: "$MACHINE.ACC",
    keyId: "pwd_machine",
    label: "Mot de passe du compte machine",
    makeValue: (prng) => prng.nextBytes(240), // 120 caractères UTF-16LE
    opens: "Le compte machine est un compte de domaine comme un autre : avec son mot de passe, on dérive ses clés Kerberos et on parle au DC en son nom.",
  },
  dpapi: {
    name: "DPAPI_SYSTEM",
    keyId: "dpapi_system",
    label: "DPAPI_SYSTEM",
    // 2 × 20 octets réels, complétés à un multiple de bloc pour la démonstration (AES-CBC sans
    // bourrage ici, §10.2 : le contenu affiché est simplifié).
    makeValue: (prng) => prng.nextBytes(48),
    opens: "Avec DPAPI_SYSTEM, les master keys de la machine s'ouvrent sans aucun mot de passe : blobs des services, clés privées de certificats machine, profils Wi-Fi.",
  },
  service: {
    name: "_SC_MonService",
    keyId: "pwd_machine",
    label: "Mot de passe d'un compte de service",
    makeValue: (prng) => prng.nextBytes(32),
    opens: "Un service configuré avec un compte de domaine y range son mot de passe en clair : le lire donne ce compte, souvent privilégié, sans rien casser.",
  },
};

function lsaFixtures(seed, variant, secretId) {
  const prng = createPrng(seed);
  const bootkey = descrambleBootkey(prng.nextBytes(4), prng.nextBytes(4), prng.nextBytes(4), prng.nextBytes(4));
  const policySalt = prng.nextBytes(16);
  const lsaKey = prng.nextBytes(32);
  const storedLsaKey =
    variant === "legacy"
      ? encryptLsaKeyLegacy(bootkey, policySalt, lsaKey.slice(0, 16))
      : encryptLsaKeyModern(bootkey, policySalt, lsaKey);
  // Sel propre à l'entrée, écrit en clair au début du secret chiffré : c'est lui, et non le nom
  // de l'entrée, qui donne sa clé à ce secret (correction du 11 décembre 2026).
  const secretSalt = prng.nextBytes(32);
  const spec = LSA_SECRETS[secretId] || LSA_SECRETS.machine;
  const value = spec.makeValue(prng);
  return { bootkey, policySalt, lsaKey, storedLsaKey, secretSalt, spec, value };
}

export const scenarioLsaSecrets = {
  id: "secrets-lsa-repos",
  mode: "lsa",
  title: "Secrets LSA au repos",
  description: "Mot de passe du compte machine, DPAPI_SYSTEM, comptes de service.",
  priority: "P1",
  group: "aurepos",
  isDefault: true,
  overview: {
    intro:
      "À côté des comptes locaux, Windows garde ses propres secrets : le mot de passe que la machine utilise pour parler au domaine, ce qui tient lieu de mot de passe au DPAPI de la machine, et les mots de passe des services configurés avec un compte. Tous vivent au même endroit, protégés par la même clé.",
    steps: [
      "La clé des secrets de la machine est tirée au hasard, puis rangée chiffrée sous la clé de démarrage.",
      "Elle se descelle avec cette clé de démarrage, lue dans une autre ruche.",
      "Chaque secret est ensuite chiffré avec une clé qui dépend d'un sel tiré au hasard pour lui.",
      "Le secret choisi s'ouvre et révèle sa valeur : un mot de passe, ou une racine de clés.",
      "Ce que cette valeur ouvre ailleurs est souvent plus intéressant que la valeur elle-même.",
      "Les protections de la mémoire ne changent rien à ce magasin, qui est sur le disque.",
    ],
  },

  actors: [
    { id: "system", label: "Ruche SYSTEM", family: "machine", icon: "server" },
    { id: "security", label: "Ruche SECURITY", family: "machine", icon: "server" },
    { id: "lsass", label: "LSASS", family: "machine", icon: "client" },
    { id: "dc01", label: "DC01 (domaine)", family: "dc", icon: "server" },
  ],

  variants: [
    { id: "legacy", label: "RC4 (héritage)" },
    { id: "modern", label: "AES (Vista+)" },
  ],
  defaultVariant: "modern",

  toggles: [
    {
      id: "secretlsa",
      title: "Secret lu",
      doc: "ms_credentials_processes",
      note: "Les secrets LSA sont des entrées nommées : $MACHINE.ACC pour le compte d'ordinateur, DPAPI_SYSTEM pour ce qui tient lieu de mot de passe au DPAPI de la machine, _SC_<service> pour un service configuré avec un compte. Le nom sert à retrouver l'entrée, pas à dériver sa clé.",
      default: "machine",
      states: [
        { id: "machine", label: "$MACHINE.ACC", effect: "Le mot de passe du compte d'ordinateur, 120 caractères générés par Windows." },
        { id: "dpapi", label: "DPAPI_SYSTEM", effect: "Ce qui tient lieu de mot de passe au DPAPI machine : deux blocs de 20 octets." },
        { id: "service", label: "compte de service", effect: "Le mot de passe en clair d'un service configuré avec un compte de domaine." },
      ],
    },
    {
      id: "protection",
      title: "Protection de LSASS",
      doc: "ms_lsa_protection",
      note: "RunAsPPL fait de LSASS un processus protégé, et Credential Guard déplace ses secrets dans un espace isolé par l'hyperviseur. Les deux protègent la mémoire du processus, pas les ruches posées sur le disque.",
      default: "aucune",
      states: [
        { id: "aucune", label: "aucune", effect: "La mémoire de LSASS se lit avec les droits de débogage ; la ruche, avec SYSTEM." },
        { id: "ppl", label: "RunAsPPL", effect: "Lecture de la mémoire de LSASS refusée aux processus non protégés, la ruche, elle, ne change pas." },
        { id: "credguard", label: "Credential Guard", effect: "Secrets de session isolés par l'hyperviseur, la ruche SECURITY reste lisible avec SYSTEM." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "boot", keyId: "bootkey", col: 0, row: 0, label: "bootkey (ruche SYSTEM)" },
      { id: "lsa", keyId: "lsa_key", col: 0, row: 1, label: "Clé LSA (PolEKList)" },
      { id: "machine", keyId: "pwd_machine", col: 0, row: 2, label: "Mot de passe machine" },
      { id: "dpapi", keyId: "dpapi_system", col: 1, row: 2, label: "DPAPI_SYSTEM" },
    ],
    // Deux relations « scelle » et aucune dérivation : la clé LSA est aléatoire et seulement
    // rangée chiffrée sous le bootkey, et le mot de passe machine est un secret stocké que la
    // clé LSA protège, elle ne le calcule pas (§9, corrigé le 11 décembre 2026).
    edges: [
      { from: "boot", to: "lsa", label: "scelle (sel ×1000)", kind: "wrap" },
      { from: "lsa", to: "machine", label: "scelle (sel par entrée)", kind: "wrap" },
      { from: "lsa", to: "dpapi", label: "scelle", kind: "wrap" },
    ],
  },

  buildSteps(ctx) {
    const variant = ctx.variant === "legacy" ? "legacy" : "modern";
    const legacy = variant === "legacy";
    const t = ctx.toggles;
    const secretId = ["machine", "dpapi", "service"].includes(t.secretlsa) ? t.secretlsa : "machine";
    const f = lsaFixtures(ctx.inputs.seed, variant, secretId);
    const cipherName = legacy ? "RC4" : "AES-256-CBC";
    const cipherOp = legacy ? "RC4" : "AES\\text{-}CBC";
    const lsaKeyUsed = legacy ? f.lsaKey.slice(0, 16) : f.lsaKey;
    const encryptedSecret = legacy
      ? encryptLsaSecretLegacy(lsaKeyUsed, f.value)
      : encryptLsaSecretModern(lsaKeyUsed, f.secretSalt, f.value);

    const steps = [];

    // Même principe que pour la SAM et DPAPI : le secret aléatoire qui existait avant tout
    // déchiffrement se montre d'abord, sinon on croit que la clé se calcule depuis le bootkey.
    steps.push({
      title: "Une clé LSA aléatoire",
      phase: "Génération de la clé LSA",
      phrase:
        "La clé qui protège tous les secrets de la machine est tirée au hasard. Elle ne se calcule pas depuis le bootkey.",
      detail:
        "Trente-deux octets d'aléa en version moderne, seize en version héritée, générés une fois pour cette machine. Le bootkey ne sert qu'à les ranger à l'abri : c'est la même relation que pour la clé de la SAM et pour le PEK de NTDS.dit, trois magasins, trois clés aléatoires, un seul bootkey qui les scelle. D'où la règle qui revient partout : il faut toujours deux ruches.",
      formula: "\\key{lsa_key} \\xleftarrow{\\ \\text{aléatoire}\\ } \\text{installation de la machine}",
      actors: ["security"],
      message: null,
      envelopes: [],
      keys: ["lsa_key"],
      compute: () => [
        {
          label: `Clé LSA en clair (valeur fictive, ${legacy ? 16 : 32} o)`,
          bytes: lsaKeyUsed,
          keyId: "lsa_key",
          note: "Tirée au hasard : c'est elle qui protégera chaque entrée de Policy\\Secrets.",
        },
      ],
    });

    steps.push({
      title: "La clé LSA se descelle",
      phase: "Génération de la clé LSA",
      phrase:
        "La clé qui protège tous les secrets de la machine est elle-même rangée chiffrée dans la ruche SECURITY, sous le bootkey.",
      detail:
        "Même IDÉE que la clé de la SAM, une clé propre au magasin rangée chiffrée sous le [[syskey_wiki|bootkey]], mais pas la même fonction : ici le sel entre dans le condensat répété mille fois, et il n'y a ni constante de chaîne ni somme de contrôle. Cette clé n'est pas calculée depuis le bootkey, elle est tirée au hasard : qui obtient les deux ruches, SYSTEM et SECURITY, obtient tous les secrets LSA, sans casser aucun chiffrement.",
      formula: legacy
        ? "\\key{lsa_key} = \\operatorname{RC4}^{-1}\\big(\\operatorname{MD5}(\\key{bootkey} \\cat \\mathsf{sel}^{\\times 1000}),\\ \\mathsf{PolSecretEncryptionKey}\\big)"
        : "\\key{lsa_key} = \\operatorname{AES}^{-1}\\big(\\operatorname{SHA\\text{-}256}(\\key{bootkey} \\cat \\mathsf{sel}^{\\times 1000}),\\ \\mathsf{PolEKList}\\big)",
      actors: ["system", "security"],
      message: { from: "system", to: "security", label: "bootkey" },
      envelopes: [
        {
          key: "lsa_key",
          label: legacy ? "PolSecretEncryptionKey" : "PolEKList",
          opened: true,
          fn: legacy ? "RC4 (clé = MD5 ×1000)" : "AES (clé = SHA-256 ×1000)",
          fields: ["sel de la ruche"],
        },
      ],
      keys: ["bootkey", "lsa_key"],
      compute: () => {
        const opened = legacy
          ? decryptLsaKeyLegacy(f.bootkey, f.policySalt, f.storedLsaKey)
          : decryptLsaKeyModern(f.bootkey, f.policySalt, f.storedLsaKey);
        return [
          { label: "bootkey", bytes: f.bootkey, keyId: "bootkey" },
          { label: "Clé LSA stockée (chiffrée)", bytes: f.storedLsaKey, keyId: "lsa_key", note: "Le sel est condensé mille fois avec le bootkey, c'est la forme réelle. Seule la structure binaire de la valeur de registre est simplifiée ici." },
          { label: "Clé LSA déchiffrée", bytes: opened, keyId: "lsa_key" },
        ];
      },
    });

    steps.push({
      title: legacy ? "La clé LSA chiffre tout" : "Chaque secret a son sel",
      phase: "Au repos",
      phrase: legacy
        ? "Avant Vista, la clé LSA chiffre les secrets directement, en DES, par blocs de huit octets."
        : "Chaque entrée porte son propre sel, tiré au hasard : c'est lui, avec la clé LSA, qui donne la clé de ce secret.",
      detail: legacy
        ? "Pas de clé intermédiaire ici : la clé LSA est découpée en morceaux de 7 octets, chacun servant de clé [[des|DES]] pour un bloc de 8 octets, puis on repart du début de la clé quand il reste moins de 7 octets ([MS-LSAD] §5.1.2). Aucune clé par entrée, aucun sel : deux entrées de même valeur donnent donc le même chiffré, ce que la génération suivante corrige."
        : "Idée reçue à corriger, et le projet l'a longtemps affichée à tort : le NOM de l'entrée n'intervient nulle part. La clé de ce secret est SHA-256 de la clé LSA suivie du sel répété mille fois, et ce sel, 32 octets aléatoires, est écrit en clair au début du secret chiffré. C'est donc le sel, et non le nom, qui fait que deux entrées de même valeur se chiffrent différemment.",
      formula: legacy
        ? "\\text{valeur chiffrée} = \\operatorname{DES}(\\key{lsa_key}_{[7k..7k+7)},\\ \\mathsf{bloc}_k)"
        : "K_{\\mathsf{secret}} = \\operatorname{SHA\\text{-}256}\\big(\\key{lsa_key} \\cat \\mathsf{sel}^{\\times 1000}\\big)\\\\" +
          "\\mathsf{sel} = \\text{chiffré}_{[0,\\,32)}",
      actors: ["security"],
      message: null,
      envelopes: [
        {
          key: "lsa_key",
          label: f.spec.name,
          opened: false,
          fn: cipherName,
          fields: legacy ? ["valeur chiffrée (DES par blocs)"] : ["sel (32 o) ‖ valeur chiffrée"],
        },
      ],
      keys: ["lsa_key"],
      compute: () =>
        legacy
          ? [
              { label: `Nom de l'entrée (${f.spec.name})`, bytes: asciiToBytes(f.spec.name), note: "Le nom sert à retrouver l'entrée dans la ruche, jamais à dériver sa clé." },
              { label: "Valeur chiffrée, telle que stockée", bytes: encryptedSecret, keyId: "lsa_key" },
            ]
          : [
              { label: `Nom de l'entrée (${f.spec.name})`, bytes: asciiToBytes(f.spec.name), note: "Le nom sert à retrouver l'entrée dans la ruche, jamais à dériver sa clé." },
              { label: "Sel de cette entrée (32 o, en clair dans la valeur)", bytes: f.secretSalt },
              { label: "Clé de ce secret", bytes: lsaSecretKeyModern(lsaKeyUsed, f.secretSalt), keyId: "lsa_key", note: "SHA-256(clé LSA ‖ sel ×1000), la forme réelle." },
              { label: "Valeur chiffrée, telle que stockée", bytes: encryptedSecret, keyId: "lsa_key" },
            ],
    });

    steps.push({
      title: "Le secret choisi s'ouvre",
      phase: "Au repos",
      phrase: `Déchiffré, ${f.spec.name} donne ${f.spec.label.toLowerCase()}, en clair, tel que Windows s'en sert.`,
      detail:
        secretId === "machine"
          ? "Ce mot de passe de 120 caractères n'est jamais saisi par personne : Windows le génère et le renouvelle tous les 30 jours par défaut. C'est bien un mot de passe de compte de domaine, dont on dérive les mêmes clés Kerberos que pour un utilisateur, avec le sel machine, qui inclut le nom d'hôte."
          : secretId === "dpapi"
            ? "DPAPI_SYSTEM contient deux blocs de 20 octets : le premier ouvre les master keys du contexte machine, le second celles du contexte utilisateur de SYSTEM. Chacun occupe exactement la place qu'occupe, pour un utilisateur, le SHA-1 de son mot de passe : même fichier de master key, même dérivation, seule l'entrée change."
            : "Un service configuré avec un compte de domaine range son mot de passe en clair dans un secret LSA, parce qu'il doit pouvoir le rejouer à chaque démarrage sans personne pour le saisir. C'est la raison pour laquelle un compte de service avec des droits élevés est une cible de choix.",
      formula: legacy
        ? `\\mathsf{valeur} = \\operatorname{DES}^{-1}(\\key{lsa_key},\\ \\text{valeur chiffrée})`
        : `\\mathsf{valeur} = \\operatorname{${cipherOp}}^{-1}(K_{\\mathsf{secret}},\\ \\text{valeur chiffrée})`,
      actors: ["security", "lsass"],
      message: { from: "security", to: "lsass", label: "secret déchiffré" },
      envelopes: [
        {
          key: "lsa_key",
          label: f.spec.name,
          opened: true,
          fn: cipherName,
          fields: [{ key: f.spec.keyId, label: f.spec.label }],
        },
      ],
      keys: ["lsa_key", f.spec.keyId],
      compute: () => {
        const opened = legacy
          ? decryptLsaSecretLegacy(lsaKeyUsed, encryptedSecret)
          : decryptLsaSecretModern(lsaKeyUsed, f.secretSalt, encryptedSecret);
        return [
          { label: `${f.spec.label} (valeur fictive)`, bytes: opened, keyId: f.spec.keyId, note: "Valeur de la longueur réelle du secret correspondant, contenu fictif." },
        ];
      },
    });

    steps.push({
      title: "Ce que ce secret ouvre",
      phase: "Conséquences",
      phrase: f.spec.opens,
      detail:
        secretId === "machine"
          ? "Avec ce mot de passe, on obtient un TGT pour le compte d'ordinateur, et tout ce que ce compte peut faire dans le domaine, y compris lire ce qu'il a le droit de lire dans l'annuaire. C'est aussi lui qui protège le canal Netlogon, celui que l'endpoint Authentification montre côté [[ms_apds_passthrough|pass-through]]."
          : secretId === "dpapi"
            ? "Tout blob protégé en contexte machine s'ouvre ainsi : clés privées de certificats machine, mots de passe de tâches planifiées, secrets d'applications. Aucun mot de passe humain n'intervient à aucun moment, donc aucun changement de mot de passe ne referme la porte."
            : "Le mot de passe récupéré vaut pour ce compte partout où il est accepté, et pas seulement sur cette machine. Si le même compte de service tourne sur cinquante serveurs, un seul serveur compromis les donne tous : c'est exactement ce que les comptes de service gérés (gMSA) évitent.",
      formula: null,
      actors: secretId === "machine" ? ["lsass", "dc01"] : ["lsass"],
      message: secretId === "machine" ? { from: "lsass", to: "dc01", label: "authentification du compte machine" } : null,
      envelopes: [],
      keys: [f.spec.keyId],
    });

    steps.push({
      title: "La mémoire, autre magasin",
      phase: "Conséquences",
      phrase:
        t.protection === "aucune"
          ? "Pendant que Windows tourne, LSASS garde en mémoire les secrets des sessions ouvertes, en plus de ce qu'il lit dans les ruches."
          : t.protection === "ppl"
            ? "RunAsPPL ferme la lecture de la mémoire de LSASS aux processus ordinaires. Les ruches sur le disque, elles, ne changent pas."
            : "Credential Guard isole les secrets de session dans un espace protégé par l'hyperviseur. Les ruches sur le disque, elles, ne changent pas.",
      detail:
        t.protection === "aucune"
          ? "Deux magasins, deux voies d'accès : la ruche demande SYSTEM et donne les secrets de la machine, la [[hackndo_lsass|mémoire de LSASS]] demande un droit de débogage et donne en plus les secrets des sessions en cours. Le second est le plus riche, et c'est pour lui qu'existent RunAsPPL et Credential Guard."
          : t.protection === "ppl"
            ? "C'est la distinction à retenir : [[ms_lsa_protection|RunAsPPL]] est une protection du processus, pas du disque. Elle gêne la lecture de la mémoire, pas la copie des ruches par un compte qui a déjà SYSTEM, et un pilote signé chargé par un administrateur la lève."
            : "[[ms_cred_guard_how|Credential Guard]] déplace les secrets de session (NT hash, clés Kerberos) hors de LSASS, dans un processus isolé par la virtualisation. Les secrets LSA du disque restent à leur place : cette protection ferme la mémoire, pas le magasin.",
      formula: null,
      actors: ["lsass", "security"],
      message: null,
      envelopes: [],
      keys: t.protection === "aucune" ? ["nt_alice", "lsa_key"] : ["lsa_key"],
    });

    return steps;
  },
};
