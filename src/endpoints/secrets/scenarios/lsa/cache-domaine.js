// Secrets, LSA : le cache de domaine (§15.2). Ce que Windows garde pour ouvrir une session
// quand le contrôleur de domaine est injoignable, et pourquoi ce n'est pas un hash rejouable.
import { utf16leToBytes } from "../../../../shared/crypto/bytes.js";
import { ntHash } from "../../../../shared/crypto/ntlm.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { decryptCacheEntryModern, encryptCacheEntryModern, mscacheV1, mscacheV2 } from "../../../../shared/crypto/winlsa.js";

// Mêmes temps nommés que les autres situations de l'endpoint (§15.1, §15.2, §15.3) : le secret
// aléatoire qui préexiste, le calcul, la mise à l'abri, puis ce que le vérificateur permet.
const PHASE_CACHE_POURQUOI = "Ouverture de session hors réseau";
const PHASE_CACHE_CALCUL = "Calcul du vérificateur";
const PHASE_CACHE_REPOS = "Mise à l'abri de l'entrée";
const PHASE_CACHE_SUITE = "Ce que le vérificateur permet";

export const scenarioLsaCacheDomaine = {
  id: "secrets-lsa-cache",
  mode: "lsa",
  title: "Cache de domaine",
  description: "MsCacheV2 : un vérificateur dérivé du NT hash, inutilisable sur le réseau.",
  priority: "P1",
  group: "session",
  overview: {
    intro:
      "Un portable loin du réseau de l'entreprise ouvre quand même la session de son utilisateur : Windows a gardé de quoi vérifier le mot de passe sans contacter le contrôleur de domaine. Ce qu'il garde n'est pas le mot de passe, ni même le hash habituel.",
    steps: [
      "À chaque ouverture de session réussie, la machine garde de quoi la revérifier plus tard.",
      "Ce qu'elle garde est un vérificateur, calculé à partir du hash et du nom d'utilisateur.",
      "Windows a tiré au hasard un secret dédié au cache, NL$KM, qui le chiffre ; il est limité à dix comptes.",
      "On ne peut pas s'en servir pour s'authentifier ailleurs : il ne vaut que localement.",
      "En revanche il se casse hors ligne, mais beaucoup plus lentement qu'un NT hash.",
    ],
  },

  actors: [
    { id: "alice", label: "alice (session)", family: "alice", icon: "client" },
    { id: "cache", label: "Cache (ruche SECURITY)", family: "machine", icon: "server" },
    { id: "dc01", label: "DC01 (injoignable)", family: "dc", icon: "server" },
  ],

  variants: [],
  defaultVariant: null,

  toggles: [
    {
      id: "cacheversion",
      title: "Version du cache",
      doc: "ms_cached_logon",
      note: "MsCacheV1 n'était qu'un condensat de plus par-dessus le NT hash. MsCacheV2, depuis Windows Vista, ajoute 10240 itérations de PBKDF2 : le cassage hors ligne devient des milliers de fois plus lent, à matériel égal.",
      default: "v2",
      states: [
        { id: "v2", label: "MsCacheV2 (Vista+)", effect: "PBKDF2-HMAC-SHA1, 10240 itérations, sel = nom d'utilisateur en minuscules." },
        { id: "v1", label: "MsCacheV1 (héritage)", effect: "Un simple MD4 du NT hash concaténé au nom d'utilisateur : rapide à casser." },
      ],
    },
    {
      id: "cachecount",
      title: "Ouvertures en cache",
      doc: "ms_cached_logon_count",
      note: "CachedLogonsCount fixe le nombre de comptes dont la machine garde un vérificateur : dix par défaut, zéro pour n'en garder aucun. À zéro, une session de domaine devient impossible quand le contrôleur est injoignable.",
      default: "dix",
      states: [
        { id: "dix", label: "10 (par défaut)", effect: "Les dix derniers comptes gardent un vérificateur sur cette machine." },
        { id: "zero", label: "0", effect: "Aucun vérificateur conservé : plus d'ouverture de session hors réseau, et plus rien à casser." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
      { id: "nt", keyId: "nt_alice", col: 0, row: 1, label: "NT hash" },
      { id: "dcc", keyId: "dcc", col: 0, row: 2, label: "Vérificateur DCC2" },
      { id: "lsa", keyId: "lsa_key", col: 1, row: 1, label: "Clé LSA (ruche SECURITY)" },
      { id: "nlkm", keyId: "nlkm", col: 1, row: 2, label: "Secret LSA NL$KM" },
    ],
    edges: [
      { from: "pwd", to: "nt", label: "MD4 ∘ UTF-16LE" },
      { from: "nt", to: "dcc", label: "MD4, puis PBKDF2 ×10240" },
      { from: "lsa", to: "nlkm", label: "scelle", kind: "wrap" },
      { from: "nlkm", to: "dcc", label: "scelle l'entrée de cache", kind: "wrap" },
    ],
  },

  buildSteps(ctx) {
    const { password, user } = ctx.inputs;
    const t = ctx.toggles;
    const v2 = t.cacheversion !== "v1";
    const none = t.cachecount === "zero";
    const prng = createPrng(ctx.inputs.seed);
    // Les entrées de cache ne sont pas chiffrées sous la clé LSA, mais sous le secret LSA NL$KM
    // (64 octets), rangé dans Policy\Secrets comme les autres (correction du 11 décembre 2026).
    const nlkmKey = prng.nextBytes(64);
    const iv = prng.nextBytes(16);

    const nt = ntHash(password);
    const dcc1 = mscacheV1(nt, user);
    const dcc2 = mscacheV2(dcc1, user);
    const verifier = v2 ? dcc2 : dcc1;

    const steps = [];

    steps.push({
      title: "Pourquoi un cache existe",
      phase: PHASE_CACHE_POURQUOI,
      phrase: none
        ? "Sans vérificateur en cache, une session de domaine est impossible dès que le contrôleur de domaine ne répond pas."
        : "Le contrôleur de domaine ne répond pas, et la session s'ouvre quand même : la machine a de quoi vérifier le mot de passe seule.",
      detail: none
        ? "C'est le réglage le plus sûr et le plus contraignant : plus aucun vérificateur ne traîne sur la machine, donc plus rien à casser hors ligne, mais un portable hors réseau ne peut plus ouvrir de session de domaine du tout. Le compromis se règle poste par poste, selon qu'il sort ou non du réseau."
        : "C'est une fonctionnalité, pas une faiblesse accidentelle : sans elle, aucun portable ne s'ouvrirait hors du réseau de l'entreprise. Ce que la machine garde doit donc permettre de vérifier un mot de passe, et uniquement cela, pas de s'authentifier à distance, ni de parler au domaine au nom de l'utilisateur.",
      formula: null,
      actors: ["alice", "dc01"],
      message: { from: "alice", to: "dc01", label: "injoignable" },
      envelopes: [],
      keys: [],
      error: none ? { code: "cache vide", label: "Ouverture de session refusée" } : undefined,
    });

    if (none) return steps;

    steps.push({
      title: "Un vérificateur, pas un hash",
      phase: PHASE_CACHE_CALCUL,
      phrase: v2
        ? "Le NT hash et le nom d'utilisateur sont condensés, puis étirés par 10240 itérations de PBKDF2."
        : "Le NT hash et le nom d'utilisateur en minuscules sont simplement condensés ensemble, sans étirement.",
      detail: v2
        ? "Le nom d'utilisateur sert de [[salt|sel]] : le même mot de passe sur deux comptes donne deux vérificateurs différents, ce qui coupe les tables précalculées. Les 10240 itérations de [[pbkdf2|PBKDF2]]-HMAC-SHA1 ralentissent chaque essai hors ligne d'autant, alors qu'un NT hash seul s'essaie à la vitesse d'un MD4."
        : "MsCacheV1 n'ajoutait qu'un tour de [[md4|MD4]] au-dessus du NT hash, avec le nom d'utilisateur comme sel. Le sel empêche les tables précalculées, mais rien ne ralentit l'essai suivant : un mot de passe faible tombe donc presque aussi vite qu'avec le NT hash lui-même.",
      formula: v2
        ? "\\key{dcc} = \\operatorname{PBKDF2\\text{-}HMAC\\text{-}SHA1}\\big(\\mathsf{DCC1},\\ \\operatorname{UTF\\text{-}16LE}(\\mathrm{lower}(\\mathsf{user})),\\ 10240,\\ 16\\big)"
        : "\\mathsf{DCC1} = \\operatorname{MD4}\\big(\\key{nt_alice} \\cat \\operatorname{UTF\\text{-}16LE}(\\mathrm{lower}(\\mathsf{user}))\\big)",
      actors: ["alice"],
      message: null,
      envelopes: [],
      keys: ["nt_alice", "dcc"],
      compute: () => {
        const fields = [
          { label: "NT hash", bytes: nt, keyId: "nt_alice" },
          { label: `Nom d'utilisateur, en minuscules (sel)`, bytes: utf16leToBytes(user.toLowerCase()) },
          { label: "MsCacheV1 (DCC1)", bytes: dcc1, note: "MD4(NT hash ‖ nom d'utilisateur)." },
        ];
        if (v2) fields.push({ label: "MsCacheV2 (DCC2)", bytes: dcc2, keyId: "dcc", note: "PBKDF2-HMAC-SHA1, 10240 itérations." });
        return fields;
      },
    });

    steps.push({
      title: "NL$KM existait déjà",
      phase: PHASE_CACHE_REPOS,
      phrase:
        "Avant la première ouverture de session, Windows a tiré au hasard un secret LSA dédié au cache : NL$KM, 64 octets.",
      detail:
        "C'est l'indirection qu'on oublie, et elle vaut d'être connue : les entrées de cache ne sont pas chiffrées sous la clé LSA, mais sous ce secret-là, qui est lui-même une entrée de Policy\\Secrets protégée par la clé LSA. Il faut donc l'extraire avant de pouvoir lire la moindre entrée, ce qui ajoute un niveau à la chaîne par rapport aux autres secrets de la machine.",
      formula: "\\key{nlkm} \\xleftarrow{\\ \\text{aléatoire, 64 o}\\ } \\text{installation de la machine}",
      actors: ["cache"],
      message: null,
      envelopes: [],
      keys: ["nlkm", "lsa_key"],
      compute: () => [
        {
          label: "NL$KM en clair (valeur fictive, 64 o)",
          bytes: nlkmKey,
          keyId: "nlkm",
          note: "Rangé dans Policy\\Secrets comme $MACHINE.ACC ou DPAPI_SYSTEM, donc sous la clé LSA : un niveau de plus à descendre.",
        },
      ],
    });

    steps.push({
      title: "Rangé sous le secret NL$KM",
      phase: PHASE_CACHE_REPOS,
      phrase:
        "Le vérificateur vit dans la ruche SECURITY, chiffré sous un secret LSA dédié, NL$KM, et non sous la clé LSA elle-même.",
      detail:
        "Une indirection de plus qu'on oublie souvent : les entrées Cache\\NL$1 à NL$10 sont chiffrées en AES-128-CBC avec les octets 16 à 32 de NL$KM, un secret LSA de 64 octets rangé dans Policy\\Secrets comme les autres. C'est donc NL$KM qu'un outil extrait d'abord. Au bout du compte la protection reste la même, qui lit les secrets LSA lit les vérificateurs des dix derniers comptes connectés, comptes privilégiés compris.",
      formula: "\\mathsf{Cache} \\ni \\operatorname{AES\\text{-}CBC}\\big(\\key{nlkm}_{[16,\\,32)},\\ \\mathrm{IV},\\ \\key{dcc} \\cat \\text{métadonnées}\\big)",
      actors: ["alice", "cache"],
      message: { from: "alice", to: "cache", label: "vérificateur rangé" },
      envelopes: [
        {
          key: "nlkm",
          label: "Cache (entrée NL$1)",
          opened: false,
          fn: "AES-128-CBC",
          fields: [`utilisateur : ${user}`, "IV de l'entrée", { key: "dcc", label: v2 ? "DCC2" : "DCC1" }],
        },
      ],
      keys: ["lsa_key", "nlkm", "dcc"],
      compute: () => {
        const stored = encryptCacheEntryModern(nlkmKey, iv, verifier);
        return [
          {
            label: "Entrée de cache chiffrée",
            bytes: stored,
            keyId: "nlkm",
            note: "Contenu simplifié : le vérificateur seul, pas la structure complète de l'entrée NL$n.",
          },
          { label: "Vérificateur relu depuis l'entrée", bytes: decryptCacheEntryModern(nlkmKey, iv, stored), keyId: "dcc" },
        ];
      },
    });

    steps.push({
      title: "Quatre niveaux, deux ruches",
      phase: PHASE_CACHE_REPOS,
      phrase:
        "Lire une entrée de cache demande un niveau de plus que les autres secrets de la machine : NL$KM s'intercale.",
      detail:
        "Le vérificateur est donc protégé exactement comme le reste, à une indirection près. Et cette protection ne vaut que ce que vaut l'accès au disque : qui réunit les deux ruches descend les quatre niveaux sans casser aucun chiffrement, et obtient les vérificateurs des dix derniers comptes à s'être connectés, comptes privilégiés compris. C'est la raison pour laquelle on évite d'ouvrir une session d'administrateur du domaine sur un poste ordinaire.",
      formula:
        "\\begin{aligned} \\mathsf{SYSTEM} &\\rightarrow \\key{bootkey} \\\\ \\mathsf{SECURITY},\\ \\mathsf{PolEKList} &\\rightarrow \\key{lsa_key} \\\\ \\mathsf{Policy} \\backslash \\mathsf{Secrets} \\backslash \\mathsf{NL\\$KM} &\\rightarrow \\key{nlkm} \\\\ \\mathsf{Cache} \\backslash \\mathsf{NL\\$1} &\\rightarrow \\key{dcc} \\end{aligned}",
      actors: ["cache"],
      message: null,
      envelopes: [],
      keys: ["bootkey", "lsa_key", "nlkm", "dcc"],
    });

    steps.push({
      title: "Pas rejouable sur le réseau",
      phase: PHASE_CACHE_SUITE,
      phrase:
        "Ce vérificateur ne sert à rien face à un serveur : aucun protocole d'authentification ne l'accepte en entrée.",
      detail:
        "C'est la différence qui compte avec un NT hash : le [[hackndo_pass_the_hash|Pass-the-Hash]] fonctionne parce que le hash entre directement dans le calcul de la réponse au défi NTLM. Le vérificateur de cache, lui, n'entre dans aucun protocole, il ne sert qu'à comparer localement. Le voler ne donne donc rien d'immédiat, seulement une cible pour du cassage.",
      formula: null,
      actors: ["cache"],
      message: null,
      envelopes: [],
      keys: ["dcc"],
    });

    steps.push({
      title: "Le cassage reste possible",
      phase: PHASE_CACHE_SUITE,
      phrase: v2
        ? "Hors ligne, chaque mot de passe candidat coûte 10240 itérations : lent, mais sans limite d'essais ni verrouillage."
        : "Hors ligne, chaque mot de passe candidat ne coûte qu'un MD4 : le cassage est rapide, sans limite d'essais.",
      detail:
        "Rien n'arrête les tentatives une fois le vérificateur emporté : ni verrouillage de compte, ni journal côté domaine. Le seul rempart est le coût de chaque essai, c'est exactement le rôle des 10240 itérations, et la longueur du mot de passe. Une phrase de passe longue reste hors d'atteinte ; un mot de passe de huit caractères, non.",
      formula: v2
        ? "\\operatorname{PBKDF2}(\\operatorname{MD4}(\\operatorname{MD4}(\\mathsf{pwd}_{\\text{essai}}) \\cat \\mathsf{user}),\\ \\dots) \\stackrel{?}{=} \\key{dcc}"
        : "\\operatorname{MD4}(\\operatorname{MD4}(\\mathsf{pwd}_{\\text{essai}}) \\cat \\mathsf{user}) \\stackrel{?}{=} \\key{dcc}",
      actors: ["cache"],
      message: null,
      envelopes: [],
      keys: ["dcc"],
      compute: () => {
        const candidate = mscacheV1(ntHash(password), user);
        return [
          { label: "Vérificateur stocké", bytes: verifier, keyId: "dcc" },
          {
            label: "Vérificateur recalculé depuis le mot de passe saisi",
            bytes: v2 ? mscacheV2(candidate, user) : candidate,
            keyId: "dcc",
            note: "Même calcul que Windows : c'est exactement ce que fait un outil de cassage, mot de passe candidat après mot de passe candidat.",
          },
        ];
      },
    });

    return steps;
  },
};
