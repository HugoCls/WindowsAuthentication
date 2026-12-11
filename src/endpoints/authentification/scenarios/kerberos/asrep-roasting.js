// Kerberos, AS-REP Roasting. P2 (§6). Sans pré-auth, l'enc-part chiffrée avec la clé d'alice
// est obtenue sans aucune preuve d'identité, et se casse hors ligne comme un ST de Kerberoasting.
import { utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { aesCtsHmacSha1Decrypt, aesCtsHmacSha1Encrypt, rc4HmacDecrypt, rc4HmacEncrypt } from "../../../../shared/crypto/kerberos.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { KERBEROS_VARIANT_INFO, deriveKerberosClientKey } from "./variants.js";

export const scenarioKerberosAsrepRoasting = {
  id: "kerberos-asrep-roasting",
  mode: "kerberos",
  title: "AS-REP Roasting",
  description: "Sans pré-auth, l'enc-part chiffrée avec la clé d'alice est obtenue sans preuve.",
  priority: "P2",
  group: "attaques",
  overview: {
    intro:
      "Si un compte n'est pas configuré pour exiger de preuve avant de recevoir son TGT, n'importe qui peut demander ce TGT en se faisant passer pour lui, et emporter une partie chiffrée avec la clé de ce compte pour l'attaquer hors ligne, sans jamais avoir eu le bon mot de passe.",
    steps: [
      "Un attaquant demande un TGT au nom d'un compte vulnérable, sans fournir aucune preuve.",
      "Comme la pré-authentification est désactivée pour ce compte, le contrôleur de domaine répond quand même, avec une partie chiffrée par la clé de ce compte.",
      "L'attaquant emporte cette réponse hors ligne et essaie des mots de passe jusqu'à ce que l'un d'eux déchiffre correctement.",
    ],
  },

  actors: [
    { id: "ws01", label: "WS01 (anonyme)", family: "alice", icon: "client" },
    { id: "dc01", label: "DC01 (KDC)", family: "dc", icon: "server" },
  ],

  variants: [
    { id: "rc4", label: "RC4-HMAC" },
    { id: "aes128", label: "AES128" },
    { id: "aes256", label: "AES256" },
  ],
  defaultVariant: "rc4",

  toggles: [
    {
      id: "forcemotdepasse",
      title: "Mot de passe d'alice",
      doc: "hackndo_asrep_roasting",
      note: "Mime le cassage hors ligne d'un AS-REP Roasting : chaque mot de passe candidat donne une clé candidate, essayée sur l'enc-part capturée jusqu'à ce qu'un déchiffrement donne un horodatage plausible.",
      default: "faible",
      states: [
        { id: "faible", label: "faible", effect: "Le mot de passe saisi plus bas donne la bonne clé : l'enc-part se déchiffre." },
        { id: "fort", label: "fort (démo)", effect: "Une clé aléatoire remplace celle dérivée du mot de passe : aucun essai ne correspond." },
      ],
    },
  ],

  // Arbre dépendant de la variante (§9) : c'est précisément la clé que l'attaque cherche à
  // casser, donc elle doit porter la bonne nuance et le bon nom.
  keyTree: (treeCtx) => {
    const info = KERBEROS_VARIANT_INFO[treeCtx?.variant] || KERBEROS_VARIANT_INFO.rc4;
    return {
      nodes: [
        { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
        { id: "kalice", keyId: info.keyId, col: 0, row: 1, label: `Clé d'alice (${info.label})` },
      ],
      edges: [{ from: "pwd", to: "kalice", label: info.etype === 23 ? "MD4 ∘ UTF-16LE" : "PBKDF2 ×4096, puis DK" }],
    };
  },

  buildSteps(ctx) {
    const variant = ctx.variant in KERBEROS_VARIANT_INFO ? ctx.variant : "rc4";
    const info = KERBEROS_VARIANT_INFO[variant];
    const { user, realm, password } = ctx.inputs;
    const t = ctx.toggles;
    const prng = createPrng(ctx.inputs.seed);
    const encrypt = variant === "rc4" ? rc4HmacEncrypt : aesCtsHmacSha1Encrypt;
    const decrypt = variant === "rc4" ? rc4HmacDecrypt : aesCtsHmacSha1Decrypt;
    const confLen = variant === "rc4" ? 8 : 16;
    // Nom de fonction concret (texte brut, pour les info-bulles) à la place du générique
    // E(K, ku, M) (§5.10).
    const cipherPlain = variant === "rc4" ? "RC4-HMAC" : info.cipherOp;

    // La vraie clé d'alice : dérivée de son mot de passe (faible, pour la démo) ou totalement
    // aléatoire (toggle "fort"), jamais révélée telle quelle à l'attaquant anonyme.
    const realAliceKey =
      t.forcemotdepasse === "fort"
        ? prng.nextBytes(variant === "rc4" ? 16 : info.keyLen)
        : deriveKerberosClientKey(variant, password, user, realm);

    const skTgs = prng.nextBytes(variant === "rc4" ? 16 : info.keyLen);
    const krbtgtKey = prng.nextBytes(variant === "rc4" ? 16 : info.keyLen);
    const tgtPlain = utf8ToBytes(`EncTicketPart{SK_tgs=…; cname=alice; crealm=CORP.LOCAL; PAC=simplifié}`);
    const tgtConfounder = prng.nextBytes(confLen);
    const tgt = encrypt(krbtgtKey, 2, tgtPlain, tgtConfounder);

    const encPartPlain = utf8ToBytes(`EncASRepPart{SK_tgs=…; nonce=…; sname=krbtgt/CORP.LOCAL}`);
    const encPartConfounder = prng.nextBytes(confLen);
    const encPart = encrypt(realAliceKey, 3, encPartPlain, encPartConfounder);

    const steps = [
      {
        title: "Le compte d'alice est vulnérable",
        phase: "AS (Authentication Service)",
        phrase: "L'attribut DONT_REQ_PREAUTH est actif sur son compte : le KDC ne demandera jamais de preuve d'identité.",
        detail:
          "Cet attribut (userAccountControl) existe pour des cas précis, compatibilité avec de vieux clients qui ne savent pas faire de pré-authentification. Sur un compte ordinaire, c'est presque toujours un oubli de configuration plutôt qu'un choix voulu : [[hackndo_asrep_roasting|AS-REP Roasting]] le transforme en moyen d'obtenir du matériel à casser hors ligne sans rien connaître du compte au préalable.",
        formula: null,
        actors: ["dc01"],
        message: null,
        envelopes: [],
        keys: [],
      },
      {
        title: "AS-REQ sans aucune preuve",
        phase: "AS (Authentication Service)",
        phrase: "L'attaquant envoie un AS-REQ en se faisant simplement passer pour alice, sans mot de passe ni certificat.",
        detail:
          "Aucune authentification préalable n'est nécessaire pour émettre cet AS-REQ : n'importe qui sur le réseau peut l'envoyer pour n'importe quel nom de compte. La seule chose qui protège normalement ce point d'entrée, c'est l'exigence de pré-authentification, précisément ce qui manque ici.",
        formula: "\\mathsf{AS\\text{-}REQ}\\{\\mathsf{cname} = \\text{alice},\\ \\mathsf{sname} = \\text{krbtgt/CORP.LOCAL}\\}",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "AS-REQ" },
        envelopes: [],
        keys: [],
      },
      {
        title: "Le KDC répond sans vérifier",
        phase: "AS (Authentication Service)",
        phrase: `Le KDC chiffre l'enc-part avec la clé d'alice (etype ${info.label}) : il ne demande jamais de preuve puisque DONT_REQ_PREAUTH est actif.`,
        detail:
          "C'est la différence essentielle avec le Kerberoasting : là, l'attaquant devait déjà posséder un TGT valide (donc être authentifié) pour demander un ST. Ici, aucune authentification préalable n'est requise du tout, seul le nom d'un compte vulnérable suffit.",
        formula: `\\mathsf{enc\\text{-}part} = \\operatorname{${info.cipherOp}}(\\key{${info.keyId}},\\ 3,\\ \\mathsf{EncASRepPart}\\{\\dots\\})`,
        actors: ["ws01", "dc01"],
        message: { from: "dc01", to: "ws01", label: "AS-REP" },
        envelopes: [
          { key: "k_krbtgt", label: "TGT", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }, "PAC (simplifié)"] },
          { key: info.keyId, label: "enc-part", opened: false, fn: cipherPlain, ku: 3, fields: [{ key: "sk_tgs", label: "SK_tgs" }, "nonce"] },
        ],
        keys: ["k_krbtgt", info.keyId, "sk_tgs"],
        compute: () => [
          { label: `TGT = ${cipherPlain}(k_krbtgt, 2, EncTicketPart)`, bytes: tgt, keyId: "k_krbtgt", note: "L'attaquant ne peut pas l'ouvrir, et n'en a pas besoin." },
          { label: `enc-part = ${cipherPlain}(clé d'alice, 3, EncASRepPart)`, bytes: encPart, keyId: info.keyId, note: `Chiffré avec l'etype ${info.label}.` },
        ],
      },
      {
        title: "L'enc-part part hors ligne",
        phase: "Craquage hors ligne",
        phrase: "L'attaquant garde l'enc-part et l'emmène sur sa propre machine, sans jamais avoir eu besoin de se connecter.",
        detail:
          "Comme pour le ST d'un Kerberoasting, aucune limite de tentative ni verrouillage de compte ne protège ce calcul hors ligne : chaque essai de mot de passe se fait localement, à la vitesse du matériel de l'attaquant.",
        formula: null,
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: [info.keyId],
      },
      {
        title: "Craquage hors ligne de l'enc-part",
        phase: "Craquage hors ligne",
        phrase:
          t.forcemotdepasse === "faible"
            ? `Le mot de passe « ${password} » donne exactement la bonne clé ${info.label} : l'enc-part se déchiffre.`
            : `Le mot de passe « ${password} » ne donne pas la bonne clé : aucun déchiffrement cohérent.`,
        detail:
          "Même principe que pour le ST : pour chaque mot de passe essayé, l'attaquant refait le calcul string-to-key du KDC, puis tente le déchiffrement avec le key usage 3. Un résultat cohérent (nonce et sname reconnaissables) signale le bon mot de passe, sans qu'un seul paquet supplémentaire n'ait touché le DC.",
        formula: `\\operatorname{${info.cipherOp}}^{-1}(K_{\\text{essai}},\\ 3,\\ \\mathsf{enc\\text{-}part}) \\stackrel{?}{=} \\mathsf{EncASRepPart}`,
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: [info.keyId],
        compute: () => {
          const candidateKey = deriveKerberosClientKey(variant, password, user, realm);
          let opened = null;
          try {
            opened = decrypt(candidateKey, 3, encPart);
          } catch {
            opened = null;
          }
          return [
            { label: "Clé candidate (dérivée du mot de passe saisi)", bytes: candidateKey, keyId: info.keyId },
            {
              label: opened ? "enc-part déchiffré avec la clé candidate" : "Échec du déchiffrement (somme de contrôle invalide)",
              bytes: opened || utf8ToBytes("(aucun résultat valide)"),
              keyId: info.keyId,
            },
          ];
        },
      },
    ];

    return steps;
  },
};
