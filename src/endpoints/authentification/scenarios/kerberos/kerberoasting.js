// Kerberos, Kerberoasting. P2 (§6). N'importe quel compte demande un ST ; la partie chiffrée
// avec k_svc se casse hors ligne si le mot de passe du compte de service est faible.
import { utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { aesCtsHmacSha1Decrypt, aesCtsHmacSha1Encrypt, rc4HmacDecrypt, rc4HmacEncrypt } from "../../../../shared/crypto/kerberos.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { KERBEROS_VARIANT_INFO, deriveKerberosClientKey } from "./variants.js";

export const scenarioKerberosKerberoasting = {
  id: "kerberos-kerberoasting",
  mode: "kerberos",
  title: "Kerberoasting",
  description: "N'importe quel compte demande un ST ; la partie chiffrée avec k_svc se casse hors ligne.",
  priority: "P2",
  group: "attaques",
  overview: {
    intro:
      "Le Kerberoasting montre qu'un simple utilisateur déjà connecté peut demander un ST pour n'importe quel compte de service, et que ce ST, une fois obtenu, peut être emporté et attaqué hors ligne, loin du regard du contrôleur de domaine.",
    steps: [
      "Un utilisateur déjà en possession d'un TGT demande un ST pour un compte de service.",
      "Le contrôleur de domaine délivre ce ST sans poser de question particulière : c'est une demande normale.",
      "Ce ST est chiffré avec une clé dérivée du mot de passe du compte de service, que l'utilisateur emporte hors ligne.",
      "Hors ligne, il essaie des mots de passe jusqu'à trouver celui qui déchiffre correctement le ST.",
    ],
  },

  actors: [
    { id: "ws01", label: "WS01 (alice)", family: "alice", icon: "client" },
    { id: "dc01", label: "DC01 (KDC)", family: "dc", icon: "server" },
    { id: "sql01", label: "SQL01 (svc_sql)", family: "service", icon: "server" },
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
      title: "Mot de passe du service",
      doc: "hackndo_kerberoasting",
      note: "Mime le cassage hors ligne d'un ST de Kerberoasting : chaque mot de passe candidat donne une clé candidate, essayée sur la partie chiffrée du ticket jusqu'à ce qu'un déchiffrement soit cohérent.",
      default: "faible",
      states: [
        { id: "faible", label: "faible", effect: "Le mot de passe saisi plus bas se retrouve en un essai : la clé candidate déchiffre le ST." },
        { id: "fort", label: "fort (démo)", effect: "Une clé aléatoire remplace celle dérivée du mot de passe : aucun essai ne correspond." },
      ],
    },
  ],

  keyTree: (treeCtx) => {
    const info = KERBEROS_VARIANT_INFO[treeCtx?.variant] || KERBEROS_VARIANT_INFO.rc4;
    return {
      nodes: [
        { id: "pwdsvc", keyId: "pwd_svc", col: 0, row: 0, label: "Mot de passe de svc_sql" },
        { id: "ksvc", keyId: "k_svc", col: 0, row: 1, label: `Clé de svc_sql (${info.label})` },
        { id: "sktgs", keyId: "sk_tgs", col: 1, row: 1, label: "SK_tgs (déjà connue)" },
      ],
      edges: [{ from: "pwdsvc", to: "ksvc", label: info.etype === 23 ? "MD4 ∘ UTF-16LE" : "PBKDF2 ×4096, puis DK" }],
    };
  },

  buildSteps(ctx) {
    const variant = ctx.variant in KERBEROS_VARIANT_INFO ? ctx.variant : "rc4";
    const info = KERBEROS_VARIANT_INFO[variant];
    const { realm, servicePassword } = ctx.inputs;
    const t = ctx.toggles;
    const prng = createPrng(ctx.inputs.seed);
    const encrypt = variant === "rc4" ? rc4HmacEncrypt : aesCtsHmacSha1Encrypt;
    const decrypt = variant === "rc4" ? rc4HmacDecrypt : aesCtsHmacSha1Decrypt;
    const confLen = variant === "rc4" ? 8 : 16;
    // Nom de fonction concret (texte brut, pour les info-bulles) et notation LaTeX (pour les
    // formules) à la place du générique E(K, ku, M) (§5.10).
    const cipherPlain = variant === "rc4" ? "RC4-HMAC" : info.cipherOp;

    // La vraie clé du compte svc_sql : dérivée de son mot de passe (faible, pour la démo) ou
    // totalement aléatoire (toggle "fort"), jamais révélée telle quelle à l'attaquant.
    const realSvcKey =
      t.forcemotdepasse === "fort"
        ? prng.nextBytes(variant === "rc4" ? 16 : info.keyLen)
        : deriveKerberosClientKey(variant, servicePassword, "svc_sql", realm);

    const skTgs = prng.nextBytes(variant === "rc4" ? 16 : info.keyLen); // déjà obtenue via un TGT valide
    const authConfounder = prng.nextBytes(confLen);
    const authenticator = encrypt(skTgs, 7, utf8ToBytes("Authenticator{cname=alice; ctime=...}"), authConfounder);

    // cname = le client qui demande, donc alice : le compte de service n'apparaît pas ici, c'est
    // sa CLÉ qui chiffre le ticket (correction du 11 décembre 2026).
    const stPlain = utf8ToBytes(`EncTicketPart{SK_svc=…; cname=alice; crealm=CORP.LOCAL; PAC=simplifié}`);
    const stConfounder = prng.nextBytes(confLen);
    const st = encrypt(realSvcKey, 2, stPlain, stConfounder);

    const tgsRepPlain = utf8ToBytes(`EncTGSRepPart{SK_svc=…; sname=MSSQLSvc/sql01.corp.local:1433}`);
    const tgsRepConf = prng.nextBytes(confLen);
    const tgsRepEncPart = encrypt(skTgs, 8, tgsRepPlain, tgsRepConf);

    const steps = [
      {
        title: "Alice a déjà un TGT",
        phase: "TGS (Ticket-Granting Service)",
        phrase: "Alice s'est authentifiée normalement plus tôt : elle possède un TGT valide et SK_tgs. Rien d'anormal jusqu'ici.",
        detail:
          "C'est le point de départ d'un Kerberoasting : n'importe quel compte de domaine authentifié, même le plus banal, suffit. Aucun privilège particulier n'est nécessaire pour demander un ticket de service, c'est une fonctionnalité normale de Kerberos, pas une faille.",
        formula: null,
        actors: ["ws01"],
        message: null,
        envelopes: [{ key: "k_krbtgt", label: "TGT", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }] }],
        keys: ["k_krbtgt", "sk_tgs"],
      },
      {
        title: "Le client demande un ST",
        phase: "TGS (Ticket-Granting Service)",
        phrase: `Alice demande un ticket pour MSSQLSvc/sql01.corp.local:1433, le SPN du compte de service svc_sql.`,
        detail:
          "Elle n'a jamais besoin de se connecter réellement à SQL01 : obtenir le ticket suffit. C'est ce qui rend l'attaque si discrète, aucune tentative de connexion au service n'apparaît dans ses journaux.",
        formula: "\\mathsf{TGS\\text{-}REQ}\\{\\mathsf{sname} = \\text{MSSQLSvc/sql01.corp.local:1433}\\}",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "TGS-REQ" },
        envelopes: [
          { key: "k_krbtgt", label: "TGT", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }] },
          { key: "sk_tgs", label: "auth.", opened: false, fn: cipherPlain, ku: 7, fields: ["cname: alice", "ctime"] },
        ],
        keys: ["k_krbtgt", "sk_tgs"],
        compute: () => [{ label: `Authenticator = ${cipherPlain}(SK_tgs, 7, …)`, bytes: authenticator, keyId: "sk_tgs" }],
      },
      {
        title: "Le KDC chiffre le ST",
        phase: "TGS (Ticket-Granting Service)",
        phrase: `Le KDC chiffre le ST avec la clé de svc_sql (etype ${info.label}) : il ne vérifie pas pourquoi alice veut ce ticket.`,
        detail:
          "Le KDC fait son travail normalement : trouver le compte qui porte ce SPN (svc_sql) et chiffrer le ticket avec sa clé. Il n'a aucun moyen de savoir si le demandeur va se connecter pour de bon, ou emporter le ticket pour le casser. À noter : le cname du ticket reste alice, le compte de service n'apparaît pas dedans, c'est seulement sa clé qui scelle l'enveloppe.",
        formula: `\\mathsf{ST} = \\operatorname{${info.cipherOp}}(\\key{k_svc},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\dots\\})`,
        actors: ["ws01", "dc01"],
        message: { from: "dc01", to: "ws01", label: "TGS-REP" },
        envelopes: [
          { key: "k_svc", label: "ST", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
          { key: "sk_tgs", label: "enc-part", opened: true, fn: cipherPlain, ku: 8, fields: [{ key: "sk_svc", label: "SK_svc" }] },
        ],
        keys: ["k_svc", "sk_tgs", "sk_svc"],
        compute: () => [
          { label: `ST = ${cipherPlain}(k_svc, 2, EncTicketPart)`, bytes: st, keyId: "k_svc", note: `Chiffré avec l'etype ${info.label}.` },
          { label: `enc-part = ${cipherPlain}(SK_tgs, 8, …)`, bytes: tgsRepEncPart, keyId: "sk_tgs" },
        ],
      },
      {
        title: "Le ST part hors ligne",
        phase: "Craquage hors ligne",
        phrase: "Alice extrait la partie du ST chiffrée avec k_svc et l'emmène sur sa propre machine, loin de tout contrôle du domaine.",
        detail:
          "Aucune limite de tentative, aucun verrouillage de compte ne s'applique ici : contrairement à une authentification en ligne contre le DC, chaque essai de mot de passe se fait localement, à la vitesse du matériel de l'attaquant (très rapide pour RC4-HMAC, bien plus lent pour AES à cause des 4096 itérations PBKDF2).",
        formula: null,
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: ["k_svc"],
      },
      {
        title: "Craquage hors ligne du ST",
        phase: "Craquage hors ligne",
        phrase:
          t.forcemotdepasse === "faible"
            ? `Le mot de passe « ${servicePassword} » donne exactement la bonne clé ${info.label} : le ST se déchiffre.`
            : `Le mot de passe « ${servicePassword} » ne donne pas la bonne clé : aucun déchiffrement cohérent.`,
        detail:
          "Pour chaque mot de passe essayé, l'attaquant refait le même calcul string-to-key que le KDC, puis tente de déchiffrer le ST avec la clé obtenue. Si le résultat est cohérent (somme de contrôle valide), le mot de passe est trouvé, sans jamais avoir eu besoin d'un accès au DC.",
        formula: `\\operatorname{${info.cipherOp}}^{-1}(K_{\\text{essai}},\\ 2,\\ \\mathsf{ST}) \\stackrel{?}{=} \\mathsf{EncTicketPart}`,
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: ["k_svc"],
        compute: () => {
          const candidateKey = deriveKerberosClientKey(variant, servicePassword, "svc_sql", realm);
          let opened = null;
          try {
            opened = decrypt(candidateKey, 2, st);
          } catch {
            opened = null;
          }
          const fields = [{ label: "Clé candidate (dérivée du mot de passe saisi)", bytes: candidateKey, keyId: "k_svc" }];
          fields.push({
            label: opened ? "ST déchiffré avec la clé candidate" : "Échec du déchiffrement (somme de contrôle invalide)",
            bytes: opened || utf8ToBytes("(aucun résultat valide)"),
            keyId: "k_svc",
          });
          return fields;
        },
      },
    ];

    return steps;
  },
};
