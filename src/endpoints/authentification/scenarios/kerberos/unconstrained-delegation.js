// Kerberos, Délégation non contrainte. P3 (§6). Le client confie une copie de son TGT au
// service, qui peut ensuite se faire passer pour lui vers n'importe quel autre service.
import { utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { KERBEROS_VARIANT_INFO } from "./variants.js";
import {
  delegCipherPlain,
  delegConfLen,
  delegDecrypt,
  delegEncrypt,
  delegKeyLen,
  delegPreview,
  delegSensitiveToggle,
  delegVariants,
} from "./delegation-common.js";

export const scenarioKerberosUnconstrained = {
  id: "kerberos-unconstrained",
  mode: "kerberos",
  title: "Délégation non contrainte",
  description: "Copie du TGT et de sa clé de session confiée au service.",
  priority: "P3",
  group: "delegation",
  overview: {
    intro:
      "Un serveur a parfois besoin d'agir au nom de l'utilisateur qui vient de s'y connecter, pour atteindre un second serveur en son nom. La délégation non contrainte résout ce besoin de la façon la plus large possible : le poste d'Alice remet au serveur une copie de son TGT, c'est-à-dire de son identité complète.",
    steps: [
      "Le compte du serveur de fichiers est marqué comme digne de confiance pour la délégation.",
      "Alice demande un ST pour ce serveur ; le contrôleur de domaine signale au poste d'Alice qu'il peut déléguer.",
      "Le poste d'Alice demande une copie transférable de son TGT et la joint à sa connexion.",
      "Le serveur de fichiers garde cette copie en mémoire : il détient désormais l'identité d'Alice.",
      "Il s'en sert pour demander un ticket vers le serveur SQL, qui ne voit qu'Alice.",
    ],
  },

  actors: [
    { id: "ws01", label: "WS01 (alice)", family: "alice", icon: "client" },
    { id: "dc01", label: "DC01 (KDC)", family: "dc", icon: "server" },
    { id: "srv01", label: "SRV01 (cifs)", family: "service", icon: "server" },
    { id: "sql01", label: "SQL01 (svc_sql)", family: "service", icon: "server" },
  ],

  variants: delegVariants(),
  defaultVariant: "aes256",

  toggles: [
    {
      id: "delegation",
      title: "Délégation",
      doc: "hackndo_delegation",
      note: "Un drapeau de l'attribut userAccountControl du compte SRV01$ (TRUSTED_FOR_DELEGATION) autorise le KDC à signaler ce service comme digne de confiance : les clients qui s'y connectent lui confient alors une copie transférable de leur TGT, sans aucune restriction de destination.",
      default: "non_contrainte",
      states: [
        { id: "non_contrainte", label: "non contrainte", effect: "Le ST porte le flag ok-as-delegate et le client transfère une copie de son TGT." },
        { id: "desactivee", label: "désactivée", effect: "Pas de ok-as-delegate, pas de TGT transféré : le second saut échoue (problème du double saut)." },
      ],
    },
    delegSensitiveToggle("Dans cette situation, c'est la copie transférable du TGT d'alice que le KDC refuse d'émettre."),
  ],

  keyTree: {
    nodes: [
      { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
      { id: "kalice", keyId: "aes256_alice", col: 0, row: 1, label: "Clé d'alice (variante)" },
      { id: "sktgs", keyId: "sk_tgs", col: 0, row: 2, label: "SK_tgs (aléatoire)" },
      { id: "sksvc", keyId: "sk_svc", col: 0, row: 3, label: "SK_svc (aléatoire)" },
      { id: "krbtgt", keyId: "k_krbtgt", col: 1, row: 0, label: "Clé krbtgt" },
      { id: "ksvc", keyId: "k_svc", col: 1, row: 1, label: "Clé SRV01$ (délégant)" },
      { id: "ksvcb", keyId: "k_svc_b", col: 1, row: 2, label: "Clé de svc_sql (second saut)" },
    ],
    // Aucune arête vers les clés de session : elles sont tirées au hasard par le KDC (§9).
    edges: [{ from: "pwd", to: "kalice", label: "string-to-key" }],
  },

  buildSteps(ctx) {
    const variant = ctx.variant in KERBEROS_VARIANT_INFO ? ctx.variant : "aes256";
    const info = KERBEROS_VARIANT_INFO[variant];
    const t = ctx.toggles;
    const prng = createPrng(ctx.inputs.seed);
    const encrypt = delegEncrypt(variant);
    const decrypt = delegDecrypt(variant);
    const confLen = delegConfLen(variant);
    const keyLen = delegKeyLen(variant);
    const cipherPlain = delegCipherPlain(variant);
    const op = info.cipherOp;

    // Clés de démonstration : celles qu'alice ne voit jamais (krbtgt, comptes de service) sont
    // tirées du PRNG à graine, comme dans la situation SMB par défaut.
    const krbtgtKey = prng.nextBytes(keyLen);
    const kSrv01 = prng.nextBytes(keyLen);
    const kSql01 = prng.nextBytes(keyLen);
    const skTgs = prng.nextBytes(keyLen);
    const skSvc = prng.nextBytes(keyLen);
    const skTgsFwd = prng.nextBytes(keyLen); // clé de session de la copie transférée du TGT

    // Un compte marqué « sensible » reçoit un TGT SANS le flag forwardable : c'est la cause du
    // refus montré plus bas, et le ticket affiché doit donc le dire (corrigé le 11 décembre 2026,
    // il annonçait « forwardable » avant de se faire refuser pour l'absence de ce flag).
    const tgtFlags = t.comptesensible === "oui" ? "flags=initial" : "flags=initial,forwardable";
    const tgt = encrypt(
      krbtgtKey,
      2,
      utf8ToBytes(`EncTicketPart{${tgtFlags}; SK_tgs=${delegPreview(skTgs)}; cname=alice; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );
    const authTgs = encrypt(skTgs, 7, utf8ToBytes("Authenticator{cname=alice; ctime=...}"), prng.nextBytes(confLen));

    const okAsDelegate = t.delegation === "non_contrainte";
    const stFlags = okAsDelegate ? "flags: ok-as-delegate" : "flags: (aucun)";
    const st = encrypt(
      kSrv01,
      2,
      utf8ToBytes(`EncTicketPart{${stFlags}; SK_svc=${delegPreview(skSvc)}; cname=alice; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );

    const steps = [];

    // --- Prérequis : le drapeau sur le compte du service -------------------
    steps.push({
      title: okAsDelegate ? "SRV01$ est marqué pour délégation" : "SRV01$ n'est pas marqué",
      phase: "Prérequis",
      phrase: okAsDelegate
        ? "Le compte SRV01$ porte TRUSTED_FOR_DELEGATION : le KDC acceptera que les clients lui confient une copie de leur TGT."
        : "Le compte SRV01$ ne porte aucun drapeau de [[hackndo_delegation|délégation]] : il ne pourra agir qu'avec sa propre identité.",
      detail: okAsDelegate
        ? "Ce drapeau vit dans l'attribut userAccountControl du compte machine, et seul un compte disposant du privilège SeEnableDelegation (administrateur du domaine, en pratique) peut le poser. Il n'accompagne aucune liste de destinations : c'est tout ce qui distingue la délégation non contrainte de la [[kcd_overview|délégation contrainte]], qui énumère les services autorisés."
        : "Sans ce drapeau, SRV01 se retrouve devant le problème du double saut : il a authentifié alice, mais il ne détient rien qui lui permette de parler au serveur SQL en son nom. Il n'a que sa propre identité de compte machine, à laquelle SQL01 n'accorde pas les droits d'alice.",
      formula: null,
      actors: ["srv01"],
      message: null,
      envelopes: [],
      keys: [],
    });

    // --- TGS : alice demande un ST pour SRV01 -------------------------------
    steps.push({
      title: "Alice demande un ticket SMB",
      phase: "TGS (Ticket-Granting Service)",
      phrase:
        "Alice possède déjà un TGT. Elle présente ce TGT et un authenticator frais pour obtenir un ST vers cifs/srv01.corp.local.",
      detail:
        "Ce premier échange est exactement celui d'un accès SMB ordinaire : rien, dans la demande d'alice, ne mentionne la délégation. C'est le KDC qui, en voyant le drapeau sur le compte de service visé, décidera d'ajouter ou non le signal qui déclenchera le transfert du TGT côté client.",
      formula: `\\mathsf{PA\\text{-}TGS\\text{-}REQ} = \\{\\mathsf{TGT},\\ \\operatorname{${op}}(\\key{sk_tgs},\\ 7,\\ \\mathsf{Authenticator})\\}`,
      actors: ["ws01", "dc01"],
      message: { from: "ws01", to: "dc01", label: "TGS-REQ" },
      envelopes: [
        {
          key: "k_krbtgt",
          label: "TGT",
          opened: false,
          fn: cipherPlain,
          ku: 2,
          fields: [tgtFlags.replace("flags=", "flags: "), "cname: alice", { key: "sk_tgs", label: "SK_tgs" }, "PAC (simplifié)"],
        },
        { key: "sk_tgs", label: "auth.", opened: false, fn: cipherPlain, ku: 7, fields: ["cname: alice", "ctime"] },
      ],
      keys: ["k_krbtgt", "sk_tgs"],
      compute: () => [{ label: `Authenticator = ${cipherPlain}(SK_tgs, 7, …)`, bytes: authTgs, keyId: "sk_tgs" }],
    });

    // --- TGS-REP : le flag ok-as-delegate ----------------------------------
    steps.push({
      title: okAsDelegate ? "Le ST porte ok-as-delegate" : "Le ST arrive sans signal",
      phase: "TGS (Ticket-Granting Service)",
      phrase: okAsDelegate
        ? "Le KDC voit le drapeau sur SRV01$ et pose le flag ok-as-delegate dans le ST : c'est le feu vert donné au client."
        : "Le ST revient sans ok-as-delegate : le client n'a aucune raison de confier son TGT à ce serveur.",
      detail: okAsDelegate
        ? "Le flag ok-as-delegate voyage dans la partie chiffrée du ST, donc le client ne le découvre pas tout seul : il le lit dans l'enc-part du TGS-REP, chiffrée avec SK_tgs. C'est bien le client qui décide ensuite de transférer son TGT, la délégation non contrainte reste une coopération, pas une prise de force."
        : "Le client garde donc son TGT pour lui. C'est le comportement sûr par défaut : un serveur ne reçoit l'identité complète de ses visiteurs que si un administrateur a explicitement marqué son compte, ce qui en fait une cible de valeur pour un attaquant.",
      formula:
        `\\mathsf{ST} = \\operatorname{${op}}(\\key{k_svc},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\mathsf{flags},\\ \\key{sk_svc},\\ \\mathsf{cname} = \\text{alice}\\})`,
      actors: ["ws01", "dc01"],
      message: { from: "dc01", to: "ws01", label: "TGS-REP" },
      envelopes: [
        { key: "k_svc", label: "ST", opened: false, fn: cipherPlain, ku: 2, fields: [stFlags, "cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
        { key: "sk_tgs", label: "enc-part", opened: true, fn: cipherPlain, ku: 8, fields: [{ key: "sk_svc", label: "SK_svc" }, "nonce"] },
      ],
      keys: ["k_svc", "sk_tgs", "sk_svc"],
      compute: () => [
        { label: "SK_svc (générée par le KDC)", bytes: skSvc, keyId: "sk_svc" },
        { label: `ST = ${cipherPlain}(k_svc, 2, EncTicketPart)`, bytes: st, keyId: "k_svc", note: "Contenu simplifié, pas le DER exact." },
      ],
    });

    // --- Délégation désactivée : le double saut échoue ----------------------
    if (!okAsDelegate) {
      steps.push({
        title: "Le second saut échoue",
        phase: "Second saut",
        phrase:
          "SRV01 contacte SQL01 avec sa propre identité de compte machine, pas avec celle d'alice : les données d'alice lui restent fermées.",
        detail:
          "C'est le fameux problème du double saut : l'authentification Kerberos prouve l'identité d'alice à SRV01, mais ne lui donne aucun moyen de la rejouer ailleurs. Les trois mécanismes de délégation (non contrainte, contrainte, RBCD) existent précisément pour franchir ce pas, chacun avec une portée et une personne responsable différentes.",
        formula: null,
        actors: ["srv01", "sql01"],
        message: { from: "srv01", to: "sql01", label: "accès refusé (SRV01$)" },
        envelopes: [],
        keys: [],
        error: { code: "0x5", label: "ACCESS_DENIED" },
      });
      return steps;
    }

    // --- Compte sensible : pas de TGT transférable --------------------------
    if (t.comptesensible === "oui") {
      steps.push({
        title: "Le KDC refuse la copie",
        phase: "TGS (Ticket-Granting Service)",
        phrase:
          "Alice est marquée « sensible, ne peut pas être déléguée » : son TGT est émis sans le flag forwardable, donc aucune copie n'est possible.",
        detail:
          "C'est la contre-mesure la plus directe contre toutes les formes de délégation : sans ticket transférable, il n'y a rien à confier à SRV01. Le groupe [[protected_users|Protected Users]] applique le même effet à ses membres, en plus de refuser NTLM et de n'autoriser qu'AES. Le serveur reste fonctionnel, mais il ne pourra pas agir au nom d'alice.",
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_BADOPTION}\\ (0xd)",
        actors: ["ws01", "dc01"],
        message: { from: "dc01", to: "ws01", label: "KRB-ERROR" },
        envelopes: [],
        keys: ["k_krbtgt"],
        error: { code: "0xd", label: "KDC_ERR_BADOPTION" },
      });
      return steps;
    }

    // --- Le client demande une copie transférable de son TGT ---------------
    const tgtFwd = encrypt(
      krbtgtKey,
      2,
      utf8ToBytes(`EncTicketPart{flags=forwarded,forwardable; SK_tgs=${delegPreview(skTgsFwd)}; cname=alice; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );

    steps.push({
      title: "Le client copie son TGT",
      phase: "TGS (Ticket-Granting Service)",
      phrase:
        "Le client redemande un TGT, cette fois avec l'option forwarded. Le KDC en émet une copie, avec une nouvelle clé de session.",
      detail:
        "Cette copie est un TGT complet au nom d'alice, marqué forwarded. Ce qui compte n'est pas le ticket lui-même, il reste scellé avec la clé krbtgt, mais la clé de session livrée avec lui dans l'enc-part : un TGT et sa clé de session réunis valent l'identité d'alice jusqu'à expiration, soit dix heures par défaut.",
      formula:
        `\\mathsf{TGT}_{\\text{fwd}} = \\operatorname{${op}}(\\key{k_krbtgt},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\mathsf{forwarded},\\ \\key{sk_tgs},\\ \\mathsf{cname} = \\text{alice}\\})`,
      actors: ["ws01", "dc01"],
      message: { from: "dc01", to: "ws01", label: "TGS-REP (forwarded)" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT transféré", opened: false, fn: cipherPlain, ku: 2, fields: ["flags: forwarded", "cname: alice", { key: "sk_tgs", label: "SK_tgs (copie)" }] },
        { key: "sk_tgs", label: "enc-part", opened: true, fn: cipherPlain, ku: 8, fields: [{ key: "sk_tgs", label: "SK_tgs (copie)" }, "nonce"] },
      ],
      keys: ["k_krbtgt", "sk_tgs"],
      compute: () => [
        { label: "SK_tgs de la copie (générée par le KDC)", bytes: skTgsFwd, keyId: "sk_tgs" },
        { label: `TGT transféré = ${cipherPlain}(k_krbtgt, 2, EncTicketPart)`, bytes: tgtFwd, keyId: "k_krbtgt" },
      ],
    });

    // --- AP-REQ : le TGT voyage dans le KRB-CRED ---------------------------
    const apAuth = encrypt(skSvc, 11, utf8ToBytes("Authenticator{cname=alice; ctime=...; cksum=GSS+Deleg}"), prng.nextBytes(confLen));
    const krbCred = encrypt(
      skSvc,
      14,
      utf8ToBytes(`EncKrbCredPart{ticket-info{SK_tgs=${delegPreview(skTgsFwd)}; cname=alice}}`),
      prng.nextBytes(confLen)
    );

    steps.push({
      title: "Le TGT voyage dans l'AP-REQ",
      phase: "AP (Application)",
      phrase:
        "Le client glisse le TGT transféré et sa clé de session dans un KRB-CRED, porté par le checksum GSS de l'authenticator.",
      detail:
        "Le ticket lui-même n'a pas besoin d'être protégé, il l'est déjà par la clé krbtgt ; c'est sa clé de session qui doit voyager à l'abri, dans l'EncKrbCredPart (key usage 14) chiffrée avec la clé de session de l'échange AP. Contenu simplifié ici : le client peut aussi proposer une subkey d'authenticator, qui prend alors ce rôle.",
      formula:
        `\\mathsf{KRB\\text{-}CRED} = \\operatorname{${op}}(\\key{sk_svc},\\ 14,\\ \\mathsf{EncKrbCredPart}\\{\\key{sk_tgs},\\ \\mathsf{TGT}_{\\text{fwd}}\\})`,
      actors: ["ws01", "srv01"],
      message: { from: "ws01", to: "srv01", label: "AP-REQ (SMB2)" },
      envelopes: [
        { key: "k_svc", label: "ST", opened: false, fn: cipherPlain, ku: 2, fields: [stFlags, "cname: alice", { key: "sk_svc", label: "SK_svc" }] },
        { key: "sk_svc", label: "auth.", opened: false, fn: cipherPlain, ku: 11, fields: ["cname: alice", "cksum GSS (Deleg)"] },
        {
          key: "sk_svc",
          label: "KRB-CRED",
          opened: false,
          fn: cipherPlain,
          ku: 14,
          fields: [{ key: "sk_tgs", label: "SK_tgs (copie)" }],
          nested: { key: "k_krbtgt", label: "TGT transféré", opened: false },
        },
      ],
      keys: ["k_svc", "sk_svc", "sk_tgs", "k_krbtgt"],
      compute: () => [
        { label: `Authenticator = ${cipherPlain}(SK_svc, 11, …)`, bytes: apAuth, keyId: "sk_svc" },
        { label: `KRB-CRED = ${cipherPlain}(SK_svc, 14, EncKrbCredPart)`, bytes: krbCred, keyId: "sk_svc", note: "Contenu simplifié, pas le DER exact." },
      ],
    });

    // --- SRV01 ouvre le KRB-CRED ------------------------------------------
    steps.push({
      title: "SRV01 récupère le TGT d'alice",
      phase: "AP (Application)",
      phrase:
        "SRV01 ouvre le ST avec sa clé, l'authenticator avec SK_svc, puis le KRB-CRED : il garde le TGT d'alice et sa clé de session en mémoire.",
      detail:
        "SRV01 ne lit pas le TGT qu'il vient de recevoir, il reste scellé avec la clé krbtgt, et n'en a pas besoin : le détenir avec sa clé de session suffit à l'utiliser. C'est pourquoi compromettre une machine marquée pour la délégation non contrainte livre les TGT de tous ses visiteurs, lus directement dans la mémoire du processus LSASS.",
      formula: `\\mathsf{EncKrbCredPart} = \\operatorname{${op}}^{-1}(\\key{sk_svc},\\ 14,\\ \\mathsf{KRB\\text{-}CRED})`,
      actors: ["srv01"],
      message: null,
      envelopes: [
        {
          key: "sk_svc",
          label: "KRB-CRED",
          opened: true,
          fn: cipherPlain,
          ku: 14,
          fields: [{ key: "sk_tgs", label: "SK_tgs (copie)" }],
          nested: { key: "k_krbtgt", label: "TGT transféré", opened: false },
        },
      ],
      keys: ["sk_svc", "sk_tgs", "k_krbtgt"],
      compute: () => [
        { label: "EncKrbCredPart déchiffré", bytes: decrypt(skSvc, 14, krbCred), keyId: "sk_svc" },
        { label: "SK_tgs de la copie, maintenant connue de SRV01", bytes: skTgsFwd, keyId: "sk_tgs" },
      ],
    });

    // --- Second saut : TGS-REQ au nom d'alice ------------------------------
    const authFwd = encrypt(skTgsFwd, 7, utf8ToBytes("Authenticator{cname=alice; ctime=...}"), prng.nextBytes(confLen));
    const skSql = prng.nextBytes(keyLen);
    const stSql = encrypt(
      kSql01,
      2,
      utf8ToBytes(`EncTicketPart{SK_svc=${delegPreview(skSql)}; cname=alice; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );

    steps.push({
      title: "SRV01 agit au nom d'alice",
      phase: "Second saut",
      phrase:
        "Avec ce TGT, SRV01 demande un ST pour MSSQLSvc/sql01.corp.local:1433. Pour le KDC, c'est alice qui demande, et rien ne le contredit.",
      detail:
        "L'authenticator est calculé avec la clé de session de la copie du TGT, donc la demande est cryptographiquement valide au nom d'alice. Aucune liste ne borne la destination : SRV01 peut viser n'importe quel service du domaine, autant de fois qu'il le veut, tant que le TGT n'est pas expiré. C'est tout le sens du mot « non contrainte ».",
      formula: `\\mathsf{TGS\\text{-}REQ}\\{\\mathsf{TGT}_{\\text{fwd}},\\ \\operatorname{${op}}(\\key{sk_tgs},\\ 7,\\ \\mathsf{Authenticator})\\}`,
      actors: ["srv01", "dc01"],
      message: { from: "srv01", to: "dc01", label: "TGS-REQ (alice)" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT transféré", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs (copie)" }] },
        { key: "sk_tgs", label: "auth.", opened: false, fn: cipherPlain, ku: 7, fields: ["cname: alice", "ctime"] },
      ],
      keys: ["k_krbtgt", "sk_tgs"],
      compute: () => [{ label: `Authenticator = ${cipherPlain}(SK_tgs de la copie, 7, …)`, bytes: authFwd, keyId: "sk_tgs" }],
    });

    // --- SQL01 ne voit qu'alice -------------------------------------------
    steps.push({
      title: "SQL01 voit alice, pas SRV01",
      phase: "Second saut",
      phrase:
        "SQL01 ouvre le ST avec sa propre clé : le PAC dit alice, avec ses groupes. Rien n'indique que l'appelant réel est SRV01.",
      detail:
        "Le ST reçu par SQL01 est indiscernable de celui qu'alice aurait présenté elle-même : même cname, même [[ms_pac|PAC]], mêmes groupes. Côté journaux comme côté droits d'accès, l'identité est celle d'alice. Les contre-mesures ne sont donc pas chez SQL01, mais en amont : compte sensible, [[protected_users|Protected Users]], ou abandon de la délégation non contrainte.",
      formula: `\\mathsf{EncTicketPart} = \\operatorname{${op}}^{-1}(\\key{k_svc_b},\\ 2,\\ \\mathsf{ST})`,
      actors: ["srv01", "sql01"],
      message: { from: "srv01", to: "sql01", label: "AP-REQ (alice)" },
      envelopes: [
        { key: "k_svc_b", label: "ST (SQL01)", opened: true, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_svc", label: "SK_svc (SQL01)" }, "PAC (simplifié)"] },
      ],
      keys: ["k_svc_b", "sk_svc"],
      compute: () => [
        { label: `ST (SQL01) = ${cipherPlain}(k_svc2, 2, EncTicketPart)`, bytes: stSql, keyId: "k_svc_b" },
        { label: "EncTicketPart (ST) déchiffré par SQL01", bytes: decrypt(kSql01, 2, stSql), keyId: "k_svc_b" },
      ],
    });

    return steps;
  },
};
