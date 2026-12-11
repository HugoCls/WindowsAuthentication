// Kerberos, RBCD, délégation contrainte basée sur les ressources. P3 (§6, MS-SFU). L'autorisation
// vit sur l'objet de la ressource (msDS-AllowedToActOnBehalfOfOtherIdentity), pas sur le délégant.
import { utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { hmacMd5 } from "../../../../shared/crypto/hmac.js";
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

export const scenarioKerberosRbcd = {
  id: "kerberos-rbcd",
  mode: "kerberos",
  title: "RBCD",
  description: "Délégation contrainte basée sur les ressources : msDS-AllowedToActOnBehalfOfOtherIdentity.",
  priority: "P3",
  group: "delegation",
  overview: {
    intro:
      "La délégation basée sur les ressources renverse la question : ce n'est plus l'administrateur du domaine qui décide vers où un service peut déléguer, c'est la ressource elle-même qui décide qui a le droit d'agir en son nom. Un simple droit d'écriture sur l'objet d'un ordinateur suffit alors à ouvrir cette porte.",
    steps: [
      "Un compte qui peut écrire sur l'objet du serveur de fichiers y inscrit le compte machine qu'il contrôle.",
      "Ce compte machine s'authentifie normalement et obtient son propre TGT.",
      "Il demande au contrôleur de domaine un ticket au nom d'Alice, pour lui-même.",
      "Il présente ce ticket comme preuve pour obtenir un ST vers le serveur de fichiers.",
      "Le serveur de fichiers ouvre ce ST et accorde les droits d'Alice.",
    ],
  },

  actors: [
    { id: "ws02", label: "WS02$ (compte contrôlé)", family: "service", icon: "server" },
    { id: "dc01", label: "DC01 (KDC)", family: "dc", icon: "server" },
    { id: "srv01", label: "SRV01 (cifs)", family: "service", icon: "server" },
  ],

  variants: delegVariants(),
  defaultVariant: "aes256",

  toggles: [
    {
      id: "rbcdattribut",
      title: "Attribut RBCD",
      expansion: "msDS-AllowedToActOnBehalfOfOtherIdentity",
      doc: "hackndo_rbcd_attack",
      note: "Cet attribut, posé sur l'objet de la ressource, contient un descripteur de sécurité qui énumère les SID autorisés à agir au nom d'autrui vers elle. Le KDC le lit à chaque S4U2Proxy : c'est la ressource, et non plus le délégant, qui porte l'autorisation.",
      default: "pose",
      states: [
        { id: "pose", label: "posé", effect: "Le SID de WS02$ y figure : le KDC délivre un ST vers SRV01 au nom d'alice." },
        { id: "absent", label: "absent", effect: "Aucune autorisation sur la ressource : KDC_ERR_BADOPTION (0xd)." },
      ],
    },
    delegSensitiveToggle("Dans cette situation, c'est le ST obtenu par S4U2Self au nom d'alice qui revient inutilisable comme preuve."),
  ],

  keyTree: {
    nodes: [
      { id: "krbtgt", keyId: "k_krbtgt", col: 0, row: 0, label: "Clé krbtgt" },
      { id: "ksvc", keyId: "k_svc", col: 0, row: 1, label: "Clé WS02$ (contrôlée)" },
      { id: "ksvcb", keyId: "k_svc_b", col: 0, row: 2, label: "Clé SRV01$ (ressource)" },
      { id: "sktgs", keyId: "sk_tgs", col: 1, row: 1, label: "SK_tgs de WS02$" },
      { id: "sksvc", keyId: "sk_svc", col: 1, row: 2, label: "SK_svc (aléatoire)" },
    ],
    // Le mot de passe d'alice n'apparaît pas : il n'intervient à aucun moment de cette séquence.
    edges: [],
  },

  buildSteps(ctx) {
    const variant = ctx.variant in KERBEROS_VARIANT_INFO ? ctx.variant : "aes256";
    const info = KERBEROS_VARIANT_INFO[variant];
    const { realm } = ctx.inputs;
    const t = ctx.toggles;
    const prng = createPrng(ctx.inputs.seed);
    const encrypt = delegEncrypt(variant);
    const decrypt = delegDecrypt(variant);
    const confLen = delegConfLen(variant);
    const keyLen = delegKeyLen(variant);
    const cipherPlain = delegCipherPlain(variant);
    const op = info.cipherOp;

    const krbtgtKey = prng.nextBytes(keyLen);
    const kWs02 = prng.nextBytes(keyLen); // clé du compte machine contrôlé par l'attaquant
    const kSrv01 = prng.nextBytes(keyLen); // clé de la ressource visée
    const skTgs = prng.nextBytes(keyLen);
    const skSelf = prng.nextBytes(keyLen);
    const skSvc = prng.nextBytes(keyLen);

    const usable = t.comptesensible !== "oui";
    const selfFlags = usable ? "flags: forwardable" : "flags: (non forwardable)";

    const tgtWs02 = encrypt(
      krbtgtKey,
      2,
      utf8ToBytes(`EncTicketPart{SK_tgs=${delegPreview(skTgs)}; cname=WS02$; crealm=${realm}; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );
    // Checksum de PA-FOR-USER (KERB_CHECKSUM_HMAC_MD5) sur une sérialisation simplifiée (§10.2).
    const forUserCksum = hmacMd5(skTgs, utf8ToBytes(`alice${realm}Kerberos`));
    const stSelf = encrypt(
      kWs02,
      2,
      utf8ToBytes(`EncTicketPart{${selfFlags}; SK_svc=${delegPreview(skSelf)}; cname=alice; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );
    const stSrv = encrypt(
      kSrv01,
      2,
      utf8ToBytes(`EncTicketPart{SK_svc=${delegPreview(skSvc)}; cname=alice; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );

    const steps = [];

    // --- Prérequis : écriture sur l'objet de la ressource -------------------
    steps.push({
      title: t.rbcdattribut === "pose" ? "Un droit d'écriture sur SRV01" : "Aucune autorisation sur SRV01",
      phase: "Prérequis",
      phrase:
        t.rbcdattribut === "pose"
          ? "Un compte qui peut écrire sur l'objet SRV01$ y pose msDS-AllowedToActOnBehalfOfOtherIdentity, avec le SID de WS02$."
          : "L'objet SRV01$ ne porte aucun msDS-AllowedToActOnBehalfOfOtherIdentity : personne n'est autorisé à agir en son nom.",
      detail:
        t.rbcdattribut === "pose"
          ? "C'est la différence décisive avec la [[kcd_overview|délégation contrainte]] classique : écrire cet attribut ne demande pas le privilège SeEnableDelegation d'un administrateur du domaine, mais un simple droit d'écriture sur l'objet ordinateur (GenericWrite, GenericAll, WriteDacl). Une erreur d'ACL sur un seul ordinateur suffit donc à ouvrir cette porte."
          : "Sans cet attribut, le KDC n'a aucune règle à appliquer et refusera tout S4U2Proxy vers SRV01. C'est aussi ce qui en fait une contre-mesure concrète : auditer qui peut écrire sur les objets ordinateurs, et vider cet attribut là où il n'a aucune raison d'être.",
      formula: null,
      actors: ["ws02", "dc01"],
      message: { from: "ws02", to: "dc01", label: "écriture LDAP (SRV01$)" },
      envelopes: [],
      keys: [],
    });

    // --- Le compte contrôlé obtient son propre TGT -------------------------
    steps.push({
      title: "WS02$ obtient son propre TGT",
      phase: "AS (Authentication Service)",
      phrase:
        "Le compte contrôlé s'authentifie normalement avec sa propre clé et reçoit un TGT : rien n'est volé à personne ici.",
      detail:
        "Il faut un compte avec un SPN pour jouer le rôle du service délégant ; créer un compte d'ordinateur suffit, et l'attribut MachineAccountQuota autorise par défaut tout utilisateur du domaine à en créer dix. Qui crée le compte en choisit le mot de passe, donc en connaît la clé : c'est un compte légitime entièrement sous contrôle.",
      formula: `\\mathsf{TGT}_{\\text{WS02\\$}} = \\operatorname{${op}}(\\key{k_krbtgt},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\key{sk_tgs},\\ \\mathsf{cname} = \\text{WS02\\$}\\})`,
      actors: ["ws02", "dc01"],
      message: { from: "dc01", to: "ws02", label: "AS-REP" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT (WS02$)", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: WS02$", { key: "sk_tgs", label: "SK_tgs" }] },
      ],
      keys: ["k_krbtgt", "sk_tgs", "k_svc"],
      compute: () => [
        { label: "Clé du compte WS02$ (connue de l'attaquant)", bytes: kWs02, keyId: "k_svc" },
        { label: `TGT (WS02$) = ${cipherPlain}(k_krbtgt, 2, EncTicketPart)`, bytes: tgtWs02, keyId: "k_krbtgt" },
      ],
    });

    // --- S4U2Self au nom d'alice -------------------------------------------
    steps.push({
      title: "S4U2Self au nom d'alice",
      phase: "S4U2Self (Service for User to Self)",
      phrase:
        "WS02$ demande un ST à son propre nom, mais pour alice. C'est la preuve qui servira ensuite, et alice n'en sait rien.",
      detail:
        "L'utilisateur usurpé est choisi librement dans la demande : n'importe quel compte qui n'est pas protégé, administrateur du domaine compris. Le checksum de PA-FOR-USER est calculé avec SK_tgs, donc il prouve seulement que la demande vient du détenteur de ce TGT, jamais qu'alice a authentifié quoi que ce soit.",
      formula:
        `\\mathsf{PA\\text{-}FOR\\text{-}USER} = \\{\\mathsf{userName} = \\text{alice},\\ \\mathsf{cksum} = \\operatorname{HMAC\\text{-}MD5}(\\key{sk_tgs},\\ \\mathsf{userName} \\cat \\mathsf{userRealm} \\cat \\dots)\\}`,
      actors: ["ws02", "dc01"],
      message: { from: "ws02", to: "dc01", label: "TGS-REQ (S4U2Self)" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT (WS02$)", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: WS02$", { key: "sk_tgs", label: "SK_tgs" }] },
        { key: "sk_tgs", label: "auth.", opened: false, fn: cipherPlain, ku: 7, fields: ["cname: WS02$", "ctime"] },
      ],
      keys: ["k_krbtgt", "sk_tgs"],
      compute: () => [
        { label: "Checksum PA-FOR-USER (contenu simplifié)", bytes: forUserCksum, keyId: "sk_tgs", note: "HMAC-MD5(SK_tgs, userName ‖ userRealm ‖ auth-package)." },
      ],
    });

    // --- La preuve ---------------------------------------------------------
    steps.push({
      title: usable ? "Le ST d'alice devient preuve" : "La preuve revient inutilisable",
      phase: "S4U2Self (Service for User to Self)",
      phrase: usable
        ? "Le KDC renvoie un ST au nom d'alice, chiffré avec la clé de WS02$ : l'attaquant peut donc l'ouvrir et le relire."
        : "Alice ne peut pas être déléguée : le ST revient sans le flag forwardable, et ne pourra pas servir de preuve.",
      detail: usable
        ? "Ce ticket est le seul élément de toute la séquence qui parle d'alice, et c'est le KDC lui-même qui l'a fabriqué, à partir de l'annuaire. Son PAC contient les groupes d'alice, signés par le contrôleur de domaine : il est donc aussi crédible qu'un ticket obtenu par alice en personne."
        : "Le drapeau « sensible, ne peut pas être délégué » et le groupe [[protected_users|Protected Users]] agissent ici exactement comme dans les deux autres formes de délégation : le KDC refuse d'émettre pour ce compte un ticket transférable, et toute la chaîne s'arrête à cette étape.",
      formula: `\\mathsf{ST}_{\\text{self}} = \\operatorname{${op}}(\\key{k_svc},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\mathsf{flags},\\ \\key{sk_svc},\\ \\mathsf{cname} = \\text{alice}\\})`,
      actors: ["ws02", "dc01"],
      message: { from: "dc01", to: "ws02", label: "TGS-REP (S4U2Self)" },
      envelopes: [
        { key: "k_svc", label: "ST (preuve)", opened: true, fn: cipherPlain, ku: 2, fields: [selfFlags, "cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
      ],
      keys: ["k_svc", "sk_svc"],
      compute: () => [
        { label: `ST (preuve) = ${cipherPlain}(k_svc, 2, EncTicketPart)`, bytes: stSelf, keyId: "k_svc", note: "Contenu simplifié, pas le DER exact." },
        { label: "EncTicketPart déchiffré avec la clé de WS02$", bytes: decrypt(kWs02, 2, stSelf), keyId: "k_svc" },
      ],
    });

    if (!usable) {
      steps.push({
        title: "Le KDC refuse le S4U2Proxy",
        phase: "S4U2Proxy (Service for User to Proxy)",
        phrase:
          "Sans ticket transférable à présenter comme preuve, la demande de ST vers SRV01 au nom d'alice est refusée.",
        detail:
          "C'est la seule contre-mesure qui tienne quelle que soit la configuration des ressources : protéger les comptes dont l'usurpation serait grave. Elle a un coût à connaître, un compte dans Protected Users ne peut plus utiliser NTLM ni RC4, et ses identifiants ne sont plus mis en cache, mais elle ferme la porte au niveau du KDC.",
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_BADOPTION}\\ (0xd)",
        actors: ["ws02", "dc01"],
        message: { from: "dc01", to: "ws02", label: "KRB-ERROR" },
        envelopes: [],
        keys: [],
        error: { code: "0xd", label: "KDC_ERR_BADOPTION" },
      });
      return steps;
    }

    // --- S4U2Proxy vers la ressource ---------------------------------------
    steps.push({
      title: "S4U2Proxy vers SRV01",
      phase: "S4U2Proxy (Service for User to Proxy)",
      phrase:
        "WS02$ présente son TGT et joint le ST d'alice en additional-ticket pour demander un ST vers cifs/srv01.corp.local.",
      detail:
        "La demande est identique à celle d'une [[ms_sfu_s4u2proxy|délégation contrainte]] ordinaire : seule la vérification change de camp. Le KDC ne regarde aucune liste sur WS02$, il lit le descripteur de sécurité de msDS-AllowedToActOnBehalfOfOtherIdentity sur SRV01$ et vérifie qu'il contient bien le SID du demandeur.",
      formula:
        `\\mathsf{TGS\\text{-}REQ}\\{\\mathsf{TGT}_{\\text{WS02\\$}},\\ \\mathsf{additional\\text{-}tickets} = \\mathsf{ST}_{\\text{self}},\\ \\mathsf{sname} = \\text{cifs/srv01}\\}`,
      actors: ["ws02", "dc01"],
      message: { from: "ws02", to: "dc01", label: "TGS-REQ (S4U2Proxy)" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT (WS02$)", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: WS02$", { key: "sk_tgs", label: "SK_tgs" }] },
        { key: "k_svc", label: "ST (preuve)", opened: false, fn: cipherPlain, ku: 2, fields: [selfFlags, "cname: alice"] },
        { key: "sk_tgs", label: "auth.", opened: false, fn: cipherPlain, ku: 7, fields: ["cname: WS02$", "ctime"] },
      ],
      keys: ["k_krbtgt", "k_svc", "sk_tgs"],
    });

    if (t.rbcdattribut === "absent") {
      steps.push({
        title: "Le KDC refuse la délégation",
        phase: "S4U2Proxy (Service for User to Proxy)",
        phrase:
          "L'objet SRV01$ n'autorise personne à agir en son nom : le KDC refuse, quel que soit le ticket de preuve présenté.",
        detail:
          "Le refus vient de la ressource, pas du demandeur : c'est exactement ce renversement qui fait l'intérêt du RBCD pour l'administration (le propriétaire d'un service décide qui peut l'appeler au nom d'autrui) et son danger en sécurité (celui qui peut écrire sur l'objet décide à sa place).",
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_BADOPTION}\\ (0xd)",
        actors: ["ws02", "dc01"],
        message: { from: "dc01", to: "ws02", label: "KRB-ERROR" },
        envelopes: [],
        keys: [],
        error: { code: "0xd", label: "KDC_ERR_BADOPTION" },
      });
      return steps;
    }

    steps.push({
      title: "Le KDC délivre le ST",
      phase: "S4U2Proxy (Service for User to Proxy)",
      phrase:
        "Le ST renvoyé est chiffré avec la clé de SRV01$ et porte cname = alice, avec le PAC d'alice recopié.",
      detail:
        "WS02$ ne peut pas ouvrir ce ticket, et n'en a pas besoin : il lui suffit de le présenter, accompagné de la clé de session reçue dans l'enc-part. Le résultat est un accès complet à SRV01 avec les droits d'alice, obtenu sans jamais toucher au mot de passe ni au hash d'alice.",
      formula: `\\mathsf{ST}_{\\text{SRV01}} = \\operatorname{${op}}(\\key{k_svc_b},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\key{sk_svc},\\ \\mathsf{cname} = \\text{alice},\\ \\mathsf{PAC}\\})`,
      actors: ["ws02", "dc01"],
      message: { from: "dc01", to: "ws02", label: "TGS-REP (S4U2Proxy)" },
      envelopes: [
        { key: "k_svc_b", label: "ST (SRV01)", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
        { key: "sk_tgs", label: "enc-part", opened: true, fn: cipherPlain, ku: 8, fields: [{ key: "sk_svc", label: "SK_svc" }, "nonce"] },
      ],
      keys: ["k_svc_b", "sk_tgs", "sk_svc"],
      compute: () => [
        { label: "SK_svc (générée par le KDC)", bytes: skSvc, keyId: "sk_svc" },
        { label: `ST (SRV01) = ${cipherPlain}(k_svc2, 2, EncTicketPart)`, bytes: stSrv, keyId: "k_svc_b" },
      ],
    });

    // --- La ressource accepte ----------------------------------------------
    steps.push({
      title: "SRV01 accepte alice",
      phase: "AP (Application)",
      phrase:
        "SRV01 ouvre le ST avec sa propre clé : le PAC dit alice, avec ses groupes. L'accès est accordé comme à alice.",
      detail:
        "SRV01 n'a aucun moyen de distinguer cette session d'une vraie connexion d'alice : le ticket est authentique, émis par le KDC, signé par lui. Le point d'entrée de toute l'attaque reste l'écriture sur son propre objet d'annuaire, d'où l'intérêt de surveiller cet attribut et de ramener MachineAccountQuota à zéro.",
      formula: `\\mathsf{EncTicketPart} = \\operatorname{${op}}^{-1}(\\key{k_svc_b},\\ 2,\\ \\mathsf{ST}_{\\text{SRV01}})`,
      actors: ["ws02", "srv01"],
      message: { from: "ws02", to: "srv01", label: "AP-REQ (alice)" },
      envelopes: [
        { key: "k_svc_b", label: "ST (SRV01)", opened: true, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
      ],
      keys: ["k_svc_b", "sk_svc"],
      compute: () => [{ label: "EncTicketPart (ST) déchiffré par SRV01", bytes: decrypt(kSrv01, 2, stSrv), keyId: "k_svc_b" }],
    });

    return steps;
  },
};
