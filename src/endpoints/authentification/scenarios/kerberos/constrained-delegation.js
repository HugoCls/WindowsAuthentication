// Kerberos, Délégation contrainte (S4U2Self puis S4U2Proxy). P3 (§6, MS-SFU). Le service ne peut
// agir au nom d'un utilisateur que vers les SPN listés dans son attribut msDS-AllowedToDelegateTo.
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

export const scenarioKerberosConstrained = {
  id: "kerberos-constrained",
  mode: "kerberos",
  title: "Délégation contrainte",
  description: "S4U2Self puis S4U2Proxy, bornés par msDS-AllowedToDelegateTo.",
  priority: "P3",
  group: "delegation",
  overview: {
    intro:
      "La délégation contrainte répond au même besoin que la non contrainte, un serveur qui agit au nom de son visiteur, mais en bornant la portée : le serveur de fichiers ne peut se faire passer pour Alice que vers une liste de services fixée par un administrateur. Le poste d'Alice ne lui confie plus rien du tout : c'est le serveur qui demande tout au contrôleur de domaine, avec son propre compte.",
    steps: [
      "Un administrateur inscrit le service SQL dans la liste des destinations autorisées du serveur de fichiers.",
      "Alice se connecte au serveur de fichiers, d'une manière ou d'une autre.",
      "Le serveur de fichiers demande au contrôleur de domaine un ticket au nom d'Alice, pour lui-même : c'est S4U2Self.",
      "Il présente ce ticket comme preuve pour obtenir un ST vers le serveur SQL : c'est S4U2Proxy.",
      "Le contrôleur de domaine vérifie la liste, puis délivre ce ST au nom d'Alice.",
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
      id: "transition",
      title: "Transition de protocole",
      expansion: "TRUSTED_TO_AUTH_FOR_DELEGATION",
      doc: "ms_sfu",
      note: "Avec « tout protocole », le KDC accepte de fabriquer lui-même la preuve réclamée par S4U2Self et la rend transférable : le service peut déléguer même si l'utilisateur s'est authentifié par un autre moyen que Kerberos. Avec « Kerberos uniquement », cette preuve ne l'est pas, et le service doit réutiliser le ticket transférable que l'utilisateur lui a présenté.",
      default: "tout_protocole",
      states: [
        { id: "tout_protocole", label: "tout protocole", effect: "Le ST issu de S4U2Self est transférable : S4U2Proxy l'accepte comme preuve." },
        { id: "kerberos_seul", label: "Kerberos uniquement", effect: "Preuve non transférable : S4U2Proxy refusé (KDC_ERR_BADOPTION, 0xd)." },
      ],
    },
    {
      id: "allowedtodelegateto",
      title: "SPN autorisé",
      doc: "kcd_overview",
      note: "L'attribut msDS-AllowedToDelegateTo du compte de service énumère les SPN vers lesquels il peut déléguer. Le KDC compare le SPN demandé à cette liste à chaque S4U2Proxy : c'est là, et nulle part ailleurs, que la portée de la délégation est bornée.",
      default: "liste",
      states: [
        { id: "liste", label: "listé", effect: "MSSQLSvc/sql01.corp.local:1433 figure dans la liste : le KDC délivre le ST." },
        { id: "absent", label: "non listé", effect: "Le SPN demandé n'est pas dans la liste : KDC_ERR_BADOPTION (0xd)." },
      ],
    },
    delegSensitiveToggle("Dans cette situation, c'est le ST issu de S4U2Self qui revient sans le flag forwardable."),
  ],

  keyTree: {
    nodes: [
      { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
      { id: "kalice", keyId: "aes256_alice", col: 0, row: 1, label: "Clé d'alice (variante)" },
      { id: "sktgs", keyId: "sk_tgs", col: 0, row: 2, label: "SK_tgs de SRV01$" },
      { id: "sksvc", keyId: "sk_svc", col: 0, row: 3, label: "SK_svc (aléatoire)" },
      { id: "krbtgt", keyId: "k_krbtgt", col: 1, row: 0, label: "Clé krbtgt" },
      { id: "ksvc", keyId: "k_svc", col: 1, row: 1, label: "Clé SRV01$ (délégant)" },
      { id: "ksvcb", keyId: "k_svc_b", col: 1, row: 2, label: "Clé de svc_sql (second saut)" },
    ],
    edges: [{ from: "pwd", to: "kalice", label: "string-to-key" }],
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
    const kSrv01 = prng.nextBytes(keyLen);
    const kSql01 = prng.nextBytes(keyLen);
    const skTgsSrv = prng.nextBytes(keyLen); // clé de session du TGT du compte SRV01$
    const skSelf = prng.nextBytes(keyLen); // clé de session du ST issu de S4U2Self
    const skSql = prng.nextBytes(keyLen);

    // Le ST issu de S4U2Self n'est transférable que si le compte porte TRUSTED_TO_AUTH_FOR_DELEGATION
    // (« tout protocole ») et que l'utilisateur usurpé est délégable (MS-SFU, §8).
    const forwardable = t.transition === "tout_protocole" && t.comptesensible !== "oui";
    const selfFlags = forwardable ? "flags: forwardable" : "flags: (non forwardable)";

    const tgtSrv = encrypt(
      krbtgtKey,
      2,
      utf8ToBytes(`EncTicketPart{SK_tgs=${delegPreview(skTgsSrv)}; cname=SRV01$; crealm=${realm}; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );
    // Checksum de PA-FOR-USER : HMAC-MD5 à clé SK_tgs sur les champs principaux de la structure
    // (KERB_CHECKSUM_HMAC_MD5). Sérialisation simplifiée, pas le DER exact (§10.2).
    const forUserCksum = hmacMd5(skTgsSrv, utf8ToBytes(`alice${realm}Kerberos`));
    const authSelf = encrypt(skTgsSrv, 7, utf8ToBytes("Authenticator{cname=SRV01$; ctime=...}"), prng.nextBytes(confLen));
    const stSelf = encrypt(
      kSrv01,
      2,
      utf8ToBytes(`EncTicketPart{${selfFlags}; SK_svc=${delegPreview(skSelf)}; cname=alice; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );
    const stSql = encrypt(
      kSql01,
      2,
      utf8ToBytes(`EncTicketPart{SK_svc=${delegPreview(skSql)}; cname=alice; PAC=simplifié}`),
      prng.nextBytes(confLen)
    );

    const steps = [];

    // --- Prérequis : la liste blanche sur le compte de service -------------
    steps.push({
      title: "SRV01$ a une liste blanche",
      phase: "Prérequis",
      phrase:
        "L'attribut msDS-AllowedToDelegateTo de SRV01$ contient MSSQLSvc/sql01.corp.local:1433, et rien d'autre : la portée est bornée.",
      detail:
        "Comme pour la délégation non contrainte, c'est un administrateur du domaine (privilège SeEnableDelegation) qui remplit cette liste, sur le compte de celui qui va déléguer. L'utilisateur usurpé n'est jamais consulté et n'a aucun moyen de s'y opposer : si le compte SRV01$ est compromis, toute sa liste de destinations l'est avec lui.",
      formula: null,
      actors: ["srv01"],
      message: null,
      envelopes: [],
      keys: [],
    });

    // --- Premier saut : alice se connecte ----------------------------------
    steps.push({
      title: "Alice se connecte à SRV01",
      phase: "Premier saut",
      phrase:
        t.transition === "tout_protocole"
          ? "Alice s'authentifie auprès de SRV01, par Kerberos, par NTLM ou par un formulaire : la suite ne dépend pas du moyen employé."
          : "Alice s'authentifie auprès de SRV01 par Kerberos : seul un ticket transférable pourra servir de preuve pour la suite.",
      detail:
        t.transition === "tout_protocole"
          ? "C'est exactement ce que veut dire « transition de protocole » : le service transforme une authentification quelconque en identité Kerberos utilisable ailleurs. Le poste d'alice ne transfère plus rien (contrairement à la délégation non contrainte) ; la preuve d'identité sera fabriquée par le KDC à la demande du service lui-même."
          : "En mode « Kerberos uniquement », le service ne peut pas fabriquer de preuve à partir de rien : il doit réutiliser comme preuve le ST transférable qu'alice lui a présenté. Si alice est arrivée par NTLM, la délégation est tout simplement impossible, c'est le mode le plus restrictif des deux.",
      formula: null,
      actors: ["ws01", "srv01"],
      message: { from: "ws01", to: "srv01", label: t.transition === "tout_protocole" ? "authentification (tout protocole)" : "AP-REQ (Kerberos)" },
      envelopes: [],
      keys: [],
    });

    // --- SRV01 utilise son propre TGT --------------------------------------
    steps.push({
      title: "SRV01 utilise son propre TGT",
      phase: "S4U2Self (Service for User to Self)",
      phrase:
        "SRV01$ possède son propre TGT, obtenu avec la clé de son compte machine. C'est lui qui portera les deux demandes S4U.",
      detail:
        "La clé d'alice n'intervient plus du tout à partir d'ici : toute la délégation se fait avec les identifiants du service. Autrement dit, qui détient la clé du compte SRV01$, un administrateur local de la machine, par exemple, détient aussi le pouvoir de délégation que l'administrateur du domaine lui a accordé.",
      formula: `\\mathsf{TGT}_{\\text{SRV01\\$}} = \\operatorname{${op}}(\\key{k_krbtgt},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\key{sk_tgs},\\ \\mathsf{cname} = \\text{SRV01\\$}\\})`,
      actors: ["srv01"],
      message: null,
      envelopes: [
        { key: "k_krbtgt", label: "TGT (SRV01$)", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: SRV01$", { key: "sk_tgs", label: "SK_tgs" }] },
      ],
      keys: ["k_krbtgt", "sk_tgs", "k_svc"],
      compute: () => [
        { label: "SK_tgs du TGT de SRV01$", bytes: skTgsSrv, keyId: "sk_tgs" },
        { label: `TGT (SRV01$) = ${cipherPlain}(k_krbtgt, 2, EncTicketPart)`, bytes: tgtSrv, keyId: "k_krbtgt" },
      ],
    });

    // --- S4U2Self ----------------------------------------------------------
    steps.push({
      title: "S4U2Self fabrique une preuve",
      phase: "S4U2Self (Service for User to Self)",
      phrase:
        "SRV01 demande au KDC un ST à son propre nom, mais au nom d'alice, via PA-FOR-USER. Alice n'est pas consultée.",
      detail:
        "Le champ cksum de PA-FOR-USER est un HMAC-MD5 calculé avec SK_tgs sur les champs de la structure : il prouve que la demande vient bien du détenteur de ce TGT, donc de SRV01$, et pas qu'alice a donné son accord. Valeur calculée ici sur une sérialisation simplifiée des champs, pas sur le DER exact.",
      formula:
        `\\mathsf{PA\\text{-}FOR\\text{-}USER} = \\{\\mathsf{userName} = \\text{alice},\\ \\mathsf{cksum} = \\operatorname{HMAC\\text{-}MD5}(\\key{sk_tgs},\\ \\mathsf{userName} \\cat \\mathsf{userRealm} \\cat \\dots)\\}`,
      actors: ["srv01", "dc01"],
      message: { from: "srv01", to: "dc01", label: "TGS-REQ (S4U2Self)" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT (SRV01$)", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: SRV01$", { key: "sk_tgs", label: "SK_tgs" }] },
        { key: "sk_tgs", label: "auth.", opened: false, fn: cipherPlain, ku: 7, fields: ["cname: SRV01$", "ctime"] },
      ],
      keys: ["k_krbtgt", "sk_tgs"],
      compute: () => [
        { label: "Checksum PA-FOR-USER (contenu simplifié)", bytes: forUserCksum, keyId: "sk_tgs", note: "HMAC-MD5(SK_tgs, userName ‖ userRealm ‖ auth-package)." },
        { label: `Authenticator = ${cipherPlain}(SK_tgs, 7, …)`, bytes: authSelf, keyId: "sk_tgs" },
      ],
    });

    // --- La preuve revient, transférable ou non ----------------------------
    steps.push({
      title: forwardable ? "Le ST obtenu est transférable" : "Le ST revient non transférable",
      phase: "S4U2Self (Service for User to Self)",
      phrase: forwardable
        ? "Le KDC renvoie un ST pour SRV01 lui-même, au nom d'alice, marqué forwardable : il pourra servir de preuve au S4U2Proxy."
        : "Le KDC renvoie bien un ST au nom d'alice, mais sans le flag forwardable : il ne pourra pas servir de preuve.",
      detail: forwardable
        ? "Ce ticket est destiné à SRV01 par SRV01 : il ne sert à rien d'autre qu'à servir de preuve, et SRV01 peut l'ouvrir puisqu'il porte sa propre clé. Il contient un PAC au nom d'alice, construit par le KDC à partir de l'annuaire, et non d'une quelconque authentification d'alice."
        : "Deux conditions indépendantes donnent ce résultat : le compte de service n'a pas « tout protocole » (TRUSTED_TO_AUTH_FOR_DELEGATION), ou l'utilisateur usurpé n'est pas délégable. Le ST reste utilisable pour lire le PAC d'alice (c'est ainsi qu'un service récupère ses groupes), mais plus pour déléguer.",
      formula: `\\mathsf{ST}_{\\text{self}} = \\operatorname{${op}}(\\key{k_svc},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\mathsf{flags},\\ \\key{sk_svc},\\ \\mathsf{cname} = \\text{alice}\\})`,
      actors: ["srv01", "dc01"],
      message: { from: "dc01", to: "srv01", label: "TGS-REP (S4U2Self)" },
      envelopes: [
        { key: "k_svc", label: "ST (preuve)", opened: true, fn: cipherPlain, ku: 2, fields: [selfFlags, "cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
      ],
      keys: ["k_svc", "sk_svc"],
      compute: () => [
        { label: `ST (preuve) = ${cipherPlain}(k_svc, 2, EncTicketPart)`, bytes: stSelf, keyId: "k_svc", note: "Contenu simplifié, pas le DER exact." },
        { label: "EncTicketPart déchiffré par SRV01 (il détient k_svc)", bytes: decrypt(kSrv01, 2, stSelf), keyId: "k_svc" },
      ],
    });

    // --- S4U2Proxy ---------------------------------------------------------
    steps.push({
      title: "S4U2Proxy vers SQL01",
      phase: "S4U2Proxy (Service for User to Proxy)",
      phrase:
        "SRV01 présente son TGT et joint le ST d'alice en additional-ticket, avec l'option cname-in-addl-tkt, pour viser le service SQL.",
      detail:
        "Le KDC vérifie alors deux choses, et deux seulement : que le ticket de preuve est transférable, et que le SPN demandé figure dans msDS-AllowedToDelegateTo de SRV01$. Il ne vérifie jamais qu'alice a réellement contacté SRV01 : la [[ms_sfu_s4u2proxy|délégation]] repose entièrement sur la configuration, pas sur une trace d'authentification.",
      formula:
        `\\mathsf{TGS\\text{-}REQ}\\{\\mathsf{TGT}_{\\text{SRV01\\$}},\\ \\mathsf{additional\\text{-}tickets} = \\mathsf{ST}_{\\text{self}},\\ \\mathsf{sname} = \\text{MSSQLSvc/sql01}\\}`,
      actors: ["srv01", "dc01"],
      message: { from: "srv01", to: "dc01", label: "TGS-REQ (S4U2Proxy)" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT (SRV01$)", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: SRV01$", { key: "sk_tgs", label: "SK_tgs" }] },
        { key: "k_svc", label: "ST (preuve)", opened: false, fn: cipherPlain, ku: 2, fields: [selfFlags, "cname: alice"] },
        { key: "sk_tgs", label: "auth.", opened: false, fn: cipherPlain, ku: 7, fields: ["cname: SRV01$", "ctime"] },
      ],
      keys: ["k_krbtgt", "k_svc", "sk_tgs"],
    });

    // --- Refus : preuve non transférable ou SPN hors liste ------------------
    if (!forwardable) {
      steps.push({
        title: "Le KDC refuse le S4U2Proxy",
        phase: "S4U2Proxy (Service for User to Proxy)",
        phrase:
          t.comptesensible === "oui"
            ? "Le ticket de preuve n'est pas transférable, parce qu'alice ne peut pas être déléguée. Le KDC refuse la demande."
            : "Le ticket de preuve n'est pas transférable, faute de transition de protocole. Le KDC refuse la demande.",
        detail:
          t.comptesensible === "oui"
            ? "C'est la contre-mesure qui fonctionne contre les trois formes de délégation à la fois : marquer le compte « sensible, ne peut pas être délégué », ou le placer dans [[protected_users|Protected Users]]. Aucune configuration côté service ne peut la contourner, puisque c'est le KDC qui refuse d'émettre un ticket transférable pour ce compte."
            : "En mode « Kerberos uniquement », la voie S4U2Self est fermée, mais la délégation reste possible autrement : SRV01 peut présenter comme preuve le ST transférable qu'alice lui a elle-même remis au premier saut. Cela suppose qu'alice soit arrivée par Kerberos, et non par NTLM.",
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_BADOPTION}\\ (0xd)",
        actors: ["srv01", "dc01"],
        message: { from: "dc01", to: "srv01", label: "KRB-ERROR" },
        envelopes: [],
        keys: [],
        error: { code: "0xd", label: "KDC_ERR_BADOPTION" },
      });
      return steps;
    }

    if (t.allowedtodelegateto === "absent") {
      steps.push({
        title: "Le SPN n'est pas listé",
        phase: "S4U2Proxy (Service for User to Proxy)",
        phrase:
          "MSSQLSvc/sql01.corp.local:1433 ne figure pas dans msDS-AllowedToDelegateTo de SRV01$ : le KDC refuse d'émettre le ticket.",
        detail:
          "C'est tout ce qui sépare la délégation contrainte de la non contrainte : la même compromission de SRV01 ne donne accès qu'aux services inscrits dans cette liste. À retenir tout de même : la liste contient des SPN, et c'est bien l'administrateur du domaine qui la tient, pas le propriétaire du service ciblé, qui n'est pas consulté.",
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_BADOPTION}\\ (0xd)",
        actors: ["srv01", "dc01"],
        message: { from: "dc01", to: "srv01", label: "KRB-ERROR" },
        envelopes: [],
        keys: [],
        error: { code: "0xd", label: "KDC_ERR_BADOPTION" },
      });
      return steps;
    }

    // --- Le ST final -------------------------------------------------------
    steps.push({
      title: "Le KDC délivre le ST",
      phase: "S4U2Proxy (Service for User to Proxy)",
      phrase:
        "Le ST renvoyé est chiffré pour SQL01 et porte cname = alice. Le PAC d'alice y est recopié, groupes compris.",
      detail:
        "Le KDC recopie le PAC du ticket de preuve dans le nouveau ticket et le re-signe avec la clé du compte cible : SQL01 verra donc les groupes d'alice, signés par le contrôleur de domaine. Le ticket est chiffré avec la clé du compte svc_sql, celui qui porte le SPN, et que SRV01 ne connaît pas : il ne fait que le transporter.",
      formula: `\\mathsf{ST}_{\\text{SQL01}} = \\operatorname{${op}}(\\key{k_svc_b},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\key{sk_svc},\\ \\mathsf{cname} = \\text{alice},\\ \\mathsf{PAC}\\})`,
      actors: ["srv01", "dc01"],
      message: { from: "dc01", to: "srv01", label: "TGS-REP (S4U2Proxy)" },
      envelopes: [
        { key: "k_svc_b", label: "ST (SQL01)", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
        { key: "sk_tgs", label: "enc-part", opened: true, fn: cipherPlain, ku: 8, fields: [{ key: "sk_svc", label: "SK_svc" }, "nonce"] },
      ],
      keys: ["k_svc_b", "sk_tgs", "sk_svc"],
      compute: () => [
        { label: "SK_svc (générée par le KDC)", bytes: skSql, keyId: "sk_svc" },
        { label: `ST (SQL01) = ${cipherPlain}(k_svc2, 2, EncTicketPart)`, bytes: stSql, keyId: "k_svc_b" },
      ],
    });

    // --- SQL01 ne voit qu'alice --------------------------------------------
    steps.push({
      title: "SQL01 voit alice",
      phase: "AP (Application)",
      phrase:
        "SQL01 ouvre le ST avec sa propre clé et construit un jeton d'accès pour alice, sans avoir jamais parlé au poste d'alice.",
      detail:
        "Du point de vue de SQL01, ce ticket est ordinaire : il ne distingue pas une délégation d'une connexion directe. Le PAC indique bien que le ticket a été obtenu par S4U, mais c'est au service de le regarder, ce que peu font. Les contre-mesures restent en amont : compte sensible, [[protected_users|Protected Users]], et surveillance de ceux qui peuvent écrire ces attributs.",
      formula: `\\mathsf{EncTicketPart} = \\operatorname{${op}}^{-1}(\\key{k_svc_b},\\ 2,\\ \\mathsf{ST}_{\\text{SQL01}})`,
      actors: ["srv01", "sql01"],
      message: { from: "srv01", to: "sql01", label: "AP-REQ (alice)" },
      envelopes: [
        { key: "k_svc_b", label: "ST (SQL01)", opened: true, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
      ],
      keys: ["k_svc_b", "sk_svc"],
      compute: () => [{ label: "EncTicketPart (ST) déchiffré par SQL01", bytes: decrypt(kSql01, 2, stSql), keyId: "k_svc_b" }],
    });

    return steps;
  },
};
