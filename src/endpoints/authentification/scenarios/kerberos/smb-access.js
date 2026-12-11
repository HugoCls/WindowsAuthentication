// Kerberos, Accès à un partage SMB (cifs/srv01.corp.local). Situation par défaut, P1 (§6, §7.4).
import { utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { aesCtsHmacSha1Decrypt, aesCtsHmacSha1Encrypt, rc4HmacDecrypt, rc4HmacEncrypt } from "../../../../shared/crypto/kerberos.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { KERBEROS_VARIANT_INFO, deriveKerberosClientKey } from "./variants.js";

function encryptForSmb(variant) {
  return variant === "rc4" ? rc4HmacEncrypt : aesCtsHmacSha1Encrypt;
}
function decryptForSmb(variant) {
  return variant === "rc4" ? rc4HmacDecrypt : aesCtsHmacSha1Decrypt;
}
function confounderLenSmb(variant) {
  return variant === "rc4" ? 8 : 16;
}

function deriveServiceKeySmb(variant, prng) {
  // Compte machine SRV01$ : mot de passe long et aléatoire, non saisi par un humain (§7.1 salt machine).
  // Clé tirée directement du PRNG à graine pour la démonstration.
  return prng.nextBytes(variant === "rc4" ? 16 : KERBEROS_VARIANT_INFO[variant === "aes128" ? "aes128" : "aes256"].keyLen);
}

export const scenarioKerberosSmbAccess = {
  id: "kerberos-smb-access",
  mode: "kerberos",
  title: "Accès à un partage SMB",
  description: "AS, TGS et AP complets, situation par défaut.",
  priority: "P1",
  group: "fonctionnement",
  // Aperçu en français courant au survol du champ Situation (§5.17) : volontairement
  // indépendant des étapes réelles (buildSteps), qui restent techniques par nécessité (§1).
  overview: {
    intro:
      "Alice veut ouvrir un fichier sur un partage réseau. Son poste doit d'abord obtenir un TGT auprès du contrôleur de domaine, puis l'échanger contre un ST pour ce serveur de fichiers : c'est la conversation Kerberos complète, du début à la fin.",
    steps: [
      "Le client demande un TGT au contrôleur de domaine, en prouvant qu'il connaît le mot de passe d'Alice.",
      "Le contrôleur de domaine vérifie cette preuve et renvoie un TGT que le client ne peut pas lire lui-même.",
      "Le client présente ce TGT pour demander un ST pour le serveur de fichiers.",
      "Le contrôleur de domaine vérifie le TGT et délivre ce ST, chiffré pour le serveur.",
      "Le client envoie ce ST au serveur, qui le vérifie seul et ouvre la session, sans recontacter le contrôleur de domaine.",
    ],
  },
  isDefault: true,

  actors: [
    { id: "ws01", label: "WS01 (alice)", family: "alice", icon: "client" },
    { id: "dc01", label: "DC01 (KDC)", family: "dc", icon: "server" },
    { id: "srv01", label: "SRV01 (cifs)", family: "service", icon: "server" },
  ],

  variants: [
    { id: "rc4", label: "RC4-HMAC" },
    { id: "aes128", label: "AES128" },
    { id: "aes256", label: "AES256" },
    { id: "des", label: "DES", disabled: true },
  ],
  defaultVariant: "aes256",

  toggles: [
    {
      id: "preauth",
      title: "Pré-auth",
      expansion: "pré-authentification",
      doc: "ms_kile_as",
      note: "La pré-authentification oblige le client à prouver qu'il connaît déjà la clé dérivée du mot de passe avant que le KDC ne renvoie quoi que ce soit. Désactivée, n'importe qui peut demander l'AS-REP d'un compte et tenter de casser sa clé hors ligne.",
      default: "requise",
      states: [
        { id: "requise", label: "requise", effect: "AS-REQ initial refusé (KDC_ERR_PREAUTH_REQUIRED), puis AS-REQ avec preuve." },
        { id: "desactivee", label: "désactivée", effect: "AS-REP renvoyé sans preuve d'identité : enc-part cassable hors ligne (AS-REP Roasting)." },
      ],
    },
    {
      id: "etypesvc",
      title: "Etypes du service",
      expansion: "encryption types",
      doc: "etype_choice",
      note: "L'etype choisit l'algorithme de chiffrement du ticket de service (RC4, AES128 ou AES256). Distinct de la variante du client (etype de la clé d'alice, réglée en haut à gauche) : deux comptes AD différents, chacun avec son propre msDS-SupportedEncryptionTypes.",
      default: "non_defini",
      states: [
        { id: "non_defini", label: "non défini", effect: "AES seul par défaut sur un DC à jour (KB5073381) ; RC4 auparavant." },
        { id: "rc4", label: "RC4", effect: "Le ticket de service est chiffré avec RC4-HMAC : couleur et fonction changent." },
        { id: "aes", label: "AES", effect: "Le ticket de service est chiffré avec AES-CTS-HMAC-SHA1-96." },
        { id: "rc4_aes", label: "RC4 + AES", effect: "Le compte accepte les deux : le KDC retient le plus fort, donc AES." },
      ],
    },
    {
      id: "horloge",
      title: "Horloge",
      doc: "clock_tolerance",
      note: "Kerberos tolère un petit décalage d'horloge entre client, KDC et service (5 minutes par défaut) pour limiter le rejeu d'un message intercepté. Au-delà, le message est refusé même s'il est par ailleurs authentique.",
      default: "sync",
      states: [
        { id: "sync", label: "ok", effect: "Horloges synchronisées, aucune erreur de tolérance." },
        { id: "decalage", label: "décalage > 5 min", effect: "Le service refuse l'AP-REQ : KRB_AP_ERR_SKEW (0x25)." },
      ],
    },
    {
      id: "cible",
      title: "Cible",
      doc: "hackndo_spn",
      note: "Le client dérive un SPN (Service Principal Name) à partir du nom qu'on lui donne, pour demander un ticket Kerberos précis. Une adresse IP, ou un SPN que personne ne porte, empêchent cette demande.",
      default: "dns",
      states: [
        { id: "dns", label: "nom DNS", effect: "SPN cifs/srv01.corp.local résolu normalement." },
        { id: "ip", label: "adresse IP", effect: "Pas de SPN pour une IP : Negotiate retombe sur NTLM." },
        { id: "spn_inconnu", label: "SPN inconnu", effect: "KDC_ERR_S_PRINCIPAL_UNKNOWN (0x7) : aucun compte ne porte ce SPN." },
      ],
    },
  ],

  // Arbre dépendant de la variante (§9) : la clé d'alice change de nature et de nuance selon
  // l'etype choisi, l'arbre affichait la nuance AES256 dans les trois cas.
  keyTree: (treeCtx) => {
    const info = KERBEROS_VARIANT_INFO[treeCtx?.variant] || KERBEROS_VARIANT_INFO.aes256;
    return {
      nodes: [
        { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
        { id: "kalice", keyId: info.keyId, col: 0, row: 1, label: `Clé d'alice (${info.label})` },
        { id: "krbtgt", keyId: "k_krbtgt", col: 1, row: 0, label: "Clé krbtgt" },
        { id: "ksvc", keyId: "k_svc", col: 1, row: 1, label: "Clé SRV01$" },
        { id: "sktgs", keyId: "sk_tgs", col: 0, row: 2, label: "SK_tgs (aléatoire)" },
        { id: "sksvc", keyId: "sk_svc", col: 1, row: 2, label: "SK_svc (aléatoire)" },
      ],
      // SK_tgs et SK_svc sont deux clés indépendantes (chacune "aléatoire, générée par le KDC",
      // §9) : pas d'arête entre elles, qui laisserait croire que l'une dérive de l'autre.
      edges: [{ from: "pwd", to: "kalice", label: info.etype === 23 ? "MD4 ∘ UTF-16LE" : "PBKDF2 ×4096, puis DK" }],
    };
  },

  buildSteps(ctx) {
    const variant = ctx.variant in KERBEROS_VARIANT_INFO ? ctx.variant : "aes256";
    const info = KERBEROS_VARIANT_INFO[variant];
    const { password, user, realm, serverName } = ctx.inputs;
    const t = ctx.toggles;
    const prng = createPrng(ctx.inputs.seed);

    const kAlice = deriveKerberosClientKey(variant, password, user, realm);
    const kAliceId = info.keyId;
    const encrypt = encryptForSmb(variant);
    const spn = t.cible === "spn_inconnu" ? "cifs/inconnu.corp.local" : `cifs/${serverName}.corp.local`;
    // Nom de fonction concret (texte brut pour les info-bulles/calculs, \operatorname{} pour les
    // formules) à la place du générique E(K, ku, M)/D(K, ku, C) (§5.10).
    const cipherPlain = variant === "rc4" ? "RC4-HMAC" : info.cipherOp;

    const steps = [];

    // --- Cible = adresse IP : pas de SPN, bascule NTLM --------------------
    if (t.cible === "ip") {
      steps.push({
        title: "Pas de SPN pour une IP",
        phrase:
          "Le client cible une adresse IP : aucun [[hackndo_spn|SPN]] ne correspond. Negotiate retombe sur NTLM.",
        detail:
          "Un SPN (Service Principal Name) associe un service à un nom DNS précis, pas à une adresse IP : cifs/srv01.corp.local a un SPN, 10.0.0.5 n'en a pas. Sans SPN à demander au KDC, le client ne peut tout simplement pas construire de TGS-REQ : le négociateur SPNEGO retombe alors sur NTLM, qui ne repose sur aucun SPN.",
        actors: ["ws01", "srv01"],
        message: { from: "ws01", to: "srv01", label: "Negotiate" },
        envelopes: [],
        keys: [],
        banner: "Bascule disponible : ouvrir la situation NTLM « Accès à un partage SMB ».",
      });
      return steps;
    }

    // --- 0. AS-REQ sans pré-auth (si Pré-auth = requise) -------------------
    if (t.preauth === "requise") {
      steps.push({
        title: "AS-REQ sans preuve échoue",
        phase: "AS (Authentication Service)",
        phrase:
          "Le client demande un TGT sans prouver qu'il connaît le mot de passe. Le KDC refuse et indique l'etype attendu.",
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_PREAUTH\\_REQUIRED}\\ (0x19)",
        detail:
          "Dans la spécification d'origine (RFC 4120), la pré-authentification est facultative : un AS-REQ nu suffirait. Active Directory l'exige par défaut depuis longtemps, précisément pour empêcher l'AS-REP Roasting (interrupteur Pré-auth). L'erreur transporte PA-ETYPE-INFO2 : l'etype et le sel qu'il faudra utiliser pour dériver la bonne clé au prochain essai.",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "AS-REQ" },
        envelopes: [],
        keys: [],
        error: { code: "0x19", label: "KDC_ERR_PREAUTH_REQUIRED" },
        compute: () => [
          { label: "Etype annoncé (PA-ETYPE-INFO2)", bytes: utf8ToBytes(String(info.etype)) },
        ],
      });
    }

    // --- 1. AS-REQ avec PA-ENC-TIMESTAMP (ou sans, si pré-auth désactivée) -
    const patimestamp = utf8ToBytes(new Date(2026, 11, 2, 10, 0, 0).toISOString());
    const paConfounder = prng.nextBytes(confounderLenSmb(variant));
    const paEncTimestamp =
      t.preauth === "requise" ? encrypt(kAlice, 1, patimestamp, paConfounder) : null;

    steps.push({
      title: t.preauth === "requise" ? "Le client prouve son identité" : "Le client demande un TGT",
      phase: "AS (Authentication Service)",
      phrase:
        t.preauth === "requise"
          ? "Le client chiffre l'horodatage courant avec sa clé : seul qui connaît le mot de passe peut produire ce bloc."
          : "Sans pré-authentification, le client ne prouve rien : le KDC répondra quand même (DONT_REQ_PREAUTH).",
      formula:
        t.preauth === "requise"
          ? `\\mathsf{PA\\text{-}ENC\\text{-}TIMESTAMP} = \\operatorname{${info.cipherOp}}(\\key{${kAliceId}},\\ 1,\\ \\mathsf{patimestamp})`
          : "\\mathsf{AS\\text{-}REQ}\\{\\mathsf{cname} = \\text{alice},\\ \\mathsf{sname} = \\text{krbtgt/CORP.LOCAL}\\}",
      detail:
        t.preauth === "requise"
          ? "Ce PA-ENC-TIMESTAMP utilise le key usage number 1. C'est une preuve de connaissance, pas un mot de passe envoyé : quiconque intercepte ce bloc ne récupère que du texte chiffré, et ne peut le rejouer que dans la fenêtre de tolérance d'horloge (±5 minutes)."
          : "DONT_REQ_PREAUTH est un attribut du compte, pas une option du client : c'est l'administrateur qui l'a désactivée, par erreur de configuration ou pour compatibilité avec un vieux logiciel.",
      actors: ["ws01", "dc01"],
      message: { from: "ws01", to: "dc01", label: "AS-REQ" },
      envelopes: t.preauth === "requise" ? [{ key: kAliceId, label: "PA-ENC-TIMESTAMP", opened: false, fn: cipherPlain, ku: 1 }] : [],
      keys: [kAliceId],
      compute:
        t.preauth === "requise"
          ? () => [
              { label: "PA-ENC-TIMESTAMP", bytes: paEncTimestamp, keyId: kAliceId, note: `${cipherPlain}(clé d'alice, ku 1, horodatage).` },
            ]
          : null,
    });

    // --- 2. Le KDC vérifie et prépare la réponse ---------------------------
    if (t.preauth === "requise") {
      steps.push({
        title: "Le KDC vérifie l'horodatage",
        phase: "AS (Authentication Service)",
        phrase:
          "Le KDC retrouve la clé d'alice dans NTDS.dit, déchiffre la preuve et vérifie qu'elle date de moins de 5 minutes.",
        formula: "\\lvert \\mathsf{temps\\ courant} - \\mathsf{patimestamp} \\rvert \\le 5\\ \\text{min}",
        detail:
          "Le KDC ne connaît pas le mot de passe en clair : il recalcule la même clé à partir du hash (ou de la clé AES) stocké dans NTDS.dit et tente le déchiffrement. Si ça fonctionne et que l'horodatage est frais, l'identité d'alice est prouvée sans qu'aucun secret n'ait jamais circulé sur le réseau.",
        actors: ["dc01"],
        message: null,
        envelopes: [],
        keys: [kAliceId],
      });
    }

    const skTgs = prng.nextBytes(variant === "rc4" ? 16 : info.keyLen);
    const tgtPlain = utf8ToBytes(
      `EncTicketPart{flags=initial,forwardable; SK_tgs=${bytesPreview(skTgs)}; cname=alice; crealm=CORP.LOCAL; PAC=simplifié}`
    );
    const tgtConfounder = prng.nextBytes(confounderLenSmb(variant));
    const krbtgtKey = prng.nextBytes(variant === "rc4" ? 16 : info.keyLen);
    const tgt = encrypt(krbtgtKey, 2, tgtPlain, tgtConfounder);

    const asRepEncPartPlain = utf8ToBytes(`EncASRepPart{SK_tgs=${bytesPreview(skTgs)}; sname=krbtgt/CORP.LOCAL}`);
    const asRepConfounder = prng.nextBytes(confounderLenSmb(variant));
    const asRepEncPart = encrypt(kAlice, 3, asRepEncPartPlain, asRepConfounder);

    // --- 3. AS-REP -----------------------------------------------------------
    steps.push({
      title: "Le KDC renvoie le TGT",
      phase: "AS (Authentication Service)",
      phrase:
        "Le KDC génère SK_tgs, construit le PAC, chiffre le TGT avec sa propre clé krbtgt et l'enc-part avec la clé d'alice.",
      formula:
        `\\mathsf{TGT} = \\operatorname{${info.cipherOp}}(\\key{k_krbtgt},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\key{sk_tgs}, \\dots\\})\\\\` +
        `\\mathsf{enc\\text{-}part} = \\operatorname{${info.cipherOp}}(\\key{${kAliceId}},\\ 3,\\ \\mathsf{EncASRepPart}\\{\\key{sk_tgs}, \\dots\\})`,
      detail:
        "Le PAC (PAC_LOGON_INFO) liste les groupes d'alice et porte une signature faite avec k_krbtgt : c'est ce qui rend un Golden Ticket possible si cette clé fuit un jour, puisqu'elle signe n'importe quel PAC qu'on lui présente. Remarque que le TGT (ku 2) et l'enc-part (ku 3) utilisent deux clés différentes bien qu'ils voyagent dans le même message.",
      actors: ["ws01", "dc01"],
      message: { from: "dc01", to: "ws01", label: "AS-REP" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }, "PAC (simplifié)"] },
        { key: kAliceId, label: "enc-part", opened: false, fn: cipherPlain, ku: 3, fields: [{ key: "sk_tgs", label: "SK_tgs" }, "nonce"] },
      ],
      keys: ["k_krbtgt", kAliceId, "sk_tgs"],
      compute: () => [
        { label: "SK_tgs (générée par le KDC)", bytes: skTgs, keyId: "sk_tgs" },
        { label: `TGT = ${cipherPlain}(k_krbtgt, 2, EncTicketPart)`, bytes: tgt, keyId: "k_krbtgt", note: "Contenu simplifié, pas le DER exact." },
        { label: `enc-part = ${cipherPlain}(clé d'alice, 3, EncASRepPart)`, bytes: asRepEncPart, keyId: kAliceId },
      ],
    });

    // --- 4. Le client ouvre l'enc-part, pas le TGT --------------------------
    steps.push({
      title: "Le client récupère SK_tgs",
      phase: "AS (Authentication Service)",
      phrase:
        "Alice déchiffre l'enc-part avec sa propre clé et obtient SK_tgs. Le TGT reste fermé : elle n'a pas la clé krbtgt.",
      formula: `\\mathsf{EncASRepPart} = \\operatorname{${info.cipherOp}}^{-1}(\\key{${kAliceId}},\\ 3,\\ \\mathsf{enc\\text{-}part})`,
      detail:
        "Alice transporte le TGT sans jamais pouvoir l'ouvrir : c'est une enveloppe scellée par le KDC, pour le KDC. Elle ne peut donc ni lire ni modifier le PAC qu'il contient, ce qui garantit que les groupes et privilèges qui y sont inscrits restent sous le contrôle du contrôleur de domaine.",
      actors: ["ws01"],
      message: null,
      envelopes: [
        { key: "k_krbtgt", label: "TGT", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }, "PAC (simplifié)"] },
        { key: kAliceId, label: "enc-part", opened: true, fn: cipherPlain, ku: 3, fields: [{ key: "sk_tgs", label: "SK_tgs" }, "nonce"] },
      ],
      keys: ["k_krbtgt", kAliceId, "sk_tgs"],
      compute: () => {
        const opened = decryptForSmb(variant)(kAlice, 3, asRepEncPart);
        return [{ label: "EncASRepPart déchiffré", bytes: opened, keyId: kAliceId }];
      },
    });

    // --- Cible = SPN inconnu : erreur au TGS --------------------------------
    const authenticatorPlain = utf8ToBytes("Authenticator{cname=alice; crealm=CORP.LOCAL; ctime=...}");
    const authConfounder = prng.nextBytes(confounderLenSmb(variant));
    const authenticator = encrypt(skTgs, 7, authenticatorPlain, authConfounder);

    steps.push({
      title: "Le client demande un ticket",
      phase: "TGS (Ticket-Granting Service)",
      phrase: `Le client présente son TGT et un authenticator frais pour obtenir un ticket pour ${spn}.`,
      formula:
        `\\mathsf{PA\\text{-}TGS\\text{-}REQ} = \\{\\mathsf{TGT},\\ \\operatorname{${info.cipherOp}}(\\key{sk_tgs},\\ 7,\\ \\mathsf{Authenticator})\\}`,
      detail:
        "L'authenticator (ku 7) prouve qu'alice connaît SK_tgs à cet instant précis : un horodatage frais empêche de le rejouer. Un second élément, le checksum du corps de la requête (ku 6, non détaillé ici), lie l'authenticator au SPN demandé pour empêcher de le réutiliser vers un autre service.",
      actors: ["ws01", "dc01"],
      message: { from: "ws01", to: "dc01", label: "TGS-REQ" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }, "PAC (simplifié)"] },
        { key: "sk_tgs", label: "auth.", opened: false, fn: cipherPlain, ku: 7, fields: ["cname: alice", "ctime"] },
      ],
      keys: ["sk_tgs"],
      compute: () => [{ label: `Authenticator = ${cipherPlain}(SK_tgs, 7, …)`, bytes: authenticator, keyId: "sk_tgs" }],
    });

    if (t.cible === "spn_inconnu") {
      steps.push({
        title: "Le KDC ne trouve pas le SPN",
        phase: "TGS (Ticket-Granting Service)",
        phrase: `Aucun compte du domaine ne porte le SPN ${spn} : le KDC refuse la demande de ticket.`,
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_S\\_PRINCIPAL\\_UNKNOWN}\\ (0x7)",
        detail:
          "Un SPN doit être unique dans toute la forêt et enregistré sur l'attribut servicePrincipalName d'exactement un compte. Si personne ne le porte (faute à une faute de frappe, ou un service jamais installé), le KDC n'a tout simplement rien à chiffrer : il n'y a pas de ticket possible sans destinataire.",
        actors: ["dc01"],
        message: { from: "dc01", to: "ws01", label: "KRB-ERROR" },
        envelopes: [],
        keys: [],
        error: { code: "0x7", label: "KDC_ERR_S_PRINCIPAL_UNKNOWN" },
      });
      return steps;
    }

    // --- 6. Le KDC ouvre le TGT et l'authenticator --------------------------
    steps.push({
      title: "Le KDC valide le TGT",
      phase: "TGS (Ticket-Granting Service)",
      phrase:
        "Le KDC déchiffre le TGT avec sa clé krbtgt, retrouve SK_tgs, vérifie l'authenticator et le PAC, puis choisit l'etype du ticket de service.",
      formula: `\\mathsf{EncTicketPart} = \\operatorname{${info.cipherOp}}^{-1}(\\key{k_krbtgt},\\ 2,\\ \\mathsf{TGT})`,
      detail:
        "C'est le seul moment où quelqu'un d'autre qu'alice ouvre le TGT. L'etype du futur ST ne dépend pas de la clé d'alice : le KDC regarde msDS-SupportedEncryptionTypes sur le compte SRV01$ (interrupteur Etypes du service) pour savoir ce que le service sait déchiffrer.",
      actors: ["dc01"],
      message: null,
      envelopes: [],
      keys: ["k_krbtgt", "sk_tgs"],
      compute: () => {
        const opened = decryptForSmb(variant)(krbtgtKey, 2, tgt);
        return [{ label: "EncTicketPart déchiffré", bytes: opened, keyId: "k_krbtgt" }];
      },
    });

    // Le KDC retient le plus fort des etypes que le compte de service déclare supporter : RC4
    // seulement si c'est le seul proposé (§8, quatrième état « RC4 + AES »).
    const svcVariant = t.etypesvc === "rc4" ? "rc4" : "aes256";
    const svcEncrypt = encryptForSmb(svcVariant);
    // L'etype du ST dépend du compte de service (interrupteur Etypes du service), pas de la
    // variante choisie pour la clé d'alice : les deux nécessitent chacun leur propre nom concret.
    const svcCipherPlain = svcVariant === "rc4" ? "RC4-HMAC" : KERBEROS_VARIANT_INFO[svcVariant].cipherOp;
    const svcCipherOp = KERBEROS_VARIANT_INFO[svcVariant].cipherOp;
    const skSvc = prng.nextBytes(svcVariant === "rc4" ? 16 : 32);
    const stPlain = utf8ToBytes(
      `EncTicketPart{SK_svc=${bytesPreview(skSvc)}; cname=alice; crealm=CORP.LOCAL; PAC=simplifié}`
    );
    const stConfounder = prng.nextBytes(confounderLenSmb(svcVariant));
    const kSvcForEtype = deriveServiceKeySmb(svcVariant, createPrng(ctx.inputs.seed + 1));
    const st = svcEncrypt(kSvcForEtype, 2, stPlain, stConfounder);

    const tgsRepEncPartPlain = utf8ToBytes(`EncTGSRepPart{SK_svc=${bytesPreview(skSvc)}; sname=${spn}}`);
    const tgsRepConfounder = prng.nextBytes(confounderLenSmb(variant));
    const tgsRepEncPart = encrypt(skTgs, 8, tgsRepEncPartPlain, tgsRepConfounder);

    // --- 7. TGS-REP ----------------------------------------------------------
    steps.push({
      title: "Le KDC renvoie le ticket",
      phase: "TGS (Ticket-Granting Service)",
      phrase: `Le ST est chiffré avec la clé de SRV01$ (etype ${svcVariant === "rc4" ? "RC4-HMAC" : "AES256"}), l'enc-part avec SK_tgs.`,
      formula:
        `\\mathsf{ST} = \\operatorname{${svcCipherOp}}(\\key{k_svc},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\key{sk_svc}, \\dots\\})\\\\` +
        `\\mathsf{enc\\text{-}part} = \\operatorname{${info.cipherOp}}(\\key{sk_tgs},\\ 8,\\ \\mathsf{EncTGSRepPart}\\{\\key{sk_svc}, \\dots\\})`,
      detail:
        "Le ST est chiffré avec k_svc, la clé du compte SRV01$, jamais avec k_krbtgt : c'est exactement ce qui rend un Silver Ticket possible si cette clé de service fuit, sans qu'il soit besoin de toucher au krbtgt du domaine entier. L'enc-part, elle, reste protégée par SK_tgs : seule alice (qui la connaît depuis l'AS-REP) peut la lire.",
      actors: ["ws01", "dc01"],
      message: { from: "dc01", to: "ws01", label: "TGS-REP" },
      envelopes: [
        { key: "k_svc", label: "ST", opened: false, fn: svcCipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
        { key: "sk_tgs", label: "enc-part", opened: false, fn: cipherPlain, ku: 8, fields: [{ key: "sk_svc", label: "SK_svc" }, "nonce"] },
      ],
      keys: ["k_svc", "sk_tgs", "sk_svc"],
      compute: () => [
        { label: "SK_svc (générée par le KDC)", bytes: skSvc, keyId: "sk_svc" },
        { label: `ST = ${svcCipherPlain}(k_svc, 2, EncTicketPart)`, bytes: st, keyId: "k_svc" },
        { label: `enc-part = ${cipherPlain}(SK_tgs, 8, EncTGSRepPart)`, bytes: tgsRepEncPart, keyId: "sk_tgs" },
      ],
    });

    // --- 8. AP-REQ -------------------------------------------------------------
    const apAuthPlain = utf8ToBytes("Authenticator{cname=alice; ctime=...; cksum=GSS}");
    const apConfounder = prng.nextBytes(confounderLenSmb(svcVariant));
    const apAuthenticator = svcEncrypt(skSvc, 11, apAuthPlain, apConfounder);

    steps.push({
      title: "Le client ouvre une session",
      phase: "AP (Application)",
      phrase: "Le client présente le ST et un nouvel authenticator chiffré avec SK_svc, dans SMB2 SESSION_SETUP.",
      formula: `\\mathsf{AP\\text{-}REQ} = \\{\\mathsf{ST},\\ \\operatorname{${svcCipherOp}}(\\key{sk_svc},\\ 11,\\ \\mathsf{Authenticator})\\}`,
      detail:
        "C'est le premier message que SRV01 reçoit dans tout cet échange : contrairement à NTLM, il n'y a eu aucun aller-retour préalable avec lui. Le ST et l'authenticator arrivent ensemble, et SRV01 pourra tout vérifier seul, sans solliciter le KDC.",
      actors: ["ws01", "srv01"],
      message: { from: "ws01", to: "srv01", label: "AP-REQ (SMB2)" },
      envelopes: [
        { key: "k_svc", label: "ST", opened: false, fn: svcCipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_svc", label: "SK_svc" }, "PAC (simplifié)"] },
        { key: "sk_svc", label: "auth.", opened: false, fn: svcCipherPlain, ku: 11, fields: ["cname: alice", "ctime"] },
      ],
      keys: ["sk_svc"],
      compute: () => [{ label: `Authenticator = ${svcCipherPlain}(SK_svc, 11, …)`, bytes: apAuthenticator, keyId: "sk_svc" }],
    });

    // --- Horloge décalée : le service refuse ------------------------------
    if (t.horloge === "decalage") {
      steps.push({
        title: "Le service refuse : horloges décalées",
        phase: "AP (Application)",
        phrase: "L'écart entre l'horodatage de l'authenticator et l'horloge du service dépasse la tolérance de 5 minutes.",
        formula: "\\mathsf{KRB\\_AP\\_ERR\\_SKEW}\\ (0x25)",
        detail:
          "Cette tolérance de 5 minutes (configurable par stratégie de groupe) est ce qui rend un authenticator volé inutile après coup : passé ce délai, même un attaquant qui aurait intercepté l'AP-REQ ne peut plus le rejouer, horloges désynchronisées ou non.",
        actors: ["srv01"],
        message: { from: "srv01", to: "ws01", label: "erreur" },
        envelopes: [],
        keys: [],
        error: { code: "0x25", label: "KRB_AP_ERR_SKEW" },
      });
      return steps;
    }

    // --- 9. Le service ouvre le ST sans contacter le DC ---------------------
    steps.push({
      title: "Le service valide localement",
      phase: "AP (Application)",
      phrase:
        "SRV01 déchiffre le ST avec sa propre clé, récupère SK_svc, ouvre l'authenticator et lit le PAC pour construire le jeton d'accès.",
      formula: `\\mathsf{EncTicketPart} = \\operatorname{${svcCipherOp}}^{-1}(\\key{k_svc},\\ 2,\\ \\mathsf{ST})`,
      detail:
        "Cette autonomie est la force et la faiblesse de Kerberos : le service reste disponible même si le DC est injoignable un court instant, mais il fait aussi une confiance aveugle à la signature du PAC. MS-APDS prévoit un mécanisme pour faire vérifier cette signature par le DC (Validation du PAC), au prix d'un aller-retour réseau, non activé ici.",
      actors: ["srv01"],
      message: null,
      envelopes: [],
      keys: ["k_svc", "sk_svc"],
      compute: () => {
        const opened = decryptForSmb(svcVariant)(kSvcForEtype, 2, st);
        return [{ label: "EncTicketPart (ST) déchiffré", bytes: opened, keyId: "k_svc" }];
      },
    });

    // --- 10. AP-REP (authentification mutuelle) ------------------------------
    const apRepPlain = utf8ToBytes("EncAPRepPart{ctime=...; cusec=...}");
    const apRepConfounder = prng.nextBytes(confounderLenSmb(svcVariant));
    const apRep = svcEncrypt(skSvc, 12, apRepPlain, apRepConfounder);

    steps.push({
      title: "Le service prouve son identité",
      phase: "AP (Application)",
      phrase: "SRV01 renvoie l'horodatage reçu, rechiffré avec SK_svc : preuve qu'il connaît bien la clé de session.",
      formula: `\\mathsf{AP\\text{-}REP} = \\operatorname{${svcCipherOp}}(\\key{sk_svc},\\ 12,\\ \\mathsf{EncAPRepPart})`,
      detail:
        "Cette étape est facultative (elle dépend du flag MUTUAL_REQUIRED dans l'AP-REQ) : sans elle, alice fait confiance au serveur sans preuve retour. Avec elle, seul le vrai SRV01, celui qui détient réellement k_svc, peut avoir déchiffré le ST pour en extraire SK_svc et répondre correctement.",
      actors: ["ws01", "srv01"],
      message: { from: "srv01", to: "ws01", label: "AP-REP" },
      envelopes: [{ key: "sk_svc", label: "AP-REP", opened: false, fn: svcCipherPlain, ku: 12, fields: ["ctime", "cusec"] }],
      keys: ["sk_svc"],
      compute: () => [{ label: `AP-REP = ${svcCipherPlain}(SK_svc, 12, …)`, bytes: apRep, keyId: "sk_svc" }],
    });

    return steps;
  },
};

function bytesPreview(bytes) {
  return Array.from(bytes.slice(0, 4))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
