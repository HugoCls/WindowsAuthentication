// Kerberos, Ouverture de session : obtention du TGT. P1 (§6, §7.4 étapes 0-4).
import { utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { aesCtsHmacSha1Decrypt, aesCtsHmacSha1Encrypt, rc4HmacDecrypt, rc4HmacEncrypt } from "../../../../shared/crypto/kerberos.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { KERBEROS_VARIANT_INFO, deriveKerberosClientKey } from "./variants.js";

export const scenarioKerberosTgtLogon = {
  id: "kerberos-tgt-logon",
  mode: "kerberos",
  title: "Ouverture de session : obtention du TGT",
  description: "AS-REQ sans pré-auth, erreur, puis AS-REQ avec pré-auth et AS-REP.",
  priority: "P1",
  group: "fonctionnement",
  overview: {
    intro:
      "C'est la toute première étape d'une connexion Kerberos : avant de pouvoir demander quoi que ce soit, le client doit obtenir un TGT du contrôleur de domaine. Cette situation détaille cet échange, y compris le refus initial qui force le client à prouver son identité.",
    steps: [
      "Le client demande un TGT sans apporter de preuve ; le contrôleur de domaine refuse et explique ce qu'il attend.",
      "Le client refait sa demande en y joignant une preuve chiffrée avec la clé dérivée du mot de passe.",
      "Le contrôleur de domaine déchiffre cette preuve pour vérifier qu'elle est récente et correcte.",
      "Si tout est correct, il renvoie un TGT ainsi qu'une clé de session que le client pourra réutiliser.",
    ],
  },

  actors: [
    { id: "ws01", label: "WS01 (alice)", family: "alice", icon: "client" },
    { id: "dc01", label: "DC01 (KDC)", family: "dc", icon: "server" },
  ],

  variants: [
    { id: "rc4", label: "RC4-HMAC" },
    { id: "aes128", label: "AES128" },
    { id: "aes256", label: "AES256" },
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
        { id: "requise", label: "requise", effect: "Le client doit prouver qu'il connaît le mot de passe avant de recevoir quoi que ce soit." },
        { id: "desactivee", label: "désactivée", effect: "DONT_REQ_PREAUTH : l'AS-REP est renvoyé sans preuve, cassable hors ligne (AS-REP Roasting)." },
      ],
    },
    {
      id: "motdepasse",
      title: "Mot de passe",
      doc: "ms_kile_as",
      note: "Le KDC ne compare jamais le mot de passe directement : il tente de déchiffrer la preuve envoyée (PA-ENC-TIMESTAMP) avec la clé dérivée de son propre exemplaire du mot de passe. Si le résultat n'est pas un horodatage plausible, l'authentification échoue.",
      default: "correct",
      states: [
        { id: "correct", label: "correct", effect: "La preuve se déchiffre correctement, authentification acceptée." },
        { id: "faux", label: "faux", effect: "KDC_ERR_PREAUTH_FAILED (0x18) : la preuve ne se déchiffre pas avec la bonne clé." },
      ],
    },
    {
      id: "protecteduser",
      title: "Protected Users",
      doc: "protected_users",
      note: "Le groupe Protected Users interdit NTLM et les chiffrements faibles (RC4, DES) pour ses membres, empêche la mise en cache de leurs identifiants, interdit leur délégation et limite leur TGT à quatre heures non renouvelables : une protection renforcée, au prix d'une compatibilité réduite.",
      default: "non",
      states: [
        { id: "non", label: "non", effect: "Tous les etypes négociés par le client restent possibles." },
        { id: "oui", label: "oui", effect: "AES uniquement : une demande RC4 est refusée (KDC_ERR_ETYPE_NOSUPP). Pas de NTLM, pas de mise en cache, TGT de 4 h." },
      ],
    },
  ],

  // Arbre dépendant de la variante (§9) : la clé d'alice est le NT hash en RC4, une clé AES
  // sinon, et l'arbre affichait jusqu'ici la nuance AES256 dans les trois cas.
  keyTree: (treeCtx) => {
    const info = KERBEROS_VARIANT_INFO[treeCtx?.variant] || KERBEROS_VARIANT_INFO.aes256;
    return {
      nodes: [
        { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
        { id: "kalice", keyId: info.keyId, col: 0, row: 1, label: `Clé d'alice (${info.label})` },
        { id: "sktgs", keyId: "sk_tgs", col: 1, row: 1, label: "SK_tgs (aléatoire)" },
      ],
      edges: [{ from: "pwd", to: "kalice", label: info.etype === 23 ? "MD4 ∘ UTF-16LE" : "PBKDF2 ×4096, puis DK" }],
    };
  },

  buildSteps(ctx) {
    const variant = ctx.variant in KERBEROS_VARIANT_INFO ? ctx.variant : "aes256";
    const info = KERBEROS_VARIANT_INFO[variant];
    const { password, user, realm } = ctx.inputs;
    const t = ctx.toggles;
    const prng = createPrng(ctx.inputs.seed);

    const effectivePassword = t.motdepasse === "faux" ? password + "-faux" : password;
    const kAlice = deriveKerberosClientKey(variant, effectivePassword, user, realm);
    const correctKey = deriveKerberosClientKey(variant, password, user, realm);
    const kAliceId = info.keyId;
    const encrypt = variant === "rc4" ? rc4HmacEncrypt : aesCtsHmacSha1Encrypt;
    const decrypt = variant === "rc4" ? rc4HmacDecrypt : aesCtsHmacSha1Decrypt;
    const confLen = variant === "rc4" ? 8 : 16;
    // Nom de fonction concret à la place du générique E(K, ku, M)/D(K, ku, C) (§5.10).
    const cipherPlain = variant === "rc4" ? "RC4-HMAC" : info.cipherOp;

    const steps = [];

    // Protected Users interdit RC4 et DES à ses membres : la pré-authentification RC4 est
    // refusée par le KDC, la séquence s'arrête là (jusqu'au 11 décembre 2026, l'interrupteur
    // n'avait aucun effet et affichait « déjà AES » même en variante RC4).
    if (t.protecteduser === "oui" && variant === "rc4") {
      steps.push({
        title: "Protected Users refuse RC4",
        phase: "AS (Authentication Service)",
        phrase:
          "Alice appartient au groupe Protected Users : le KDC n'accepte pour elle que des etypes AES, et refuse cette demande RC4.",
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_ETYPE\\_NOSUPP}\\ (0xE)",
        detail:
          "L'appartenance à [[protected_users|Protected Users]] retire RC4 et DES des etypes utilisables par le compte, en plus d'interdire NTLM, d'empêcher la mise en cache des identifiants et de ramener la durée du TGT à quatre heures non renouvelables. Choisis une variante AES128 ou AES256 pour voir l'échange se dérouler.",
        actors: ["ws01", "dc01"],
        message: { from: "dc01", to: "ws01", label: "KRB-ERROR" },
        envelopes: [],
        keys: [],
        error: { code: "0xE", label: "KDC_ERR_ETYPE_NOSUPP" },
      });
      return steps;
    }

    if (t.preauth === "requise") {
      steps.push({
        title: "AS-REQ sans preuve échoue",
        phase: "AS (Authentication Service)",
        phrase: "Premier essai sans pré-authentification : le KDC refuse et indique le sel et l'etype attendus.",
        formula: "\\mathsf{KRB\\text{-}ERROR}: \\mathsf{KDC\\_ERR\\_PREAUTH\\_REQUIRED}\\ (0x19)",
        detail:
          "Le sel renvoyé (UPPER(REALM) + nom d'utilisateur pour un compte standard) est public : il ne protège pas le mot de passe, il empêche seulement de précalculer des tables de hash valables pour tous les domaines à la fois.",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "AS-REQ" },
        envelopes: [],
        keys: [],
        error: { code: "0x19", label: "KDC_ERR_PREAUTH_REQUIRED" },
        compute: () => [
          { label: "ETYPE-INFO2 : etype", bytes: utf8ToBytes(String(info.etype)) },
          { label: "ETYPE-INFO2 : sel", bytes: utf8ToBytes(realm.toUpperCase() + user) },
        ],
      });

      const patimestamp = utf8ToBytes(new Date(2026, 11, 2, 10, 0, 0).toISOString());
      const conf = prng.nextBytes(confLen);
      const paEncTimestamp = encrypt(kAlice, 1, patimestamp, conf);

      steps.push({
        title: "Le client refait sa demande",
        phase: "AS (Authentication Service)",
        phrase: "Le client chiffre l'horodatage courant avec la clé dérivée de son mot de passe et le joint à l'AS-REQ.",
        formula: `\\mathsf{PA\\text{-}ENC\\text{-}TIMESTAMP} = \\operatorname{${info.cipherOp}}(\\key{${kAliceId}},\\ 1,\\ \\mathsf{patimestamp})`,
        detail:
          "Cette fois le client a lu l'erreur précédente et sait quel etype et quel sel utiliser pour dériver exactement la même clé que le KDC calculera de son côté à partir de NTDS.dit.",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "AS-REQ" },
        envelopes: [{ key: kAliceId, label: "PA-ENC-TIMESTAMP", opened: false, fn: cipherPlain, ku: 1, fields: ["patimestamp", "pausec"] }],
        keys: [kAliceId],
        compute: () => [{ label: "PA-ENC-TIMESTAMP", bytes: paEncTimestamp, keyId: kAliceId }],
      });

      if (t.motdepasse === "faux") {
        steps.push({
          title: "Le KDC ne peut pas déchiffrer la preuve",
          phase: "AS (Authentication Service)",
          phrase: "La clé que le KDC calcule à partir du vrai mot de passe stocké dans NTDS.dit ne correspond pas : l'horodatage déchiffré est incohérent.",
          formula: `\\operatorname{${info.cipherOp}}^{-1}(\\key{${kAliceId}}_{\\text{KDC}},\\ 1,\\ \\mathsf{PA\\text{-}ENC\\text{-}TIMESTAMP}) \\ne \\mathsf{patimestamp}`,
          detail:
            "Le KDC ne dit jamais explicitement « mot de passe faux » : il renvoie juste KDC_ERR_PREAUTH_FAILED, qu'il s'agisse d'un mauvais mot de passe, d'un compte verrouillé ou d'un etype incompatible. C'est volontairement peu bavard pour ne pas aider un attaquant à distinguer ces cas.",
          actors: ["dc01"],
          message: { from: "dc01", to: "ws01", label: "KRB-ERROR" },
          envelopes: [],
          keys: [],
          error: { code: "0x18", label: "KDC_ERR_PREAUTH_FAILED" },
        });
        return steps;
      }

      steps.push({
        title: "Le KDC valide l'horodatage",
        phase: "AS (Authentication Service)",
        phrase: "Le KDC déchiffre avec la clé qu'il calcule lui-même et vérifie que l'horodatage date de moins de 5 minutes.",
        formula: `\\operatorname{${info.cipherOp}}^{-1}(\\key{${kAliceId}},\\ 1,\\ \\mathsf{PA\\text{-}ENC\\text{-}TIMESTAMP}) = \\mathsf{patimestamp}`,
        detail:
          "Le KDC ne stocke jamais le mot de passe en clair : il garde le NT hash (ou la clé AES dérivée) et refait le même calcul que le client vient de faire. Si les deux parties partent du même secret, elles arrivent forcément à la même clé.",
        actors: ["dc01"],
        message: null,
        envelopes: [],
        keys: [kAliceId],
        compute: () => {
          const opened = decrypt(correctKey, 1, paEncTimestamp);
          return [{ label: "Horodatage déchiffré", bytes: opened, keyId: kAliceId }];
        },
      });
    } else {
      steps.push({
        title: "AS-REQ sans pré-authentification",
        phase: "AS (Authentication Service)",
        phrase: "DONT_REQ_PREAUTH est actif sur le compte : le client n'a besoin de rien prouver pour recevoir l'AS-REP.",
        formula: "\\mathsf{AS\\text{-}REQ}\\{\\mathsf{cname} = \\text{alice},\\ \\mathsf{sname} = \\text{krbtgt/CORP.LOCAL}\\}",
        detail:
          "DONT_REQ_PREAUTH est un attribut du compte (userAccountControl), pas un choix du client à chaque connexion. Un attaquant qui connaît juste le nom d'un compte configuré ainsi peut déclencher cet échange sans rien savoir d'autre sur lui.",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "AS-REQ" },
        envelopes: [],
        keys: [],
      });
    }

    const skTgs = prng.nextBytes(variant === "rc4" ? 16 : info.keyLen);
    // La variante RC4 est déjà sortie plus haut : ici, Protected Users est satisfait par l'etype.
    const protectedNote =
      t.protecteduser === "oui" ? ` Protected Users exige AES, et la variante ${info.label} le respecte.` : "";
    const encPartPlain = utf8ToBytes(`EncASRepPart{SK_tgs=${hex4(skTgs)}; sname=krbtgt/CORP.LOCAL}`);
    const conf2 = prng.nextBytes(confLen);
    const encPart = encrypt(correctKey, 3, encPartPlain, conf2);
    const krbtgtKey = prng.nextBytes(variant === "rc4" ? 16 : info.keyLen);
    const tgtPlain = utf8ToBytes(`EncTicketPart{SK_tgs=${hex4(skTgs)}; cname=alice; PAC=simplifié}`);
    const conf3 = prng.nextBytes(confLen);
    const tgt = encrypt(krbtgtKey, 2, tgtPlain, conf3);

    steps.push({
      title: "Le KDC renvoie le TGT",
      phase: "AS (Authentication Service)",
      phrase: `Le KDC génère SK_tgs, chiffre le TGT avec krbtgt et l'enc-part avec la clé d'alice.${protectedNote}`,
      formula:
        `\\mathsf{TGT} = \\operatorname{${info.cipherOp}}(\\key{k_krbtgt},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\key{sk_tgs}, \\dots\\})\\\\` +
        `\\mathsf{enc\\text{-}part} = \\operatorname{${info.cipherOp}}(\\key{${kAliceId}},\\ 3,\\ \\mathsf{EncASRepPart}\\{\\key{sk_tgs}, \\dots\\})`,
      detail:
        "SK_tgs n'est dérivée d'aucun mot de passe : c'est un aléa pur, généré pour cette seule session de connexion, et qui ne resservira jamais pour une autre.",
      actors: ["ws01", "dc01"],
      message: { from: "dc01", to: "ws01", label: "AS-REP" },
      envelopes: [
        { key: "k_krbtgt", label: "TGT", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }, "PAC (simplifié)"] },
        { key: kAliceId, label: "enc-part", opened: false, fn: cipherPlain, ku: 3, fields: [{ key: "sk_tgs", label: "SK_tgs" }, "nonce"] },
      ],
      keys: ["k_krbtgt", kAliceId, "sk_tgs"],
      compute: () => [
        { label: "SK_tgs", bytes: skTgs, keyId: "sk_tgs" },
        { label: `TGT = ${cipherPlain}(k_krbtgt, 2, …)`, bytes: tgt, keyId: "k_krbtgt" },
        { label: `enc-part = ${cipherPlain}(clé d'alice, 3, …)`, bytes: encPart, keyId: kAliceId },
      ],
    });

    steps.push({
      title: "Le client ouvre l'enc-part",
      phase: "AS (Authentication Service)",
      phrase: "Alice déchiffre l'enc-part avec sa propre clé et obtient SK_tgs. Le TGT, lui, reste fermé pour elle.",
      formula: `\\mathsf{EncASRepPart} = \\operatorname{${info.cipherOp}}^{-1}(\\key{${kAliceId}},\\ 3,\\ \\mathsf{enc\\text{-}part})`,
      detail:
        "À partir d'ici, alice possède tout ce qu'il lui faut pour demander des tickets de service : son TGT (toujours fermé pour elle) et SK_tgs. Elle n'a plus besoin de son mot de passe tant que ce TGT reste valide.",
      actors: ["ws01"],
      message: null,
      envelopes: [
        { key: "k_krbtgt", label: "TGT", opened: false, fn: cipherPlain, ku: 2, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }, "PAC (simplifié)"] },
        { key: kAliceId, label: "enc-part", opened: true, fn: cipherPlain, ku: 3, fields: [{ key: "sk_tgs", label: "SK_tgs" }, "nonce"] },
      ],
      keys: ["k_krbtgt", kAliceId, "sk_tgs"],
      compute: () => {
        const opened = decrypt(correctKey, 3, encPart);
        return [{ label: "EncASRepPart déchiffré", bytes: opened, keyId: kAliceId }];
      },
    });

    if (!t.preauth || t.preauth === "desactivee") {
      steps.push({
        title: "AS-REP Roasting possible",
        phase: "AS (Authentication Service)",
        phrase: "Sans preuve demandée, n'importe qui peut obtenir cet enc-part et tenter de le casser hors ligne.",
        formula: `\\text{essayer des mots de passe jusqu'à ce que } \\operatorname{${info.cipherOp}}^{-1}(K_{\\text{essai}}, 3, \\mathsf{enc\\text{-}part}) \\text{ soit valide}`,
        detail:
          "[[hackndo_asrep_roasting|AS-REP Roasting]] : l'enc-part contient toujours un nonce et des champs prévisibles (sname = krbtgt/CORP.LOCAL). Un attaquant teste des mots de passe hors ligne, sans aucune limite de tentatives ni verrouillage de compte côté AD, jusqu'à obtenir un déchiffrement cohérent.",
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: [kAliceId],
      });
    }

    return steps;
  },
};

function hex4(bytes) {
  return Array.from(bytes.slice(0, 4))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
