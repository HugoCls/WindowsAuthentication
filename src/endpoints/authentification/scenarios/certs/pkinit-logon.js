// Certificats, Logon PKINIT. P1 (§6, §7.5). AS-REQ signé, AS-REP protégé par la reply key, TGT.
import { bigIntToBytes, bytesToHex, concatBytes, utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { MODP_14_G, MODP_14_P, generatePrivateKey, publicValue, sharedSecret } from "../../../../shared/crypto/dh.js";
import { aesCtsHmacSha1Encrypt, octetString2Key } from "../../../../shared/crypto/kerberos.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { rsaDecrypt, rsaEncrypt, rsaSign, rsaVerify } from "../../../../shared/crypto/rsa.js";
import { DEMO_RSA_KEYS } from "../../../../shared/model/demoKeys.js";

export const scenarioCertsPkinitLogon = {
  id: "certs-pkinit-logon",
  mode: "certs",
  title: "Logon PKINIT",
  description: "AS-REQ signé, AS-REP protégé par la reply key, TGT.",
  priority: "P1",
  group: "fonctionnement",
  overview: {
    intro:
      "Au lieu d'un mot de passe, Alice utilise son certificat pour ouvrir une session Kerberos : son poste signe sa demande avec sa clé privée, et le contrôleur de domaine, après avoir vérifié le certificat, répond avec un TGT protégé par une clé qui n'a jamais eu besoin d'un mot de passe.",
    steps: [
      "Le client signe sa demande de TGT avec la clé privée liée à son certificat, et y joint ce certificat.",
      "Le contrôleur de domaine vérifie le certificat, la CA qui l'a signé, et la confiance accordée à cette CA.",
      "Les deux parties établissent ensemble une clé secrète, sans qu'aucun mot de passe n'intervienne.",
      "Le contrôleur de domaine renvoie un TGT protégé par cette clé.",
    ],
  },

  actors: [
    { id: "ws01", label: "WS01 (alice)", family: "alice", icon: "client" },
    { id: "dc01", label: "DC01 (KDC)", family: "dc", icon: "server" },
  ],

  variants: [
    { id: "dh", label: "Diffie-Hellman" },
    { id: "rsa", label: "Chiffrement RSA" },
  ],
  defaultVariant: "dh",

  toggles: [
    {
      id: "ntauth",
      title: "CA dans NTAuth",
      doc: "ms_pkca_overview",
      note: "Pour PKINIT, le KDC ne fait confiance qu'aux CA listées dans le conteneur NTAuthCertificates de l'annuaire. Une CA absente de cette liste peut être techniquement valide sans jamais être acceptée ici.",
      default: "oui",
      states: [
        { id: "oui", label: "oui", effect: "CORP-CA est une autorité de confiance pour l'authentification." },
        { id: "non", label: "non", effect: "Le KDC refuse le certificat : la CA ne figure pas dans NTAuthCertificates." },
      ],
    },
    {
      id: "eku",
      title: "EKU",
      expansion: "Extended Key Usage",
      doc: "ms_pkca_overview",
      note: "Une extension du certificat qui limite ses usages autorisés. Le KDC exige un EKU couvrant l'authentification pour accepter un certificat en PKINIT.",
      default: "client_auth",
      states: [
        { id: "client_auth", label: "Client Auth", effect: "EKU adapté à PKINIT." },
        { id: "none", label: "aucun", effect: "Le KDC refuse : pas d'EKU d'authentification sur ce certificat." },
      ],
    },
    {
      id: "mappingfort",
      title: "Mapping fort",
      doc: "kb5014754",
      note: "Depuis le mode Full Enforcement (actif par défaut depuis février 2025), le KDC exige qu'un certificat porte l'extension SID (1.3.6.1.4.1.311.25.2) pour le relier sans ambiguïté à un compte AD ; sans elle, le certificat est refusé.",
      default: "oui",
      states: [
        { id: "oui", label: "extension SID présente", effect: "Mapping certificat → compte sans ambiguïté." },
        { id: "non", label: "absente", effect: "Refusé en Full Enforcement (depuis février 2025)." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "privalice", keyId: "priv_alice", col: 0, row: 0, label: "Clé privée d'alice" },
      { id: "privkdc", keyId: "priv_kdc", col: 0, row: 1, label: "Clé privée du KDC" },
      { id: "dhs", keyId: "dh_secret", col: 1, row: 1, label: "Secret DH partagé" },
      { id: "reply", keyId: "reply_key", col: 1, row: 2, label: "Reply key" },
    ],
    edges: [{ from: "dhs", to: "reply", label: "octetstring2key" }],
  },

  buildSteps(ctx) {
    const variant = ctx.variant || "dh";
    const t = ctx.toggles;
    const prng = createPrng(ctx.inputs.seed);

    const steps = [];

    if (variant === "dh") {
      const xAlice = generatePrivateKey(prng);
      const yAlice = publicValue(xAlice, MODP_14_P, MODP_14_G);
      const authPack = utf8ToBytes(
        `AuthPack{pkAuthenticator{cusec,ctime,nonce}; clientPublicValue=y_c; paChecksum=SHA-1(KDC-REQ-BODY)}`
      );
      const authPackSig = rsaSign(DEMO_RSA_KEYS.alice.privateKey, concatBytes(authPack, bigIntToBytes(yAlice, 256)));

      steps.push({
        title: "Le client signe sa demande",
        phase: "AS-REQ (PKINIT)",
        phrase: "Alice signe l'AuthPack (son défi, son y_c Diffie-Hellman) avec sa clé privée et joint son certificat.",
        formula: "\\mathsf{PA\\text{-}PK\\text{-}AS\\text{-}REQ} = \\operatorname{Sig}(\\key{priv_alice},\\ \\mathsf{AuthPack})",
        detail:
          "C'est le mot de passe d'alice qui est totalement absent de ce logon : aucune clé dérivée d'un secret partagé n'intervient. Tout repose sur la paire de clés RSA d'alice et sur la confiance accordée à la CA qui a signé son certificat.",
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: ["priv_alice"],
        compute: () => [
          { label: "y_c = g^x mod p (abrégé)", bytes: bigIntToBytes(yAlice, 256).slice(0, 32) },
          { label: "Signature de l'AuthPack", bytes: authPackSig, keyId: "priv_alice" },
        ],
      });

      steps.push({
        title: "L'AS-REQ est envoyé au KDC",
        phase: "AS-REQ (PKINIT)",
        phrase: "Le certificat d'alice voyage avec la demande : le KDC n'a pas besoin de le connaître à l'avance.",
        formula: "\\mathsf{AS\\text{-}REQ}\\{\\mathsf{PA\\text{-}PK\\text{-}AS\\text{-}REQ},\\ \\mathsf{certificat}\\}",
        detail:
          "C'est l'un des atouts de PKINIT par certificat (par opposition à Key Trust) : le KDC n'a besoin de connaître à l'avance ni alice ni sa clé publique, seulement de faire confiance à la CA qui a signé le certificat qu'elle présente.",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "AS-REQ" },
        envelopes: [{ key: "priv_alice", label: "signature", opened: false, fields: ["pkAuthenticator", "y_c (DH)", "certificat"] }],
        keys: ["priv_alice"],
      });

      const errorStep = checkTrust(t);
      if (errorStep) {
        steps.push(errorStep);
        return steps;
      }

      steps.push({
        title: "Le KDC valide la confiance",
        phase: "AS-REQ (PKINIT)",
        phrase: "Signature, chaîne jusqu'à une racine, présence dans NTAuthCertificates, EKU et mapping fort sont tous vérifiés.",
        formula: "\\operatorname{Sig}^{-1}(\\mathsf{pub}_{\\text{alice}},\\ \\mathsf{AuthPack}) \\stackrel{?}{=} \\operatorname{SHA\\text{-}256}(\\mathsf{AuthPack})",
        detail:
          "Ces quatre vérifications sont indépendantes et toutes nécessaires : une signature valide sur un certificat d'une CA de confiance mais sans bon EKU, ou sans mapping fort possible, reste refusée. Chacun des interrupteurs de cette situation désactive l'une d'elles.",
        actors: ["dc01"],
        message: null,
        envelopes: [],
        keys: ["priv_alice"],
        compute: () => [
          {
            label: "Signature de l'AuthPack vérifiée",
            bytes: utf8ToBytes(
              rsaVerify(DEMO_RSA_KEYS.alice.publicKey, concatBytes(authPack, bigIntToBytes(yAlice, 256)), authPackSig)
                ? "valide"
                : "invalide"
            ),
          },
        ],
      });

      const kKdc = generatePrivateKey(prng);
      const yKdc = publicValue(kKdc, MODP_14_P, MODP_14_G);
      const secretKdcSide = sharedSecret(yAlice, kKdc, MODP_14_P);
      const secretAliceSide = sharedSecret(yKdc, xAlice, MODP_14_P);
      const clientNonce = prng.nextBytes(16);
      const serverNonce = prng.nextBytes(16);
      // KDCDHKeyInfo signé par le KDC (RFC 4556 §3.2.3) : contenu simplifié, pas le DER exact.
      const kdcSigned = concatBytes(utf8ToBytes("KDCDHKeyInfo{y_k,nonce}"), bigIntToBytes(yKdc, 256), serverNonce);
      const kdcSig = rsaSign(DEMO_RSA_KEYS.kdc.privateKey, kdcSigned);
      const x = concatBytes(bigIntToBytes(secretKdcSide, 256), clientNonce, serverNonce);
      const replyKey = octetString2Key(x, 32);

      steps.push({
        title: "Le KDC calcule le secret",
        phase: "Échange de clé",
        phrase: "Avec sa propre clé privée DH et y_c reçu, le KDC obtient le même secret qu'alice obtiendra avec y_k.",
        formula: "s_{\\text{DH}} = y_c^{k} \\bmod p = y_k^{x} \\bmod p",
        detail:
          "C'est la propriété magique de Diffie-Hellman : alice et le KDC arrivent au même nombre en combinant leur propre clé privée avec la valeur publique de l'autre, sans qu'aucun des deux secrets (x ou k) n'ait jamais circulé sur le réseau.",
        actors: ["dc01"],
        message: null,
        envelopes: [],
        keys: ["dh_secret"],
        compute: () => [{ label: "Secret DH (abrégé)", bytes: bigIntToBytes(secretKdcSide, 256).slice(0, 32), keyId: "dh_secret" }],
      });

      // Étape ajoutée le 11 décembre 2026 : sans elle, l'échange DH n'était pas authentifié, et
      // le scénario laissait croire qu'une reply key identique de part et d'autre prouvait
      // l'absence d'interception. C'est la signature du KDC qui le prouve, pas l'égalité des clés.
      steps.push({
        title: "Le KDC signe sa part",
        phase: "Échange de clé",
        phrase:
          "Le KDC signe y_k et le nonce avec la clé privée de son propre certificat : c'est ce qui authentifie sa moitié de l'échange.",
        formula:
          "\\mathsf{DHRepInfo} = \\operatorname{Sig}\\big(\\key{priv_kdc},\\ \\mathsf{KDCDHKeyInfo}\\{y_k,\\ \\mathsf{nonce}\\}\\big)",
        detail:
          "Diffie-Hellman seul ne protège pas d'un intercepteur actif : il lui suffirait de mener deux échanges, un avec chaque partie. Ce qui l'en empêche, c'est que le client vérifie cette signature et la chaîne du certificat du KDC. Un client qui ne la vérifierait pas accepterait n'importe quel faux KDC, et c'est exactement ce que corrige l'[[kb5014754|exigence de mapping fort]] du côté inverse.",
        actors: ["ws01", "dc01"],
        message: { from: "dc01", to: "ws01", label: "AS-REP (DHRepInfo)" },
        envelopes: [
          { key: "priv_kdc", label: "signature du KDC", opened: false, fields: ["y_k (DH)", "nonce", "certificat du KDC"] },
        ],
        keys: ["priv_kdc", "dh_secret"],
        compute: () => [
          { label: "y_k = g^k mod p (abrégé)", bytes: bigIntToBytes(yKdc, 256).slice(0, 32) },
          { label: "Signature du KDCDHKeyInfo", bytes: kdcSig, keyId: "priv_kdc" },
          {
            label: "Signature vérifiée par alice",
            bytes: utf8ToBytes(rsaVerify(DEMO_RSA_KEYS.kdc.publicKey, kdcSigned, kdcSig) ? "valide" : "invalide"),
            note: "Alice vérifie aussi la chaîne du certificat du KDC : sans cette vérification, un faux KDC passerait.",
          },
        ],
      });

      steps.push({
        title: "La reply key est dérivée",
        phase: "Échange de clé",
        phrase: "octetstring2key enchaîne des SHA-1 sur le secret et les deux nonces pour produire la clé qui protégera l'AS-REP.",
        formula: "K_{\\text{reply}} = \\operatorname{random\\text{-}to\\text{-}key}(\\operatorname{SHA\\text{-}1}(0 \\cat x) \\cat \\operatorname{SHA\\text{-}1}(1 \\cat x) \\cat \\dots)",
        detail:
          "Les nonces (clientDHNonce, serverDHNonce) empêchent de réutiliser le même secret DH pour deux sessions : même si deux échanges tombaient sur le même s_DH par malchance, les nonces garantiraient des reply keys différentes.",
        actors: ["dc01"],
        message: null,
        envelopes: [],
        keys: ["reply_key"],
        compute: () => [{ label: "reply_key", bytes: replyKey, keyId: "reply_key" }],
      });

      steps.push(...buildAsRepSteps(prng, replyKey));

      steps.push({
        title: "Le client recalcule sa clé",
        phase: "AS-REP",
        phrase: "Alice calcule le même secret DH avec y_k reçu et sa propre clé privée, puis la même reply key : elle ouvre l'enc-part.",
        formula: "s_{\\text{DH}} = y_k^{x} \\bmod p",
        detail:
          "Les deux côtés arrivent bien à la même reply key, ce qui montre que l'échange a fonctionné. Attention à ne pas en conclure trop : une reply key identique ne prouve rien contre un intercepteur actif, qui mènerait simplement deux échanges DH. Ce qui écarte ce scénario, c'est la signature du KDC vérifiée à l'étape précédente, et elle seule.",
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: ["dh_secret", "reply_key"],
        compute: () => {
          const xClient = concatBytes(bigIntToBytes(secretAliceSide, 256), clientNonce, serverNonce);
          const replyKeyClient = octetString2Key(xClient, 32);
          return [
            { label: "Secret DH recalculé (abrégé)", bytes: bigIntToBytes(secretAliceSide, 256).slice(0, 32), keyId: "dh_secret" },
            { label: "reply_key recalculée", bytes: replyKeyClient, keyId: "reply_key" },
          ];
        },
      });
    } else {
      // --- Mode RSA ---------------------------------------------------------
      const authPack = utf8ToBytes("AuthPack{pkAuthenticator{cusec,ctime,nonce}}");
      const authPackSig = rsaSign(DEMO_RSA_KEYS.alice.privateKey, authPack);

      steps.push({
        title: "Le client signe sa demande",
        phase: "AS-REQ (PKINIT)",
        phrase: "Pas d'échange Diffie-Hellman en mode RSA : seul l'AuthPack signé et le certificat voyagent.",
        formula: "\\mathsf{PA\\text{-}PK\\text{-}AS\\text{-}REQ} = \\operatorname{Sig}(\\key{priv_alice},\\ \\mathsf{AuthPack})",
        detail:
          "Le mode RSA est plus simple à mettre en œuvre que Diffie-Hellman (pas d'échange de paramètres de groupe), mais il n'offre pas de confidentialité persistante (forward secrecy) : si la clé privée d'alice fuit un jour, tous ses échanges PKINIT RSA passés redeviennent déchiffrables.",
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: ["priv_alice"],
        compute: () => [{ label: "Signature de l'AuthPack", bytes: authPackSig, keyId: "priv_alice" }],
      });

      steps.push({
        title: "L'AS-REQ est envoyé au KDC",
        phase: "AS-REQ (PKINIT)",
        phrase: "Le certificat d'alice accompagne la demande.",
        formula: "\\mathsf{AS\\text{-}REQ}\\{\\mathsf{PA\\text{-}PK\\text{-}AS\\text{-}REQ},\\ \\mathsf{certificat}\\}",
        detail:
          "Le KDC a besoin d'extraire la clé publique d'alice du certificat lui-même avant de pouvoir vérifier la signature de l'AuthPack : c'est elle qui servira ensuite à chiffrer la reply key en retour.",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "AS-REQ" },
        envelopes: [{ key: "priv_alice", label: "signature", opened: false, fields: ["pkAuthenticator", "certificat"] }],
        keys: ["priv_alice"],
      });

      const errorStep = checkTrust(t);
      if (errorStep) {
        steps.push(errorStep);
        return steps;
      }

      const replyKey = prng.nextBytes(32);
      const replyKeyPack = utf8ToBytes(`ReplyKeyPack{replyKey=${bytesToHex(replyKey)}; asChecksum=...}`);
      const replyPackSig = rsaSign(DEMO_RSA_KEYS.kdc.privateKey, replyKeyPack);
      const encryptedReplyKeyPack = rsaEncrypt(DEMO_RSA_KEYS.alice.publicKey, replyKeyPack.slice(0, 180));

      steps.push({
        title: "Le KDC chiffre la reply key",
        phase: "Échange de clé",
        phrase: "La reply key est aléatoire, signée par le KDC, puis chiffrée pour la clé publique d'alice.",
        formula: "\\mathsf{encKeyPack} = \\operatorname{E}_{\\text{RSA}}\\big(\\mathsf{pub}_{\\text{alice}},\\ \\operatorname{Sig}(\\key{priv_kdc},\\ \\mathsf{ReplyKeyPack}\\{K_{\\text{reply}}, \\dots\\})\\big)",
        detail:
          "Seule la clé privée d'alice peut déchiffrer ce que sa propre clé publique a servi à chiffrer, et la signature du KDC lui prouve d'où cela vient. Simplification affichée ici : le vrai encKeyPack est un CMS EnvelopedData, où une clé symétrique de contenu chiffre le pack, et où c'est cette clé-là, et non le pack entier, qui est chiffrée en RSA pour alice.",
        actors: ["dc01"],
        message: null,
        envelopes: [
          {
            key: "reply_key",
            label: "encKeyPack (RSA)",
            opened: false,
            fields: [{ key: "reply_key", label: "reply_key" }, "asChecksum", "signature du KDC"],
          },
        ],
        keys: ["reply_key", "priv_kdc"],
        compute: () => [
          { label: "reply_key (avant chiffrement)", bytes: replyKey, keyId: "reply_key" },
          { label: "Signature du ReplyKeyPack par le KDC", bytes: replyPackSig, keyId: "priv_kdc" },
          {
            label: "encKeyPack (RSA 2048)",
            bytes: encryptedReplyKeyPack,
            keyId: "reply_key",
            note: "Contenu simplifié : chiffrement RSA direct du pack, là où le réel passe par un CMS EnvelopedData avec une clé de contenu symétrique.",
          },
        ],
      });

      steps.push(...buildAsRepSteps(prng, replyKey));

      steps.push({
        title: "Le client déchiffre la reply key",
        phase: "AS-REP",
        phrase: "Alice déchiffre encKeyPack avec sa clé privée RSA et obtient la même reply key que le KDC a utilisée.",
        formula: "K_{\\text{reply}} = \\operatorname{D}_{\\text{RSA}}(\\key{priv_alice},\\ \\mathsf{encKeyPack})",
        detail:
          "asChecksum (non détaillé ici) permet à alice de vérifier que ce ReplyKeyPack correspond bien à SA demande précise, et pas à une autre interceptée puis rejouée par un tiers.",
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: ["priv_alice", "reply_key"],
        compute: () => {
          const decrypted = rsaDecrypt(DEMO_RSA_KEYS.alice.privateKey, encryptedReplyKeyPack);
          return [{ label: "ReplyKeyPack déchiffré (début)", bytes: decrypted.slice(0, 16), keyId: "priv_alice" }];
        },
      });
    }

    return steps;

    function buildAsRepSteps(prngLocal, replyKey) {
      const skTgs = prngLocal.nextBytes(32);
      const ntHashSupplemental = prngLocal.nextBytes(16); // simplifié : NT hash fictif inclus dans PAC_CREDENTIAL_INFO
      const credInfoPlain = utf8ToBytes(`NTLM_SUPPLEMENTAL_CREDENTIAL{NT_hash=${bytesToHex(ntHashSupplemental)}}`);
      const credInfoConf = prngLocal.nextBytes(16);
      const credInfo = aesCtsHmacSha1Encrypt(replyKey, 16, credInfoPlain, credInfoConf);

      const krbtgtKey = prngLocal.nextBytes(32);
      const tgtPlain = utf8ToBytes(
        `EncTicketPart{SK_tgs=${bytesToHex(skTgs).slice(0, 8)}; cname=alice; PAC={..., PAC_CREDENTIAL_INFO=${bytesToHex(credInfo).slice(0, 8)}}}`
      );
      const tgtConf = prngLocal.nextBytes(16);
      const tgt = aesCtsHmacSha1Encrypt(krbtgtKey, 2, tgtPlain, tgtConf);

      const encPartPlain = utf8ToBytes(`EncASRepPart{SK_tgs=${bytesToHex(skTgs).slice(0, 8)}; sname=krbtgt/CORP.LOCAL}`);
      const encPartConf = prngLocal.nextBytes(16);
      const encPart = aesCtsHmacSha1Encrypt(replyKey, 3, encPartPlain, encPartConf);

      return [
        {
          title: "Le KDC renvoie le TGT",
          phase: "AS-REP",
          phrase: "L'enc-part est chiffrée avec la reply key, pas avec une clé tirée d'un mot de passe. Le PAC embarque le NT hash, chiffré pour UnPAC-the-hash.",
          formula:
            `\\mathsf{TGT} = \\operatorname{E}(\\key{k_krbtgt},\\ 2,\\ \\mathsf{EncTicketPart}\\{\\mathsf{PAC}\\})\\\\` +
            `\\mathsf{enc\\text{-}part} = \\operatorname{E}(\\key{reply_key},\\ 3,\\ \\mathsf{EncASRepPart})`,
          detail:
            "PAC_CREDENTIAL_INFO (ku 16) est ce qui rend [[hackndo_asrep_roasting|UnPAC-the-hash]] possible : le NT hash d'alice y est chiffré avec la reply_key, qu'alice connaît. Le TGT lui-même reste chiffré avec k_krbtgt comme toujours, elle ne peut toujours pas le lire directement.",
          actors: ["ws01", "dc01"],
          message: { from: "dc01", to: "ws01", label: "AS-REP" },
          envelopes: [
            { key: "k_krbtgt", label: "TGT", opened: false, fields: ["cname: alice", { key: "sk_tgs", label: "SK_tgs" }, "PAC + PAC_CREDENTIAL_INFO"] },
            { key: "reply_key", label: "enc-part", opened: false, fields: [{ key: "sk_tgs", label: "SK_tgs" }] },
          ],
          keys: ["k_krbtgt", "reply_key", "sk_tgs"],
          compute: () => [
            { label: "SK_tgs", bytes: skTgs, keyId: "sk_tgs" },
            { label: "PAC_CREDENTIAL_INFO = E(reply_key, 16, …)", bytes: credInfo, keyId: "reply_key" },
            { label: "TGT = E(k_krbtgt, 2, …)", bytes: tgt, keyId: "k_krbtgt" },
            { label: "enc-part = E(reply_key, 3, …)", bytes: encPart, keyId: "reply_key" },
          ],
        },
      ];
    }

    function checkTrust(toggles) {
      if (toggles.ntauth === "non") {
        return {
          title: "La CA n'est pas de confiance",
          phase: "AS-REQ (PKINIT)",
          phrase: "CORP-CA ne figure pas dans NTAuthCertificates : le KDC n'accepte aucun certificat qu'elle a signé.",
          formula: "\\mathsf{CA} \\notin \\mathsf{NTAuthCertificates}",
          detail:
            "NTAuthCertificates est un conteneur AD distinct de la simple confiance « cette CA existe » : une CA peut très bien être dans le magasin de confiance Windows standard sans figurer ici, et dans ce cas PKINIT la refuse explicitement.",
          actors: ["dc01"],
          message: { from: "dc01", to: "ws01", label: "erreur PKINIT" },
          envelopes: [],
          keys: [],
          error: { code: "KDC_ERR_*", label: "CA absente de NTAuthCertificates" },
        };
      }
      if (toggles.eku === "none") {
        return {
          title: "Pas d'EKU d'authentification",
          phase: "AS-REQ (PKINIT)",
          phrase: "Le certificat d'alice ne porte aucun EKU permettant l'authentification Kerberos.",
          formula: "\\mathsf{EKU} \\cap \\{\\text{Client Auth},\\ \\text{Smart Card Logon}\\} = \\emptyset",
          detail:
            "Un certificat pensé pour signer des documents ou chiffrer des e-mails n'est pas automatiquement utilisable pour s'authentifier : l'EKU (Extended Key Usage) déclare explicitement à quoi ce certificat a le droit de servir.",
          actors: ["dc01"],
          message: { from: "dc01", to: "ws01", label: "erreur PKINIT" },
          envelopes: [],
          keys: [],
          error: { code: "KDC_ERR_*", label: "EKU inadapté" },
        };
      }
      if (toggles.mappingfort === "non") {
        return {
          title: "Mapping fort impossible",
          phase: "AS-REQ (PKINIT)",
          phrase: "Sans extension SID, le certificat ne peut pas être mappé fortement à un compte en Full Enforcement.",
          formula: "\\text{extension SID absente}",
          detail:
            "C'est le même garde-fou que pour l'inscription (KB5014754), mais appliqué cette fois au moment précis de l'authentification PKINIT plutôt qu'à l'émission du certificat.",
          actors: ["dc01"],
          message: { from: "dc01", to: "ws01", label: "erreur PKINIT" },
          envelopes: [],
          keys: [],
          error: { code: "KB5014754", label: "Mapping fort requis" },
        };
      }
      return null;
    }
  },
};
