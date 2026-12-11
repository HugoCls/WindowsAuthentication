// Certificats, Inscription d'un certificat. P1 (§6, §7.5). CSR signée par alice, contrôle du
// modèle, certificat signé par la CA.
import { utf8ToBytes, bytesToHex } from "../../../../shared/crypto/bytes.js";
import { rsaSign, rsaVerify } from "../../../../shared/crypto/rsa.js";
import { DEMO_RSA_KEYS } from "../../../../shared/model/demoKeys.js";

const EKU_OIDS = {
  client_auth: "1.3.6.1.5.5.7.3.2 (Client Authentication)",
  smartcard: "1.3.6.1.4.1.311.20.2.2 (Smart Card Logon)",
  any: "2.5.29.37.0 (Any Purpose)",
  none: "aucun EKU d'authentification",
};

export const scenarioCertsEnrollment = {
  id: "certs-enrollment",
  mode: "certs",
  title: "Inscription d'un certificat",
  description: "CSR signée par alice, contrôle du modèle, certificat signé par la CA.",
  priority: "P1",
  group: "fonctionnement",
  isDefault: true,
  overview: {
    intro:
      "Avant de pouvoir se connecter par certificat, Alice doit en obtenir un : son poste génère une paire de clés, construit une demande signée, et l'envoie à l'autorité de certification de l'entreprise pour qu'elle vérifie les droits et signe un certificat en retour.",
    steps: [
      "Le poste d'Alice génère une paire de clés et construit une demande de certificat, signée avec la clé privée.",
      "Cette demande est envoyée à l'autorité de certification de l'entreprise.",
      "L'autorité de certification vérifie qu'Alice a bien le droit de demander ce type de certificat.",
      "Si tout est en ordre, elle signe et délivre le certificat à Alice.",
    ],
  },

  actors: [
    { id: "ws01", label: "WS01 (alice)", family: "alice", icon: "client" },
    { id: "ca01", label: "CA01 (CORP-CA)", family: "ca", icon: "ca" },
  ],

  variants: [],
  defaultVariant: null,

  toggles: [
    {
      id: "sujetfourni",
      title: "Sujet fourni",
      doc: "certified_pre_owned",
      note: "Un modèle de certificat peut autoriser le demandeur à préciser lui-même le sujet (et son SAN) dans la CSR, plutôt que de le faire venir de l'annuaire : c'est ce que l'attaque ESC1 exploite pour usurper n'importe quel compte.",
      default: "non",
      states: [
        { id: "non", label: "non", effect: "Le SAN vient de l'annuaire (UPN d'alice), pas de la demande." },
        { id: "oui", label: "oui (ESC1)", effect: "Le modèle autorise le demandeur à choisir le SAN : alice peut demander un certificat au nom d'un autre compte." },
      ],
    },
    {
      id: "eku",
      title: "EKU",
      expansion: "Extended Key Usage",
      doc: "ms_pkca_overview",
      note: "Une extension du certificat qui limite ses usages autorisés. Le KDC exige un EKU couvrant l'authentification (Client Authentication, Smart Card Logon ou PKINIT Client Auth) pour accepter un certificat en PKINIT.",
      default: "client_auth",
      states: [
        { id: "client_auth", label: "Client Auth", effect: "Utilisable pour l'authentification Kerberos (PKINIT)." },
        { id: "any", label: "Any Purpose", effect: "Utilisable pour n'importe quel usage, y compris l'authentification." },
        { id: "none", label: "aucun", effect: "Le KDC refuse ce certificat pour PKINIT : pas d'EKU d'authentification." },
      ],
    },
    {
      id: "mappingfort",
      title: "Mapping fort",
      doc: "kb5014754",
      note: "Depuis le mode Full Enforcement (actif par défaut depuis février 2025), le KDC exige qu'un certificat porte l'extension SID (1.3.6.1.4.1.311.25.2) pour le relier sans ambiguïté à un compte AD ; sans elle, le certificat est refusé.",
      default: "oui",
      states: [
        { id: "oui", label: "extension SID présente", effect: "Le certificat porte le SID d'alice : accepté en Full Enforcement." },
        { id: "non", label: "absente", effect: "Refusé en Full Enforcement (actif par défaut depuis février 2025)." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "privalice", keyId: "priv_alice", col: 0, row: 0, label: "Clé privée d'alice" },
      { id: "privca", keyId: "priv_ca", col: 1, row: 0, label: "Clé privée de la CA" },
    ],
    edges: [],
  },

  buildSteps(ctx) {
    const t = ctx.toggles;
    const subject = t.sujetfourni === "oui" ? "CN=administrateur,CN=Users,DC=corp,DC=local" : "CN=alice,CN=Users,DC=corp,DC=local";
    const san = t.sujetfourni === "oui" ? "administrateur@corp.local" : "alice@corp.local";

    const csrContent = utf8ToBytes(
      `CSR{subject=${subject}; pubkey=${bytesToHex(bigIntHead(DEMO_RSA_KEYS.alice.publicKey.n))}…; extensions=[SAN=${san}]}`
    );
    const csrSig = rsaSign(DEMO_RSA_KEYS.alice.privateKey, csrContent);

    const steps = [
      {
        title: "Alice construit sa demande",
        phase: "CSR (Certificate Signing Request)",
        phrase: "Alice génère une paire de clés RSA, forme une CSR PKCS#10 et la signe avec sa clé privée.",
        formula: "\\mathsf{CSR} = \\{\\mathsf{subject},\\ \\mathsf{pub}_{\\text{alice}}, \\dots\\},\\ \\operatorname{Sig}(\\key{priv_alice},\\ \\operatorname{SHA\\text{-}256}(\\mathsf{CSR}))",
        detail:
          "La clé privée d'alice ne quitte jamais sa machine : seule la CSR (clé publique + sujet + extensions demandées), signée pour prouver qu'alice possède bien cette clé privée, part vers la CA.",
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: ["priv_alice"],
        compute: () => [{ label: "Signature de la CSR (RSA 2048)", bytes: csrSig, keyId: "priv_alice" }],
      },
      {
        title: "La CSR rejoint la CA",
        phase: "CSR (Certificate Signing Request)",
        phrase: `La demande ${t.sujetfourni === "oui" ? "indique elle-même le sujet souhaité" : "ne contient que la clé publique d'alice"}.`,
        formula: "\\mathsf{CSR} \\xrightarrow{} \\mathsf{CA01}",
        detail:
          "PKCS#10 est un format standard, pas spécifique à Windows : n'importe quelle CA compatible X.509 sait le lire. La CSR elle-même n'a rien de secret, elle est généralement envoyée en clair.",
        actors: ["ws01", "ca01"],
        message: { from: "ws01", to: "ca01", label: "CSR (PKCS#10)" },
        envelopes: [{ key: "priv_alice", label: "signature", opened: false, fields: ["subject", "pub_alice", "SAN demandé"] }],
        keys: ["priv_alice"],
      },
      {
        title: "La CA vérifie les droits",
        phase: "CSR (Certificate Signing Request)",
        phrase:
          t.sujetfourni === "oui"
            ? "Le modèle autorise le demandeur à fournir son propre sujet : la CA ne vérifie pas que le SAN correspond au compte qui demande."
            : "La CA vérifie que le compte qui demande a le droit de s'inscrire sur ce modèle, et ignore tout SAN fourni par le demandeur.",
        formula: "\\operatorname{Sig}^{-1}(\\mathsf{pub}_{\\text{alice}},\\ \\mathsf{CSR}) \\stackrel{?}{=} \\operatorname{SHA\\text{-}256}(\\mathsf{CSR})",
        detail:
          t.sujetfourni === "oui"
            ? "C'est exactement le défaut qu'exploite ESC1 : un modèle de certificat avec « CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT » laisse le demandeur choisir le SAN, y compris celui d'un compte privilégié qu'il ne contrôle pourtant pas."
            : "Cette vérification des droits d'inscription (enrollment rights) sur le modèle est la seule barrière entre « avoir un compte dans le domaine » et « obtenir un certificat » : elle doit être aussi stricte que l'usage prévu du certificat.",
        actors: ["ca01"],
        message: null,
        envelopes: [],
        keys: ["priv_alice"],
        compute: () => [
          {
            label: "Signature de la CSR vérifiée",
            bytes: utf8ToBytes(rsaVerify(DEMO_RSA_KEYS.alice.publicKey, csrContent, csrSig) ? "valide" : "invalide"),
          },
        ],
      },
    ];

    const eku = EKU_OIDS[t.eku];
    const sidExt = t.mappingfort === "oui" ? "1.3.6.1.4.1.311.25.2 = SID d'alice" : "absente";
    const tbsCert = utf8ToBytes(
      `tbsCertificate{serial=01; issuer=CN=CORP-CA; subject=${subject}; SAN=${san}; pubkey=${bytesToHex(
        bigIntHead(DEMO_RSA_KEYS.alice.publicKey.n)
      )}…; EKU=${eku}; validité=1 an; SID-ext=${sidExt}}`
    );
    const certSig = rsaSign(DEMO_RSA_KEYS.ca.privateKey, tbsCert);

    steps.push(
      {
        title: "La CA signe le certificat",
        phase: "Émission du certificat",
        phrase: `Le certificat contient la clé publique d'alice, l'EKU ${t.eku === "none" ? ", aucun" : "choisi"} et l'extension SID ${t.mappingfort === "oui" ? "présente" : "absente"}.`,
        formula: "\\mathsf{Certificat} = \\mathsf{tbsCertificate},\\ \\operatorname{Sig}(\\key{priv_ca},\\ \\operatorname{SHA\\text{-}256}(\\mathsf{tbsCertificate}))",
        detail:
          "Cette signature est ce qui fait qu'un certificat est digne de confiance : n'importe qui peut vérifier, avec la clé publique de CORP-CA, que ce tbsCertificate précis, ce sujet, cette clé publique, ces extensions, a bien été approuvé par la CA, sans pouvoir le falsifier.",
        actors: ["ca01"],
        message: null,
        envelopes: [],
        keys: ["priv_ca"],
        compute: () => [{ label: "Signature du certificat (RSA 2048)", bytes: certSig, keyId: "priv_ca" }],
      },
      {
        title: "Le certificat est délivré",
        phase: "Émission du certificat",
        phrase: "CA01 renvoie le certificat signé à alice, qui peut désormais l'utiliser pour PKINIT.",
        formula: "\\mathsf{Certificat} \\xrightarrow{} \\mathsf{alice}",
        detail:
          "Un certificat n'est pas un secret : il peut circuler en clair, être stocké publiquement, être présenté à quiconque. Ce qui reste secret, c'est uniquement la clé privée qui lui correspond, restée sur la machine d'alice depuis le début.",
        actors: ["ws01", "ca01"],
        message: { from: "ca01", to: "ws01", label: "Certificat" },
        envelopes: [
          {
            key: "priv_ca",
            label: "Certificat",
            opened: false,
            fields: ["subject: alice", "pub_alice", `EKU: ${t.eku === "none" ? "aucun" : "auth."}`, `SID-ext: ${t.mappingfort === "oui" ? "présent" : "absent"}`],
          },
        ],
        keys: ["priv_ca"],
      }
    );

    if (t.mappingfort === "non") {
      steps.push({
        title: "Refusé en Full Enforcement",
        phase: "Émission du certificat",
        phrase: "Sans extension SID, ce certificat ne peut pas être mappé fortement : le DC le refusera pour l'authentification.",
        formula: "\\text{extension SID absente} \\Rightarrow \\text{authentification refusée}",
        detail:
          "Avant KB5014754, un certificat se mappait à un compte via son UPN ou son nom, des valeurs qui peuvent changer ou se dupliquer. L'extension SID (1.3.6.1.4.1.311.25.2) grave le SID du compte dans le certificat lui-même, ce qui est beaucoup plus difficile à détourner.",
        actors: ["ca01"],
        message: null,
        envelopes: [],
        keys: [],
        error: { code: "KB5014754", label: "Mapping fort requis, Full Enforcement" },
      });
    }

    return steps;
  },
};

function bigIntHead(n) {
  const hex = n.toString(16);
  const bytes = [];
  for (let i = 0; i < 4; i++) bytes.push(parseInt(hex.substr(i * 2, 2), 16));
  return new Uint8Array(bytes);
}
