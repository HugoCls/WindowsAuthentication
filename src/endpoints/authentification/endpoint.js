// Descripteur de l'endpoint Authentification (§15) : tout ce dont le moteur partagé
// (shared/app.js) a besoin pour rendre cette documentation, ses modes, ses couleurs de repère,
// ses situations, ses entrées de démonstration. Le moteur ne connaît aucun mode en dur.
import { SCENARIOS, SCENARIO_GROUPS, MODE_LABELS } from "./scenarios/index.js";

export const ENDPOINT_AUTHENTIFICATION = {
  id: "authentification",
  defaultMode: "kerberos",
  defaultScenarioId: "kerberos-smb-access",
  modeLabels: MODE_LABELS,
  scenarios: SCENARIOS,
  groups: SCENARIO_GROUPS,

  // Couleur de repère par mode (§5.10) : teinte la barre du haut et le panneau de droite, pour
  // une identité visuelle par mode plutôt qu'une barre neutre.
  modeAccent: { ntlm: "#BF3989", kerberos: "#B7791F", certs: "#0F766E" },

  // Info-bulle du sélecteur de variante (§5.8) : ce que ce réglage change vraiment, par mode.
  // En Kerberos, précise explicitement la distinction avec l'interrupteur « Etypes du service »
  // (deux etypes indépendants, pour deux comptes AD différents, question posée en session).
  variantHelp: {
    kerberos: {
      what: "Variante : etype de la clé d'alice, dérivée de son mot de passe.",
      crypto:
        "Sert pour tout ce qui se passe entre alice et le KDC : PA-ENC-TIMESTAMP (ku 1), enc-part de l'AS-REP (ku 3), authenticator et enc-part du TGS (ku 7, 8).",
      why: "Distinct de l'etype du ticket de service (ST, ku 2, 11, 12) : celui-ci dépend du compte de service (SRV01$ ou svc_sql), pas d'alice, et se règle séparément via l'interrupteur « Etypes du service » quand la situation en propose un, deux comptes AD différents, chacun avec son propre msDS-SupportedEncryptionTypes.",
    },
    ntlm: {
      what: "Variante : version du protocole NTLM.",
      crypto: "LM (héritage, DES), NTLMv1, NTLMv1-ESS (ajoute le défi client) ou NTLMv2 (HMAC-MD5, par défaut).",
      why: "Change la fonction de réponse au défi et la taille des clés de session, jamais la clé elle-même (toujours dérivée du NT hash, voire du LM hash pour l'héritage).",
    },
    certs: {
      what: "Variante : mode d'échange de clé PKINIT, ou mode de confiance selon la situation.",
      crypto:
        "Diffie-Hellman (clé de session dérivée d'un secret partagé g^xy mod p) ou RSA (clé chiffrée directement pour la clé publique du client).",
      why: "Les deux aboutissent à la même reply key, par des chemins cryptographiques différents, à ne pas confondre avec le mapping certificat → compte (§8).",
    },
  },

  // Entrées de la démonstration (§10.1) : valeurs fictives, modifiables à chaud.
  inputs: {
    domainNb: "CORP",
    realm: "CORP.LOCAL",
    user: "alice",
    password: "Password",
    servicePassword: "Azerty123!",
    serverName: "srv01",
    // Les deux défis NTLM, en hexadécimal (8 octets chacun). Modifiables, et remis aux valeurs
    // des exemples de MS-NLMP §4.2 par le préréglage, pour pouvoir comparer à la spécification.
    serverChallenge: "0123456789abcdef",
    clientChallenge: "aaaaaaaaaaaaaaaa",
    seed: 20261202,
  },
  inputFields: [
    { key: "user", label: "Utilisateur", type: "text" },
    { key: "password", label: "Mot de passe d'alice", type: "text" },
    { key: "servicePassword", label: "Mot de passe du compte de service", type: "text" },
    { key: "domainNb", label: "Domaine NetBIOS", type: "text" },
    { key: "realm", label: "Realm", type: "text" },
    { key: "serverName", label: "Nom du serveur", type: "text" },
    { key: "serverChallenge", label: "ServerChallenge (hex, 8 o)", type: "text" },
    { key: "clientChallenge", label: "ClientChallenge (hex, 8 o)", type: "text" },
    { key: "seed", label: "Graine aléatoire", type: "number" },
  ],
  presets: [
    {
      label: "Valeurs MS-NLMP",
      // Les six entrées des exemples de MS-NLMP §4.2.1 : avec elles, NTOWFv2, temp, NTProofStr et
      // SessionBaseKey affichés sont exactement ceux de la spécification.
      values: {
        user: "User",
        password: "Password",
        domainNb: "Domain",
        serverName: "Server",
        serverChallenge: "0123456789abcdef",
        clientChallenge: "aaaaaaaaaaaaaaaa",
      },
    },
  ],
};
