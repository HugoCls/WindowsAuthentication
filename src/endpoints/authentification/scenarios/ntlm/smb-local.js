// NTLM, Accès avec un compte local. P1 (§6, §7.2). Vérification locale dans la SAM, sans DC.
import { challengeFromInput } from "../../../../shared/crypto/prng.js";
import { DESL_NOTE } from "../../../../shared/model/glossary.js";

import {
  lmowfV1,
  lmV1Response,
  ntHash,
  ntlmV1EssResponse,
  ntlmV1Response,
  ntChallengeResponseV2,
  ntowfV2,
  ntProofStr,
  buildAvPairs,
  buildTemp,
  sessionBaseKeyV1,
  sessionBaseKeyV2,
} from "../../../../shared/crypto/ntlm.js";

export const scenarioNtlmSmbLocal = {
  id: "ntlm-smb-local",
  mode: "ntlm",
  title: "Accès avec un compte local",
  description: "Vérification locale dans la SAM, sans DC.",
  priority: "P1",
  group: "fonctionnement",
  overview: {
    intro:
      "Même échange NTLM que pour un compte de domaine, mais le serveur n'a cette fois personne à qui demander de l'aide : le compte utilisé est local à la machine, et c'est le serveur lui-même qui vérifie la réponse, dans sa propre base de comptes (la SAM).",
    steps: [
      "Le client et le serveur négocient les options NTLM.",
      "Le serveur envoie un défi aléatoire.",
      "Le client répond avec une clé dérivée du mot de passe du compte local.",
      "Le serveur vérifie cette réponse lui-même, dans sa base de comptes locale, sans contacter de contrôleur de domaine.",
    ],
  },

  actors: [
    { id: "ws01", label: "WS01 (.\\admin)", family: "alice", icon: "client" },
    { id: "srv01", label: "SRV01", family: "service", icon: "server" },
  ],

  variants: [
    { id: "lm", label: "LM (héritage)" },
    { id: "ntlmv1", label: "NTLMv1" },
    { id: "ntlmv1ess", label: "NTLMv1-ESS" },
    { id: "ntlmv2", label: "NTLMv2" },
  ],
  defaultVariant: "ntlmv2",

  toggles: [
    {
      id: "lmlevel",
      title: "Niveau LM",
      expansion: "LmCompatibilityLevel",
      doc: "lm_compat_level",
      note: "Ce paramètre Windows (0 à 5) fixe quelles réponses au défi (LM, NTLMv1, NTLMv2) un serveur accepte encore : chaque niveau au-dessus du précédent retire une option plus faible.",
      default: "3",
      states: [
        { id: "0", label: "0", effect: "SRV01 accepte LM et NTLMv1 en plus de NTLMv2." },
        { id: "5", label: "5", effect: "SRV01 refuse LM et NTLMv1 : NTLMv2 obligatoire." },
      ],
    },
    {
      id: "smbsign",
      title: "Signature SMB",
      doc: "smb_signing",
      note: "Chaque message SMB signé porte un HMAC calculé avec la clé de session : un attaquant qui relaie les messages sans connaître cette clé ne peut pas produire une signature valide, et la connexion échoue.",
      default: "requise",
      states: [
        { id: "requise", label: "requise", effect: "Un relais vers ce serveur est bloqué." },
        { id: "non_requise", label: "non requise", effect: "Un relais NTLM vers SMB reste possible." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe local" },
      { id: "nt", keyId: "nt_alice", col: 0, row: 1, label: "NT hash (SAM locale)" },
      { id: "sbk", keyId: "sbk", col: 0, row: 2, label: "SessionBaseKey" },
    ],
    edges: [
      { from: "pwd", to: "nt", label: "MD4 ∘ UTF-16LE" },
      { from: "nt", to: "sbk", label: "HMAC-MD5 / MD4" },
    ],
  },

  buildSteps(ctx) {
    const variant = ctx.variant || "ntlmv2";
    const { password, user } = ctx.inputs;
    const { serverChallenge, clientChallenge } = challengeFromInput(ctx.inputs);

    const nt = ntHash(password);

    const steps = [
      {
        title: "Négociation puis défi",
        phase: "Messages NTLM",
        phrase: "WS01 et SRV01 échangent NEGOTIATE puis CHALLENGE, comme pour un compte de domaine (§7.2).",
        formula: "\\mathsf{ServerChallenge} \\in \\{0,1\\}^{64}",
        detail:
          "Les 3 premiers messages NTLM sont identiques, que le compte soit local ou de domaine : rien dans le protocole lui-même ne distingue les deux cas. C'est seulement au moment de VÉRIFIER la réponse que les chemins divergent.",
        actors: ["ws01", "srv01"],
        message: { from: "srv01", to: "ws01", label: "CHALLENGE" },
        envelopes: [],
        keys: [],
        compute: () => [{ label: "ServerChallenge", bytes: serverChallenge }],
      },
    ];

    let ntResponse, sessionBaseKey, formula, phrase, title, keyId, detail;
    let responseLabel = "NtChallengeResponse";
    if (variant === "lm") {
      const lm = lmowfV1(password);
      // En LM pur, c'est le champ LmChallengeResponse qui porte la réponse, pas NtChallengeResponse.
      ntResponse = lmV1Response(lm, serverChallenge);
      responseLabel = "LmChallengeResponse";
      sessionBaseKey = sessionBaseKeyV1(nt);
      keyId = "lm_alice";
      title = "Réponse LM (héritage)";
      phrase = "Comme pour un compte de domaine, mais la vérification se fait ici dans la SAM locale de SRV01.";
      formula = "\\mathsf{LmChallengeResponse} = \\operatorname{DESL}(\\key{lm_alice},\\ \\mathsf{ServerChallenge})";
      detail =
        "La SAM locale stocke le LM hash exactement comme le ferait NTDS.dit pour un compte de domaine : la faiblesse du découpage en deux blocs de 7 caractères est la même, local ou pas.";
    } else if (variant === "ntlmv1") {
      ntResponse = ntlmV1Response(nt, serverChallenge);
      sessionBaseKey = sessionBaseKeyV1(nt);
      keyId = "nt_alice";
      title = "Réponse NTLMv1";
      phrase = "SRV01 compare la réponse à celle qu'il recalcule avec le NT hash stocké dans sa propre SAM.";
      formula = "\\mathsf{NtChallengeResponse} = \\operatorname{DESL}(\\key{nt_alice},\\ \\mathsf{ServerChallenge})";
      detail =
        "Un compte local n'a pas de clé AES dérivée par Kerberos : NTLM reste disponible même quand Kerberos ne l'est pas, ce qui en fait le protocole par défaut dès qu'on s'authentifie en tant que compte local (.\\admin) plutôt qu'en tant que compte de domaine.";
    } else if (variant === "ntlmv1ess") {
      ntResponse = ntlmV1EssResponse(nt, serverChallenge, clientChallenge);
      sessionBaseKey = sessionBaseKeyV1(nt);
      keyId = "nt_alice";
      title = "Réponse NTLMv1 avec ESS";
      phrase = "La réponse dépend aussi du défi client, mais la vérification reste locale à SRV01.";
      formula =
        "\\mathsf{NtChallengeResponse} = \\operatorname{DESL}(\\key{nt_alice},\\ \\operatorname{MD5}(\\mathsf{ServerChallenge} \\cat \\mathsf{ClientChallenge})[0..7])";
      detail =
        "SRV01 doit se souvenir du défi client qu'il a vu passer dans l'AUTHENTICATE pour refaire ce calcul lui-même : rien ne circule une seconde fois, mais le serveur doit garder cette valeur en mémoire le temps de la vérification.";
    } else {
      const responseKeyNt = ntowfV2(password, user, "SRV01");
      const time = new Uint8Array(8);
      // Vrais AV_PAIRS (MS-NLMP §2.2.2.1) : pour un compte local, le nom de domaine annoncé est
      // celui de la machine elle-même.
      const avPairs = buildAvPairs("SRV01", "SRV01");
      const temp = buildTemp(time, clientChallenge, avPairs);
      ntResponse = ntChallengeResponseV2(responseKeyNt, serverChallenge, temp);
      const proof = ntProofStr(responseKeyNt, serverChallenge, temp);
      sessionBaseKey = sessionBaseKeyV2(responseKeyNt, proof);
      keyId = "ntowfv2_alice";
      title = "Réponse NTLMv2";
      phrase = "Le domaine (UserDom) est ici le nom de la machine SRV01, puisqu'il n'y a pas de domaine Active Directory.";
      formula =
        "\\mathsf{NTProofStr} = \\operatorname{HMAC\\text{-}MD5}(\\key{ntowfv2_alice},\\ \\mathsf{ServerChallenge} \\cat \\mathsf{temp})";
      detail =
        "ResponseKeyNT dépend du couple (nom d'utilisateur, UserDom) : ici SRV01 plutôt que CORP. Le même mot de passe sur un compte local et un compte de domaine de même nom produirait donc des réponses NTLMv2 différentes.";
    }

    steps.push({
      title,
      phase: "Messages NTLM",
      phrase,
      formula,
      detail,
      actors: ["ws01", "srv01"],
      message: { from: "ws01", to: "srv01", label: "AUTHENTICATE" },
      envelopes: [{ key: keyId, label: "réponse", opened: false, fields: ["ServerChallenge"] }],
      keys: [keyId, "sbk"],
      compute: () => [
        { label: responseLabel, bytes: ntResponse, keyId, note: variant === "ntlmv2" ? undefined : DESL_NOTE },
        { label: "SessionBaseKey", bytes: sessionBaseKey, keyId: "sbk" },
      ],
    });

    const lmLevel = ctx.toggles.lmlevel || "3";
    const levelRejectsThisVariant = lmLevel === "5" && (variant === "lm" || variant === "ntlmv1" || variant === "ntlmv1ess");
    steps.push({
      title: "SRV01 applique LmCompatibilityLevel",
      phase: "Messages NTLM",
      phrase: levelRejectsThisVariant
        ? `Niveau ${lmLevel} localement : ce type de réponse est refusé avant toute comparaison avec la SAM.`
        : `Niveau ${lmLevel} localement : cette réponse reste acceptée.`,
      formula: null,
      detail:
        "Sur un poste qui ne joue aucun rôle de contrôleur de domaine, ce réglage est purement local à SRV01 : il n'y a pas de stratégie de groupe à distance qui l'emporte, juste la configuration de cette seule machine.",
      actors: ["srv01"],
      message: null,
      envelopes: [],
      keys: [],
      error: levelRejectsThisVariant ? { code: "LmCompatibilityLevel", label: `Niveau ${lmLevel} : réponse refusée` } : undefined,
    });
    if (levelRejectsThisVariant) return steps;

    steps.push({
      title: "Vérification locale, sans DC",
      phase: "Vérification locale (SAM)",
      phrase: "SRV01 recalcule lui-même la réponse attendue à partir de sa SAM : aucun message vers un contrôleur de domaine.",
      formula: "\\mathsf{NtChallengeResponse} \\stackrel{?}{=} \\mathsf{NtChallengeResponse}_{\\text{attendue}}",
      detail:
        "C'est la différence fondamentale avec le scénario « compte de domaine » : ici, il n'existe littéralement aucun canal Netlogon à utiliser, puisqu'aucun contrôleur de domaine n'est concerné par ce compte local.",
      actors: ["srv01"],
      message: null,
      envelopes: [],
      keys: [keyId, "sbk"],
    });

    steps.push(
      ctx.toggles.smbsign === "requise"
        ? {
            title: "La signature SMB protège tout",
            phase: "Sécurité de session",
            phrase: "Chaque message SMB est signé avec une clé dérivée de la clé de session : un relais vers ce serveur échoue.",
            detail:
              "Ce réglage protège de la même façon qu'avec un compte de domaine : la signature dépend de SessionBaseKey, qui elle-même dépend du NT hash local, jamais transmis en clair.",
            formula: null,
            actors: ["ws01", "srv01"],
            message: null,
            envelopes: [],
            keys: [],
          }
        : {
            title: "Pas de signature SMB",
            phase: "Sécurité de session",
            phrase: "Sans signature obligatoire, un attaquant qui relaie ces mêmes messages vers ce serveur peut encore réussir.",
            detail:
              "Un compte local administrateur (.\\admin) est une cible particulièrement intéressante à relayer : s'il est réutilisé sur plusieurs machines avec le même mot de passe, une seule capture permet de rejouer l'attaque partout.",
            formula: null,
            actors: ["ws01", "srv01"],
            message: null,
            envelopes: [],
            keys: [],
          }
    );

    return steps;
  },
};
