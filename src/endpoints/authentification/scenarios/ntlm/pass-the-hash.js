// NTLM, Pass-the-Hash. P2 (§6). Le NT hash suffit, le mot de passe n'apparaît jamais dans le calcul.
import { hmacMd5 } from "../../../../shared/crypto/hmac.js";
import { utf16leToBytes } from "../../../../shared/crypto/bytes.js";
import { challengeFromInput } from "../../../../shared/crypto/prng.js";
import { DESL_NOTE } from "../../../../shared/model/glossary.js";

import {
  ntHash,
  ntlmV1Response,
  ntChallengeResponseV2,
  ntProofStr,
  lmChallengeResponseV2,
  sessionBaseKeyV1,
  sessionBaseKeyV2,
  buildAvPairs,
  buildTemp,
} from "../../../../shared/crypto/ntlm.js";

// NTOWFv2 prend en réalité le NT hash en entrée (MS-NLMP §3.3.2) : ntowfV2() de crypto/ntlm.js
// part d'un mot de passe par commodité pour les autres situations, mais un Pass-the-Hash part
// directement du hash volé, sans jamais calculer ni connaître le mot de passe.
function ntowfV2FromStolenHash(stolenNtHash, user, userDom) {
  return hmacMd5(stolenNtHash, utf16leToBytes(user.toUpperCase() + userDom));
}

export const scenarioNtlmPassTheHash = {
  id: "ntlm-pass-the-hash",
  mode: "ntlm",
  title: "Pass-the-Hash",
  description: "Le NT hash suffit, le mot de passe n'apparaît jamais dans le calcul.",
  priority: "P2",
  group: "attaques",
  overview: {
    intro:
      "Cette situation montre qu'un attaquant ayant volé le NT hash d'Alice, sans jamais connaître son mot de passe en clair, peut s'en servir directement pour répondre au défi NTLM, exactement comme l'aurait fait le vrai mot de passe.",
    steps: [
      "L'attaquant part d'un NT hash volé (sur une machine, par exemple), sans connaître le mot de passe lui-même.",
      "Il engage une connexion NTLM avec ce hash, comme le ferait normalement Alice.",
      "Le hash volé suffit à construire une réponse valide au défi du serveur.",
      "Le niveau de compatibilité réglé sur le contrôleur de domaine décide si cette réponse est acceptée ou non.",
    ],
  },

  actors: [
    { id: "ws01", label: "WS01 (attaquant)", family: "alice", icon: "client" },
    { id: "srv01", label: "SRV01 (cifs)", family: "service", icon: "server" },
    { id: "dc01", label: "DC01", family: "dc", icon: "server" },
  ],

  variants: [
    { id: "ntlmv1", label: "NTLMv1" },
    { id: "ntlmv2", label: "NTLMv2" },
  ],
  defaultVariant: "ntlmv1",

  toggles: [
    {
      id: "lmlevel",
      title: "Niveau LM",
      expansion: "LmCompatibilityLevel",
      doc: "lm_compat_level",
      note: "Ce paramètre Windows (0 à 5) fixe quelles réponses au défi (LM, NTLMv1, NTLMv2) un DC accepte encore : chaque niveau au-dessus du précédent retire une option plus faible, mais un hash volé reste utilisable tant que le format qu'il produit n'est pas lui-même refusé.",
      default: "0",
      states: [
        { id: "0", label: "0", effect: "Le DC accepte NTLMv1 : la réponse construite depuis le hash volé passe." },
        {
          id: "5",
          label: "5",
          effect: "Le DC refuse NTLMv1, mais seul ce format-là est bloqué : en NTLMv2, le hash volé fonctionne toujours.",
        },
      ],
    },
  ],

  keyTree: {
    nodes: [{ id: "nt", keyId: "nt_alice", col: 0, row: 0, label: "NT hash volé (SAM, LSASS ou NTDS.dit)" }],
    edges: [],
  },

  buildSteps(ctx) {
    const variant = ctx.variant === "ntlmv2" ? "ntlmv2" : "ntlmv1";
    const { password, user, domainNb } = ctx.inputs;
    const t = ctx.toggles;
    const { serverChallenge, clientChallenge } = challengeFromInput(ctx.inputs);

    // Le hash est tiré du mot de passe de démonstration uniquement pour obtenir une valeur
    // reproductible : dans une vraie attaque, l'attaquant n'a jamais vu ce mot de passe, seulement
    // le hash ci-dessous (dumpé ailleurs, bien avant cette scène).
    const stolenHash = ntHash(password);

    const steps = [
      {
        title: "Le NT hash est volé",
        phase: "Prérequis",
        phrase: "Un dump SAM, LSASS ou NTDS.dit a donné à l'attaquant le NT hash d'alice, jamais son mot de passe en clair.",
        detail:
          "[[hackndo_pass_the_hash|Pass-the-Hash]] commence toujours après une compromission préalable qui a exposé ce hash (un dump mimikatz de LSASS, par exemple). À partir d'ici, ce hash de 16 octets est la seule chose dont l'attaquant a besoin : il n'a jamais eu, et n'aura jamais besoin d'avoir, le mot de passe correspondant.",
        formula: null,
        actors: ["ws01"],
        message: null,
        envelopes: [],
        keys: ["nt_alice"],
        compute: () => [{ label: "NT hash volé (= clé RC4 d'alice)", bytes: stolenHash, keyId: "nt_alice" }],
      },
      {
        title: "Négociation puis défi",
        phase: "Messages NTLM",
        phrase: "WS01 et SRV01 échangent NEGOTIATE puis CHALLENGE : rien ne distingue encore cet échange d'une connexion normale.",
        formula: "\\mathsf{ServerChallenge} \\in \\{0,1\\}^{64}",
        detail:
          "Ces deux premiers messages ne portent aucune trace de l'identité du client : c'est seulement dans l'AUTHENTICATE qui suit que la réponse au défi, construite à partir du hash volé, va ressembler point pour point à celle d'une vraie session d'alice.",
        actors: ["ws01", "srv01"],
        message: { from: "srv01", to: "ws01", label: "CHALLENGE" },
        envelopes: [],
        keys: [],
        compute: () => [{ label: "ServerChallenge", bytes: serverChallenge }],
      },
    ];

    let ntResponse, lmResponse, sessionBaseKey, keyId, formula, phrase, detail;
    if (variant === "ntlmv1") {
      ntResponse = ntlmV1Response(stolenHash, serverChallenge);
      sessionBaseKey = sessionBaseKeyV1(stolenHash);
      keyId = "nt_alice";
      formula = "\\mathsf{NtChallengeResponse} = \\operatorname{DESL}(\\key{nt_alice},\\ \\mathsf{ServerChallenge})";
      phrase = "DESL (« DES Long ») chiffre le défi avec le hash volé : formule identique à celle d'un vrai client, sans mot de passe.";
      detail =
        "Regarde la formule : elle ne contient que \\key{nt_alice} et ServerChallenge. Nulle part n'apparaît un mot de passe ou un appel à MD4, c'est précisément ce que veut dire « passer le hash » : sauter entièrement l'étape mot de passe → hash, puisqu'on part déjà du hash.";
    } else {
      const responseKeyNt = ntowfV2FromStolenHash(stolenHash, user, domainNb);
      const time = new Uint8Array(8);
      const avPairs = buildAvPairs(domainNb, "SRV01");
      const temp = buildTemp(time, clientChallenge, avPairs);
      ntResponse = ntChallengeResponseV2(responseKeyNt, serverChallenge, temp);
      const proof = ntProofStr(responseKeyNt, serverChallenge, temp);
      lmResponse = lmChallengeResponseV2(responseKeyNt, serverChallenge, clientChallenge);
      sessionBaseKey = sessionBaseKeyV2(responseKeyNt, proof);
      keyId = "ntowfv2_alice";
      formula = "\\mathsf{NTOWFv2} = \\operatorname{HMAC\\text{-}MD5}(\\key{nt_alice},\\ \\mathsf{UPPER(user)} \\cat \\mathsf{dom})";
      phrase = "NTOWFv2 se calcule directement à partir du hash volé : la vraie entrée de cette fonction n'a jamais été le mot de passe.";
      detail =
        "C'est une idée reçue à corriger : Pass-the-Hash marche aussi en NTLMv2, pas seulement en NTLMv1. MS-NLMP définit NTOWFv2 comme HMAC-MD5 du NT hash, le mot de passe n'intervient que dans les autres scénarios parce qu'on part de lui pour calculer ce même hash ; ici, l'étape est simplement sautée.";
    }

    steps.push({
      title: variant === "ntlmv1" ? "Réponse rejouée (NTLMv1)" : "Réponse rejouée (NTLMv2)",
      phase: "Messages NTLM",
      phrase,
      formula,
      detail,
      actors: ["ws01", "srv01"],
      message: { from: "ws01", to: "srv01", label: "AUTHENTICATE" },
      envelopes: [{ key: keyId, label: "réponse", opened: false, fields: ["ServerChallenge"] }],
      keys: [keyId, "sbk"],
      compute: () =>
        [
          { label: "NtChallengeResponse", bytes: ntResponse, keyId, note: variant === "ntlmv1" ? DESL_NOTE : undefined },
          lmResponse ? { label: "LmChallengeResponse", bytes: lmResponse, keyId, note: variant === "ntlmv1" ? DESL_NOTE : undefined } : null,
          { label: "SessionBaseKey", bytes: sessionBaseKey, keyId: "sbk" },
        ].filter(Boolean),
    });

    const rejectsNtlmv1 = t.lmlevel === "5" && variant === "ntlmv1";
    steps.push({
      title: "Le DC applique LmCompatibilityLevel",
      phase: "Messages NTLM",
      phrase: rejectsNtlmv1
        ? "Niveau 5 : le DC refuse ce format NTLMv1, quel que soit le contenu de la réponse."
        : `Niveau ${t.lmlevel} : ce format de réponse reste accepté par le DC.`,
      formula: null,
      detail: rejectsNtlmv1
        ? "Ce blocage porte sur le FORMAT du message (NTLMv1), pas sur le fait qu'il ait été construit à partir d'un hash volé plutôt que d'un mot de passe : passer au format NTLMv2 contourne entièrement ce réglage, avec le même hash volé."
        : "Ce réglage ne fait aucune différence entre une réponse construite à partir d'un mot de passe et une réponse construite directement à partir d'un hash volé : il ne voit que le format du message, jamais sa provenance.",
      actors: ["dc01"],
      message: null,
      envelopes: [],
      keys: [],
      error: rejectsNtlmv1 ? { code: "LmCompatibilityLevel", label: "Niveau 5 : NTLMv1 refusé" } : undefined,
    });
    if (rejectsNtlmv1) return steps;

    steps.push({
      title: "Pass-through vers le DC",
      phase: "Pass-through Netlogon",
      phrase: "SRV01 ne vérifie rien lui-même : il transmet la réponse au DC par le canal sécurisé Netlogon, comme pour tout compte de domaine.",
      formula: "\\mathsf{NETLOGON\\_NETWORK\\_INFO}\\ \\text{protégé par}\\ \\key{k_netlogon}",
      detail:
        "SRV01 ne sait pas, et n'a aucun moyen de savoir, que cette réponse vient d'un hash volé plutôt que d'une vraie saisie de mot de passe : le message qu'il transmet au DC a exactement la même forme dans les deux cas.",
      actors: ["srv01", "dc01"],
      message: { from: "srv01", to: "dc01", label: "NetrLogonSamLogon" },
      envelopes: [{ key: "k_netlogon", label: "Netlogon", opened: false, fields: ["NtChallengeResponse", "ServerChallenge"] }],
      keys: ["k_netlogon"],
    });

    steps.push({
      title: "Le DC confirme la réponse",
      phase: "Pass-through Netlogon",
      phrase: "Le DC recalcule la réponse attendue à partir du même NT hash stocké dans NTDS.dit : la comparaison réussit.",
      formula: "\\mathsf{NtChallengeResponse} \\stackrel{?}{=} \\mathsf{NtChallengeResponse}_{\\text{attendue}}",
      detail:
        "Le point final de la démonstration : même côté défenseur, la vérification ne porte jamais sur un mot de passe, seulement sur un hash. C'est ce qui rend le vol du hash suffisant de bout en bout, et pourquoi la seule vraie protection est d'empêcher le hash de fuir (Protected Users, LSASS protégé, cloisonnement des comptes à privilèges), pas de changer de mot de passe après coup sans d'abord couper l'accès qui a permis le vol.",
      actors: ["srv01", "dc01"],
      message: { from: "dc01", to: "srv01", label: "NETLOGON_VALIDATION_SAM_INFO4" },
      envelopes: [{ key: "k_netlogon", label: "Netlogon", opened: true, fields: ["groupes d'alice", "clé de session"] }],
      keys: ["k_netlogon", "sbk"],
      compute: () => [{ label: "SessionBaseKey confirmée par le DC", bytes: sessionBaseKey, keyId: "sbk" }],
    });

    return steps;
  },
};
