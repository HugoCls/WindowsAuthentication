// NTLM, Accès à un partage SMB (compte de domaine). P1 (§6, §7.2). Les 3 messages NTLM,
// puis le pass-through Netlogon : le serveur ne connaît pas le secret et délègue au DC.
import { concatBytes, u32le, utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { hmacMd5 } from "../../../../shared/crypto/hmac.js";
import { md5 } from "../../../../shared/crypto/md5.js";
import { challengeFromInput } from "../../../../shared/crypto/prng.js";
import { DESL_NOTE } from "../../../../shared/model/glossary.js";

import {
  computeMic,
  encryptedRandomSessionKey,
  lmChallengeResponseV2,
  lmowfV1,
  lmV1EssResponse,
  lmV1Response,
  ntChallengeResponseV2,
  ntHash,
  ntlmV1EssResponse,
  ntlmV1Response,
  ntowfV2,
  ntProofStr,
  buildAvPairs,
  buildTemp,
  sessionBaseKeyV1,
  sessionBaseKeyV2,
  signKeyClientToServer,
} from "../../../../shared/crypto/ntlm.js";

export const scenarioNtlmSmbDomain = {
  id: "ntlm-smb-domain",
  mode: "ntlm",
  title: "Accès à un partage SMB",
  description: "Compte de domaine : les 3 messages NTLM, puis le pass-through Netlogon.",
  priority: "P1",
  group: "fonctionnement",
  overview: {
    intro:
      "Alice se connecte à un partage réseau avec NTLM plutôt qu'avec Kerberos. Les trois messages NTLM s'échangent directement entre son poste et le serveur, mais ce dernier ne connaît pas le secret d'Alice : il doit le faire vérifier par le contrôleur de domaine avant d'accepter la connexion.",
    steps: [
      "Le client et le serveur négocient les options NTLM qu'ils savent utiliser.",
      "Le serveur envoie un défi aléatoire au client.",
      "Le client répond à ce défi avec une clé dérivée du mot de passe d'Alice.",
      "Le serveur transmet cette réponse au contrôleur de domaine, qui est seul à pouvoir la vérifier.",
      "Le contrôleur de domaine confirme ou non la réponse, et le serveur accepte ou refuse la connexion.",
    ],
  },
  isDefault: true,

  actors: [
    { id: "ws01", label: "WS01 (alice)", family: "alice", icon: "client" },
    { id: "srv01", label: "SRV01 (cifs)", family: "service", icon: "server" },
    { id: "dc01", label: "DC01", family: "dc", icon: "server" },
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
      note: "Ce paramètre Windows (0 à 5) fixe quelles réponses au défi (LM, NTLMv1, NTLMv2) un client envoie, et lesquelles un serveur ou un contrôleur de domaine acceptent encore : chaque niveau au-dessus du précédent retire une option plus faible.",
      default: "3",
      states: [
        { id: "0", label: "0", effect: "Envoie LM et NTLM ; le DC accepte tout." },
        { id: "3", label: "3", effect: "Envoie NTLMv2 seul, mais le DC accepte encore LM et NTLMv1." },
        { id: "4", label: "4", effect: "Le DC refuse les réponses LM." },
        { id: "5", label: "5", effect: "Le DC refuse LM et NTLMv1 : NTLMv2 obligatoire." },
      ],
    },
    {
      id: "smbsign",
      title: "Signature SMB",
      doc: "smb_signing",
      note: "Chaque message SMB signé porte un HMAC calculé avec la clé de session : un attaquant qui relaie les messages sans connaître cette clé ne peut pas produire une signature valide, et la connexion échoue.",
      default: "requise",
      states: [
        { id: "requise", label: "requise", effect: "Un relais vers ce serveur est bloqué : l'attaquant ne connaît pas ExportedSessionKey." },
        { id: "non_requise", label: "non requise", effect: "Un relais NTLM vers SMB reste possible." },
      ],
    },
    {
      id: "mic",
      title: "MIC",
      expansion: "Message Integrity Code",
      doc: "ms_nlmp_session_security",
      note: "Un HMAC-MD5 calculé sur les 3 messages NTLM eux-mêmes (NEGOTIATE, CHALLENGE, AUTHENTICATE), avec la clé de session : si un attaquant modifie l'un de ces messages en le relayant, cette empreinte ne correspond plus.",
      default: "present",
      states: [
        { id: "present", label: "présent", effect: "Les 3 messages sont liés : les modifier invalide le MIC." },
        { id: "retire", label: "retiré", effect: "Un attaquant peut retirer les flags de signature sans être détecté par le MIC." },
      ],
    },
    {
      id: "epa",
      title: "EPA",
      expansion: "Extended Protection for Authentication",
      doc: "epa",
      note: "Un AV_PAIR ajouté à la réponse NTLM qui résume le canal TLS emprunté : si cette réponse est relayée vers une autre connexion TLS (donc un autre canal), l'empreinte ne correspond plus et le serveur la refuse.",
      default: "desactivee",
      states: [
        { id: "desactivee", label: "désactivée", effect: "Pas de liaison au canal TLS : un relais HTTPS/LDAPS reste possible." },
        { id: "activee", label: "activée", effect: "La réponse est liée au canal TLS : un relais HTTPS/LDAPS est bloqué." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
      { id: "nt", keyId: "nt_alice", col: 0, row: 1, label: "NT hash" },
      { id: "sbk", keyId: "sbk", col: 0, row: 2, label: "SessionBaseKey" },
      { id: "esk", keyId: "esk", col: 1, row: 2, label: "ExportedSessionKey" },
    ],
    // ExportedSessionKey est aléatoire, pas dérivée de SessionBaseKey : celle-ci sert seulement à
    // la chiffrer pour le transport (RC4(KXKEY, ESK), §7.2). Pas d'arête entre les deux, qui
    // laisserait croire à une dérivation.
    edges: [
      { from: "pwd", to: "nt", label: "MD4 ∘ UTF-16LE" },
      { from: "nt", to: "sbk", label: "HMAC-MD5 / MD4" },
    ],
  },

  buildSteps(ctx) {
    const variant = ctx.variant || "ntlmv2";
    const { password, user, domainNb, serverName } = ctx.inputs;
    const t = ctx.toggles;
    // Les deux défis sont des entrées de la démonstration (§10.1), pour que le préréglage
    // « Valeurs MS-NLMP » redonne exactement les valeurs publiées en MS-NLMP §4.2.
    const { prng, serverChallenge, clientChallenge } = challengeFromInput(ctx.inputs);

    const nt = ntHash(password);

    const steps = [];

    steps.push({
      title: "Négociation",
      phase: "Messages NTLM",
      phrase: "WS01 propose les options NTLM qu'il sait utiliser (unicode, signature, NTLMv2…).",
      formula: "\\mathsf{NEGOTIATE}\\ (\\mathsf{type}\\ 1)",
      detail:
        "Contrairement à Kerberos, NTLM ne demande rien de précis dès le départ : le client propose juste un ensemble de capacités (Unicode, signature, NTLMv2…), et c'est seulement au message suivant que le vrai défi cryptographique commence.",
      actors: ["ws01", "srv01"],
      message: { from: "ws01", to: "srv01", label: "NEGOTIATE" },
      envelopes: [],
      keys: [],
    });

    steps.push({
      title: "Le serveur envoie un défi",
      phase: "Messages NTLM",
      phrase: "SRV01 génère 8 octets aléatoires et les renvoie, avec ses informations cibles (domaine, nom de machine).",
      formula: "\\mathsf{ServerChallenge} \\in \\{0,1\\}^{64}",
      detail:
        "Ce défi est au cœur du modèle challenge-réponse (challenge-response) de NTLM : sans lui, le client pourrait précalculer une réponse valable à l'avance et NTLM perdrait toute protection contre le rejeu.",
      actors: ["ws01", "srv01"],
      message: { from: "srv01", to: "ws01", label: "CHALLENGE" },
      envelopes: [],
      keys: [],
      compute: () => [{ label: "ServerChallenge", bytes: serverChallenge }],
    });

    let ntResponse, lmResponse, sessionBaseKey, formula, phrase, title, detail;
    if (variant === "lm") {
      const lm = lmowfV1(password);
      lmResponse = lmV1Response(lm, serverChallenge);
      // En LM pur, le champ NtChallengeResponse de l'AUTHENTICATE est vide : seule la réponse LM
      // est envoyée (corrigé le 11 décembre 2026, la réponse LM s'affichait sous l'étiquette NT).
      ntResponse = null;
      sessionBaseKey = sessionBaseKeyV1(nt);
      title = "Réponse LM (héritage)";
      phrase = "Le client répond avec l'ancien algorithme LM, basé sur DES et un mot de passe tronqué à 14 caractères OEM.";
      formula = "\\mathsf{LmChallengeResponse} = \\operatorname{DESL}(\\key{lm_alice},\\ \\mathsf{ServerChallenge})";
      detail =
        "Le mot de passe est majusculé puis coupé en deux blocs de 7 octets, chacun étendu en clé [[des|DES]] : deux moitiés de 7 caractères se cassent indépendamment, bien plus vite qu'un mot de passe entier. La réponse passe ensuite par DESL, la même fonction que NTLMv1 (survole la valeur calculée).";
    } else if (variant === "ntlmv1") {
      ntResponse = ntlmV1Response(nt, serverChallenge);
      lmResponse = lmV1Response(lmowfV1(password), serverChallenge);
      sessionBaseKey = sessionBaseKeyV1(nt);
      title = "Réponse NTLMv1";
      phrase = "Le client chiffre le défi serveur avec son NT hash via DESL : 3 DES de 56 bits bout à bout.";
      formula = "\\mathsf{NtChallengeResponse} = \\operatorname{DESL}(\\key{nt_alice},\\ \\mathsf{ServerChallenge})";
      detail =
        "DESL, pour « DES Long » (MS-NLMP §6), découpe le NT hash en trois clés [[des|DES]] de 7 octets, la troisième n'a que 2 octets utiles, complétée de 5 zéros, qui chiffrent chacune le même ServerChallenge. Cette troisième clé se retrouve en quelques secondes, et le reste suit : une réponse NetNTLMv1 capturée revient à livrer le NT hash, d'où son [[ntlmv1_block|blocage par défaut]].";
    } else if (variant === "ntlmv1ess") {
      ntResponse = ntlmV1EssResponse(nt, serverChallenge, clientChallenge);
      lmResponse = lmV1EssResponse(clientChallenge);
      sessionBaseKey = sessionBaseKeyV1(nt);
      title = "Réponse NTLMv1 avec ESS";
      phrase = "Le client ajoute son propre défi : la réponse dépend des deux aléas, pas du serveur seul.";
      formula =
        "\\mathsf{NtChallengeResponse} = \\operatorname{DESL}(\\key{nt_alice},\\ \\operatorname{MD5}(\\mathsf{ServerChallenge} \\cat \\mathsf{ClientChallenge})[0..7])";
      detail =
        "ESS (Extended Session Security) ne change rien à DESL lui-même : le bloc de 8 octets qu'il chiffre n'est plus le ServerChallenge brut, mais les 8 premiers octets de MD5(défi serveur ‖ défi client). Un serveur ne peut donc plus précalculer les réponses possibles, puisqu'il ignore le défi client avant l'AUTHENTICATE.";
    } else {
      const responseKeyNt = ntowfV2(password, user, domainNb);
      const time = new Uint8Array(8);
      // Vrais AV_PAIRS (TLV de MS-NLMP §2.2.2.1), pas une chaîne de substitution : c'est ce qui
      // permet de retrouver le NTProofStr publié en MS-NLMP §4.2.4. EPA ajoute l'AV_PAIR de
      // liaison de canal, dont la valeur est un MD5 de 16 octets (§8).
      const channelBindings = t.epa === "activee" ? md5(utf8ToBytes(`tls-channel:${serverName}`)) : null;
      const avPairs = buildAvPairs(domainNb, serverName, channelBindings);
      const temp = buildTemp(time, clientChallenge, avPairs);
      ntResponse = ntChallengeResponseV2(responseKeyNt, serverChallenge, temp);
      const proof = ntProofStr(responseKeyNt, serverChallenge, temp);
      lmResponse = lmChallengeResponseV2(responseKeyNt, serverChallenge, clientChallenge);
      sessionBaseKey = sessionBaseKeyV2(responseKeyNt, proof);
      title = "Réponse NTLMv2";
      phrase =
        t.epa === "activee"
          ? "NTProofStr inclut un AV_PAIR de liaison de canal (EPA) : un relais vers un autre canal TLS est détecté."
          : "NTProofStr lie la réponse au défi serveur, à l'horodatage et au défi client, sans liaison de canal (EPA désactivée).";
      formula =
        "\\mathsf{NTProofStr} = \\operatorname{HMAC\\text{-}MD5}(\\key{ntowfv2_alice},\\ \\mathsf{ServerChallenge} \\cat \\mathsf{temp})";
      detail =
        "ResponseKeyNT (NTOWFv2) n'est pas le NT hash lui-même : c'est un HMAC-MD5 du NT hash avec le nom d'utilisateur et le domaine en majuscules. Changer de nom d'utilisateur, même avec le même mot de passe, change donc cette clé.";
    }

    steps.push({
      title,
      phase: "Messages NTLM",
      phrase,
      formula,
      detail,
      actors: ["ws01", "srv01"],
      message: { from: "ws01", to: "srv01", label: "AUTHENTICATE" },
      envelopes: [
        {
          key: variant === "lm" ? "lm_alice" : variant === "ntlmv2" ? "ntowfv2_alice" : "nt_alice",
          label: "réponse",
          opened: false,
          fields: variant === "ntlmv2" ? ["ServerChallenge", "temp (AV_PAIRS, …)"] : ["ServerChallenge"],
        },
      ],
      keys: [variant === "lm" ? "lm_alice" : variant === "ntlmv2" ? "ntowfv2_alice" : "nt_alice", "sbk"],
      compute: () =>
        [
          ntResponse
            ? {
                label: "NtChallengeResponse",
                bytes: ntResponse,
                keyId: variant === "ntlmv2" ? "ntowfv2_alice" : "nt_alice",
                // Variantes NTLMv1 et NTLMv1-ESS : la réponse sort de DESL, dont le détail est
                // rappelé ici au survol de la valeur (§5.19).
                note: variant === "ntlmv2" ? undefined : DESL_NOTE,
              }
            : { label: "NtChallengeResponse (vide en LM pur)", bytes: new Uint8Array(0), note: "En LM pur, ce champ de l'AUTHENTICATE ne porte rien : seule la réponse LM est envoyée." },
          {
            label: "LmChallengeResponse",
            bytes: lmResponse,
            // En NTLMv2, cette réponse est calculée avec NTOWFv2 (LMOWFv2 = NTOWFv2) et non avec
            // le LM hash : elle porte donc la couleur de NTOWFv2 (§4.1).
            keyId: variant === "ntlmv2" ? "ntowfv2_alice" : "lm_alice",
            note: variant === "ntlmv2" ? "HMAC-MD5(NTOWFv2, défi serveur ‖ défi client) ‖ défi client : le LM hash n'intervient pas." : DESL_NOTE,
          },
          { label: "SessionBaseKey", bytes: sessionBaseKey, keyId: "sbk" },
        ].filter(Boolean),
    });

    // Le DC compare le type de réponse reçu à son LmCompatibilityLevel (§8). NTLMv2 est toujours
    // accepté ; les niveaux 4 et 5 refusent respectivement LM, puis LM et NTLMv1.
    const lmLevel = t.lmlevel || "3";
    const rejectsLm = lmLevel === "4" || lmLevel === "5";
    const rejectsNtlmv1 = lmLevel === "5";
    const levelRejectsThisVariant =
      (variant === "lm" && rejectsLm) || ((variant === "ntlmv1" || variant === "ntlmv1ess") && rejectsNtlmv1);
    steps.push({
      title: "Le DC applique LmCompatibilityLevel",
      phase: "Messages NTLM",
      phrase: levelRejectsThisVariant
        ? `LmCompatibilityLevel est réglé sur ${lmLevel} : ce type de réponse est refusé avant même d'être vérifié.`
        : `LmCompatibilityLevel est réglé sur ${lmLevel} : cette réponse reste acceptée.`,
      formula: null,
      detail:
        "LmCompatibilityLevel se règle par stratégie de groupe, côté machine qui vérifie (ici le DC) : il ne dépend pas de ce que le client a choisi d'envoyer. Les niveaux 4 et 5 sont les seuls à vraiment bloquer les protocoles faibles plutôt que de simplement les déconseiller.",
      actors: ["dc01"],
      message: null,
      envelopes: [],
      keys: [],
      error: levelRejectsThisVariant ? { code: "LmCompatibilityLevel", label: `Niveau ${lmLevel} : réponse refusée` } : undefined,
    });
    if (levelRejectsThisVariant) return steps;

    // Une seule ExportedSessionKey pour toute la session : c'est elle qui scelle le MIC, qui
    // voyage chiffrée dans l'AUTHENTICATE, et dont SignKey dérive. Jusqu'au 11 décembre 2026,
    // deux valeurs différentes étaient tirées, l'une pour le MIC, l'autre pour SignKey.
    const exportedSessionKey = prng.nextBytes(16);

    // Le MIC appartient au flux NTLMv2 : il s'annonce par l'AV_PAIR MsvAvFlags du temp, qui
    // n'existe pas avec une réponse LM ou NTLMv1 (corrigé le 11 décembre 2026).
    if (t.mic === "present" && variant === "ntlmv2") {
      const negotiateMsgSimplified = utf8ToBytes("NEGOTIATE{flags=unicode,ntlm2key}");
      const challengeMsgSimplified = utf8ToBytes("CHALLENGE{ServerChallenge}");
      const authenticateMsgSimplified = utf8ToBytes("AUTHENTICATE{NtChallengeResponse,LmChallengeResponse,MIC=0}");
      const mic = computeMic(exportedSessionKey, negotiateMsgSimplified, challengeMsgSimplified, authenticateMsgSimplified);
      steps.push({
        title: "Le MIC lie les messages",
        phase: "Messages NTLM",
        phrase: "Un HMAC-MD5 sur les 3 messages (MIC mis à zéro) est inséré dans l'AUTHENTICATE : les modifier l'invalide.",
        formula: "\\mathsf{MIC} = \\operatorname{HMAC\\text{-}MD5}(\\mathsf{ExportedSessionKey},\\ \\mathsf{N} \\cat \\mathsf{C} \\cat \\mathsf{A}_{\\mathsf{MIC}=0})",
        detail:
          "Le MIC couvre les 3 messages dans l'ordre, avec son propre champ remis à zéro pour le calcul. Retirer les flags NTLMSSP_NEGOTIATE_SIGN/SEAL d'un message en transit changerait ce HMAC : c'est ce qui rend la suppression de ces flags détectable, à condition que le vérificateur contrôle bien le MIC.",
        actors: ["ws01", "srv01"],
        message: null,
        envelopes: [],
        keys: ["esk"],
        compute: () => [
          { label: "ExportedSessionKey", bytes: exportedSessionKey, keyId: "esk" },
          { label: "MIC (16 o)", bytes: mic, keyId: "esk" },
        ],
      });
    }

    steps.push({
      title: "Pass-through vers le DC",
      phase: "Pass-through Netlogon",
      phrase: "SRV01 ne connaît pas le NT hash d'alice : il transmet la réponse au DC par le canal sécurisé Netlogon.",
      formula: "\\mathsf{NETLOGON\\_NETWORK\\_INFO}\\ \\text{protégé par}\\ \\key{k_netlogon}",
      detail:
        "C'est la caractéristique centrale de NTLM pour un compte de domaine : SRV01 agit comme un simple relais. Il ne pourra jamais valider seul une réponse NTLM pour un compte de domaine, contrairement à Kerberos où le service valide le ticket par lui-même.",
      actors: ["srv01", "dc01"],
      message: { from: "srv01", to: "dc01", label: "NetrLogonSamLogon" },
      envelopes: [{ key: "k_netlogon", label: "Netlogon", opened: false, fields: ["NtChallengeResponse", "ServerChallenge"] }],
      keys: ["k_netlogon"],
    });

    steps.push({
      title: "Le DC revérifie et répond",
      phase: "Pass-through Netlogon",
      phrase: "Le DC recalcule la réponse attendue avec le NT hash stocké dans NTDS.dit, confirme, et renvoie la clé de session.",
      formula: "\\mathsf{NtChallengeResponse} \\stackrel{?}{=} \\mathsf{NtChallengeResponse}_{\\text{attendue}}",
      detail:
        "NETLOGON_VALIDATION_SAM_INFO4 contient les groupes d'alice (l'équivalent du PAC côté NTLM) et une clé de session utilisateur. C'est le DC, et lui seul, qui a eu accès au NT hash stocké dans NTDS.dit à un moment de cet échange.",
      actors: ["srv01", "dc01"],
      message: { from: "dc01", to: "srv01", label: "NETLOGON_VALIDATION_SAM_INFO4" },
      envelopes: [{ key: "k_netlogon", label: "Netlogon", opened: true, fields: ["groupes d'alice", "clé de session"] }],
      keys: ["k_netlogon", "sbk"],
      compute: () => [{ label: "SessionBaseKey confirmée par le DC", bytes: sessionBaseKey, keyId: "sbk" }],
    });

    let signKey = null; // calculée seulement en NTLMv2 (seule variante où ce scénario la dérive) ; réutilisée par la signature SMB plus bas.
    if (variant === "ntlmv2") {
      const encryptedKey = encryptedRandomSessionKey(sessionBaseKey, exportedSessionKey);
      signKey = signKeyClientToServer(exportedSessionKey);
      steps.push({
        title: "Clés de signature dérivées",
        phase: "Sécurité de session",
        phrase: "ExportedSessionKey (aléatoire) est chiffrée pour le serveur ; les clés de signature en dérivent, pas du mot de passe.",
        formula:
          "\\mathsf{SignKey} = \\operatorname{MD5}(\\mathsf{ExportedSessionKey} \\cat \\text{\"...magic constant\"} \\cat \\operatorname{Z}(1))",
        detail:
          "La chaîne « magic constant » est fixe et documentée publiquement dans MS-NLMP : ce n'est pas un secret, juste un séparateur garantissant que SignKey ne vaut jamais la même chose que ExportedSessionKey elle-même.",
        actors: ["ws01", "srv01"],
        message: null,
        envelopes: [],
        keys: ["esk", "sbk"],
        compute: () => [
          { label: "EncryptedRandomSessionKey = RC4(SessionBaseKey, ESK)", bytes: encryptedKey, keyId: "sbk" },
          { label: "SignKey client→serveur", bytes: signKey, keyId: "esk" },
        ],
      });
    }

    // Signature SMB (MS-NLMP §3.4.3, NTLMSSP_MESSAGE_SIGNATURE) : seulement calculable ici en
    // NTLMv2, seule variante où ce scénario dérive SignKey (étape "Clés de signature dérivées").
    let smbSignStep;
    if (t.smbsign === "requise" && signKey) {
      const seqNum = 0; // premier message signé de la session, compteur incrémenté à chaque message
      const sampleMessage = utf8ToBytes("SMB2 TREE_CONNECT request (contenu simplifié)");
      const seqNumBytes = u32le(seqNum);
      const checksum = hmacMd5(signKey, concatBytes(seqNumBytes, sampleMessage)).slice(0, 8);
      const signature = concatBytes(u32le(1), checksum, seqNumBytes);
      smbSignStep = {
        title: "La signature SMB protège tout",
        phase: "Sécurité de session",
        phrase: "Chaque message SMB porte une signature calculée avec SignKey : un relais vers ce serveur échoue, faute de connaître cette clé.",
        formula: "\\mathsf{Checksum} = \\operatorname{HMAC\\text{-}MD5}(\\mathsf{SignKey},\\ \\mathsf{SeqNum} \\cat \\mathsf{Message})_{[0,\\,8)}",
        detail:
          "La signature jointe à chaque message SMB (NTLMSSP_MESSAGE_SIGNATURE, MS-NLMP §3.4.3) fait 16 octets : Version (4 o, toujours 1) ‖ Checksum (8 o, premiers octets du HMAC-MD5) ‖ SeqNum (4 o, incrémenté à chaque message pour empêcher le rejeu). Un attaquant qui relaie les 3 messages NTLM obtient une session authentifiée mais jamais ExportedSessionKey, donc jamais SignKey : il ne peut produire aucune signature valide pour les messages SMB qui suivent, et le serveur les rejette.",
        actors: ["ws01", "srv01"],
        message: null,
        envelopes: [],
        keys: ["esk"],
        compute: () => [
          { label: "Checksum = HMAC-MD5(SignKey, SeqNum ‖ message)[0..8)", bytes: checksum, keyId: "esk", note: "Message simplifié, pas le PDU SMB2 exact." },
          { label: "Signature complète (Version ‖ Checksum ‖ SeqNum, 16 o)", bytes: signature, keyId: "esk" },
        ],
      };
    } else if (t.smbsign === "requise") {
      smbSignStep = {
        title: "La signature SMB protège tout",
        phase: "Sécurité de session",
        phrase: "Chaque message SMB est signé avec une clé dérivée de la clé de session : un relais vers ce serveur échoue.",
        detail:
          "Un attaquant qui relaie les 3 messages NTLM vers ce serveur peut obtenir une session authentifiée, mais pas ExportedSessionKey : il ne peut donc pas signer les requêtes SMB suivantes, et le serveur les rejette. Le calcul exact (HMAC-MD5 avec SignKey) n'est montré ici qu'en NTLMv2, seule variante où SignKey est dérivée dans ce scénario.",
        formula: null,
        actors: ["ws01", "srv01"],
        message: null,
        envelopes: [],
        keys: [],
      };
    } else {
      smbSignStep = {
        title: "Pas de signature SMB",
        phase: "Sécurité de session",
        phrase: "Sans signature obligatoire, un attaquant qui relaie ces mêmes messages vers ce serveur peut encore réussir.",
        detail:
          "C'est la base du relais NTLM : l'attaquant se place entre le client et le serveur, transmet les 3 messages tels quels, et obtient une session authentifiée sans jamais connaître ni le mot de passe ni le NT hash d'alice.",
        formula: null,
        actors: ["ws01", "srv01"],
        message: null,
        envelopes: [],
        keys: [],
      };
    }
    steps.push(smbSignStep);

    return steps;
  },
};
