// Contenus de survol réutilisables (§5.8) : acteurs, fonctions, champs communs à plusieurs
// scénarios. Chaque entrée : ce que c'est (1 phrase), détail crypto, pourquoi c'est important.
// 80 mots au plus. Les tooltips propres à une seule étape vivent dans les données du scénario.

export const GLOSSARY = {
  // --- Acteurs -------------------------------------------------------------
  alice: {
    what: "Utilisatrice du domaine CORP, poste WS01.",
    crypto: "Son secret racine est son mot de passe, qui dérive NT hash, clé RC4, clés AES et clé privée de certificat.",
    why: "Tout ce qu'elle peut déchiffrer dépend de la variante choisie : jamais son TGT (chiffré avec [[kerberos_overview|k_krbtgt]]).",
  },
  ws01: {
    what: "Poste de travail d'alice.",
    crypto: "Relaie les messages mais ne détient aucun secret de domaine : il s'appuie sur les clés dérivées du mot de passe d'alice.",
    why: "Un attaquant qui compromet WS01 récupère ce qu'alice y a laissé (hash, tickets), pas les secrets du DC.",
  },
  srv01: {
    what: "Serveur de fichiers CORP, SPN cifs/srv01.corp.local.",
    crypto: "Détient la clé de son propre compte de service, utilisée pour ouvrir le ticket de service qui lui est destiné.",
    why: "Il ne connaît jamais le mot de passe d'alice : NTLM délègue la vérification au DC, Kerberos la lui prouve par ticket.",
  },
  sql01: {
    what: "Serveur SQL CORP, SPN MSSQLSvc/sql01.corp.local:1433, compte de service svc_sql.",
    crypto: "Le ticket de service est chiffré avec la clé du compte svc_sql, dérivée de son mot de passe.",
    why: "Si svc_sql a un mot de passe faible, le ticket se casse hors ligne (Kerberoasting).",
  },
  ws02: {
    what: "Compte d'ordinateur WS02$, créé et entièrement contrôlé par l'attaquant.",
    crypto: "Qui crée le compte en choisit le mot de passe, donc en dérive la clé : il peut s'authentifier avec lui et lire tout ticket chiffré pour lui.",
    why: "MachineAccountQuota autorise par défaut tout utilisateur du domaine à créer dix comptes d'ordinateur : un compte de service légitime, avec un SPN, est à portée de main.",
  },
  dc01: {
    what: "Contrôleur de domaine CORP, fait aussi office de KDC.",
    crypto: "Détient NTDS.dit (tous les NT hash et clés AES du domaine) et la clé krbtgt.",
    why: "Compromettre krbtgt permet de forger des tickets valides sans connaître aucun mot de passe utilisateur (Golden Ticket).",
  },
  ca01: {
    what: "Autorité de certification CORP-CA (AD CS).",
    crypto: "Signe les certificats avec sa clé privée [[rsa|priv_ca]] après vérification des droits d'inscription sur le modèle.",
    why: "Une CA dans NTAuthCertificates avec un modèle mal configuré permet d'obtenir un certificat au nom de n'importe qui (ESC1).",
  },
  partner: {
    what: "Domaine de confiance PARTNER.LOCAL.",
    crypto: "Les tickets de referral entre CORP.LOCAL et PARTNER.LOCAL sont chiffrés avec [[kerberos_overview|k_trust]], dérivée du mot de passe du trust.",
    why: "Une relation de confiance mal scopée étend la surface d'attaque au-delà d'un seul domaine.",
  },

  // --- Fonctions génériques --------------------------------------------------
  fn_hmac_md5: {
    what: "HMAC-MD5 : code d'authentification de message à clé, basé sur MD5.",
    crypto: "[[hmac|HMAC]](K, M) = MD5((K ⊕ opad) ‖ MD5((K ⊕ ipad) ‖ M)). Utilisé par NTLMv2 et RC4-HMAC Kerberos.",
    why: "MD5 est cassé pour la résistance aux collisions, mais HMAC-MD5 reste une PRF correcte : les deux usages sont différents.",
  },
  fn_pbkdf2: {
    what: "PBKDF2 : fonction d'étirement de clé à base de HMAC, répétée un grand nombre de fois.",
    crypto: "[[pbkdf2|PBKDF2]]-HMAC-SHA1(mot de passe, sel, 4096 itérations, longueur), RFC 8018, RFC 3962 pour Kerberos AES.",
    why: "Ralentit délibérément le cassage hors ligne d'un mot de passe capturé ; 4096 itérations est un choix daté de 2005.",
  },
  fn_e_kerberos: {
    what: "Fonction de chiffrement Kerberos générique E(K, ku, M).",
    crypto: "Combine confidentialité et intégrité : conf ‖ M chiffré, plus un HMAC tronqué (AES) ou un HMAC-MD5 (RC4), selon l'etype.",
    why: "Le key usage number (ku) change la clé dérivée même à partir de la même clé de base : un TGT et un AS-REP ne sont jamais interchangeables.",
  },
  fn_n_fold: {
    what: "n-fold : étire ou réduit une chaîne de bits à une longueur fixe.",
    crypto: "Replique l'entrée (rotations de 13 bits) jusqu'au ppcm des longueurs, puis addition en complément à un (RFC 3961 §5.1).",
    why: "Sert à transformer une constante courte comme \"kerberos\" en un bloc de la taille du chiffrement avant de l'utiliser avec DR/DK.",
  },

  // --- Champs génériques ------------------------------------------------------
  server_challenge: {
    what: "ServerChallenge : 8 octets aléatoires envoyés par le serveur dans le message CHALLENGE.",
    crypto: "Entre dans le calcul de NtChallengeResponse ; côté serveur, transmis au DC pour vérification (pass-through).",
    why: "Sans aléa frais à chaque session, un attaquant pourrait réutiliser une réponse capturée (attaque par rejeu).",
  },
  client_challenge: {
    what: "ClientChallenge : 8 octets aléatoires générés par le client.",
    crypto: "Entre dans NTProofStr (NTLMv2) et dans la dérivation ESS (NTLMv1-ESS) avec ServerChallenge.",
    why: "Empêche un serveur malhonnête de précalculer les réponses possibles à l'avance.",
  },
  target_info: {
    what: "TargetInfo : liste d'AV_PAIRs envoyée par le serveur (nom de domaine, nom de machine, horodatage…).",
    crypto: "Incluse dans le temp de NTLMv2 ; protège contre le relais en liant la réponse à une cible précise.",
    why: "Sans l'AV_PAIR d'horodatage, le serveur ne peut pas détecter un rejeu différé de la réponse.",
  },
};

// Note affichée au survol de la réponse calculée, dans les trois situations NTLM qui emploient
// DESL (variantes LM, NTLMv1 et NTLMv1-ESS). Mise ici plutôt que recopiée dans chaque scénario :
// c'est la même fonction, donc la même explication (§5.19).
export const DESL_NOTE =
  "DESL (« DES Long », MS-NLMP §6) : les 16 octets de la clé sont découpés en trois clés DES de 7 octets, la troisième n'a que 2 octets utiles, complétée de 5 octets nuls, qui chiffrent chacune le même bloc de 8 octets. Sortie : 24 octets.";

// Note affichée au survol des valeurs de la situation SAM : « F » et « V » apparaissaient dans
// les formules, les enveloppes et les valeurs calculées sans être expliqués nulle part (retour
// utilisateur du 5 décembre 2026). Ce ne sont pas des sigles, mais les noms de deux valeurs du
// registre. Leur structure binaire n'est pas publiée par Microsoft, d'où « contenu simplifié ».
export const SAM_FV_NOTE =
  "F et V sont les noms de deux valeurs du registre, pas des sigles : F est de longueur fixe (fixed) et porte les champs du domaine ou du compte, dont la clé du magasin chiffrée ; V est de longueur variable (variable) et porte le nom du compte et ses condensats. Microsoft ne publie pas leur structure binaire.";

// Les deux constantes de chaîne qui entrent dans le condensat de la clé de la SAM, notées Q et N
// dans la formule faute de place. Aucun sigle ne doit rester non développé là où il s'affiche
// (règle rappelée en session), et celles-ci sont publiques : elles sont écrites en clair dans le
// code de Windows, elles ne protègent rien, elles ne font que fixer la fonction.
export const SAM_QN_NOTE =
  "Q et N sont les deux chaînes constantes du code de Windows qui entrent dans ce condensat : Q = « !@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&% », N = « 0123456789012345678901234567890123456789 », chacune suivie d'un octet nul. Publiques, et sans rôle secret.";

// CRC32 apparaît dans la structure renvoyée par la réplication de l'annuaire (§15.4). Comme
// DESL ou F et V, c'est un sigle affiché à l'écran : il doit être développé là où il se lit, et
// surtout il faut dire ce qu'il n'est PAS, puisqu'il voisine avec de vraies fonctions de
// cryptographie dans la même formule.
export const CRC32_NOTE =
  "CRC32 (Cyclic Redundancy Check, 32 bits) est une somme de contrôle, pas une fonction cryptographique : quatre octets calculés sur la valeur, qui détectent une altération accidentelle (transmission, disque) et rien de plus. Elle ne protège contre personne : qui modifie la valeur recalcule le CRC. Ce qui protège ici, c'est le chiffrement sous la clé de session.";

export function glossaryEntry(id) {
  const g = GLOSSARY[id];
  if (!g) throw new Error(`glossaryEntry: id inconnu '${id}'`);
  return g;
}
