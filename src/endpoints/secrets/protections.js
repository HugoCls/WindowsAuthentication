// Mode « Protections » de l'endpoint Secrets (§19). Les quatre autres modes répondent à « où
// dort ce secret, et qu'est-ce qui le protège par construction ». Celui-ci répond à la question
// qu'on se pose juste après : qu'est-ce qu'on ajoute, et qu'est-ce que ça ferme vraiment.
//
// D'où la forme imposée de chaque fiche, et c'est tout l'intérêt du mode : `closes` et `leaves`
// ont le même poids, parce qu'une protection mal comprise donne un faux sentiment de sécurité,
// ce qui est pire que pas de protection du tout.
//
// Rien de cryptographique ici : aucune formule, aucune valeur calculée, aucune timeline. Il n'y
// a rien à chiffrer ni à déchiffrer, seulement des faits à mettre en regard. Les mécanismes, eux,
// restent dans les situations des quatre magasins (§15.1 à §15.4), que les liens « Voir » de
// chaque fiche pointent directement grâce au schéma d'adresse (§15.0).

export const SECRETS_PROTECTIONS = {
  mode: "protections",
  title: "Protections",
  intro: "Chaque fiche dit ce qu'elle ferme, ce qu'elle ne ferme pas, et ce qu'elle coûte.",

  // --- La matrice de couverture ---------------------------------------------------------
  //
  // Le premier élément de la page, et celui qui la justifie : aucune colonne n'est couverte par
  // une seule ligne. Une cellule absente vaut « ne ferme pas » ; une cellule déclarée porte
  // toujours sa justification, sinon elle ne serait qu'une opinion (§12).
  matrix: {
    lead: "Ce que chaque protection couvre, magasin par magasin.",
    columns: [
      { id: "lsass", label: "Mémoire de LSASS" },
      { id: "sam", label: "SAM" },
      { id: "lsa", label: "Secrets LSA" },
      { id: "cache", label: "Cache de domaine" },
      { id: "dpapi", label: "DPAPI utilisateur" },
      { id: "ntds", label: "NTDS.dit" },
    ],
    rows: [
      {
        card: "runasppl",
        cells: {
          lsass: { level: "full", note: "La mémoire du processus devient illisible pour un processus non protégé." },
        },
      },
      {
        card: "credential-guard",
        cells: {
          lsass: { level: "full", note: "Les secrets dérivés ne sont plus dans LSASS : un dump du processus ne les contient plus." },
        },
      },
      {
        card: "asr-lsass",
        cells: {
          lsass: { level: "partial", note: "Blocage au moment de l'ouverture du handle : efficace contre les outils connus, contournable par principe." },
        },
      },
      {
        card: "protected-users",
        cells: {
          lsass: { level: "partial", note: "Retire NTLM et RC4 à ce compte, donc la valeur de ce qu'on lirait en mémoire, mais la mémoire reste lisible." },
          cache: { level: "full", note: "Les identifiants d'un membre ne sont jamais mis en cache : il n'y a plus de vérificateur à casser." },
        },
      },
      {
        card: "gmsa",
        cells: {
          lsa: { level: "partial", note: "Supprime l'entrée _SC_<service> en clair, mais les autres secrets LSA de la machine restent là." },
        },
      },
      {
        card: "laps",
        cells: {
          sam: { level: "partial", note: "Le condensat volé ne vaut plus que pour cette machine : le rebond latéral tombe, pas le vol local." },
        },
      },
      {
        card: "bitlocker",
        cells: {
          sam: { level: "full", note: "Machine éteinte, les ruches ne se copient plus : c'est le prérequis à deux pièces qui disparaît." },
          lsa: { level: "full", note: "Même raison : la ruche SECURITY n'est plus lisible hors du système démarré." },
          cache: { level: "full", note: "Les entrées de cache vivent dans la ruche SECURITY, protégée avec le reste du volume." },
          dpapi: { level: "full", note: "Les fichiers de master key du profil sont sur le volume chiffré." },
          ntds: { level: "full", note: "Une copie à froid de NTDS.dit et de la ruche SYSTEM du DC devient impossible." },
        },
      },
      {
        card: "replication-rights",
        cells: {
          ntds: { level: "partial", note: "Ferme la voie DCSync, et elle seule : la voie du fichier copié ne passe par aucun droit d'annuaire." },
        },
      },
      {
        card: "cache-zero",
        cells: {
          cache: { level: "full", note: "Plus aucun vérificateur conservé : il n'y a littéralement plus rien à emporter." },
        },
      },
      {
        card: "dpapi-backup",
        cells: {
          dpapi: { level: "open", note: "Ce n'est pas une protection : cette clé ouvre la master key de n'importe quel utilisateur du domaine." },
        },
      },
    ],
    readings: [
      "Les deux protections les plus connues, RunAsPPL et Credential Guard, ne couvrent qu'une seule colonne : la mémoire.",
      "La seule ligne qui couvre presque tout est BitLocker, et seulement machine éteinte. Ce n'est pas celle à laquelle on pense pour protéger des identifiants.",
      "Protected Users et le cache à zéro ferment la même colonne par deux moyens opposés, l'un côté annuaire, l'autre côté machine.",
    ],
  },

  // --- Les fiches, par groupe ------------------------------------------------------------
  groups: [
    {
      id: "memoire",
      emoji: "🧠",
      accent: "#4C51BF",
      label: "Mémoire",
      hint: "ce qui protège les secrets des sessions ouvertes",
      cards: [
        {
          id: "runasppl",
          name: "RunAsPPL",
          emoji: "🛡️",
          what: "LSASS devient un processus protégé : les demandes de lecture de sa mémoire sont refusées aux processus qui ne le sont pas.",
          closes: [
            { label: "Lecture de la mémoire de LSASS par un outil ordinaire", keyId: "nt_alice" },
            { label: "Dump du processus, même avec le droit de débogage" },
          ],
          leaves: [
            { label: "Ruches SAM, SECURITY et SYSTEM sur le disque", keyId: "lsa_key" },
            { label: "Un pilote signé chargé par un administrateur, qui opère en noyau" },
            { label: "Un dump pris depuis un contexte noyau" },
          ],
          cost: "Les DLL et pilotes qui s'injectent dans LSASS doivent être signés Microsoft, ce qui casse certains agents tiers anciens.",
          where: "Valeur RunAsPPL sous HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa, avec un verrou UEFI possible pour empêcher de la retirer par simple écriture de registre.",
          see: [
            { endpoint: "secrets", scenario: "secrets-lsa-repos", label: "Secrets LSA au repos" },
          ],
        },
        {
          id: "credential-guard",
          name: "Credential Guard",
          emoji: "⬢",
          what: "Les secrets dérivés des identifiants quittent LSASS pour un processus isolé par l'hyperviseur, qui les utilise sans jamais les rendre.",
          closes: [
            { label: "Extraction du NT hash des sessions ouvertes", keyId: "nt_alice" },
            { label: "Extraction des clés Kerberos des sessions ouvertes", keyId: "aes256_alice" },
            { label: "Pass-the-Hash et Overpass-the-Hash depuis la mémoire de cette machine" },
          ],
          leaves: [
            { label: "Secrets LSA du disque, $MACHINE.ACC et DPAPI_SYSTEM compris", keyId: "lsa_key" },
            { label: "Vérificateurs de cache de domaine", keyId: "dcc" },
            { label: "NTDS.dit sur un contrôleur de domaine", keyId: "pek" },
            { label: "L'usage des identifiants dans la session : ce qui est empêché, c'est l'extraction de la matière clé, pas l'authentification au nom de l'utilisateur depuis la machine compromise" },
          ],
          cost: "Virtualisation et démarrage sécurisé requis. NTLMv1 et certains modes de délégation sont refusés. Non pris en charge sur un contrôleur de domaine. Son activation par défaut dépend de l'édition et de la version de Windows, à vérifier sur la machine visée.",
          where: "Stratégie de groupe de sécurité de l'appareil, ou valeur LsaCfgFlags sous HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa.",
          see: [
            { endpoint: "secrets", scenario: "secrets-lsa-repos", label: "Secrets LSA au repos" },
            { endpoint: "authentification", scenario: "ntlm-pass-the-hash", label: "Pass-the-Hash" },
          ],
        },
        {
          id: "asr-lsass",
          name: "Règle ASR sur LSASS",
          emoji: "🚫",
          what: "Une règle de réduction de surface d'attaque de Defender qui bloque l'ouverture d'un handle sur le processus LSASS.",
          closes: [
            { label: "Les outils de dump connus, au moment où ils demandent le handle" },
          ],
          leaves: [
            { label: "Rien structurellement : les secrets restent exactement là où ils étaient", keyId: "nt_alice" },
            { label: "Les ruches sur le disque, qui ne concernent pas le processus" },
          ],
          cost: "Faux positifs sur des outils d'administration légitimes, d'où le passage par un mode audit avant le blocage.",
          where: "Règles de réduction de surface d'attaque de Microsoft Defender, règle de vol d'identifiants depuis le sous-système d'autorité de sécurité locale.",
          note: "La fiche existe parce que cette règle est souvent présentée comme l'équivalent des deux précédentes. C'est une couche de blocage et de détection, pas une protection cryptographique : elle ne change pas où vivent les secrets.",
          see: [
            { endpoint: "secrets", scenario: "secrets-lsa-repos", label: "Secrets LSA au repos" },
          ],
        },
      ],
    },
    {
      id: "identifiants",
      emoji: "🔐",
      accent: "#5C6B1F",
      label: "Identifiants",
      hint: "ce qui change la valeur de ce qu'on peut voler",
      cards: [
        {
          id: "protected-users",
          name: "Protected Users",
          emoji: "👤",
          what: "Un groupe d'annuaire qui retire à ses membres les protocoles et les chiffrements faibles, et interdit la mise en cache de leurs identifiants.",
          closes: [
            { label: "NTLM, RC4 et DES pour ce compte", keyId: "nt_alice" },
            { label: "Mise en cache de ses identifiants sur une machine", keyId: "dcc" },
            { label: "Sa délégation, sous toutes les formes" },
          ],
          leaves: [
            { label: "Les secrets de la machine, qui ne sont pas les identifiants de ce compte", keyId: "pwd_machine" },
            { label: "La lecture de la mémoire de LSASS, qui reste possible" },
          ],
          cost: "Compatibilité réduite, et le membre ne peut plus ouvrir de session hors réseau puisqu'il n'y a plus de cache. TGT de quatre heures non renouvelable.",
          where: "Appartenance au groupe Protected Users du domaine, ou drapeau équivalent sur le compte.",
          note: "Décrit en détail du côté de l'endpoint Authentification, où l'on voit le KDC refuser une demande RC4 : cette fiche renvoie plutôt que de redire, pour qu'il n'y ait qu'une source par fait.",
          see: [
            { endpoint: "authentification", scenario: "kerberos-tgt-logon", label: "Ouverture de session : le TGT" },
            { endpoint: "authentification", scenario: "kerberos-unconstrained", label: "Délégation non contrainte" },
            { endpoint: "secrets", scenario: "secrets-lsa-cache", label: "Cache de domaine" },
          ],
        },
        {
          id: "gmsa",
          name: "Comptes de service gérés",
          emoji: "🔑",
          what: "Le mot de passe du compte de service n'est plus choisi ni rangé par la machine : il est dérivé à la demande depuis l'annuaire par les machines autorisées.",
          closes: [
            { label: "L'entrée _SC_<service> en clair dans les secrets LSA", keyId: "pwd_machine" },
            { label: "Le même mot de passe de service réutilisé sur cinquante serveurs" },
          ],
          leaves: [
            { label: "La clé Kerberos du compte de service, qui vit dans l'annuaire", keyId: "k_svc" },
            { label: "La demande d'un ticket pour son SPN : le Kerberoasting reste possible, mais le mot de passe est long et aléatoire, donc le cassage devient irréaliste" },
          ],
          cost: "L'application doit savoir fonctionner avec un tel compte.",
          where: "Création du compte dans l'annuaire, puis autorisation des machines qui peuvent récupérer son mot de passe.",
          see: [
            { endpoint: "secrets", scenario: "secrets-lsa-repos", label: "Secrets LSA au repos" },
            { endpoint: "authentification", scenario: "kerberos-kerberoasting", label: "Kerberoasting" },
          ],
        },
        {
          id: "laps",
          name: "Mots de passe locaux gérés",
          emoji: "🎲",
          what: "Le mot de passe de l'administrateur local est tiré au hasard par machine, et renouvelé automatiquement.",
          closes: [
            { label: "Le rebond latéral avec un condensat d'administrateur local volé", keyId: "nt_alice" },
          ],
          leaves: [
            { label: "Le vol du condensat sur la machine elle-même, qui reste valable pour cette machine", keyId: "store_key_sam" },
          ],
          cost: "Il faut un endroit sûr pour conserver les mots de passe, et des droits de lecture correctement restreints sur cet endroit.",
          where: "Stratégie dédiée, le mot de passe étant conservé dans l'annuaire avec des droits de lecture explicites.",
          see: [
            { endpoint: "secrets", scenario: "secrets-sam-stockage", label: "Stockage d'un compte local" },
            { endpoint: "authentification", scenario: "ntlm-smb-local", label: "Accès avec un compte local" },
          ],
        },
      ],
    },
    {
      id: "disque",
      emoji: "🗄️",
      accent: "#7A5230",
      label: "Disque et annuaire",
      hint: "ce qui protège les fichiers et les voies d'accès",
      cards: [
        {
          id: "bitlocker",
          name: "BitLocker",
          emoji: "💽",
          what: "Le volume entier est chiffré, donc les fichiers qui portent les magasins ne se lisent plus en dehors du système démarré.",
          closes: [
            { label: "La copie à froid des ruches SAM, SECURITY et SYSTEM", keyId: "bootkey" },
            { label: "La copie à froid de NTDS.dit et de la ruche SYSTEM du DC", keyId: "pek" },
            { label: "Les fichiers de master key du profil", keyId: "dpapi_mk" },
          ],
          leaves: [
            { label: "Tout, pendant que le système tourne : le volume est alors déchiffré" },
            { label: "Un cliché de volume pris en ligne, qui reste exploitable" },
            { label: "La mémoire de LSASS, qui n'est pas sur le disque", keyId: "nt_alice" },
          ],
          cost: "Gestion des clés de récupération, et dépendance au matériel de la machine.",
          where: "Chiffrement du volume système, scellé au TPM.",
          note: "C'est la seule protection de cette liste qui s'attaque au prérequis à deux pièces montré dans les situations SAM et NTDS.dit, et elle ne vaut que machine éteinte.",
          see: [
            { endpoint: "secrets", scenario: "secrets-sam-stockage", label: "Stockage d'un compte local" },
            { endpoint: "secrets", scenario: "secrets-ntds-fichier", label: "Accès au fichier NTDS.dit" },
          ],
        },
        {
          id: "replication-rights",
          name: "Droits de réplication",
          emoji: "📋",
          what: "Les deux droits étendus qui permettent de demander les attributs secrets de l'annuaire ne sont laissés qu'à ceux qui en ont besoin.",
          closes: [
            { label: "La voie DCSync, qui ne repose que sur ces droits", keyId: "nt_alice" },
          ],
          leaves: [
            { label: "La voie du fichier copié, qui ne passe par aucun droit d'annuaire", keyId: "pek" },
            { label: "Les comptes qui détiennent ces droits par appartenance légitime" },
          ],
          cost: "Aucun, en dehors du travail d'audit : il faut savoir qui les détient, y compris par héritage d'ACE.",
          where: "Descripteur de sécurité de la tête de domaine, droits de réplication des changements et de leur totalité.",
          note: "C'est le seul endroit de cet endpoint où la protection n'est pas cryptographique mais une liste de droits, donc une chose qui s'audite au lieu de se casser.",
          see: [
            { endpoint: "secrets", scenario: "secrets-ntds-dcsync", label: "Accès via DCSync" },
          ],
        },
        {
          id: "cache-zero",
          name: "Cache de domaine à zéro",
          emoji: "🗑️",
          what: "La machine ne conserve plus aucun vérificateur d'ouverture de session.",
          closes: [
            { label: "Le cassage hors ligne des vérificateurs : il n'y a plus rien à emporter", keyId: "dcc" },
          ],
          leaves: [
            { label: "Tous les autres secrets de la machine", keyId: "lsa_key" },
          ],
          cost: "Plus d'ouverture de session de domaine quand le contrôleur est injoignable, ce qui est inapplicable sur un portable.",
          where: "Nombre d'ouvertures de session à conserver en cache, ramené à zéro par stratégie.",
          see: [
            { endpoint: "secrets", scenario: "secrets-lsa-cache", label: "Cache de domaine" },
          ],
        },
      ],
    },
    {
      id: "fauxamis",
      emoji: "⚠️",
      accent: "#9B3B3B",
      label: "Faux amis",
      hint: "ce qu'on croit protégé et qui ne l'est pas contre ceci",
      cards: [
        {
          id: "dpapi-backup",
          name: "Sauvegarde DPAPI du domaine",
          emoji: "🔓",
          what: "Chaque master key d'utilisateur est aussi chiffrée pour la clé publique du contrôleur de domaine, afin qu'un administrateur puisse récupérer les données d'un utilisateur qui a oublié son mot de passe.",
          closes: [],
          leaves: [
            { label: "Toutes les données protégées de n'importe quel utilisateur du domaine", keyId: "dpapi_mk" },
            { label: "Sans aucun accès à la machine de l'utilisateur, ni à son mot de passe", keyId: "dpapi_backup" },
          ],
          cost: "Ce n'est pas un réglage à désactiver : c'est une fonctionnalité de récupération, et l'alternative est de perdre définitivement les données en cas de réinitialisation de mot de passe.",
          where: "Secrets LSA des contrôleurs de domaine, entrées de clé de sauvegarde.",
          note: "La fiche figure dans cette liste parce que celui qui cherche « comment je protège DPAPI » doit tomber sur cette information : la porte la plus discrète est côté contrôleur de domaine, et aucune des protections de cette page ne la ferme.",
          see: [
            { endpoint: "secrets", scenario: "secrets-dpapi-masterkey", label: "Protection d'une donnée" },
          ],
        },
      ],
    },
  ],
};
