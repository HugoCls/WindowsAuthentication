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

  // --- La matrice de couverture ---------------------------------------------------------
  //
  // Le premier élément de la page, et celui qui la justifie : aucune colonne n'est couverte par
  // une seule ligne. Une cellule absente vaut « ne ferme pas » ; une cellule déclarée porte
  // toujours sa justification, sinon elle ne serait qu'une opinion (§12).
  matrix: {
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
          lsass: { level: "full", note: "La mémoire du processus devient *illisible* pour un processus non protégé." },
        },
      },
      {
        card: "credential-guard",
        cells: {
          lsass: { level: "full", note: "Les secrets dérivés ne sont *plus* dans LSASS : un dump du processus ne les contient plus." },
        },
      },
      {
        card: "asr-lsass",
        cells: {
          lsass: { level: "partial", note: "Blocage au moment de l'ouverture du handle : efficace contre `mimikatz`, `procdump` ou `comsvcs.dll` *tels quels*, contournable par principe." },
        },
      },
      {
        card: "protected-users",
        cells: {
          lsass: { level: "partial", note: "Retire NTLM et RC4 à ce compte, donc la valeur de ce qu'on lirait en mémoire, mais la mémoire reste lisible." },
          cache: { level: "full", note: "Les identifiants d'un membre ne sont *jamais* mis en cache : il n'y a plus de vérificateur à casser." },
        },
      },
      {
        card: "gmsa",
        cells: {
          lsa: { level: "partial", note: "Supprime l'entrée `_SC_<service>` en clair, mais les autres secrets LSA de la machine restent là." },
        },
      },
      {
        card: "laps",
        cells: {
          sam: { level: "partial", note: "Le condensat volé ne vaut plus que pour cette machine : le rebond latéral tombe, *pas* le vol local." },
        },
      },
      {
        card: "bitlocker",
        cells: {
          sam: { level: "full", note: "*Machine éteinte*, les ruches ne se copient plus : c'est le prérequis à deux pièces qui disparaît." },
          lsa: { level: "full", note: "Même raison : la ruche SECURITY n'est plus lisible hors du système démarré." },
          cache: { level: "full", note: "Les entrées de cache vivent dans la ruche SECURITY, protégée avec le reste du volume." },
          dpapi: { level: "full", note: "Les fichiers de master key du profil sont sur le volume chiffré." },
          ntds: { level: "full", note: "Une copie à froid de NTDS.dit et de la ruche SYSTEM du DC devient impossible." },
        },
      },
      {
        card: "replication-rights",
        cells: {
          ntds: { level: "partial", note: "Ferme la voie DCSync, *et elle seule* : la voie du fichier copié ne passe par aucun droit d'annuaire." },
        },
      },
      {
        card: "cache-zero",
        cells: {
          cache: { level: "full", note: "Plus aucun vérificateur conservé : il n'y a *littéralement* plus rien à emporter." },
        },
      },
    ],
    readings: [
      "Les deux protections les plus connues, **RunAsPPL** et **Credential Guard**, ne couvrent qu'une seule colonne : la mémoire.",
      "La seule ligne qui couvre presque tout est **BitLocker**, et seulement *machine éteinte*. Ce n'est *pas* celle à laquelle on pense pour protéger des identifiants.",
      "**Protected Users** et le **cache à zéro** ferment la même colonne par deux moyens opposés, l'un côté annuaire, l'autre côté machine.",
    ],
  },

  // --- La seconde matrice : Par où on lit la mémoire --------------------------------------
  //
  // Elle répond à la question qu'on se pose juste après avoir lu les fiches : est-ce que RunAsPPL
  // ferme vraiment la lecture de LSASS, et que reste-t-il sous Credential Guard ? Les lignes sont
  // les méthodes, les colonnes les protections. Pas de jauge ici : une case « ferme en partie »
  // (Credential Guard) ne veut pas dire que la méthode échoue, mais qu'elle rapporte beaucoup
  // moins, et une jauge la compterait comme un demi-blocage (§24).
  methodMatrix: {
    title: "Protections contre la lecture de LSASS",
    rowHeader: "Méthode",
    gauges: false,
    columns: [
      { id: "ppl", label: "RunAsPPL" },
      { id: "credguard", label: "Credential Guard" },
      { id: "hvci", label: "HVCI (pilotes signés)" },
    ],
    rows: [
      {
        method: "Minidump par l'API",
        cells: {
          ppl: { level: "full", note: "L'ouverture du handle sur un processus protégé échoue, donc le fichier ne se fait pas." },
          credguard: { level: "partial", note: "Le fichier se fait quand même, mais il ne contient plus les secrets de session." },
        },
      },
      {
        method: "Lecture directe des structures",
        cells: {
          ppl: { level: "full", note: "Même raison, sans handle sur le processus il n'y a rien à parcourir." },
          credguard: { level: "partial", note: "La lecture réussit, elle ne trouve plus les secrets de session." },
        },
      },
      {
        method: "Pilote noyau",
        cells: {
          credguard: { level: "partial", note: "Même par le noyau, les secrets de session ne sont plus dans LSASS." },
          hvci: { level: "full", note: "Seuls des pilotes signés et conformes se chargent, la voie du pilote se referme." },
        },
      },
      {
        method: "Un processus signé écrit le dump",
        cells: {
          credguard: { level: "partial", note: "Le dump est écrit, mais vide des secrets de session." },
        },
      },
      {
        method: "À distance",
        cells: {
          ppl: { level: "full", note: "Le handle est demandé à distance, il échoue de la même façon." },
          credguard: { level: "partial", note: "Le dump rapatrié ne contient plus les secrets de session." },
        },
      },
      {
        method: "Par le mécanisme de crash",
        cells: {
          ppl: { level: "full", note: "Le service de rapport d'erreurs n'obtient pas non plus le handle d'un processus protégé." },
          credguard: { level: "partial", note: "Le dump écrit par le service ne contient plus les secrets de session." },
        },
      },
    ],
    readings: [
      "**RunAsPPL** ferme les méthodes qui passent *par un handle sur le processus* : le minidump, la lecture directe, le dump à distance et celui écrit par le mécanisme de crash. Il ne ferme ni celles qui passent par le noyau, ni celle où un processus Microsoft écrit le dump à notre place.",
      "**Credential Guard** ne ferme aucune méthode : il ne bloque *pas* la lecture, il fait que ce n'est plus là. Toutes ces méthodes réussissent, et rapportent beaucoup moins.",
      "Aucune de ces protections **ne touche la ruche SECURITY** : `DPAPI_SYSTEM`, `$MACHINE.ACC` et les autres secrets LSA restent lisibles pour qui a SYSTEM (fiche « Secrets LSA du disque »).",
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
          what: "LSASS devient un **processus protégé** : les demandes de lecture de sa mémoire sont refusées aux processus qui ne le sont pas.",
          closes: [
            { label: "Lecture de la mémoire de LSASS par un [[hackndo_lsass|outil de dump]] : `mimikatz`, `procdump`", keyId: "nt_alice" },
            { label: "Dump du processus (`comsvcs.dll`, gestionnaire des tâches), *même* avec le droit de débogage" },
          ],
          leaves: [
            { label: "Ruches SAM, SECURITY et SYSTEM sur le disque", keyId: "lsa_key" },
            { label: "**Un pilote signé** chargé par un administrateur, qui opère en noyau" },
            { label: "Un dump pris depuis un contexte noyau" },
          ],
          cost: "Les DLL et pilotes qui s'injectent dans LSASS doivent être signés Microsoft, ce qui casse certains agents tiers anciens.",
          where: "Valeur `RunAsPPL` sous `HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa`, avec un verrou UEFI possible pour empêcher de la retirer par simple écriture de registre.",
          note: "La valeur `RunAsPPL` (ruche Lsa) :\n• `0x02` : LSASS protégé, réglage dans le registre seul, qu'on désactive en le remettant à `0` puis en redémarrant.\n• `0x01` : même protection, **verrouillée par une variable UEFI**. Remettre le registre à `0` ne suffit plus, le firmware la restaure, il faut d'abord effacer cette variable UEFI depuis un outil de configuration signé par Microsoft, amorcé avant le système, puis repasser `RunAsPPL` à `0`.",
          see: [
            { endpoint: "secrets", scenario: "secrets-lsa-repos", label: "Secrets LSA au repos" },
          ],
        },
        {
          id: "credential-guard",
          name: "Credential Guard",
          emoji: "⬢",
          what: "Les secrets dérivés des identifiants quittent LSASS pour un **processus isolé par l'hyperviseur**, qui les utilise sans jamais les rendre.",
          closes: [
            { label: "Extraction du NT hash des sessions ouvertes", keyId: "nt_alice" },
            { label: "Extraction des clés Kerberos des sessions ouvertes", keyId: "aes256_alice" },
            { label: "Pass-the-Hash et Overpass-the-Hash depuis la mémoire de cette machine" },
          ],
          leaves: [
            { label: "**Secrets LSA du disque**, `$MACHINE.ACC` et `DPAPI_SYSTEM` compris", keyId: "lsa_key" },
            { label: "Vérificateurs de cache de domaine", keyId: "dcc" },
            { label: "NTDS.dit sur un contrôleur de domaine", keyId: "pek" },
            { label: "L'usage des identifiants dans la session : ce qui est empêché, c'est l'extraction de la matière clé, *pas* l'authentification au nom de l'utilisateur depuis la machine compromise" },
          ],
          cost: "Virtualisation et démarrage sécurisé requis. NTLMv1 et certains modes de délégation sont refusés. Non pris en charge sur un contrôleur de domaine. Son activation par défaut dépend de l'édition et de la version de Windows, à vérifier sur la machine visée.",
          where: "Stratégie de groupe de sécurité de l'appareil, ou valeur `LsaCfgFlags` sous `HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa`.",
          see: [
            { endpoint: "secrets", scenario: "secrets-lsa-repos", label: "Secrets LSA au repos" },
            { endpoint: "authentification", scenario: "ntlm-pass-the-hash", label: "Pass-the-Hash" },
          ],
        },
        {
          id: "asr-lsass",
          name: "Règle ASR sur LSASS",
          emoji: "🚫",
          what: "Une règle de réduction de surface d'attaque de Defender qui **bloque l'ouverture d'un handle** sur le processus LSASS.",
          closes: [
            { label: "`mimikatz`, `procdump` et `comsvcs.dll`, au moment où ils demandent le handle" },
          ],
          leaves: [
            { label: "**Rien structurellement** : les secrets restent *exactement* là où ils étaient", keyId: "nt_alice" },
            { label: "Les ruches sur le disque, qui ne concernent pas le processus" },
          ],
          cost: "Faux positifs sur des outils d'administration légitimes, d'où le passage par un mode audit avant le blocage.",
          where: "Règles de réduction de surface d'attaque de Microsoft Defender, règle de vol d'identifiants depuis le sous-système d'autorité de sécurité locale.",
          note: "La fiche existe parce que cette règle est souvent présentée comme l'équivalent des deux précédentes. C'est **une couche de blocage et de détection, pas une protection cryptographique** : elle ne change pas où vivent les secrets.",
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
          what: "Un groupe LDAP qui retire à ses membres les **protocoles et chiffrements faibles**, et **interdit la mise en cache** de leurs identifiants.",
          closes: [
            { label: "**NTLM, RC4 et DES** pour ce compte", keyId: "nt_alice" },
            { label: "Mise en cache de ses identifiants sur une machine", keyId: "dcc" },
            { label: "Sa délégation, sous toutes les formes" },
          ],
          leaves: [
            { label: "Les secrets de la machine, qui ne sont pas les identifiants de ce compte", keyId: "pwd_machine" },
            { label: "La lecture de la mémoire de LSASS, qui reste possible" },
          ],
          cost: "Compatibilité réduite, et le membre ne peut plus ouvrir de session *hors réseau* puisqu'il n'y a plus de cache. **TGT de quatre heures non renouvelable.**",
          where: "Appartenance au groupe `Protected Users` du domaine. Sur un compte, c'est l'attribut `memberOf` qui le dit : il contient le DN du groupe, qu'on repère par son **RID 525** plutôt que par son nom, traduit selon la langue de l'annuaire. C'est un lien inverse : il ne montre *ni* le groupe primaire, *ni* une appartenance par imbrication.",
          note: "Décrit en détail du côté de l'endpoint Authentification, où l'on voit le KDC refuser une demande RC4 : cette fiche renvoie plutôt que de redire, pour qu'il n'y ait qu'une source par fait.",
          see: [
            { endpoint: "authentification", scenario: "kerberos-tgt-logon", label: "Ouverture de session : le TGT" },
            { endpoint: "authentification", scenario: "kerberos-unconstrained", label: "Délégation non contrainte" },
            { endpoint: "secrets", scenario: "secrets-lsa-cache", label: "Cache de domaine" },
          ],
        },
        {
          id: "gmsa",
          name: "gMSA : comptes de service gérés",
          emoji: "🔑",
          what: "Le mot de passe du compte de service n'est plus choisi ni rangé par la machine : il est **dérivé à la demande depuis l'annuaire** par les machines autorisées.",
          closes: [
            { label: "L'entrée `_SC_<service>` en clair dans les secrets LSA", keyId: "pwd_machine" },
            { label: "Le même mot de passe de service réutilisé sur cinquante serveurs" },
          ],
          leaves: [
            { label: "La clé Kerberos du compte de service, qui vit dans l'annuaire", keyId: "k_svc" },
            { label: "La demande d'un ticket pour son SPN : **le Kerberoasting reste possible**, mais le mot de passe est long et aléatoire, donc le cassage devient *irréaliste*" },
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
          name: "LAPS : mots de passe locaux gérés",
          emoji: "🎲",
          what: "Le compte **Administrateur local** reçoit un mot de passe différent sur chaque poste, tiré au hasard et renouvelé automatiquement.",
          closes: [
            { label: "Le **rebond latéral** avec un condensat d'administrateur local volé", keyId: "nt_alice" },
            { label: "Le **même** mot de passe d'administration local sur tout le parc", keyId: "pwd_laps" },
          ],
          leaves: [
            { label: "Le vol du condensat sur la machine elle-même, qui reste valable *pour cette machine*", keyId: "store_key_sam" },
            { label: "La lecture de l'attribut par qui a le droit sur l'objet : une ACE **All extended rights** sur une unité d'organisation les rend *tous*", keyId: "pwd_laps" },
            { label: "Le mot de passe part dans l'annuaire, et le PEK **ne le chiffre pas** : seul `msLAPS-EncryptedPassword` le scelle pour un groupe", keyId: "pek" },
          ],
          cost: "Il faut poser, restreindre et **auditer** le droit de lecture sur l'attribut, puisque c'est lui qui garde le secret. Le chiffrement, lui, demande un *niveau fonctionnel de domaine* Windows Server 2016 ou supérieur.",
          where: "Stratégie Windows LAPS, intégrée au système depuis 2023, après extension du schéma. Le mot de passe vit dans `msLAPS-EncryptedPassword` (ou `msLAPS-Password` en clair, `ms-Mcs-AdmPwd` pour l'ancien produit), sur l'objet ordinateur du poste.",
          note: "À ne pas confondre avec le mot de passe du **compte d'ordinateur** (`$MACHINE.ACC`), que Windows tire déjà au hasard et renouvelle tous les 30 jours, *avec ou sans* LAPS. LAPS ne gère que des comptes **locaux**, celui d'administration en premier : ce sont eux, et eux seuls, qui portaient le même mot de passe sur tout le parc.",
          see: [
            { endpoint: "secrets", scenario: "secrets-ntds-laps", label: "LAPS dans l'annuaire" },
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
          what: "**Le volume entier est chiffré**, donc les fichiers qui portent les magasins ne se lisent plus en dehors du système démarré.",
          closes: [
            { label: "La copie à froid des ruches SAM, SECURITY et SYSTEM", keyId: "bootkey" },
            { label: "La copie à froid de NTDS.dit et de la ruche SYSTEM du DC", keyId: "pek" },
            { label: "Les fichiers de master key du profil", keyId: "dpapi_mk" },
          ],
          leaves: [
            { label: "Tout, *pendant que le système tourne* : le volume est alors déchiffré" },
            { label: "Un cliché de volume pris en ligne, qui reste exploitable" },
            { label: "La mémoire de LSASS, qui n'est pas sur le disque", keyId: "nt_alice" },
          ],
          cost: "Gestion des clés de récupération, et dépendance au matériel de la machine.",
          where: "Chiffrement du volume système, scellé au TPM.",
          note: "C'est la seule protection de cette liste qui s'attaque au **prérequis à deux pièces** montré dans les situations SAM et NTDS.dit, et elle ne vaut que *machine éteinte*.",
          see: [
            { endpoint: "secrets", scenario: "secrets-sam-stockage", label: "Stockage d'un compte local" },
            { endpoint: "secrets", scenario: "secrets-ntds-fichier", label: "Accès au fichier NTDS.dit" },
          ],
        },
        {
          id: "replication-rights",
          name: "Droits de réplication",
          emoji: "📋",
          what: "Les deux droits étendus qui permettent de demander les attributs secrets de l'annuaire, `DS-Replication-Get-Changes` et `DS-Replication-Get-Changes-All`, ne sont détenus par défaut que par les administrateurs du domaine et les comptes d'ordinateur des contrôleurs.",
          closes: [
            { label: "La voie **DCSync**, qui ne repose que sur ces droits", keyId: "nt_alice" },
          ],
          leaves: [
            { label: "**La voie du fichier copié**, qui ne passe par aucun droit d'annuaire", keyId: "pek" },
            { label: "Les comptes qui détiennent ces droits par appartenance légitime" },
          ],
          cost: "Aucun, en dehors du travail d'audit : il faut savoir qui les détient, y compris par héritage d'ACE.",
          where: "Descripteur de sécurité de la tête de domaine : ces deux droits étendus y sont accordés nommément, à un compte ou à un groupe, *souvent* par héritage d'ACE.",
          note: "C'est le seul endroit de cet endpoint où la protection n'est pas cryptographique mais une liste de droits, donc une chose qui s'audite au lieu de se casser.",
          see: [
            { endpoint: "secrets", scenario: "secrets-ntds-dcsync", label: "Accès via DCSync" },
          ],
        },
        {
          id: "cache-zero",
          name: "Cache de domaine à zéro",
          emoji: "🗑️",
          what: "La machine ne conserve plus **aucun vérificateur d'ouverture de session** : `CachedLogonsCount` est ramené à zéro.",
          closes: [
            { label: "Le cassage hors ligne des vérificateurs : il n'y a plus rien à emporter", keyId: "dcc" },
          ],
          leaves: [
            { label: "Tous les autres secrets de la machine", keyId: "lsa_key" },
          ],
          cost: "**Plus d'ouverture de session de domaine quand le contrôleur est injoignable**, ce qui est *inapplicable* sur un portable.",
          where: "Le réglage de sécurité « nombre d'ouvertures de session précédentes à mettre en cache », autrement dit `CachedLogonsCount`, ramené à zéro par stratégie de groupe.",
          see: [
            { endpoint: "secrets", scenario: "secrets-lsa-cache", label: "Cache de domaine" },
          ],
        },
      ],
    },
  ],
};
