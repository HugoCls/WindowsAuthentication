// Carte des magasins de secrets (§17) : les données de l'étape intermédiaire de l'endpoint
// Secrets Windows. Un objet en volume par magasin, flottant dans une scène, et ce qu'il garde.
//
// Rien de cryptographique ici : les formules, les clés et les calculs restent dans les situations
// (§15.1 à §15.4). Cette carte répond à deux questions posées avant d'ouvrir un schéma, « qu'est-ce
// qu'il y a dans ce magasin » et « où ça vit exactement », et elle sert de sélecteur.
//
// Depuis la révision du 11 décembre 2026 (§17), la scène ne porte aucun texte en dehors des noms
// des magasins : tout ce qui suit s'affiche au survol ou au focus de l'objet concerné.
//
// Les lignes marquées `outside` sont la pièce qui n'appartient pas à ce magasin mais sans laquelle
// il ne s'ouvre pas : c'est le message répété de l'endpoint (une ruche seule ne vaut rien, §15.1).
//
// `pos` est la place de l'objet dans la scène, en pourcentage de sa largeur et de sa hauteur : les
// trois magasins de la machine occupent la gauche et le centre, celui du contrôleur de domaine
// flotte seul à droite, pour que le regroupement se voie sans qu'aucune étiquette le dise.

export const SECRETS_MAP = {
  title: "Où dorment les secrets",
  intro: "Survole un magasin pour voir ce qu'il garde, clique pour ouvrir son schéma.",
  // Sur un écran tactile, il n'y a pas de survol : le premier appui montre ce que garde le
  // magasin, le second ouvre son schéma (§17.4, passe mobile du 12 décembre 2026).
  introTouch: "Touche un magasin pour voir ce qu'il garde, touche-le encore pour ouvrir son schéma.",

  // Les routes entre magasins (§17) : ce qui circule réellement de l'un à l'autre, dessiné comme
  // les lignes d'une carte spatiale. Chacune dit une dépendance vraie, pas un trait décoratif,
  // et s'explique au survol. `bow` courbe la route : toutes du même côté, pour que le réseau se
  // lise comme un plan et non comme un écheveau.
  links: [
    {
      from: "sam",
      to: "lsa",
      label: "Le même bootkey",
      note: "La clé de la SAM et la clé des secrets LSA sont chiffrées sous la même clé de démarrage, lue dans la ruche SYSTEM : une seule pièce ouvre les deux magasins.",
    },
    {
      from: "lsa",
      to: "dpapi",
      label: "DPAPI_SYSTEM, à la place du mot de passe",
      note: "Une master key s'ouvre à partir du mot de passe de son propriétaire. La machine n'en a pas : pour ses propres master keys, celles de S-1-5-18, c'est le secret LSA DPAPI_SYSTEM (2 × 20 octets) qui prend exactement cette place. Lire les secrets LSA revient donc à ouvrir les blobs de la machine.",
    },
    {
      from: "lsa",
      to: "ntds",
      label: "Le compte d'ordinateur",
      note: "$MACHINE.ACC est le mot de passe d'un compte du domaine comme un autre : il dort ici, dans les secrets LSA du poste, et là-bas, dans NTDS.dit.",
    },
    {
      from: "dpapi",
      to: "ntds",
      label: "La sauvegarde du domaine",
      note: "Chaque master key est aussi chiffrée pour le contrôleur de domaine : sa clé de sauvegarde rouvre les données protégées de n'importe quel utilisateur, sans toucher à son poste.",
    },
    {
      from: "sam",
      to: "ntds",
      label: "Les deux mêmes couches",
      note: "Un condensat y est protégé de la même façon des deux côtés : une clé de magasin (hbootkey ou PEK), puis une clé DES dérivée du RID, qui n'ajoute aucun secret.",
    },
  ],

  zones: [
    {
      id: "poste",
      label: "Sur la machine",
      hint: "ce qu'un poste garde pour lui-même, avec ou sans réseau",
      stores: ["sam", "lsa", "dpapi"],
    },
    {
      id: "dc",
      label: "Sur le contrôleur de domaine",
      hint: "les secrets de tous les comptes du domaine, dans un seul fichier",
      stores: ["ntds"],
    },
  ],

  stores: {
    // Statut spécial (§19.2) : ce n'est pas un magasin. Il ne garde aucun secret, il n'est ni sur
    // la machine ni sur le contrôleur, et ce n'est pas un lieu. Une cinquième forme flottante
    // ferait donc croire à un cinquième magasin. D'où `kind: "overlay"` : un bandeau large posé
    // SUR la scène, qui englobe les quatre objets au lieu de se ranger à côté d'eux, sans volume
    // ni balancement, pour qu'on voie tout de suite qu'il n'est pas de la même nature.
    protections: {
      kind: "overlay",
      mode: "protections",
      name: "Protections",
      emoji: "🛡️",
      tagline: "Ce qui s'ajoute par-dessus, et ce que ça ferme vraiment",
      subtitle:
        "Les protections qu'on ajoute aux magasins : [[ms_lsa_protection|RunAsPPL]], [[ms_cred_guard_how|Credential Guard]], et sept autres.",
      where:
        "nulle part en particulier : ce ne sont pas des lieux mais des réglages, sur la machine, dans l'annuaire ou sur le volume.",
      covers: ["sam", "lsa", "dpapi", "ntds"],
      // Noms flottants sur le bouclier (§26), comme les etiquettes du coffre en verre du LSA :
      // trois protections qui donnent le ton, pas la liste exhaustive (celle-ci est dans les fiches).
      floats: ["RunAsPPL", "Credential Guard", "gMSA"],
    },

    sam: {
      mode: "sam",
      name: "SAM",
      shape: "drawers",
      chips: ["F", "V"],
      pos: { x: 15, y: 38 },
      subtitle: "La [[sam_wiki|base des comptes locaux]] de cette machine, et rien d'autre : aucun compte du domaine n'y figure.",
      where:
        "ruche SAM, fichier C:\\Windows\\System32\\config\\SAM, montée sous HKLM\\SAM. Verrouillée tant que Windows tourne : elle se lit dans une sauvegarde, un cliché de volume (VSS) ou depuis un processus SYSTEM.",
      // Les deux étiquettes portées par l'objet lui-même : elles doivent être expliquées là où
      // elles apparaissent (§15.1, et le même reproche fait en session sur F et V).
      labels: [
        "F : valeur de longueur fixe, les champs du domaine ou du compte, dont la clé du magasin chiffrée.",
        "V : valeur de longueur variable, le nom du compte et ses condensats chiffrés.",
      ],
      holds: [
        {
          keyId: "nt_alice",
          label: "NT hash de chaque compte local",
          note: "dans la valeur V, chiffré deux fois : clé du magasin, puis une clé DES dérivée du RID.",
        },
        {
          keyId: "lm_alice",
          label: "LM hash, s'il a été écrit un jour",
          note: "[[ms_prevent_lm|plus calculé par défaut]] depuis Windows Vista, mais la place existe toujours dans l'enregistrement.",
        },
        {
          keyId: "store_key_sam",
          label: "Clé de la SAM (hbootkey)",
          note: "dans la valeur F du domaine, chiffrée sous la clé de démarrage de la machine.",
        },
        {
          keyId: "bootkey",
          label: "Clé de démarrage (bootkey)",
          outside: "ruche SYSTEM",
          note: "[[ms_syskey|dispersée en clair]] dans quatre noms de classe, à côté : une ruche seule ne donne aucun hash.",
        },
      ],
    },

    lsa: {
      mode: "lsa",
      name: "LSA et LSASS",
      shape: "glass",
      chips: ["$MACHINE.ACC", "DPAPI_SYSTEM", "NL$1"],
      pos: { x: 37, y: 61 },
      subtitle:
        "Les secrets que Windows garde pour lui-même, et ceux des sessions ouvertes : ce que [[ms_credentials_processes|LSASS]] lit dans la ruche SECURITY ou détient en mémoire.",
      // Le chemin est mis sur sa propre ligne (retours à la ligne conservés par le CSS, §17.2) :
      // collé au reste, il cassait la lecture en fin de phrase.
      where:
        "au repos, ruche SECURITY, sous\nC:\\Windows\\System32\\config\\SECURITY\n(secrets dans Policy\\Secrets, vérificateurs de cache dans Cache).\nEn session, mémoire du processus LSASS, qui détient en clair les secrets des comptes connectés.",
      // Deux listes plutôt qu'une, parce que ce magasin a deux états : ce qui dort dans la ruche
      // SECURITY, et ce que le processus tient en mémoire. Le second groupe va du plus directement
      // réutilisable au plus étroit, l'ordre dans lequel on les regarde.
      holdGroups: [
        {
          label: "Ce que les secrets LSA au repos contiennent",
          items: [
            {
              keyId: "pwd_machine",
              label: "Machine Account Password ($MACHINE.ACC)",
              note: "le mot de passe du compte d'ordinateur, utilisé pour s'authentifier auprès du domaine Active Directory ; Windows le génère et le renouvelle tous les 30 jours.",
            },
            {
              keyId: "dpapi_system",
              label: "DPAPI_SYSTEM",
              note: "le secret système utilisé par DPAPI pour protéger les données de la machine : master keys des services, clés privées de certificats machine, profils Wi-Fi.",
            },
            {
              label: "Service Account Passwords (_SC_<nom du service>)",
              note: "les mots de passe des comptes utilisés par certains services Windows, rangés en clair pour que le service puisse les rejouer à chaque démarrage.",
            },
            {
              keyId: "dcc",
              label: "Vérificateurs de [[ms_cached_logon|cache de domaine]] (NL$1 à NL$10)",
              note: "un vérificateur par compte mémorisé, dérivé du NT hash et du nom d'utilisateur : il se casse hors ligne, mais ne se rejoue sur aucun protocole.",
            },
            {
              keyId: "lsa_key",
              label: "Clé des secrets LSA (PolEKList)",
              note: "la clé qui chiffre tout ce qui précède, rangée sous la clé de démarrage : c'est elle que la situation « Secrets LSA au repos » descend niveau par niveau.",
            },
          ],
        },
        {
          label: "Ce que le processus LSASS contient",
          items: [
            {
              keyId: "nt_alice",
              label: "NT hash des comptes connectés",
              note: "le secret le plus directement réutilisable : il s'authentifie en NTLM sans qu'on ait à casser un mot de passe ([[hackndo_pass_the_hash|Pass-the-Hash]]).",
            },
            {
              keyId: "aes256_alice",
              label: "Clés Kerberos des comptes connectés",
              note: "dérivées du mot de passe, elles servent à demander un TGT sans le connaître : c'est l'Overpass-the-Hash.",
            },
            {
              keyId: "sk_tgs",
              label: "TGT des sessions ouvertes",
              note: "le ticket qui ouvre le domaine, valable des heures ; volé, il se rejoue tel quel ([[hackndo_tickets|Pass-the-Ticket]]).",
            },
            {
              keyId: "sk_svc",
              label: "Tickets de service (TGS) des sessions ouvertes",
              note: "des tickets déjà émis pour un service précis, rejouables eux aussi, avec la clé de session qui va avec.",
            },
          ],
        },
        // Troisième liste, ni un secret ni un état : les façons d'atteindre ce que les deux
        // premières décrivent. L'entrée d'un magasin devient le sommaire de sa lecture, et les
        // mécanismes sont détaillés dans la matrice « Par où on lit la mémoire » (§19, §24).
        {
          label: "Comment on le lit",
          items: [
            {
              label: "Minidump",
              hint: "un fichier écrit, lu hors ligne",
              note: "l'API MiniDumpWriteDump recopie l'espace mémoire de LSASS dans un fichier, sans rien comprendre à ce qu'il contient. C'est la voie des outils déjà présents ou signés : le Gestionnaire des tâches, ProcDump, l'export interne de comsvcs.dll. Ce qu'un contrôle voit, c'est l'ouverture du handle, pas la lecture.",
            },
            {
              label: "Lecture directe",
              hint: "rien sur le disque",
              note: "ouvrir LSASS avec le droit de débogage et parcourir ses structures en mémoire, comme le fait mimikatz, sans jamais écrire : il n'y a donc rien à retrouver après coup sur le disque.",
            },
            {
              label: "Pilote noyau",
              hint: "passe RunAsPPL",
              note: "un pilote signé lit la mémoire du noyau et retire la protection du processus : c'est la voie qui contourne RunAsPPL. C'est aussi celle qu'un démarrage qui n'accepte que des pilotes conformes ferme.",
            },
            {
              label: "Un processus signé écrit",
              hint: "contourne RunAsPPL",
              note: "on fait écrire le dump par un binaire Microsoft que Windows protège lui-même : il détient un droit que l'appelant n'a pas. Le dump existe donc, mais il vient d'un autre signataire que l'outil.",
            },
            {
              label: "À distance",
              hint: "rien à exécuter localement",
              note: "le dump est écrit sur la machine cible par WMI, SMB ou un service, puis rapatrié, ou lu par un canal nommé. Il faut un compte administrateur distant, mais rien n'est déposé ni exécuté localement ([[hackndo_lsass|dump à distance]]).",
            },
            {
              label: "Par le mécanisme de crash",
              hint: "Windows écrit le dump",
              note: "une clé de registre fait écrire un dump complet du processus par le service de rapport d'erreurs quand celui-ci s'arrête : c'est Windows qui écrit, pas un outil.",
            },
          ],
        },
      ],
    },

    dpapi: {
      mode: "dpapi",
      name: "DPAPI",
      shape: "chest",
      pos: { x: 59, y: 35 },
      subtitle:
        "Ce que les applications confient à Windows quand elles veulent protéger une donnée : [[dpapi_wiki|DPAPI]] côté utilisateur.",
      where:
        "profil de l'utilisateur : master keys dans %APPDATA%\\Microsoft\\Protect\\<SID>\\<GUID>, blobs là où l'application les range (navigateur, Credential Manager, magasin de certificats).",
      holds: [
        {
          keyId: "dpapi_mk",
          label: "Master key de l'utilisateur",
          note: "chiffrée par son mot de passe, et une seconde fois pour la clé de sauvegarde du domaine.",
        },
        {
          keyId: "dpapi_blob",
          label: "Clé d'un blob",
          note: "jamais stockée : recalculée à chaque ouverture depuis la master key et le sel écrit en clair dans le blob.",
        },
        {
          label: "Les blobs eux-mêmes",
          note: "mots de passe de navigateur, [[ms_cryptprotectdata|identifiants Windows]], clés privées de certificats, profils Wi-Fi.",
        },
        {
          keyId: "dpapi_system",
          label: "DPAPI_SYSTEM, pour les blobs de la machine",
          outside: "secrets LSA",
          note: "Côté machine, aucun mot de passe n'est saisi : ce secret LSA tient sa place pour ouvrir les master keys de S-1-5-18.",
        },
        {
          keyId: "dpapi_backup",
          label: "Clé de sauvegarde du domaine",
          outside: "secrets LSA du DC",
          note: "elle ouvre la master key de n'importe quel utilisateur du domaine, sans toucher à son poste.",
        },
      ],
    },

    ntds: {
      mode: "ntds",
      name: "NTDS.dit",
      shape: "vault",
      chips: ["PEK"],
      pos: { x: 84, y: 58 },
      subtitle: "La base de l'annuaire : les secrets de tous les comptes du domaine, krbtgt compris.",
      where:
        "C:\\Windows\\NTDS\\ntds.dit sur chaque contrôleur de domaine, base ESE tenue ouverte par le service d'annuaire ; le bootkey, lui, vient de la ruche SYSTEM du contrôleur.",
      holds: [
        {
          keyId: "nt_alice",
          label: "unicodePwd : le NT hash courant de chaque compte",
          note: "chiffré sous le PEK, puis par une clé DES dérivée du RID : les deux mêmes couches que la SAM.",
        },
        {
          keyId: "aes256_alice",
          label: "supplementalCredentials : clés Kerberos et leur sel",
          note: "et le mot de passe en clair, si le chiffrement réversible est activé sur le compte.",
        },
        {
          keyId: "nt_alice",
          label: "ntPwdHistory : les anciens NT hash du compte",
          note: "même protection que le hash courant : de quoi lire les habitudes de mot de passe d'un compte.",
        },
        {
          keyId: "pek",
          label: "PEK, la clé des mots de passe de l'annuaire",
          note: "attribut pekList de la tête de l'annuaire, chiffré sous le bootkey du contrôleur.",
        },
        {
          keyId: "k_krbtgt",
          label: "La clé du compte krbtgt",
          note: "un compte parmi les autres dans la base, mais celui dont la clé scelle tous les [[hackndo_tickets|TGT]] du domaine.",
        },
        {
          keyId: "pwd_laps",
          label: "msLAPS-EncryptedPassword : le mot de passe administrateur local des postes",
          note: "écrit par chaque poste sur son propre objet d'annuaire, scellé pour un groupe ou en clair selon la génération de LAPS, et hors PEK dans les deux cas.",
        },
        {
          keyId: "bootkey",
          label: "Bootkey du contrôleur",
          outside: "ruche SYSTEM du DC",
          note: "absent du fichier : c'est la seconde pièce du dump hors ligne, et la [[ms_drsr|réplication]] s'en passe complètement.",
        },
      ],
    },
  },
};
