// Secrets, NTDS.dit : LAPS, le mot de passe d'administration local rangé dans l'annuaire (§25).
// La situation est ici et non dans le mode SAM parce que la moitié intéressante est côté annuaire :
// le poste écrit son mot de passe dans un attribut de son propre objet, et ce qui le garde n'est
// pas une clé de la base mais un droit de lecture, exactement l'axe de DCSync un cran plus haut.
//
// Les trois variantes sont les trois générations du produit, nommées par génération et par
// version plutôt que « héritage / moderne » (demande du 14 décembre 2026) : Windows LAPS est l'état
// courant, et ms-Mcs-AdmPwd n'est conservé que pour montrer ce qui a été corrigé.

const VARIANT_ADMPWD = "admpwd";
const VARIANT_CLEAR = "clear";
const VARIANT_ENCRYPTED = "encrypted";

const PHASE_LAPS_PRE = "Prérequis";
const PHASE_LAPS_GEN = "Génération sur le poste";
const PHASE_LAPS_ECRITURE = "Écriture dans l'annuaire";
const PHASE_LAPS_LECTURE = "Lecture";
const PHASE_LAPS_SUITE = "Conséquences";

// Nom de l'attribut employé par chaque génération : c'est la seule chose qui change entre les
// deux variantes en clair, et c'est justement ce qu'il faut pouvoir comparer.
function lapsAttribute(variant) {
  if (variant === VARIANT_ADMPWD) return "ms-Mcs-AdmPwd";
  if (variant === VARIANT_CLEAR) return "msLAPS-Password";
  return "msLAPS-EncryptedPassword";
}

export const scenarioNtdsLaps = {
  id: "secrets-ntds-laps",
  mode: "ntds",
  title: "LAPS : le mot de passe administrateur local",
  description: "Le poste tire son propre mot de passe et l'écrit dans l'annuaire : qui peut le lire ?",
  priority: "P1",
  group: "gere",

  overview: {
    intro:
      "Le mot de passe du compte d'administration local n'est plus choisi par un humain : chaque poste tire le sien, différent de celui du voisin, et le range dans son propre objet d'annuaire. La question n'est donc plus « où est-il stocké », mais « qui a le droit de le lire », et depuis la génération chiffrée, « qui a la clé de groupe ».",
    steps: [
      "Chaque poste du domaine est un objet de l'annuaire, avec ses attributs.",
      "Le poste tire un mot de passe long et aléatoire, et l'applique à son compte local.",
      "Il l'écrit dans un attribut de son propre objet, en clair ou scellé pour un groupe.",
      "Un lecteur autorisé le demande à l'annuaire : il lui faut le droit, et parfois la clé.",
      "La base, elle, ne chiffre pas cet attribut : ce n'est pas le PEK qui le garde.",
    ],
  },

  // Le poste, son objet d'annuaire, le service qui répond, et celui qui vient lire. Le même
  // vocabulaire d'objets que les deux autres situations du mode (§15.4).
  actors: [
    { id: "ws01", label: "WS01 (le poste)", family: "machine", icon: "client" },
    { id: "objposte", label: "Objet CN=WS01", family: "dc", icon: "object" },
    { id: "dc01", label: "DC01 (service d'annuaire)", family: "dc", icon: "server" },
    { id: "lecteur", label: "Lecteur autorisé", family: "alice", icon: "client" },
  ],

  variants: [
    { id: VARIANT_ADMPWD, label: "LAPS hérité (2015)" },
    { id: VARIANT_CLEAR, label: "Windows LAPS en clair" },
    { id: VARIANT_ENCRYPTED, label: "Windows LAPS chiffré" },
  ],
  defaultVariant: VARIANT_ENCRYPTED,

  // Le mode NTDS.dit partage une aide de variante pour ses deux autres situations (RC4 / AES) :
  // celle-ci parle de générations de produit, donc elle porte la sienne (§5.13).
  variantHelp: {
    what: "Variante : génération de LAPS, et forme de l'attribut écrit.",
    crypto:
      "LAPS hérité (2015) : un MSI, une extension de schéma, et l'attribut ms-Mcs-AdmPwd en clair. Windows LAPS (intégré au système depuis 2023) : les attributs msLAPS-*, en clair ou scellés par DPAPI-NG pour le SID d'un groupe. Le chiffrement demande un niveau fonctionnel de domaine Windows Server 2016 ou supérieur.",
    why: "En clair, le mot de passe ne tient qu'au droit de lecture posé sur l'attribut. Scellé, il tient en plus à la clé de groupe que le contrôleur ne rend qu'aux membres autorisés : une ACE trop large ne suffit alors plus.",
  },

  toggles: [
    {
      id: "droitlecture",
      title: "Droit de lecture",
      doc: "ms_laps_concepts",
      note: "L'attribut est marqué confidentiel : lire les propriétés d'un objet ne suffit pas, il faut en plus le droit d'accès étendu. Qui porte ce droit est écrit dans la liste de contrôle d'accès de l'objet ou de l'unité d'organisation qui le contient.",
      default: "ace",
      states: [
        { id: "ace", label: "ACE dédiée", effect: "Seul le groupe du support lit les mots de passe des postes de cette unité d'organisation." },
        { id: "etendus", label: "All extended rights", effect: "Une ACE large sur l'unité d'organisation donne aussi ce droit, pour tous les postes qu'elle contient." },
        { id: "admins", label: "Domain Admins seuls", effect: "Personne d'autre ne peut lire : le support ne dépanne plus, et chaque intervention remonte d'un cran." },
      ],
    },
    {
      id: "acces",
      title: "Accès",
      doc: "ms_laps_overview",
      note: "Lire l'attribut par l'annuaire demande un droit. Lire une copie de la base ne demande rien du tout : la question devient alors celle de la protection de l'attribut lui-même, pas celle des droits.",
      default: "ldap",
      states: [
        { id: "ldap", label: "lecture LDAP", effect: "Le lecteur passe par le service d'annuaire, qui vérifie ses droits." },
        { id: "fichier", label: "copie de NTDS.dit", effect: "Plus aucun droit d'annuaire : il ne reste que ce qui protège l'attribut dans la base." },
      ],
    },
  ],

  // L'arbre n'est plus affiché (§21), mais ses données restent vraies et vérifiées : le mot de
  // passe LAPS ne dérive de rien, il est tiré au hasard, et la clé de groupe ne fait que le
  // sceller, d'où l'arête en pointillé (§9).
  keyTree: (ctx) =>
    ctx.variant === VARIANT_ENCRYPTED
      ? {
          nodes: [
            { id: "kds", keyId: "kds_group", label: "Clé de groupe (KDS)" },
            { id: "laps", keyId: "pwd_laps", label: "Mot de passe LAPS" },
          ],
          edges: [{ from: "kds", to: "laps", kind: "wrap", label: "DPAPI-NG, pour un SID" }],
        }
      : { nodes: [{ id: "laps", keyId: "pwd_laps", label: "Mot de passe LAPS" }], edges: [] },

  buildSteps(ctx) {
    const variant = ctx.variant;
    const encrypted = variant === VARIANT_ENCRYPTED;
    const attribut = lapsAttribute(variant);
    const droit = ctx.toggles.droitlecture;
    const parFichier = ctx.toggles.acces === "fichier";
    const steps = [];

    steps.push({
      title: "Chaque machine a son objet",
      phase: PHASE_LAPS_PRE,
      phrase:
        "Un poste du domaine est un objet de l'annuaire, avec ses attributs. LAPS n'invente rien de nouveau : il en remplit un.",
      detail:
        "L'objet porte un DN, exactement comme un compte d'utilisateur, et ses attributs décrivent la machine. C'est sur l'objet de CETTE machine que LAPS range le mot de passe de son compte d'administration local, jamais ailleurs et jamais en commun : un poste, un objet, un mot de passe. Le compte local, lui, reste un compte de la ruche SAM du poste, inconnu du domaine.",
      formula: "\\mathsf{CN{=}WS01}\\\\{\\small \\mathsf{OU{=}Postes,DC{=}corp,DC{=}local}}",
      actors: ["ws01", "objposte"],
      message: null,
      envelopes: [],
      keys: [],
    });

    steps.push({
      title: "Un mot de passe aléatoire",
      phase: PHASE_LAPS_GEN,
      phrase:
        "Le poste tire lui-même son mot de passe d'administration local, long et aléatoire, différent de celui de tous les autres postes.",
      detail:
        "Quatorze caractères par défaut, tirés par la machine selon la stratégie, et renouvelés automatiquement à l'expiration. Personne ne le choisit et personne ne le connaît d'avance : c'est exactement ce qui casse le rebond latéral, puisqu'un condensat volé sur un poste ne vaut plus rien sur le voisin. À ne pas confondre avec le mot de passe du compte d'ordinateur, que Windows tire déjà au hasard sans LAPS.",
      formula: "\\key{pwd_laps} \\;=\\; \\text{14 caractères aléatoires}",
      actors: ["ws01"],
      message: null,
      envelopes: [],
      keys: ["pwd_laps"],
    });

    steps.push({
      title: "Le condensat local change",
      phase: PHASE_LAPS_GEN,
      phrase:
        "Le poste applique ce mot de passe à son compte d'administration local : le condensat rangé dans la SAM change avec lui.",
      detail:
        "Rien de nouveau de ce côté : le NT hash part dans la valeur V de la ruche SAM, sous la clé du magasin puis sous la couche DES dérivée du RID, exactement comme le montre « Stockage d'un compte local ». Ce qui change, c'est qu'il n'est plus le même d'une machine à l'autre, donc qu'il ne sert plus à rebondir.",
      formula:
        "\\mathsf{SAM},\\ \\mathsf{V} \\;\\ni\\; \\key{nt_alice}\\\\{\\small \\key{nt_alice} = \\operatorname{MD4}(\\text{UTF-16LE}(\\key{pwd_laps}))}",
      actors: ["ws01"],
      message: null,
      envelopes: [],
      keys: ["pwd_laps", "nt_alice"],
    });

    if (encrypted) {
      steps.push({
        title: "Une clé de groupe",
        phase: PHASE_LAPS_ECRITURE,
        phrase:
          "Avant d'écrire, le poste demande au contrôleur la clé du groupe autorisé à lire ce mot de passe.",
        detail:
          "C'est le service de distribution de clés du domaine qui la rend, dérivée d'une racine rangée dans la partition de configuration de l'annuaire. Le poste scelle alors le mot de passe pour le SID de ce groupe, avec DPAPI-NG : la même mécanique que les comptes de service gérés (gMSA). La dérivation exacte n'est pas détaillée ici, seule compte sa propriété : le contrôleur ne rend cette clé qu'aux membres du groupe.",
        formula:
          "\\key{kds_group} \\;=\\; \\operatorname{KDS}(\\text{racine},\\ \\mathsf{SID})\\\\{\\small \\text{dérivation MS-GKDI simplifiée}}",
        actors: ["ws01", "dc01"],
        message: { from: "ws01", to: "dc01", label: "clé de groupe" },
        envelopes: [],
        keys: ["kds_group"],
      });
    }

    steps.push({
      title: "Le poste écrit son attribut",
      phase: PHASE_LAPS_ECRITURE,
      phrase: encrypted
        ? "Le poste écrit le mot de passe scellé dans son propre objet. Il a le droit d'écriture sur lui-même, personne d'autre n'intervient."
        : `Le poste écrit le mot de passe dans son propre objet, en clair. Il a le droit d'écriture sur lui-même, personne d'autre n'intervient.`,
      detail: encrypted
        ? "L'attribut msLAPS-EncryptedPassword reçoit un blob scellé pour le SID du groupe, et msLAPS-PasswordExpirationTime la date du prochain renouvellement. L'attribut reste lisible par qui a le droit, mais son contenu ne s'ouvre qu'avec la clé de groupe : la liste de contrôle d'accès cesse d'être la seule ligne de défense."
        : `L'attribut ${attribut} reçoit le mot de passe tel quel, et son voisin la date du prochain renouvellement. Rien ne le chiffre : ce qui le protège est entièrement du côté des droits posés sur l'objet. C'est précisément ce que la génération chiffrée est venue corriger en 2023.`,
      formula: encrypted
        ? "\\mathsf{msLAPS\\text{-}EncryptedPassword}\\\\{\\small =\\ \\operatorname{DPAPI\\text{-}NG}(\\key{kds_group},\\ \\key{pwd_laps})}"
        : `\\mathsf{${attribut.replace(/-/g, "\\text{-}")}} \\;=\\; \\key{pwd_laps}\\quad\\text{\\small(en clair)}`,
      actors: ["ws01", "objposte"],
      message: { from: "ws01", to: "objposte", label: "écriture LDAP (SELF)" },
      envelopes: encrypted
        ? [
            {
              key: "kds_group",
              label: "msLAPS-EncryptedPassword (objet CN=WS01)",
              opened: false,
              fn: "DPAPI-NG, scellé pour un SID",
              fields: [{ key: "pwd_laps", label: "pwd_LAPS" }, "SID du groupe autorisé"],
            },
          ]
        : [],
      keys: encrypted ? ["pwd_laps", "kds_group"] : ["pwd_laps"],
    });

    steps.push({
      title: "Un attribut dit confidentiel",
      phase: PHASE_LAPS_LECTURE,
      phrase:
        droit === "etendus"
          ? "L'attribut porte le drapeau confidentiel, mais une ACE « All extended rights » sur l'unité d'organisation donne ce droit pour tous ses postes."
          : droit === "admins"
            ? "L'attribut porte le drapeau confidentiel, et personne ne l'a reçu en dehors des administrateurs du domaine."
            : "L'attribut porte le drapeau confidentiel : seule l'ACE dédiée au groupe du support donne le droit de le lire.",
      detail:
        droit === "etendus"
          ? "Il faut en plus un droit d'accès étendu sur l'objet. Or une ACE « All extended rights » posée sur une unité d'organisation le donne pour TOUS les postes qu'elle contient, et c'est le défaut de configuration le plus courant : personne ne l'a voulu, et il rend l'ensemble du parc d'un coup."
          : droit === "admins"
            ? "Il faut en plus un droit d'accès étendu sur l'objet, et ici personne ne l'a reçu en dehors des administrateurs du domaine. Le secret est bien gardé, mais le support ne peut plus dépanner un poste hors réseau sans faire intervenir un compte à très haut privilège : le réglage se paie ailleurs."
            : "Il faut en plus un droit d'accès étendu sur l'objet, accordé ici par une ACE dédiée au groupe du support, sur l'unité d'organisation des postes et sur elle seule. C'est la configuration visée : un groupe nommé, un périmètre nommé, et une liste qui s'audite.",
      formula:
        "\\text{lire}\\;=\\;\\mathsf{READ\\_PROPERTY}\\\\{\\small +\\ \\mathsf{CONTROL\\_ACCESS}}",
      actors: ["objposte", "dc01"],
      message: null,
      envelopes: [],
      keys: [],
    });

    steps.push({
      title: "Le lecteur autorisé l'obtient",
      phase: PHASE_LAPS_LECTURE,
      phrase: droit === "admins"
        ? "Le support demande l'attribut et se le voit refuser : sans droit d'accès étendu, le service d'annuaire ne rend rien."
        : encrypted
        ? "Le lecteur demande l'attribut au contrôleur, puis la clé de groupe : il lui faut les deux pour obtenir le mot de passe."
        : "Le lecteur demande l'attribut au contrôleur, qui vérifie ses droits et lui rend le mot de passe tel quel.",
      detail: encrypted
        ? "Deux vérifications au lieu d'une : le service d'annuaire regarde la liste de contrôle d'accès de l'objet, puis le service de distribution de clés regarde si le demandeur appartient au groupe pour lequel le blob a été scellé. Un compte qui aurait le droit de lire l'attribut sans appartenir au groupe obtient un blob et rien d'autre."
        : "Une seule vérification : la liste de contrôle d'accès de l'objet. Le service d'annuaire rend alors la valeur telle qu'elle est stockée, c'est-à-dire le mot de passe lui-même. La connexion est scellée, mais ce n'est pas elle qui protège le secret au repos : c'est uniquement le droit qui vient d'être vérifié.",
      formula: encrypted
        ? "\\key{pwd_laps} \\;=\\; \\operatorname{DPAPI\\text{-}NG}^{-1}(\\key{kds_group},\\ \\mathsf{blob})"
        : "\\text{mot de passe} \\;=\\; \\mathsf{" + attribut.replace(/-/g, "\\text{-}") + "}",
      actors: ["lecteur", "dc01", "objposte"],
      message:
        droit === "admins"
          ? { from: "lecteur", to: "dc01", label: "refus : droit manquant" }
          : { from: "dc01", to: "lecteur", label: "attribut lu" },
      envelopes: droit !== "admins" && encrypted
        ? [
            {
              key: "kds_group",
              label: "msLAPS-EncryptedPassword (objet CN=WS01)",
              opened: true,
              fn: "DPAPI-NG, scellé pour un SID",
              fields: [{ key: "pwd_laps", label: "pwd_LAPS" }, "SID du groupe autorisé"],
            },
          ]
        : [],
      keys: encrypted ? ["pwd_laps", "kds_group"] : ["pwd_laps"],
    });

    if (parFichier) {
      steps.push({
        title: "Une copie change la question",
        phase: PHASE_LAPS_SUITE,
        phrase: encrypted
          ? "Dans une copie de la base, il ne reste qu'un blob : sans la clé de groupe, le mot de passe n'en sort pas."
          : "Dans une copie de la base, l'attribut se lit tel quel : aucun droit d'annuaire à contourner, il est en clair.",
        detail: encrypted
          ? "Qui emporte le fichier emporte aussi tous les attributs, celui-ci compris, mais il n'emporte pas le droit d'obtenir la clé de groupe. La réserve est que la racine dont cette clé dérive vit elle aussi dans l'annuaire : qui l'atteint recalcule la clé hors ligne, pour tous les postes et pour toujours. C'est la même famille de problème que pour les comptes de service gérés."
          : "Les droits d'annuaire ne sont vérifiés que par le service d'annuaire. Une sauvegarde, un cliché de volume ou une copie à froid rendent la valeur sans que personne ne vérifie quoi que ce soit, puisque la base, elle, ne chiffre pas cet attribut. Le droit de lecture ne protège donc que la voie LDAP.",
        formula: encrypted
          ? "\\text{copie} \\;\\rightarrow\\; \\mathsf{blob} \\quad\\text{sans}\\ \\key{kds_group}"
          : "\\text{copie} \\;\\rightarrow\\; \\key{pwd_laps}\\quad\\text{\\small(aucun droit vérifié)}",
        actors: ["objposte", "lecteur"],
        message: null,
        envelopes: [],
        keys: encrypted ? ["kds_group"] : ["pwd_laps"],
      });
    }

    steps.push({
      title: "Un attribut hors PEK",
      phase: PHASE_LAPS_SUITE,
      phrase:
        "Le PEK chiffre les secrets de comptes de l'annuaire. Cet attribut n'en fait pas partie : la base ne le chiffre pas.",
      detail:
        "unicodePwd, ntPwdHistory et supplementalCredentials passent sous le PEK puis sous une clé DES dérivée du RID. Un attribut LAPS est un attribut ordinaire : la base le range tel qu'on le lui donne. En clair, il ne tient donc qu'au droit de lecture ; scellé, il tient à la clé de groupe. C'est exactement ce que la génération chiffrée est venue ajouter.",
      formula:
        "{\\small\\begin{aligned} \\mathsf{unicodePwd} &\\rightarrow \\key{pek} \\rightarrow \\text{DES par RID} \\\\ \\text{attribut LAPS} &\\rightarrow " +
        (encrypted ? "\\key{kds_group}" : "\\text{rien}") +
        " \\end{aligned}}",
      actors: ["objposte"],
      message: null,
      envelopes: [],
      keys: encrypted ? ["pek", "pwd_laps", "kds_group"] : ["pek", "pwd_laps"],
    });

    steps.push({
      title: "Un droit, pas une clé",
      phase: PHASE_LAPS_SUITE,
      phrase:
        "Ce qui garde ce mot de passe n'est pas un secret de plus, c'est une liste de droits : ça s'audite, ça ne se casse pas.",
      detail:
        "Même conclusion que pour la réplication de l'annuaire : la question à se poser n'est pas « quelle clé », mais « qui a le droit, et depuis quand ». Une ACE trop large rend tout le parc d'un coup, sans rien casser et sans faire de bruit. La génération chiffrée déplace une partie de la charge vers une clé, sans retirer la question du droit.",
      formula: "\\text{sécurité de l'attribut} \\;=\\; \\text{ACE} \\;" + (encrypted ? "+\\; \\key{kds_group}" : "") + "",
      actors: ["objposte", "lecteur"],
      message: null,
      envelopes: [],
      keys: encrypted ? ["kds_group"] : [],
    });

    return steps;
  },
};
