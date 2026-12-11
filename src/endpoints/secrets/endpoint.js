// Descripteur de l'endpoint Secrets Windows (§15) : les quatre magasins de secrets comme modes,
// leurs situations, leurs couleurs de repère et leurs entrées de démonstration.
import { SECRETS_SCENARIOS, SECRETS_SCENARIO_GROUPS, SECRETS_MODE_LABELS } from "./scenarios/index.js";
import { SECRETS_MAP } from "./map.js";
import { SECRETS_PROTECTIONS } from "./protections.js";

export const ENDPOINT_SECRETS = {
  id: "secrets",
  defaultMode: "sam",
  defaultScenarioId: "secrets-sam-stockage",
  modeLabels: SECRETS_MODE_LABELS,
  scenarios: SECRETS_SCENARIOS,
  groups: SECRETS_SCENARIO_GROUPS,

  // Carte des magasins en 3D (§17) : l'étape intermédiaire par laquelle on entre dans cette
  // documentation, et qui sert de sélecteur de magasin. Un endpoint sans `map` (Authentification)
  // s'ouvre directement sur sa première situation, comme avant.
  map: SECRETS_MAP,

  // Fiches de protection (§19) : un mode sans situation, rendu en cartes au lieu d'une timeline.
  // Un endpoint sans ce champ ne connaît pas la vue « cards », exactement comme pour `map`.
  protections: SECRETS_PROTECTIONS,

  // Couleur de repère par magasin (§5.10) : hors clé, comme les couleurs de mode de l'autre
  // endpoint. Le rouge de NTDS.dit reprend la teinte du contrôleur de domaine (§5.2), parce que
  // c'est exactement de quoi il s'agit.
  // Le cinquième repère, pour les protections : un ambre neutre, qui ne reprend aucune couleur de
  // famille ni de clé (§4.1) et qui se lit comme une surcouche plutôt qu'un cinquième magasin.
  modeAccent: { sam: "#0891B2", lsa: "#6D28D9", dpapi: "#0F766E", ntds: "#CF222E", protections: "#8A5A00" },

  variantHelp: {
    sam: {
      what: "Variante : génération de chiffrement du magasin.",
      crypto: "RC4-MD5 jusqu'à Windows 10 1511, AES-128-CBC avec un sel par enregistrement depuis 1607 et Server 2016.",
      why: "Le changement ne rend pas la base plus secrète : le bootkey reste lisible dans la ruche SYSTEM. Il supprime les faiblesses de RC4 et donne un chiffré différent à deux comptes de même mot de passe.",
    },
    lsa: {
      what: "Variante : génération de chiffrement des secrets LSA.",
      crypto: "Avant Vista : clé LSA descellée en MD5 (sel ×1000) puis RC4, secrets chiffrés en DES avec la clé LSA elle-même. Vista et au-delà : SHA-256 (sel ×1000) puis AES, et un sel par entrée.",
      why: "Même remarque que pour la SAM : la clé du magasin est scellée sous le bootkey, donc tout tient à la ruche SYSTEM. Ce que la version moderne ajoute, c'est un sel par entrée, pas une protection d'accès.",
    },
    dpapi: {
      what: "Variante : génération de la master key DPAPI.",
      crypto: "PBKDF2-HMAC-SHA1 puis 3DES-CBC (héritage, 4000 tours), ou PBKDF2-HMAC-SHA512 puis AES-256-CBC (8000 tours, depuis Vista).",
      why: "Le nombre d'itérations et l'algorithme sont inscrits dans le fichier de master key : les deux générations coexistent sur une même machine, et un fichier ancien reste lisible.",
    },
    ntds: {
      what: "Variante : génération de chiffrement du PEK.",
      crypto: "RC4-MD5 (héritage) ou AES-128-CBC avec un sel par enregistrement, selon la version du contrôleur de domaine.",
      why: "La couche DES par RID ne change pas d'une génération à l'autre, et n'apporte aucun secret : le RID est public. Tout tient au PEK, donc au bootkey du contrôleur.",
    },
  },

  // Entrées de la démonstration (§10.1) : valeurs fictives, modifiables à chaud.
  inputs: {
    user: "alice",
    password: "Password",
    machineName: "WS01",
    rid: 1001,
    domainNb: "CORP",
    realm: "CORP.LOCAL",
    seed: 20261205,
  },
  inputFields: [
    { key: "user", label: "Utilisateur", type: "text" },
    { key: "password", label: "Mot de passe", type: "text" },
    { key: "rid", label: "RID du compte", type: "number" },
    { key: "machineName", label: "Nom de la machine", type: "text" },
    { key: "domainNb", label: "Domaine NetBIOS", type: "text" },
    { key: "realm", label: "Realm", type: "text" },
    { key: "seed", label: "Graine aléatoire", type: "number" },
  ],
  presets: [
    {
      label: "Administrateur local (RID 500)",
      values: { user: "Administrateur", rid: 500 },
    },
    {
      label: "Compte krbtgt (RID 502)",
      values: { user: "krbtgt", rid: 502 },
    },
  ],
};
