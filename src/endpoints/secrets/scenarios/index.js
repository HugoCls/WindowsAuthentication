// Registre des situations de l'endpoint Secrets Windows, par magasin (§15). Le « mode » est ici
// le magasin de secrets : SAM, LSA et LSASS, DPAPI, NTDS.dit. Données seulement, les fonctions
// génériques vivent dans shared/scenarioUtils.js.
import { scenarioSamStockageLocal } from "./sam/stockage-local.js";
import { scenarioLsaSecrets } from "./lsa/secrets-lsa.js";
import { scenarioLsaCacheDomaine } from "./lsa/cache-domaine.js";
import { scenarioDpapiMasterKey } from "./dpapi/master-key.js";
import { scenarioDpapiSystemKeys } from "./dpapi/system-keys.js";
import { scenarioNtdsFile } from "./ntds/ntds-file.js";
import { scenarioNtdsDcsync } from "./ntds/ntds-dcsync.js";
import { scenarioNtdsLaps } from "./ntds/ntds-laps.js";

export const SECRETS_SCENARIOS = {
  sam: [scenarioSamStockageLocal],
  lsa: [scenarioLsaSecrets, scenarioLsaCacheDomaine],
  dpapi: [scenarioDpapiMasterKey, scenarioDpapiSystemKeys],
  ntds: [scenarioNtdsFile, scenarioNtdsDcsync, scenarioNtdsLaps],
};

export const SECRETS_SCENARIO_GROUPS = {
  sam: [{ id: "aurepos", label: "Au repos", hint: "ce que le disque garde, et sous quelle clé" }],
  lsa: [
    { id: "aurepos", label: "Au repos", hint: "les secrets de la machine elle-même" },
    { id: "session", label: "Session", hint: "ce que la machine garde d'une ouverture de session" },
  ],
  dpapi: [
    { id: "utilisateur", label: "Côté utilisateur", hint: "du mot de passe à la donnée protégée" },
    { id: "systeme", label: "Côté machine", hint: "les données que la machine protège pour elle-même" },
  ],
  ntds: [
    { id: "aurepos", label: "Au repos", hint: "la base du domaine, et qui peut la lire" },
    { id: "gere", label: "Secrets gérés", hint: "LAPS : le domaine distribue, la machine ne choisit plus" },
  ],
};

export const SECRETS_MODE_LABELS = {
  sam: "SAM",
  lsa: "LSA et LSASS",
  dpapi: "DPAPI",
  ntds: "NTDS.dit",
};
