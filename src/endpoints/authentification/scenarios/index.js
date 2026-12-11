// Registre des situations de l'endpoint Authentification, par mode (§6). Données seulement :
// les fonctions génériques (recherche, regroupement) vivent dans shared/scenarioUtils.js depuis
// le passage en application multi-endpoints (§15). Pas d'alias d'import : build.mjs retire les
// lignes import/export telles quelles, un alias "as" disparaîtrait avec la ligne (§3).
import { scenarioKerberosSmbAccess } from "./kerberos/smb-access.js";
import { scenarioKerberosTgtLogon } from "./kerberos/tgt-logon.js";
import { scenarioKerberosKerberoasting } from "./kerberos/kerberoasting.js";
import { scenarioKerberosAsrepRoasting } from "./kerberos/asrep-roasting.js";
import { scenarioKerberosUnconstrained } from "./kerberos/unconstrained-delegation.js";
import { scenarioKerberosConstrained } from "./kerberos/constrained-delegation.js";
import { scenarioKerberosRbcd } from "./kerberos/rbcd.js";
import { scenarioNtlmSmbDomain } from "./ntlm/smb-domain.js";
import { scenarioNtlmSmbLocal } from "./ntlm/smb-local.js";
import { scenarioNtlmPassTheHash } from "./ntlm/pass-the-hash.js";
import { scenarioCertsEnrollment } from "./certs/enrollment.js";
import { scenarioCertsPkinitLogon } from "./certs/pkinit-logon.js";

export const SCENARIOS = {
  ntlm: [scenarioNtlmSmbDomain, scenarioNtlmSmbLocal, scenarioNtlmPassTheHash],
  kerberos: [
    scenarioKerberosSmbAccess,
    scenarioKerberosTgtLogon,
    scenarioKerberosKerberoasting,
    scenarioKerberosAsrepRoasting,
    scenarioKerberosUnconstrained,
    scenarioKerberosConstrained,
    scenarioKerberosRbcd,
  ],
  certs: [scenarioCertsEnrollment, scenarioCertsPkinitLogon],
};

// Groupes de situations par mode (§5.18) : le sélecteur de situation les affiche comme des
// sections nommées, avec une phrase courte qui dit ce que le groupe apprend. L'ordre des groupes
// est celui de cette liste ; l'ordre des situations dans un groupe est celui de SCENARIOS.
export const SCENARIO_GROUPS = {
  ntlm: [
    { id: "fonctionnement", label: "Fonctionnement", hint: "les trois messages, de bout en bout" },
    { id: "attaques", label: "Attaques", hint: "ce qu'un secret volé suffit à faire" },
  ],
  kerberos: [
    { id: "fonctionnement", label: "Fonctionnement", hint: "les échanges normaux, de bout en bout" },
    { id: "attaques", label: "Attaques sur les tickets", hint: "ce qui se casse hors ligne" },
    { id: "delegation", label: "Délégation", hint: "agir au nom de quelqu'un d'autre" },
  ],
  certs: [{ id: "fonctionnement", label: "Fonctionnement", hint: "du certificat au ticket Kerberos" }],
};

export const MODE_LABELS = {
  ntlm: "NTLM",
  kerberos: "Kerberos",
  certs: "Certificats",
};
