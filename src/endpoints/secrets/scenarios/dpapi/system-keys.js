// Secrets, DPAPI : le DPAPI de la machine (§15.3). Le pendant machine de « Protection d'une
// donnée, côté utilisateur » : la pré-clé ne vient pas d'un mot de passe, mais du secret LSA
// DPAPI_SYSTEM, dans l'un de ses deux contextes (MachineKey ou UserKey). La chaîne, elle, ne
// change pas : c'est le message de la situation.
import { asciiToBytes } from "../../../../shared/crypto/bytes.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import {
  DPAPI_ITERATIONS_LEGACY,
  DPAPI_ITERATIONS_MODERN,
  dpapiBlobKey,
  dpapiDecryptMasterKeyLegacy,
  dpapiDecryptMasterKeyModern,
  dpapiEncryptMasterKeyLegacy,
  dpapiEncryptMasterKeyModern,
  dpapiMasterKeyKeyLegacy,
  dpapiMasterKeyKeyModern,
  dpapiPreKeyWithSid,
  dpapiSystemPreKeys,
} from "../../../../shared/crypto/windpapi.js";

// Le SID du propriétaire des master keys de la machine : le compte Local System, qui donne aussi
// son nom au dossier Protect qui les range, S-1-5-18, pour les deux contextes.
const DPAPI_MACHINE_SID = "S-1-5-18";

function dpapiSystemFixtures(seed) {
  const prng = createPrng(seed);
  return {
    systemSecret: prng.nextBytes(40), // DPAPI_SYSTEM : MachineKey (20 o) ‖ UserKey (20 o)
    masterKey: prng.nextBytes(64),
    mkSalt: prng.nextBytes(16),
    ivLegacy: prng.nextBytes(8),
    ivModern: prng.nextBytes(16),
    blobSalt: prng.nextBytes(16),
  };
}

// Les trois temps de la situation, affichés en bandes de phase dans la timeline (§5.15) : le
// secret qui fournit la pré-clé, le déchiffrement de la master key, puis ce que cela ouvre.
const PHASE_SYS_MACHINE = "Le DPAPI de la machine";
const PHASE_SYS_DECHIFFREMENT = "Déchiffrement de la master key";
const PHASE_SYS_SUITE = "Conséquences";

export const scenarioDpapiSystemKeys = {
  id: "secrets-dpapi-system",
  mode: "dpapi",
  title: "Protection d'une donnée, côté machine",
  description: "DPAPI_SYSTEM fournit la pré-clé de la machine, dans l'un de ses deux contextes.",
  priority: "P1",
  group: "systeme",
  overview: {
    intro:
      "La machine aussi protège des données avec DPAPI : un service, un certificat de l'ordinateur, un profil Wi-Fi. Mais personne ne saisit de mot de passe pour les ouvrir. La pré-clé vient d'ailleurs, du secret LSA DPAPI_SYSTEM, et le reste du calcul est exactement celui d'un utilisateur.",
    steps: [
      "La machine protège ses propres données sans qu'aucun mot de passe ne soit saisi.",
      "DPAPI_SYSTEM, un secret LSA de la ruche SECURITY, contient deux pré-clés de vingt octets.",
      "Le contexte choisi désigne laquelle sert : MachineKey pour la machine, UserKey pour SYSTEM.",
      "Le reste de la chaîne est celui d'un utilisateur : SID, étirement, puis master key.",
      "Avec la ruche SECURITY, les données que la machine protège s'ouvrent sans mot de passe.",
    ],
  },

  actors: [
    { id: "security", label: "Ruche SECURITY", family: "machine", icon: "server" },
    { id: "machinectx", label: "Contexte machine", family: "machine", icon: "server" },
    { id: "userctx", label: "SYSTEM (contexte utilisateur)", family: "machine", icon: "server" },
    { id: "protect", label: "Dossier Protect (machine)", family: "machine", icon: "server" },
  ],

  variants: [
    { id: "legacy", label: "SHA-1 / 3DES" },
    { id: "modern", label: "SHA-512 / AES" },
  ],
  defaultVariant: "modern",

  toggles: [
    {
      id: "contexte",
      title: "Contexte",
      doc: "ms_credentials_processes",
      note: "DPAPI_SYSTEM contient deux pré-clés de vingt octets, une par contexte : la première pour les données que la machine protège pour elle-même, la seconde pour celles du compte SYSTEM. Chacune occupe la place du SHA-1 du mot de passe d'un utilisateur, sans passer par aucun hachage.",
      default: "machine",
      states: [
        { id: "machine", label: "MachineKey", effect: "Contexte machine : le premier bloc de DPAPI_SYSTEM sert de pré-clé aux master keys de S-1-5-18." },
        { id: "utilisateur", label: "UserKey", effect: "Contexte utilisateur de SYSTEM : le second bloc sert de pré-clé aux données du compte SYSTEM." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "system", keyId: "dpapi_system", col: 0, row: 0, label: "DPAPI_SYSTEM (ruche SECURITY)" },
      { id: "mk", keyId: "dpapi_mk_machine", col: 1, row: 1, label: "MK_machine (aléatoire)" },
      { id: "blob", keyId: "dpapi_blob_machine", col: 1, row: 2, label: "K_blob,machine" },
    ],
    // DPAPI_SYSTEM scelle la master key (pré-clé du contexte, arête en pointillé, §9), et la
    // master key dérive vraiment la clé du blob, par HMAC.
    edges: [
      { from: "system", to: "mk", label: "scelle (pré-clé du contexte)", kind: "wrap" },
      { from: "mk", to: "blob", label: "HMAC-SHA512(sel du blob)" },
    ],
  },

  buildSteps(ctx) {
    const variant = ctx.variant === "legacy" ? "legacy" : "modern";
    const legacy = variant === "legacy";
    const t = ctx.toggles;
    const userContext = t.contexte === "utilisateur";
    const contextId = userContext ? "userctx" : "machinectx";
    const contextLabel = userContext ? "contexte utilisateur de SYSTEM" : "contexte machine";
    const f = dpapiSystemFixtures(ctx.inputs.seed);
    const iterations = legacy ? DPAPI_ITERATIONS_LEGACY : DPAPI_ITERATIONS_MODERN;
    const cipherName = legacy ? "3DES-CBC" : "AES-256-CBC";
    const prf = legacy ? "PBKDF2-HMAC-SHA1" : "PBKDF2-HMAC-SHA512";

    // Les deux pré-clés sont déjà formées dans DPAPI_SYSTEM : on prend le bloc du contexte choisi,
    // sans le hacher, là où un utilisateur fait passer son mot de passe par SHA-1.
    const preKeys = dpapiSystemPreKeys(f.systemSecret);
    const preKey = userContext ? preKeys.user : preKeys.machine;
    const preKeyLabel = userContext ? "UserKey" : "MachineKey";
    const userKey = dpapiPreKeyWithSid(preKey, DPAPI_MACHINE_SID);
    const iv = legacy ? f.ivLegacy : f.ivModern;
    const storedMk = legacy
      ? dpapiEncryptMasterKeyLegacy(userKey, f.mkSalt, iv, f.masterKey, iterations)
      : dpapiEncryptMasterKeyModern(userKey, f.mkSalt, iv, f.masterKey, iterations);
    const blobKey = dpapiBlobKey(f.masterKey, f.blobSalt, null);

    const steps = [];

    steps.push({
      title: "Protéger sans mot de passe",
      phase: PHASE_SYS_MACHINE,
      phrase:
        "Un service, un certificat de l'ordinateur, un profil Wi-Fi : la machine protège ses propres données avec DPAPI. Mais personne ne saisit de mot de passe.",
      detail:
        "La machine scelle une master key, comme un utilisateur. Le mot de passe de son compte existe, mais il est renouvelé tous les 30 jours : d'où une pré-clé stable, DPAPI_SYSTEM.",
      formula: null,
      actors: ["machinectx"],
      message: null,
      envelopes: [],
      keys: [],
    });

    steps.push({
      title: "DPAPI_SYSTEM vient du LSA",
      phase: PHASE_SYS_MACHINE,
      phrase:
        "La pré-clé de la machine est un secret LSA : DPAPI_SYSTEM, quarante octets rangés dans la ruche SECURITY.",
      detail:
        "C'est le même magasin que $MACHINE.ACC et les autres secrets LSA : DPAPI_SYSTEM y est chiffré sous la clé LSA, elle-même scellée sous le bootkey. Le lien est à retenir, qui obtient les deux ruches tient de quoi ouvrir le DPAPI de la machine, sans aucun mot de passe (module LSA).",
      formula:
        "\\key{dpapi_system} \\xleftarrow{\\ \\text{40 octets}\\ } \\mathsf{SECURITY},\\ \\mathsf{Policy} \\backslash \\mathsf{Secrets}",
      actors: ["security", "machinectx"],
      message: { from: "security", to: "machinectx", label: "DPAPI_SYSTEM" },
      envelopes: [
        { key: "dpapi_system", label: "DPAPI_SYSTEM", opened: true, fields: ["MachineKey (20 o)", "UserKey (20 o)"] },
      ],
      keys: ["dpapi_system"],
      compute: () => [
        {
          label: "DPAPI_SYSTEM (valeur fictive, 40 o)",
          bytes: f.systemSecret,
          keyId: "dpapi_system",
          note: "Deux pré-clés de vingt octets : l'une pour le contexte machine, l'autre pour SYSTEM.",
        },
        { label: "MachineKey (1er bloc, contexte machine)", bytes: preKeys.machine },
        { label: "UserKey (2nd bloc, contexte utilisateur de SYSTEM)", bytes: preKeys.user },
      ],
    });

    steps.push({
      title: "Le contexte choisit la pré-clé",
      phase: PHASE_SYS_MACHINE,
      phrase: userContext
        ? "UserKey, le second bloc de DPAPI_SYSTEM, est la pré-clé du contexte utilisateur de SYSTEM : vingt octets, utilisés tels quels."
        : "MachineKey, le premier bloc de DPAPI_SYSTEM, est la pré-clé du contexte machine : vingt octets, utilisés tels quels.",
      detail:
        "C'est le point qu'on croit devoir calculer : pour un utilisateur, la pré-clé est le SHA-1 de son mot de passe, il faut la fabriquer. Ici, les vingt octets du bloc sont déjà une pré-clé, tirée au hasard à l'installation de Windows, et aucun hachage ne s'y applique. Toute la suite est donc identique à celle d'un utilisateur : même fichier de master key, même dérivation, seule cette entrée diffère (module LSA).",
      formula: userContext
        ? "\\mathsf{UserKey} = \\key{dpapi_system}_{[20,\\,40)} \\quad\\Rightarrow\\quad \\mathsf{preKey} = \\mathsf{UserKey}"
        : "\\mathsf{MachineKey} = \\key{dpapi_system}_{[0,\\,20)} \\quad\\Rightarrow\\quad \\mathsf{preKey} = \\mathsf{MachineKey}",
      actors: ["security", contextId],
      message: { from: "security", to: contextId, label: preKeyLabel },
      envelopes: [
        { key: "dpapi_system", label: "DPAPI_SYSTEM", opened: true, fields: [`${preKeyLabel} (20 o, pré-clé du ${contextLabel})`] },
      ],
      keys: ["dpapi_system"],
      compute: () => [
        { label: "DPAPI_SYSTEM (valeur fictive, 40 o)", bytes: f.systemSecret, keyId: "dpapi_system" },
        {
          label: `${preKeyLabel}, pré-clé du ${contextLabel}`,
          bytes: preKey,
          keyId: "dpapi_system",
          note: "Utilisé directement : aucune étape de hachage, contrairement au SHA-1 du mot de passe d'un utilisateur.",
        },
      ],
    });

    steps.push({
      title: "La pré-clé et le SID",
      phase: PHASE_SYS_DECHIFFREMENT,
      phrase:
        "La pré-clé passe par un HMAC-SHA1 avec le SID du propriétaire, exactement comme pour un utilisateur ; ici, c'est S-1-5-18.",
      detail:
        "Le SID entre dans la dérivation, et c'est aussi le nom du dossier Protect qui range ces master keys, S-1-5-18 (le compte Local System). La machine suit donc le chemin d'alice après son mot de passe : une fois la pré-clé obtenue, lire un magasin ou l'autre se fait de la même façon.",
      formula:
        "K^{\\text{machine}} = \\operatorname{HMAC\\text{-}SHA1}\\big(\\mathsf{preKey},\\ \\operatorname{UTF\\text{-}16LE}(\\text{S-1-5-18}) \\cat \\operatorname{Z}(1)\\big)",
      actors: [contextId],
      message: null,
      envelopes: [],
      keys: ["dpapi_system", "dpapi_mk_machine"],
      compute: () => [
        {
          label: `SID du propriétaire (${DPAPI_MACHINE_SID})`,
          bytes: asciiToBytes(DPAPI_MACHINE_SID),
          note: "Le compte Local System, qui donne aussi son nom au dossier Protect des master keys de la machine.",
        },
        { label: "K_machine (pré-clé liée au SID)", bytes: userKey, note: "HMAC-SHA1(pré-clé, SID en UTF-16LE suivi d'un octet nul)." },
      ],
    });

    steps.push({
      title: "La master key est descellée",
      phase: PHASE_SYS_DECHIFFREMENT,
      phrase: `K_machine est étirée par ${prf}, ${iterations} itérations, puis ouvre MK_machine dans le dossier Protect de la machine.`,
      detail:
        "Même fichier de master key que pour un utilisateur : même sel et mêmes itérations inscrits dedans, même étirement, même génération de chiffrement. Seule la pré-clé du départ a changé de nature, tirée au hasard pour la machine au lieu d'être calculée depuis un mot de passe. C'est pour cela qu'un changement de mot de passe d'un utilisateur ne touche pas la machine, et inversement.",
      formula: legacy
        ? `\\mathsf{MK}^{\\text{chiffrée}}_{\\text{machine}} = \\operatorname{3DES\\text{-}CBC}\\big(\\operatorname{PBKDF2}(K^{\\text{machine}},\\ \\mathsf{sel}_{\\mathsf{MK}},\\ ${iterations},\\ 24),\\ \\mathrm{IV},\\ \\key{dpapi_mk_machine}\\big)`
        : `\\mathsf{MK}^{\\text{chiffrée}}_{\\text{machine}} = \\operatorname{AES\\text{-}CBC}\\big(\\operatorname{PBKDF2\\text{-}SHA512}(K^{\\text{machine}},\\ \\mathsf{sel}_{\\mathsf{MK}},\\ ${iterations},\\ 32),\\ \\mathrm{IV},\\ \\key{dpapi_mk_machine}\\big)`,
      actors: [contextId, "protect"],
      message: { from: contextId, to: "protect", label: "master key de la machine" },
      envelopes: [
        {
          key: "dpapi_mk_machine",
          label: "Fichier de master key de la machine",
          opened: true,
          fn: cipherName,
          fields: ["sel du fichier", `itérations : ${iterations}`, { key: "dpapi_mk_machine", label: "MK_machine" }],
        },
      ],
      keys: ["dpapi_mk_machine"],
      compute: () => {
        const derived = legacy
          ? dpapiMasterKeyKeyLegacy(userKey, f.mkSalt, iterations)
          : dpapiMasterKeyKeyModern(userKey, f.mkSalt, iterations);
        const opened = legacy
          ? dpapiDecryptMasterKeyLegacy(userKey, f.mkSalt, iv, storedMk, iterations)
          : dpapiDecryptMasterKeyModern(userKey, f.mkSalt, iv, storedMk, iterations);
        return [
          { label: "Clé dérivée de K_machine", bytes: derived, note: `${prf}, ${iterations} itérations, sur la pré-clé liée au SID de la machine.` },
          { label: "MK_machine chiffrée, telle que stockée", bytes: storedMk, keyId: "dpapi_mk_machine" },
          { label: "MK_machine déchiffrée", bytes: opened, keyId: "dpapi_mk_machine", note: "Identique à la valeur aléatoire du départ : la chaîne est bien réversible." },
        ];
      },
    });

    steps.push({
      title: "Une clé par donnée",
      phase: PHASE_SYS_DECHIFFREMENT,
      phrase:
        "Chaque donnée que la machine protège reçoit sa propre clé, dérivée de MK_machine et d'un sel tiré au hasard.",
      detail:
        "Le mécanisme est celui de n'importe quel blob DPAPI : la même master key, un sel différent par donnée, donc une clé différente pour chacune. Une entropie peut s'y ajouter si l'application en fournit une, exactement comme côté utilisateur.",
      formula: "\\key{dpapi_blob_machine} = \\operatorname{HMAC\\text{-}SHA512}(\\key{dpapi_mk_machine},\\ \\mathsf{sel}_{\\text{blob}})[0..32)",
      actors: [contextId],
      message: null,
      envelopes: [],
      keys: ["dpapi_mk_machine", "dpapi_blob_machine"],
      compute: () => [
        { label: "Sel de ce blob (16 o, en clair dedans)", bytes: f.blobSalt },
        { label: "K_blob,machine", bytes: blobKey, keyId: "dpapi_blob_machine" },
      ],
    });

    steps.push({
      title: "Aucun mot de passe demandé",
      phase: PHASE_SYS_SUITE,
      phrase:
        "Avec la ruche SECURITY, les données que la machine protège s'ouvrent : certificats de l'ordinateur, secrets de services, profils Wi-Fi. Aucun mot de passe n'a été demandé.",
      detail:
        "Le contraste avec le côté utilisateur est le message : un utilisateur protège ses données par ce qu'il sait, et il peut l'oublier, d'où la copie de secours du domaine. La machine, elle, protège les siennes par une pré-clé qu'elle seule détient, rangée dans les secrets LSA : rien à oublier, et rien à récupérer non plus. Qui lit la ruche SECURITY ouvre donc les données de la machine sans avoir eu à casser un mot de passe (module LSA).",
      formula: null,
      actors: [contextId, "protect"],
      message: null,
      envelopes: [],
      keys: ["dpapi_mk_machine"],
    });

    return steps;
  },
};
