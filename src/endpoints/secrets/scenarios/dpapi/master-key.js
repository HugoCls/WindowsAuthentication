// Secrets, DPAPI : la master key de l'utilisateur et la protection d'une donnée (§15.3).
// Du mot de passe à la master key, de la master key à la clé d'un blob, et la copie que le
// domaine garde pour pouvoir tout rouvrir.
import { asciiToBytes, utf8ToBytes } from "../../../../shared/crypto/bytes.js";
import { createPrng } from "../../../../shared/crypto/prng.js";
import { DEMO_RSA_KEYS } from "../../../../shared/model/demoKeys.js";
import {
  DPAPI_ITERATIONS_LEGACY,
  DPAPI_ITERATIONS_MODERN,
  dpapiBackupWithDcKey,
  dpapiBlobKey,
  dpapiDecryptMasterKeyLegacy,
  dpapiDecryptMasterKeyModern,
  dpapiEncryptMasterKeyLegacy,
  dpapiEncryptMasterKeyModern,
  dpapiMasterKeyKeyLegacy,
  dpapiMasterKeyKeyModern,
  dpapiProtectBlob,
  dpapiRecoverWithDcKey,
  dpapiUnprotectBlob,
  dpapiPreKeyWithSid,
  dpapiUserPreKey,
} from "../../../../shared/crypto/windpapi.js";

// Le SID du propriétaire entre dans la dérivation de la master key. Il est construit ici à
// partir du RID saisi dans les entrées de la démonstration, pour qu'on voie qu'il suit le compte
// (le préfixe de domaine est fictif, comme le reste, §12).
const DEMO_DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330";

export function dpapiDemoSid(rid) {
  return `${DEMO_DOMAIN_SID}-${rid}`;
}

function dpapiFixtures(seed) {
  const prng = createPrng(seed);
  return {
    masterKey: prng.nextBytes(64),
    mkSalt: prng.nextBytes(16),
    ivLegacy: prng.nextBytes(8),
    ivModern: prng.nextBytes(16),
    blobSalt: prng.nextBytes(16),
    blobIv: prng.nextBytes(16),
    rsaPadding: prng.nextBytes(256),
  };
}

// Les deux temps de cette situation, affichés en bandes de phase dans la timeline (§5.15) :
// d'abord la master key d'alice, tirée au hasard puis scellée, ensuite l'ouverture d'une donnée.
const PHASE_GENERATION = "Génération de la master key d'alice";
const PHASE_DECHIFFREMENT = "Déchiffrement d'un blob";

export const scenarioDpapiMasterKey = {
  id: "secrets-dpapi-masterkey",
  mode: "dpapi",
  title: "Protection d'une donnée, côté utilisateur",
  description: "La master key d'alice, puis l'ouverture d'une donnée protégée.",
  priority: "P1",
  group: "utilisateur",
  isDefault: true,
  overview: {
    intro:
      "Quand un navigateur enregistre un mot de passe, il ne l'écrit pas en clair : il demande à Windows de le protéger. Cette protection remonte, de clé en clé, jusqu'au mot de passe de session de l'utilisateur, et jusqu'à une copie que le domaine garde de son côté.",
    steps: [
      "Windows tire au hasard une master key pour Alice, qui ne dérive d'aucun mot de passe.",
      "Le mot de passe d'Alice et son SID donnent la clé qui va sceller cette master key dans son profil.",
      "Pour rouvrir une donnée, Alice refait ce calcul et récupère sa master key.",
      "Chaque donnée protégée reçoit sa propre clé, dérivée de la master key.",
      "La donnée est chiffrée et scellée : toute altération est détectée au déchiffrement.",
      "Le domaine garde une copie de la master key, chiffrée pour le contrôleur de domaine.",
    ],
  },

  actors: [
    { id: "alice", label: "alice (session)", family: "alice", icon: "client" },
    { id: "protect", label: "Dossier Protect", family: "machine", icon: "server" },
    { id: "app", label: "Application", family: "machine", icon: "client" },
    { id: "dc01", label: "DC01 (sauvegarde)", family: "dc", icon: "server" },
  ],

  variants: [
    { id: "legacy", label: "SHA-1 / 3DES" },
    { id: "modern", label: "SHA-512 / AES" },
  ],
  defaultVariant: "modern",

  toggles: [
    {
      id: "entropie",
      title: "Entropie",
      doc: "ms_cryptprotectdata",
      note: "Une application peut ajouter une valeur de son choix au calcul de la clé du blob. Elle n'est pas stockée à côté du blob : sans elle, même le bon utilisateur ne peut pas déchiffrer la donnée.",
      default: "aucune",
      states: [
        { id: "aucune", label: "aucune", effect: "Tout processus de la session peut rouvrir le blob : la master key suffit." },
        { id: "fournie", label: "fournie", effect: "La clé du blob dépend aussi de l'entropie de l'application : la master key ne suffit plus." },
      ],
    },
    {
      id: "integrite",
      title: "Intégrité",
      doc: "ms_dpapi",
      note: "Un blob DPAPI porte un code d'authentification en plus du chiffré. Modifier un octet du chiffré ne donne pas une donnée différente : le déchiffrement est refusé.",
      default: "valide",
      states: [
        { id: "valide", label: "valide", effect: "Le code d'authentification correspond : la donnée est rendue à l'application." },
        { id: "altere", label: "blob altéré", effect: "Un octet modifié : le code ne correspond plus, DPAPI refuse de déchiffrer." },
      ],
    },
    {
      id: "sauvegarde",
      title: "Sauvegarde de domaine",
      doc: "ms_credentials_processes",
      note: "Sur une machine jointe au domaine, la master key est aussi chiffrée pour la clé publique du contrôleur de domaine, afin qu'un administrateur puisse la récupérer si l'utilisateur oublie son mot de passe.",
      default: "presente",
      states: [
        { id: "presente", label: "présente", effect: "Une seconde copie de la master key, ouvrable par le contrôleur de domaine." },
        { id: "absente", label: "absente (hors domaine)", effect: "Seul le mot de passe de l'utilisateur ouvre la master key : rien à récupérer s'il l'oublie." },
      ],
    },
  ],

  keyTree: {
    nodes: [
      { id: "pwd", keyId: "pwd_alice", col: 0, row: 0, label: "Mot de passe d'alice" },
      { id: "mk", keyId: "dpapi_mk", col: 0, row: 1, label: "MK_alice (aléatoire)" },
      { id: "blob", keyId: "dpapi_blob", col: 0, row: 2, label: "K_blob,alice" },
      { id: "backup", keyId: "dpapi_backup", col: 1, row: 1, label: "Clé de sauvegarde du DC" },
    ],
    // MK_alice est tirée au hasard : le mot de passe ne la calcule pas, il la scelle (arête en
    // pointillé, §9). La clé du blob, elle, en dérive vraiment, par HMAC.
    edges: [
      { from: "pwd", to: "mk", label: "scelle (SHA-1, HMAC(SID), PBKDF2)", kind: "wrap" },
      { from: "mk", to: "blob", label: "HMAC-SHA512(sel du blob)" },
      { from: "backup", to: "mk", label: "scelle (RSA)", kind: "wrap" },
    ],
  },

  buildSteps(ctx) {
    const variant = ctx.variant === "legacy" ? "legacy" : "modern";
    const legacy = variant === "legacy";
    const { password, user } = ctx.inputs;
    const t = ctx.toggles;
    const f = dpapiFixtures(ctx.inputs.seed);
    const iterations = legacy ? DPAPI_ITERATIONS_LEGACY : DPAPI_ITERATIONS_MODERN;
    const cipherName = legacy ? "3DES-CBC" : "AES-256-CBC";
    const prf = legacy ? "PBKDF2-HMAC-SHA1" : "PBKDF2-HMAC-SHA512";

    const preKey = dpapiUserPreKey(password);
    const sid = dpapiDemoSid(ctx.inputs.rid);
    // Étape qui manquait jusqu'au 11 décembre 2026 : le SID du propriétaire entre dans la clé.
    const userKey = dpapiPreKeyWithSid(preKey, sid);
    const iv = legacy ? f.ivLegacy : f.ivModern;
    const storedMk = legacy
      ? dpapiEncryptMasterKeyLegacy(userKey, f.mkSalt, iv, f.masterKey, iterations)
      : dpapiEncryptMasterKeyModern(userKey, f.mkSalt, iv, f.masterKey, iterations);

    const entropy = t.entropie === "fournie" ? asciiToBytes("entropie de l'application") : null;
    const blobKey = dpapiBlobKey(f.masterKey, f.blobSalt, entropy);
    const secretData = utf8ToBytes("mot de passe du site intranet : fictif, 16 o");
    const padded = new Uint8Array(Math.ceil(secretData.length / 16) * 16);
    padded.set(secretData);
    const sealed = dpapiProtectBlob(blobKey, f.blobIv, padded);

    const steps = [];

    steps.push({
      title: "Une master key aléatoire",
      phase: PHASE_GENERATION,
      phrase:
        "MK_alice est tirée au hasard, 64 octets, à la première utilisation de DPAPI par alice. Elle ne dérive d'aucun mot de passe.",
      detail:
        "C'est le point qu'on inverse souvent : la master key d'alice n'est pas calculée depuis son mot de passe, elle est tirée au hasard par [[dpapi_wiki|DPAPI]] et seulement rangée chiffrée sous une clé qui, elle, vient du mot de passe. Conséquence directe, et c'est la raison d'être de ce choix : changer de mot de passe ne change pas la master key, Windows la re-chiffre simplement sous la nouvelle clé, et toutes les données déjà protégées restent lisibles.",
      formula: "\\key{dpapi_mk} \\xleftarrow{\\ \\text{aléatoire, 64 o}\\ } \\text{première utilisation de DPAPI}",
      actors: ["alice"],
      message: null,
      envelopes: [],
      keys: ["dpapi_mk"],
      compute: () => [
        { label: "MK_alice (valeur fictive, 64 o)", bytes: f.masterKey, keyId: "dpapi_mk", note: "Tirée au hasard, jamais dérivée du mot de passe : c'est elle que tout le reste protège." },
      ],
    });

    steps.push({
      title: "La clé qui la protège",
      phase: PHASE_GENERATION,
      phrase:
        "Le mot de passe de session d'alice passe par SHA-1, puis par un HMAC avec son SID : c'est cette clé qui protégera MK_alice.",
      detail:
        "Le mot de passe est le seul point d'entrée de toute la chaîne [[dpapi_wiki|DPAPI]], mais il ne suffit pas : le SID entre dans la dérivation, et c'est pour cela qu'un outil d'analyse le réclame toujours à côté du mot de passe. Conséquence directe : deux comptes de même mot de passe, sur deux machines, n'ont pas la même clé, et le chemin du fichier de master key contient justement ce SID. Pour la machine, il n'y a pas de mot de passe à saisir : c'est le secret LSA DPAPI_SYSTEM qui tient exactement cette place, sous la forme de deux blocs de 20 octets, l'un pour le contexte machine, l'autre pour le contexte utilisateur de SYSTEM (module LSA).",
      formula:
        "\\mathsf{preKey}_{\\text{alice}} = \\operatorname{SHA\\text{-}1}\\big(\\operatorname{UTF\\text{-}16LE}(\\key{pwd_alice})\\big)\\\\" +
        "K^{\\text{user}}_{\\text{alice}} = \\operatorname{HMAC\\text{-}SHA1}\\big(\\mathsf{preKey}_{\\text{alice}},\\ \\operatorname{UTF\\text{-}16LE}(\\mathsf{SID}_{\\text{alice}} \\cat \\operatorname{Z}(1))\\big)",
      actors: ["alice"],
      message: null,
      envelopes: [],
      keys: ["pwd_alice"],
      compute: () => [
        { label: "preKey_alice (SHA-1 du mot de passe)", bytes: preKey },
        { label: `SID_alice (${sid})`, bytes: asciiToBytes(sid), note: "Valeur fictive, construite à partir du RID saisi dans les entrées." },
        { label: "K_user,alice (pré-clé liée au SID)", bytes: userKey, note: "HMAC-SHA1(preKey_alice, SID_alice en UTF-16LE suivi d'un octet nul) : c'est elle qui entre dans le PBKDF2." },
      ],
    });

    steps.push({
      title: "La master key est scellée",
      phase: PHASE_GENERATION,
      phrase: `K_user,alice est étirée par ${prf}, ${iterations} itérations, et chiffre MK_alice dans le fichier du profil.`,
      detail:
        "Le fichier qui en résulte vit dans %APPDATA%\\Microsoft\\Protect\\<SID>\\<GUID>, un fichier par master key, nommé par son GUID, dans un dossier nommé par le SID d'alice. Le nombre d'itérations et l'algorithme ne sont pas à deviner : ils sont inscrits dans ce fichier, avec son sel, et c'est pourquoi un fichier ancien reste lisible après une mise à jour de Windows. Structure du fichier simplifiée ici.",
      formula: legacy
        ? `\\mathsf{MK}^{\\text{chiffrée}}_{\\text{alice}} = \\operatorname{3DES\\text{-}CBC}\\big(\\operatorname{PBKDF2}(K^{\\text{user}}_{\\text{alice}},\\ \\mathsf{sel}_{\\mathsf{MK}},\\ ${iterations},\\ 24),\\ \\mathrm{IV},\\ \\key{dpapi_mk}\\big)`
        : `\\mathsf{MK}^{\\text{chiffrée}}_{\\text{alice}} = \\operatorname{AES\\text{-}CBC}\\big(\\operatorname{PBKDF2\\text{-}SHA512}(K^{\\text{user}}_{\\text{alice}},\\ \\mathsf{sel}_{\\mathsf{MK}},\\ ${iterations},\\ 32),\\ \\mathrm{IV},\\ \\key{dpapi_mk}\\big)`,
      actors: ["alice", "protect"],
      message: { from: "alice", to: "protect", label: "fichier de master key écrit" },
      envelopes: [
        {
          key: "dpapi_mk",
          label: "Fichier de master key d'alice",
          opened: false,
          fn: cipherName,
          fields: ["sel du fichier", `itérations : ${iterations}`, { key: "dpapi_mk", label: "MK_alice" }],
        },
      ],
      keys: ["pwd_alice", "dpapi_mk"],
      compute: () => {
        const derived = legacy
          ? dpapiMasterKeyKeyLegacy(userKey, f.mkSalt, iterations)
          : dpapiMasterKeyKeyModern(userKey, f.mkSalt, iterations);
        return [
          { label: "Clé dérivée de K_user,alice", bytes: derived, note: `${prf}, ${iterations} itérations, sur la clé liée au SID d'alice.` },
          { label: "MK_alice chiffrée, telle que stockée", bytes: storedMk, keyId: "dpapi_mk" },
        ];
      },
    });

    steps.push({
      title: "Récupération de la master key",
      phase: PHASE_DECHIFFREMENT,
      phrase:
        "Pour rouvrir une donnée protégée, alice refait le même calcul et déchiffre MK_alice depuis le fichier de son profil.",
      detail:
        "Tout part de là, et c'est le point d'entrée de n'importe quelle extraction : qui dispose du mot de passe d'alice (ou de son équivalent en mémoire) et de son SID refait cette clé, ouvre le fichier, et tient MK_alice. À partir de ce moment, toutes les données protégées de la session s'ouvrent une à une, sans jamais redemander le mot de passe.",
      formula: legacy
        ? `\\key{dpapi_mk} = \\operatorname{3DES\\text{-}CBC}^{-1}\\big(\\operatorname{PBKDF2}(K^{\\text{user}}_{\\text{alice}},\\ \\mathsf{sel}_{\\mathsf{MK}},\\ ${iterations},\\ 24),\\ \\mathrm{IV},\\ \\mathsf{MK}^{\\text{chiffrée}}_{\\text{alice}}\\big)`
        : `\\key{dpapi_mk} = \\operatorname{AES\\text{-}CBC}^{-1}\\big(\\operatorname{PBKDF2\\text{-}SHA512}(K^{\\text{user}}_{\\text{alice}},\\ \\mathsf{sel}_{\\mathsf{MK}},\\ ${iterations},\\ 32),\\ \\mathrm{IV},\\ \\mathsf{MK}^{\\text{chiffrée}}_{\\text{alice}}\\big)`,
      actors: ["alice", "protect"],
      message: { from: "protect", to: "alice", label: "fichier de master key lu" },
      envelopes: [
        {
          key: "dpapi_mk",
          label: "Fichier de master key d'alice",
          opened: true,
          fn: cipherName,
          fields: ["sel du fichier", `itérations : ${iterations}`, { key: "dpapi_mk", label: "MK_alice" }],
        },
      ],
      keys: ["dpapi_mk"],
      compute: () => {
        const opened = legacy
          ? dpapiDecryptMasterKeyLegacy(userKey, f.mkSalt, iv, storedMk, iterations)
          : dpapiDecryptMasterKeyModern(userKey, f.mkSalt, iv, storedMk, iterations);
        return [
          { label: "MK_alice chiffrée, lue dans le profil", bytes: storedMk, keyId: "dpapi_mk" },
          { label: "MK_alice déchiffrée", bytes: opened, keyId: "dpapi_mk", note: "Identique à la valeur aléatoire du départ : la chaîne est bien réversible." },
        ];
      },
    });

    steps.push({
      title: "Une clé par donnée",
      phase: PHASE_DECHIFFREMENT,
      phrase:
        t.entropie === "fournie"
          ? "K_blob,alice est dérivée de MK_alice, du sel du blob et de l'entropie fournie par l'application."
          : "K_blob,alice est dérivée de MK_alice et d'un sel tiré au hasard pour cette donnée précise.",
      detail:
        t.entropie === "fournie"
          ? "L'entropie n'est stockée nulle part : l'application doit la fournir à nouveau pour relire sa donnée. C'est ce qui empêche un autre programme de la même session, ou un outil d'extraction qui a la master key, de rouvrir ce blob. En contrepartie, une entropie perdue rend la donnée irrécupérable."
          : "Sans entropie, la master key suffit à rouvrir n'importe quel blob de l'utilisateur : c'est le cas de la plupart des blobs, dont ceux des navigateurs. Le sel par blob n'est pas un secret, il évite seulement que deux données protégées partagent la même clé.",
      formula:
        t.entropie === "fournie"
          ? "\\key{dpapi_blob} = \\operatorname{HMAC\\text{-}SHA512}(\\key{dpapi_mk},\\ \\mathsf{sel}_{\\text{blob}} \\cat \\mathsf{entropie})[0..32)"
          : "\\key{dpapi_blob} = \\operatorname{HMAC\\text{-}SHA512}(\\key{dpapi_mk},\\ \\mathsf{sel}_{\\text{blob}})[0..32)",
      actors: ["app", "alice"],
      message: { from: "app", to: "alice", label: "CryptProtectData" },
      envelopes: [],
      keys: ["dpapi_mk", "dpapi_blob"],
      compute: () => [
        { label: "Sel de ce blob (16 o, en clair dedans)", bytes: f.blobSalt },
        { label: "K_blob,alice", bytes: blobKey, keyId: "dpapi_blob" },
      ],
    });

    const tampered = new Uint8Array(sealed.ciphertext);
    if (tampered.length) tampered[0] ^= 0x01;
    const altered = t.integrite === "altere";

    steps.push({
      title: altered ? "Le sceau ne correspond plus" : "Le blob est scellé",
      phase: PHASE_DECHIFFREMENT,
      phrase: altered
        ? "Un octet du chiffré a changé : le code d'authentification ne correspond plus et DPAPI refuse de rendre la donnée."
        : "La donnée est chiffrée, puis scellée par un code d'authentification calculé sur l'IV et le chiffré.",
      detail: altered
        ? "C'est la différence entre chiffrer et protéger : sans ce contrôle, un octet modifié donnerait une donnée différente, acceptée telle quelle par l'application. Ici, le déchiffrement est refusé avant même d'être rendu, et le blob est inexploitable, pas silencieusement corrompu."
        : "Le [[hmac|code d'authentification]] est calculé avec la même clé de blob, sur l'IV et le chiffré. Il garantit qu'un blob n'a pas été modifié depuis sa création, ce qui compte autant que la confidentialité pour des données qu'une application relit sans se poser de question.",
      formula: altered
        ? "\\operatorname{HMAC\\text{-}SHA256}(\\key{dpapi_blob},\\ \\mathrm{IV}_{\\text{blob}} \\cat C') \\neq \\mathsf{tag}"
        : "C = \\operatorname{AES\\text{-}CBC}(\\key{dpapi_blob},\\ \\mathrm{IV}_{\\text{blob}},\\ \\text{donnée d'alice})\\\\" +
          "\\mathsf{tag} = \\operatorname{HMAC\\text{-}SHA256}(\\key{dpapi_blob},\\ \\mathrm{IV}_{\\text{blob}} \\cat C)",
      actors: ["app"],
      message: null,
      envelopes: [
        {
          key: "dpapi_blob",
          label: "Blob DPAPI",
          opened: !altered,
          fn: "AES-256-CBC + HMAC-SHA256",
          fields: ["IV", "chiffré", "code d'authentification"],
        },
      ],
      keys: ["dpapi_blob"],
      error: altered ? { code: "CRYPT_E_HASH_VALUE", label: "Déchiffrement refusé" } : undefined,
      compute: () => {
        const check = dpapiUnprotectBlob(blobKey, f.blobIv, altered ? tampered : sealed.ciphertext, sealed.hmacTag);
        return [
          { label: "Chiffré", bytes: altered ? tampered : sealed.ciphertext, keyId: "dpapi_blob" },
          { label: "Code d'authentification", bytes: sealed.hmacTag, note: "Sceau simplifié : un seul HMAC sur IV ‖ chiffré, là où le blob réel en porte deux (§10.2)." },
          {
            label: check.valid ? "Donnée rendue à l'application" : "Vérification échouée",
            bytes: check.valid ? check.plaintext : new Uint8Array(0),
            note: check.valid ? "Le sceau correspond : la donnée est authentique." : "Le sceau ne correspond pas : DPAPI ne rend rien.",
          },
        ];
      },
    });

    if (t.sauvegarde === "presente") {
      steps.push({
        title: "Le domaine garde une copie",
        phase: "Sauvegarde de domaine",
        phrase:
          "Sur une machine du domaine, MK_alice est aussi chiffrée pour la clé publique du contrôleur de domaine.",
        detail:
          "C'est une fonctionnalité de récupération : si alice oublie son mot de passe, un administrateur peut rouvrir ses données. C'est aussi, du même geste, une clé maîtresse pour tout le domaine, qui détient la clé privée de sauvegarde ouvre la master key de n'importe quel utilisateur, donc tous ses blobs, sans aucun mot de passe.",
        formula: "\\mathsf{MK}^{\\text{sauvegarde}}_{\\text{alice}} = \\operatorname{RSA}(\\mathit{pub}_{\\text{DC}},\\ \\key{dpapi_mk})",
        actors: ["alice", "dc01"],
        message: { from: "alice", to: "dc01", label: "sauvegarde de la master key" },
        envelopes: [
          { key: "dpapi_backup", label: "MK_alice sauvegardée", opened: false, fn: "RSA-2048", fields: [{ key: "dpapi_mk", label: "MK_alice" }] },
        ],
        keys: ["dpapi_mk", "dpapi_backup"],
        compute: () => {
          const backed = dpapiBackupWithDcKey(DEMO_RSA_KEYS.kdc.publicKey, f.masterKey, f.rsaPadding);
          const recovered = dpapiRecoverWithDcKey(DEMO_RSA_KEYS.kdc.privateKey, backed);
          return [
            { label: "Master key chiffrée pour le DC", bytes: backed, keyId: "dpapi_backup", note: "Paire RSA de démonstration, 2048 bits." },
            { label: "Master key retrouvée par le DC", bytes: recovered, keyId: "dpapi_mk" },
          ];
        },
      });
    } else {
      steps.push({
        title: "Aucune copie de secours",
        phase: "Sauvegarde de domaine",
        phrase:
          "Hors domaine, MK_alice n'existe qu'en une seule version scellée : celle que protège le mot de passe d'alice.",
        detail:
          "Plus sûr et plus fragile à la fois : personne d'autre ne peut rouvrir les données, et un mot de passe réinitialisé par un administrateur local rend les anciens blobs illisibles. C'est exactement ce qui se passe quand on force le mot de passe d'un compte local au lieu de le changer depuis la session de l'utilisateur.",
        formula: null,
        actors: ["alice"],
        message: null,
        envelopes: [],
        keys: ["dpapi_mk"],
      });
    }

    steps.push({
      title: "Ce que la chaîne implique",
      phase: "Sauvegarde de domaine",
      phrase: `Qui obtient le mot de passe d'${user}, MK_alice, ou la clé de sauvegarde du domaine obtient toutes ses données protégées.`,
      detail:
        "Trois portes mènent à MK_alice, et c'est le point à retenir : le mot de passe d'alice avec son SID (ou l'équivalent en mémoire), le fichier de master key accompagné de quoi l'ouvrir, et la clé de sauvegarde du domaine. La dernière est la plus discrète : elle ne nécessite aucun accès à la machine d'alice, seulement au contrôleur de domaine.",
      formula: null,
      actors: ["alice", "dc01", "app"],
      message: null,
      envelopes: [],
      keys: ["pwd_alice", "dpapi_mk", "dpapi_backup"],
    });

    return steps;
  },
};
