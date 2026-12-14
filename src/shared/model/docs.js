// Liens de documentation (§11). `[[id|texte affiché]]` est résolu au rendu (§5.6) :
// mot souligné en pointillé fin, initiale de la source en exposant (W, MS, H, X),
// seule la première occurrence d'un terme par panneau est un lien.

export const DOCS = {
  // --- Wikipedia (cryptographie), §11.2 --------------------------------
  md4: { url: "https://en.wikipedia.org/wiki/MD4", source: "W" },
  md5: { url: "https://en.wikipedia.org/wiki/MD5", source: "W" },
  sha1: { url: "https://en.wikipedia.org/wiki/SHA-1", source: "W" },
  sha2: { url: "https://en.wikipedia.org/wiki/SHA-2", source: "W" },
  hash_function: { url: "https://en.wikipedia.org/wiki/Cryptographic_hash_function", source: "W" },
  hmac: { url: "https://en.wikipedia.org/wiki/HMAC", source: "W" },
  mac: { url: "https://en.wikipedia.org/wiki/Message_authentication_code", source: "W" },
  rc4: { url: "https://en.wikipedia.org/wiki/RC4", source: "W" },
  des: { url: "https://en.wikipedia.org/wiki/Data_Encryption_Standard", source: "W" },
  aes: { url: "https://en.wikipedia.org/wiki/Advanced_Encryption_Standard", source: "W" },
  block_cipher_modes: { url: "https://en.wikipedia.org/wiki/Block_cipher_mode_of_operation", source: "W" },
  cts: { url: "https://en.wikipedia.org/wiki/Ciphertext_stealing", source: "W" },
  pbkdf2: { url: "https://en.wikipedia.org/wiki/PBKDF2", source: "W" },
  kdf: { url: "https://en.wikipedia.org/wiki/Key_derivation_function", source: "W" },
  key_stretching: { url: "https://en.wikipedia.org/wiki/Key_stretching", source: "W" },
  salt: { url: "https://en.wikipedia.org/wiki/Salt_(cryptography)", source: "W" },
  nonce: { url: "https://en.wikipedia.org/wiki/Cryptographic_nonce", source: "W" },
  challenge_response: {
    url: "https://en.wikipedia.org/wiki/Challenge%E2%80%93response_authentication",
    source: "W",
  },
  replay_attack: { url: "https://en.wikipedia.org/wiki/Replay_attack", source: "W" },
  diffie_hellman: { url: "https://en.wikipedia.org/wiki/Diffie%E2%80%93Hellman_key_exchange", source: "W" },
  rsa: { url: "https://en.wikipedia.org/wiki/RSA_(cryptosystem)", source: "W" },
  digital_signature: { url: "https://en.wikipedia.org/wiki/Digital_signature", source: "W" },
  x509: { url: "https://en.wikipedia.org/wiki/X.509", source: "W" },
  csr: { url: "https://en.wikipedia.org/wiki/Certificate_signing_request", source: "W" },
  cms: { url: "https://en.wikipedia.org/wiki/Cryptographic_Message_Syntax", source: "W" },
  pki: { url: "https://en.wikipedia.org/wiki/Public_key_infrastructure", source: "W" },
  utf16: { url: "https://en.wikipedia.org/wiki/UTF-16", source: "W" },
  asn1: { url: "https://en.wikipedia.org/wiki/ASN.1", source: "W" },
  kerberos_wiki: { url: "https://en.wikipedia.org/wiki/Kerberos_(protocol)", source: "W" },
  ntlm_wiki: { url: "https://en.wikipedia.org/wiki/NTLM", source: "W" },
  lan_manager: { url: "https://en.wikipedia.org/wiki/LAN_Manager", source: "W" },
  pass_the_hash_wiki: { url: "https://en.wikipedia.org/wiki/Pass_the_hash", source: "W" },

  // --- Microsoft : NTLM, §11.3 ------------------------------------------
  ntlm_overview: {
    url: "https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview",
    source: "MS",
  },
  ms_nlmp_ntlmv2: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3",
    source: "MS",
  },
  ms_nlmp_authenticate: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d32cc-88f9-4483-9bf2-b273055038ce",
    source: "MS",
  },
  ms_nlmp_challenge_recv: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/c0250a97-2940-40c7-82fb-20d208c71e96",
    source: "MS",
  },
  ms_nlmp_session_security: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/d1c86e81-eb66-47fd-8a6f-970050121347",
    source: "MS",
  },
  ms_apds_passthrough: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-apds/5bfd942e-7da5-494d-a640-f269a0e3cc5d",
    source: "MS",
  },
  passwords_technical_overview: {
    url: "https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview",
    source: "MS",
  },
  lm_compat_level: {
    url: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/jj852207(v=ws.11)",
    source: "MS",
  },
  smb_signing: {
    url: "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview",
    source: "MS",
  },
  smb_hardening: {
    url: "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening",
    source: "MS",
  },
  epa: { url: "https://learn.microsoft.com/en-us/windows/win32/secauthn/epa-support-in-service", source: "MS" },
  ldap_channel_binding: {
    url: "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding",
    source: "MS",
  },
  ntlmv1_block: {
    url: "https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/08/upcoming-changes-to-ntlmv1-in-windows-11-version-24h2-and-windows-server-2025",
    source: "MS",
  },
  ntlm_disable_roadmap: {
    url: "https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526",
    source: "MS",
  },

  // --- Microsoft : Kerberos, §11.3 ---------------------------------------
  kerberos_overview: {
    url: "https://learn.microsoft.com/fr-fr/windows-server/security/kerberos/kerberos-authentication-overview",
    source: "MS",
  },
  ms_kile: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/2a32282e-dd48-4ad9-a542-609804b02cc9",
    source: "MS",
  },
  ms_kile_as: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/a6adb34c-b6bb-42f4-afb8-8cd989cbadc1",
    source: "MS",
  },
  ms_kile_tgs: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/2e5dcf34-4b51-44a0-b45a-277ed616ca39",
    source: "MS",
  },
  ms_kile_ku: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/b760e935-5fb0-4380-a60a-52c267563a61",
    source: "MS",
  },
  ms_pac: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/166d8064-c863-41e1-9c23-edaaa5f36962",
    source: "MS",
  },
  ms_pac_info_buffer: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/3341cfa2-6ef5-42e0-b7bc-4544884bf399",
    source: "MS",
  },
  ms_sfu: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/3bff5864-8135-400e-bdd9-33b552051d94",
    source: "MS",
  },
  ms_sfu_s4u2proxy: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/bde93b0e-f3c9-4ddf-9f44-e1453be7af5a",
    source: "MS",
  },
  kcd_overview: {
    url: "https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview",
    source: "MS",
  },
  protected_users: {
    url: "https://learn.microsoft.com/fr-fr/windows-server/security/credentials-protection-and-management/protected-users-security-group",
    source: "MS",
  },
  clock_tolerance: {
    url: "https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/maximum-tolerance-for-computer-clock-synchronization",
    source: "MS",
  },
  etype_choice: {
    url: "https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/decrypting-the-selection-of-supported-kerberos-encryption-types/1628797",
    source: "MS",
  },
  rc4_kerberos_2026: {
    url: "https://techcommunity.microsoft.com/blog/askds/what-is-going-on-with-rc4-in-kerberos/4489365",
    source: "MS",
  },
  kb5073381: { url: "https://support.microsoft.com/help/5073381", source: "MS" },
  detect_rc4: {
    url: "https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos",
    source: "MS",
  },
  beyond_rc4: {
    url: "https://www.microsoft.com/en-us/windows-server/blog/2025/12/03/beyond-rc4-for-windows-authentication/",
    source: "MS",
  },

  // --- Microsoft : certificats, §11.3 ------------------------------------
  ms_pkca_intro: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pkca/7f3f232f-7442-414b-afbc-833f9b5d1e3c",
    source: "MS",
  },
  ms_pkca_overview: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pkca/a493a7fc-b477-46bb-97e0-df2d012f0744",
    source: "MS",
  },
  ms_pkca_credential_info: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pkca/4e5fb325-eabc-4fac-a0da-af2b6b4430cb",
    source: "MS",
  },
  ms_pkca_keytrust: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pkca/43cc84aa-4575-4452-bfd5-9758994b8f6f",
    source: "MS",
  },
  ms_pac_credential_info: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/cc919d0c-f2eb-4f21-b487-080c486d85fe",
    source: "MS",
  },
  kb5014754: {
    url: "https://support.microsoft.com/fr-fr/topic/kb5014754-modifications-de-l-authentification-bas%C3%A9e-sur-les-certificats-sur-les-contr%C3%B4leurs-de-domaine-windows-ad2c23b0-15d8-4340-a468-4d4f3b188f16",
    source: "MS",
  },

  // --- Hackndo, §11.4 -----------------------------------------------------
  hackndo_kerberos: { url: "https://beta.hackndo.com/kerberos/", source: "H" },
  hackndo_kerberoasting: { url: "https://beta.hackndo.com/kerberoasting/", source: "H" },
  hackndo_asrep_roasting: { url: "https://beta.hackndo.com/kerberos-asrep-roasting/", source: "H" },
  hackndo_tickets: { url: "https://beta.hackndo.com/kerberos-silver-golden-tickets/", source: "H" },
  hackndo_delegation: { url: "https://beta.hackndo.com/constrained-unconstrained-delegation/", source: "H" },
  hackndo_unconstrained_attack: { url: "https://beta.hackndo.com/unconstrained-delegation-attack/", source: "H" },
  hackndo_rbcd_attack: {
    url: "https://beta.hackndo.com/resource-based-constrained-delegation-attack/",
    source: "H",
  },
  hackndo_pass_the_hash: { url: "https://beta.hackndo.com/pass-the-hash/", source: "H" },
  hackndo_ntlm_relay: { url: "https://beta.hackndo.com/ntlm-relay/", source: "H" },
  hackndo_spn: { url: "https://en.hackndo.com/service-principal-name-spn/", source: "H" },

  // --- Endpoint Secrets Windows (§15) : Wikipedia -------------------------
  triple_des: { url: "https://en.wikipedia.org/wiki/Triple_DES", source: "W" },
  sam_wiki: { url: "https://en.wikipedia.org/wiki/Security_Account_Manager", source: "W" },
  syskey_wiki: { url: "https://en.wikipedia.org/wiki/Syskey", source: "W" },
  dpapi_wiki: { url: "https://en.wikipedia.org/wiki/Data_Protection_API", source: "W" },

  // --- Endpoint Secrets Windows (§15) : Microsoft -------------------------
  ms_syskey: {
    url: "https://learn.microsoft.com/en-us/windows-server/security/kerberos/system-key-utility-technical-overview",
    source: "MS",
  },
  ms_account_database: {
    url: "https://learn.microsoft.com/en-us/windows/win32/secauthn/account-database",
    source: "MS",
  },
  ms_credentials_processes: {
    url: "https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication",
    source: "MS",
  },
  ms_prevent_lm: {
    url: "https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/prevent-windows-store-lm-hash-password",
    source: "MS",
  },
  ms_cached_logon: {
    url: "https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/cached-domain-logon-information",
    source: "MS",
  },
  ms_cached_logon_count: {
    url: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-number-of-previous-logons-to-cache-in-case-domain-controller-is-not-available",
    source: "MS",
  },
  ms_lsa_protection: {
    url: "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection",
    source: "MS",
  },
  ms_cred_guard_how: {
    url: "https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/how-it-works",
    source: "MS",
  },
  ms_dpapi: { url: "https://learn.microsoft.com/en-us/windows/win32/api/dpapi/", source: "MS" },
  ms_cryptprotectdata: {
    url: "https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata",
    source: "MS",
  },
  // Windows LAPS (§25). URLs à confirmer en ligne avant livraison (§11.1, §14) : elles ont été
  // écrites hors connexion, tout le reste de docs.js a été vérifié page par page.
  ms_laps_overview: {
    url: "https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview",
    source: "MS",
  },
  ms_laps_concepts: {
    url: "https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts",
    source: "MS",
  },

  ms_drsr: {
    url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/f977faaa-673e-4f66-b9bf-48c640241d47",
    source: "MS",
  },

  // --- Endpoint Secrets Windows (§15) : Hackndo ---------------------------
  hackndo_lsass: { url: "https://beta.hackndo.com/remote-lsass-dump-passwords/", source: "H" },

  // --- Exception, §11.5 ---------------------------------------------------
  certified_pre_owned: { url: "https://specterops.io/research/certified-pre-owned/", source: "X" },
  certified_pre_owned_pdf: {
    url: "https://specterops.io/assets/resources/Certified_Pre-Owned.pdf",
    source: "X",
  },
};

const LINK_RE = /\[\[([a-z0-9_]+)\|([^\]]+)\]\]/g;

// Résout `[[id|texte]]` en HTML et met en avant les mots encadrés de `**`. `seen` est un Set
// partagé par panneau (§5.6) : la première occurrence d'un id dans ce Set devient un lien, les
// suivantes restent du texte simple.
// Tout ce qui n'est pas un lien est échappé : les textes des scénarios et du registre contiennent
// des noms de la forme `_SC_<service>` ou `%APPDATA%\...\<GUID>`, que le navigateur prenait pour
// des balises et avalait silencieusement (défaut corrigé le 5 décembre 2026). Trois mises en forme
// s'appliquent après l'échappement : `**gras**`, `` `code` `` et `*italique*` (§5.6).
// Trois mises en forme, et trois seulement, appliquées après l'échappement : le gras, le code et
// l'italique. L'ordre compte, le gras avant l'italique, sinon `**gras**` serait lu comme deux
// italiques. Pas de `_italique_` : les identifiants du projet sont pleins d'underscores
// (`_SC_<service>`, `pwd_alice`, `sk_tgs`).
function textHtml(s) {
  return escapeHtml(s)
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*([^*]+)\*/g, "<em>$1</em>")
    .replace(/\n/g, "<br>");
}

export function resolveLinks(text, seen = new Set()) {
  let out = "";
  let last = 0;
  LINK_RE.lastIndex = 0;
  let m;
  while ((m = LINK_RE.exec(text))) {
    out += textHtml(text.slice(last, m.index));
    last = m.index + m[0].length;
    const [, id, label] = m;
    const doc = DOCS[id];
    if (!doc) throw new Error(`resolveLinks: id de documentation inconnu '${id}'`);
    if (seen.has(id)) {
      out += textHtml(label);
      continue;
    }
    seen.add(id);
    const href = escapeAttr(doc.url);
    out +=
      `<a class="doclink" href="${href}" target="_blank" rel="noopener noreferrer">` +
      `${textHtml(label)}<sup>${doc.source}</sup></a>`;
  }
  return out + textHtml(text.slice(last));
}

function escapeHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function escapeAttr(s) {
  return escapeHtml(s).replace(/"/g, "&quot;");
}
