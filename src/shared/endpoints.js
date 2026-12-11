// Registre des endpoints de l'application (§15) : une documentation = un endpoint = une page
// autonome dans dist/. Métadonnées seulement (titre, fichier, couleur de repère, ce qu'on y
// apprend) : la page d'accueil (constellation, §16) et la barre du haut de chaque endpoint s'en
// servent sans charger les données de scénario de l'autre endpoint.
//
// Ajouter une documentation = ajouter une entrée ici, un dossier dans src/endpoints/ et une page
// dans PAGES de build.mjs. Rien d'autre : la constellation se construit depuis ce registre.
export const ENDPOINT_REGISTRY = [
  {
    id: "authentification",
    file: "authentification.html",
    title: "Authentification AD",
    subtitle: "NTLM, Kerberos, certificats",
    // Couleur de repère de l'endpoint, hors clé : §5.10 a déjà établi ces teintes pour les modes.
    accent: "#B7791F",
    // `tagline` : une ligne, affichée près de la planète au survol (§16). `blurb` : la version
    // longue, pour l'info-bulle des liens entre documentations.
    tagline: "Qui prouve son identité à qui, et avec quelle clé.",
    blurb:
      "Comment une machine prouve qui tu es : les trois messages NTLM, les échanges Kerberos de bout en bout, PKINIT et AD CS. Qui chiffre quoi, avec quelle clé, et qui peut l'ouvrir.",
    moons: ["NTLM", "Kerberos", "Certificats"],
  },
  {
    id: "secrets",
    file: "secrets.html",
    title: "Secrets Windows",
    subtitle: "SAM, LSA, DPAPI, NTDS.dit",
    accent: "#0891B2",
    tagline: "Où dorment les secrets, et ce qui les protège.",
    blurb:
      "Où vivent les secrets et ce qui les protège : les hash locaux de la SAM, les secrets LSA et la mémoire de LSASS, DPAPI côté utilisateur, et la base du domaine sur le contrôleur.",
    moons: ["SAM", "LSA et LSASS", "DPAPI", "NTDS.dit"],
  },
];

export function endpointMeta(id) {
  return ENDPOINT_REGISTRY.find((e) => e.id === id) || null;
}
