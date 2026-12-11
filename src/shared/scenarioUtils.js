// Fonctions génériques sur les situations d'un endpoint (§15) : l'ancien scenarios/index.js les
// portait pour le seul endpoint Authentification ; elles opèrent maintenant sur le descripteur
// d'endpoint passé à startApp(), pour que les deux endpoints partagent le même moteur.
export function findScenarioIn(endpoint, mode, id) {
  const list = (endpoint.scenarios || {})[mode] || [];
  return list.find((s) => s.id === id) || list.find((s) => s.isDefault) || list[0];
}

// Situations d'un mode, regroupées et dans l'ordre des groupes (§5.18). Un groupe sans situation
// disparaît, pour que le sélecteur ne montre jamais de section vide.
export function groupedScenariosIn(endpoint, mode) {
  const list = (endpoint.scenarios || {})[mode] || [];
  return ((endpoint.groups || {})[mode] || [])
    .map((group) => ({ ...group, scenarios: list.filter((s) => s.group === group.id) }))
    .filter((group) => group.scenarios.length > 0);
}
