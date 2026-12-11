# Anatomie de Windows, documentations interactives

Application web qui porte plusieurs documentations interactives sur Windows et Active Directory,
avec la cryptographie qui les porte. Préparation CAPE (Hack The Box).

| Page | Documentation | Contenu |
|---|---|---|
| `dist/index.html` | accueil | constellation : une planète par documentation, à choisir |
| `dist/authentification.html` | Authentification AD | NTLM, Kerberos (dont les trois délégations), certificats (AD CS, PKINIT) |
| `dist/secrets.html` | Secrets Windows | carte 3D des magasins, puis SAM, secrets LSA et cache de domaine, DPAPI, NTDS.dit |

Spécification complète dans [CLAUDE.md](../CLAUDE.md) : l'application multi-endpoints est
décrite en §15, la page d'accueil en §16, la carte 3D des magasins en §17.

## Ouvrir l'application

Chaque page est un fichier unique et autonome (HTML + CSS + JS + KaTeX + polices en ligne),
sans aucune requête réseau :

```bash
open dist/index.html
```

(sous Linux : `xdg-open dist/index.html` ; sous Windows : `start dist/index.html`)

Depuis l'accueil, une planète mène à une documentation ; la barre du haut de chaque documentation
ramène à l'accueil et donne accès aux autres.

Les secrets Windows s'ouvrent sur une scène où flottent les quatre magasins en volume : survoler
un objet dit ce qu'il garde et où ça vit exactement, un clic ouvre le schéma détaillé. Le bouton
« Carte » de la barre du haut y ramène.

## Reconstruire après une modification des sources

`dist/*.html` est généré : ne jamais l'éditer à la main.

```bash
node build.mjs                 # régénère les trois pages à partir de src/ et vendor/
node tests/crypto.test.mjs     # vecteurs de test cryptographiques (doit être entièrement vert)
node tests/scenarios.test.mjs  # cohérence des données des deux endpoints (doit être vert)
```

Zéro dépendance npm : ces commandes tournent avec Node seul.

## Organisation des sources

```
src/
  shared/     crypto, model (registre des clés, liens, glossaire), engine (rendu), styles, app.js
  hub/        page d'accueil (constellation)
  endpoints/
    authentification/   situations NTLM, Kerberos, certificats + descripteur
    secrets/            situations SAM, LSA, DPAPI, NTDS.dit + carte des magasins + descripteur
```

Ajouter une documentation : une entrée dans `src/shared/endpoints.js`, un dossier dans
`src/endpoints/` avec son `endpoint.js`, une page dans `PAGES` de `build.mjs`.
# WindowsAuthentication
