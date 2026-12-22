# Vigie

[![Version](https://img.shields.io/github/v/tag/TasTom/vigie?sort=semver&label=version)](https://github.com/TasTom/vigie/tags)
[![CI](https://github.com/TasTom/vigie/actions/workflows/ci.yml/badge.svg)](https://github.com/TasTom/vigie/actions/workflows/ci.yml)
[![Licence MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-5FA04E.svg)](package.json)

**Audit de la configuration de sécurité d'un site web.** TLS, en-têtes de
sécurité, cookies, politique CORS, chaîne de redirections.

```bash
# Sans installation, directement depuis GitHub
npx github:TasTom/vigie exemple.fr

# Ou installé globalement depuis GitHub
npm install -g github:TasTom/vigie
vigie exemple.fr

# Ou en clonant
git clone https://github.com/TasTom/vigie
cd vigie && npm install && node cli.js exemple.fr
```

Vigie n'est pas publié sur le registre npm : il s'installe depuis ce dépôt
GitHub, ou s'utilise directement comme action dans un workflow (voir plus bas).

```
https://example.com/

  74 / 100 — Incomplet
  Plusieurs défenses manquent. Un site n'a pas besoin de tout, mais ce qui est
  là devrait l'être correctement.

  TRANSPORT ET CERTIFICAT
    ✓ Le site est servi en HTTPS
    ✓ Version de TLS proposée
    ✓ Le certificat est valide

  EN-TÊTES DE SÉCURITÉ
    ✕ HSTS
      Aucun durcissement du transport par cet en-tête.
      → Strict-Transport-Security: max-age=31536000; includeSubDomains
```

Aucune dépendance de production, aucune clé, aucun déploiement : une commande
et le rapport s'affiche.

## Options de la ligne de commande

| Option | Description |
|---|---|
| `-o, --output <format>` | Format du rapport : `text` (défaut), `json`, `html` ou `sarif` |
| `--json` | Raccourci historique pour `--output json` |
| `--output-file <chemin>` | Écrit le rapport dans un fichier au lieu de la sortie standard |
| `--fail-on <niveau>` | Seuil qui fait sortir avec le code `1` : `critical` (défaut), `fail`, `warn` ou `none` |
| `-h, --help` | Affiche l'aide et les exemples |
| `-v, --version` | Affiche la version |

**Codes de sortie** : `0` audit réussi sans constat au niveau demandé, `1`
constat au niveau demandé par `--fail-on`, `2` erreur d'arguments ou
d'exécution (site injoignable, adresse bloquée par la protection SSRF…).

Avec `--fail-on critical` (le défaut), seuls les constats critiques font
échouer la commande : un site noté 97 avec un simple en-tête `Server` visible
reste un succès. Pour une CI plus stricte, `fail` échoue sur tout constat en
échec, `warn` sur tout échec ou avertissement, et `none` ne fait jamais
échouer la commande tout en produisant le rapport.

```bash
vigie image.warult-tools.com --output html --output-file rapport.html
vigie image.warult-tools.com --output sarif --output-file vigie.sarif --fail-on warn
vigie image.warult-tools.com --json --fail-on none
```

## Formats de sortie

- **`text`** — le rapport lisible en terminal, avec couleurs ANSI uniquement
  sur un TTY et jamais si `NO_COLOR` est défini.
- **`json`** — le rapport brut et complet, pratique pour un script ou une
  bibliothèque.
- **`html`** — une page autonome, sans script ni ressource externe, lisible
  hors ligne et imprimable. Toutes les données venant du site audité sont
  échappées avant insertion.
- **`sarif`** — un journal SARIF 2.1.0 pour l'analyse de code. Seuls les
  constats en échec (`error`) et à durcir (`warning`) deviennent des résultats,
  chacun avec sa règle, sa preuve et sa correction suggérée. Les constats
  conformes et les informations restent hors du journal.

## GitHub Actions

Le dépôt expose une action composite (`action.yml`) qui lance Vigie sans
installation : aucun `npm install` n'est nécessaire côté workflow.

```yaml
name: Audit de sécurité
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  vigie:
    runs-on: ubuntu-latest
    steps:
      - uses: TasTom/vigie@v1.1.0
        with:
          url: https://image.warult-tools.com
          output: sarif
          output-file: vigie.sarif
          fail-on: critical
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: vigie.sarif
```

Les entrées disponibles sont `url` (obligatoire), `output` (`text` par défaut),
`output-file` (vide = sortie standard) et `fail-on` (`critical` par défaut).
Pour un simple contrôle sans remontée dans l'onglet Security, retirez l'étape
`upload-sarif` et l'option `output-file`.

---

## Ce que cet outil ne fait pas

Il vérifie une **liste nommée et finie de réglages**. Il ne cherche ni injection
SQL, ni XSS, ni faille d'authentification : ces familles-là exigent d'envoyer des
charges utiles et de comprendre l'application, pas de lire ses en-têtes.

C'est dit dans le rapport lui-même, pas seulement ici. Un score de configuration
lu comme un verdict de sécurité apprendrait à son lecteur de faire confiance
aux rapports — y compris à ceux d'un vrai test d'intrusion, qui sont exacts.

## Ce qui le distingue d'un scanner d'en-têtes

La plupart ne lisent que **la réponse finale**. Trois constats ici n'existent
qu'en analysant **toute la chaîne**, et disparaissent entièrement d'un rapport
qui s'arrête au dernier saut :

| Constat | Pourquoi un scanner standard ne le voit pas |
|---|---|
| Un cookie posé sur une **redirection** | Le `Set-Cookie` est stocké par le navigateur pour l'hôte intermédiaire, **avant** que le visiteur n'atteigne la destination. Il n'apparaît pas dans la réponse finale. |
| Un saut en **`http`** avant le `https` | Le premier échange a déjà voyagé en clair. HSTS ne s'applique qu'aux requêtes *suivantes* — il ne rattrape pas celle-ci. |
| Un cookie à **`Domain` parent** | Il accompagne le visiteur d'un hôte à l'autre : le second hôte reçoit un jeton émis pour le premier. |

Le test CORS, lui, **ne se prouve pas** par la présence d'un en-tête. Un serveur
qui n'a rien à cacher répond `*` tant qu'on ne demande rien — la réflexion d'une
origine étrangère est undetectable par simple lecture. Vigie envoie donc une
seconde requête portant `Origin: https://vigie-probe.invalid` (TLD réservé par
la RFC 2606, donc résoluble par personne) et compare les deux réponses.

## Score pondéré, et un critique qui ne se compense pas

Un `Referrer-Policy` absent ne pèse pas comme un cookie de session lisible en
JavaScript. Les poids sont explicites dans `lib/score.js` : c'est le seul endroit
du projet où il y a une opinion, tout le reste est mesuré.

Un constat critique **jamais** ne se rattrape derrière une bonne note. Un site
peut afficher 82 avec une session lisible en JavaScript ; le verdict porte
alors la réserve, et le rapport le dit.

## Utilisation en bibliothèque

```js
const { auditer } = require('vigie');

const rapport = await auditer('exemple.fr');

rapport.score;             // 74
rapport.critique;          // false
rapport.checks;            // constats triés par gravité
rapport.familles;          // regroupement par catégorie
```

## Sécurité de l'outil lui-même

C'est un proxy qui sort sur le web à l'adresse d'un visiteur : c'est aussi un
point d'entrée **SSRF** potentiel. `169.254.169.254` distribue les identifiants
d'instance de nombreux hébergeurs cloud, et une boucle locale donne accès à tout
ce que le serveur voit.

La défense est en un seul point : l'adresse IP est contrôlée **au moment de la
connexion**, via la résolution DNS pontée de `lib/fetch-page.js`, pas avant. Un
contrôle par résolution séparée laisserait une fenêtre pendant laquelle le DNS
peut répondre une adresse publique au contrôle, puis une adresse privée à la
connexion. Chaque saut de redirection est revalidé.

```
$ vigie http://127.0.0.1:5000/
  Échec : Cette adresse n'est pas accessible depuis l'extérieur.
  (BLOCKED_ADDRESS)
```

La sonde TLS **réutilise cette même résolution** plutôt que d'en écrire une
sienne. Sinon l'analyse du certificat deviendrait un second point d'entrée
indépendant : un nom refusé par le proxy accepté par la sonde, ou l'inverse.

## Deux pièges rencontrés, documentés parce qu'ils sont invisibles

**Le shebang manquant.** `package.json` déclare `cli.js` comme binaire via `bin`,
et npm se contente de le *lier*. Sans shebang, l'installation par `npx` réussit,
le fichier est bien présent, et l'exécution ne produit rien — aucune erreur, aucune
sortie. Le défaut n'apparaît qu'après installation, jamais dans le dépôt où l'on
lance toujours `node cli.js`.

**`getSession().getCipher()` renvoie `undefined` sur Node 17+.**

```js
// ✗ Ne fonctionne pas
const chiffrement = socket.getSession().getCipher();  // undefined

// ✓
const chiffrement = socket.getCipher();
```

La première forme affichait « pas de chiffrement » sur une connexion
parfaitement chiffrée. C'est le pire défaut qu'un outil de sécurité puisse avoir :
il signale une absence qui n'existe pas, et son lecteur apprend à ignorer ses
rapports. Un test la verrouille.

## Tests

```bash
npm test     # 81 tests
```

La CI GitHub (`.github/workflows/ci.yml`) rejoue la suite sur Node 20 et 22,
puis vérifie le contenu du paquet avec `npm pack --dry-run`. Les tests de la
couche CLI couvrent les options, les codes de sortie, l'échappement HTML et la
structure SARIF sans réseau.

Aucun réseau, aucun serveur de test : le module analysé est une **fonction
pure**, qui reçoit un relevé et n'appelle ni socket ni horloge. C'est ce qui
permet de couvrir un certificat expiré, un cookie de session sans `HttpOnly` ou
une réflexion d'origine avec identifiants — des situations qu'aucun site public
ne consent à présenter.

## Licence

MIT — voir [LICENSE](LICENSE).
