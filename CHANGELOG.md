# Journal des modifications

Toutes les dates sont au format AAAA-MM-JJ. Le projet suit le versionnage sémantique.

## [1.1.0] - 2026-12-22

### Ajouté

- Options `--help`, `--version`, `--fail-on <critical|fail|warn|none>`,
  `--output <text|json|html|sarif>` et `--output-file <chemin>`.
- Rapport HTML autonome, sans script ni ressource externe, imprimable et
  échappé.
- Sortie SARIF 2.1.0 pour GitHub Code Scanning : les échecs deviennent des
  `error`, les avertissements des `warning`, avec preuve et correction
  suggérée.
- Action GitHub composite `TasTom/vigie@v1.1.0` et workflow CI sur Node 20 et 22.
- 26 tests supplémentaires sur les options, les codes de sortie et les rendus
  (81 au total).

### Conservé

- `--json` reste un alias de `--output json`.
- Sans `--fail-on`, la commande sort en 1 uniquement sur un constat critique,
  comme en 1.0.0.
