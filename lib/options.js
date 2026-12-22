/**
 * Lecture des arguments de la ligne de commande et code de sortie.
 *
 * Séparé de `cli.js` pour être testable sans lancer de processus ni de requête
 * réseau. `analyserArguments` ne fait qu'interpréter des chaînes ; `codeSortie`
 * ne fait que comparer un rapport à un seuil.
 */

const FORMATS = ['text', 'json', 'html', 'sarif'];
const SEUILS = ['critical', 'fail', 'warn', 'none'];

class ErreurUsage extends Error {}

function valeurApres(argv, index, nom) {
  const valeur = argv[index + 1];
  if (valeur === undefined || valeur.startsWith('-')) {
    throw new ErreurUsage(`L'option ${nom} attend une valeur.`);
  }
  return valeur;
}

function analyserArguments(argv) {
  const options = {
    cible: null,
    format: 'text',
    failOn: 'critical',
    sortie: null,
    aide: false,
    version: false,
  };

  let finOptions = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = String(argv[i]);

    if (finOptions) {
      affecterCible(options, arg);
      continue;
    }

    if (arg === '--') {
      finOptions = true;
    } else if (arg === '--help' || arg === '-h') {
      options.aide = true;
    } else if (arg === '--version' || arg === '-v') {
      options.version = true;
    } else if (arg === '--json') {
      options.format = 'json';
    } else if (arg === '--output' || arg === '-o') {
      options.format = verifierFormat(valeurApres(argv, i, arg));
      i++;
    } else if (arg.startsWith('--output=')) {
      options.format = verifierFormat(arg.slice('--output='.length));
    } else if (arg === '--fail-on') {
      options.failOn = verifierSeuil(valeurApres(argv, i, arg));
      i++;
    } else if (arg.startsWith('--fail-on=')) {
      options.failOn = verifierSeuil(arg.slice('--fail-on='.length));
    } else if (arg === '--output-file') {
      options.sortie = valeurApres(argv, i, arg);
      i++;
    } else if (arg.startsWith('--output-file=')) {
      options.sortie = arg.slice('--output-file='.length);
      if (!options.sortie) throw new ErreurUsage("L'option --output-file attend un chemin.");
    } else if (arg.startsWith('-') && arg !== '-') {
      throw new ErreurUsage(`Option inconnue : ${arg}`);
    } else {
      affecterCible(options, arg);
    }
  }

  return options;
}

function affecterCible(options, valeur) {
  if (options.cible !== null) {
    throw new ErreurUsage('Une seule adresse peut être auditée à la fois.');
  }
  options.cible = valeur;
}

function verifierFormat(valeur) {
  if (!FORMATS.includes(valeur)) {
    throw new ErreurUsage(`Format inconnu : ${valeur} (attendu : ${FORMATS.join(', ')}).`);
  }
  return valeur;
}

function verifierSeuil(valeur) {
  if (!SEUILS.includes(valeur)) {
    throw new ErreurUsage(`Seuil inconnu : ${valeur} (attendu : ${SEUILS.join(', ')}).`);
  }
  return valeur;
}

/**
 * Code de sortie selon le seuil demandé.
 *
 * - critical (défaut) : 1 si un constat critique est présent ;
 * - fail : 1 dès qu'un constat est en échec ;
 * - warn : 1 dès qu'un constat est en échec ou à durcir ;
 * - none : toujours 0 (le rapport reste exploitable, sans faire échouer la CI).
 */
function codeSortie(rapport, failOn = 'critical') {
  if (!rapport) return 0;
  if (failOn === 'none') return 0;

  const checks = Array.isArray(rapport.checks) ? rapport.checks : [];
  if (failOn === 'warn') {
    return checks.some((c) => c.statut === 'fail' || c.statut === 'warn') ? 1 : 0;
  }
  if (failOn === 'fail') {
    return checks.some((c) => c.statut === 'fail') ? 1 : 0;
  }
  return rapport.critique ? 1 : 0;
}

function texteAide(version) {
  return `Vigie ${version} — audit de configuration de sécurité d'un site web
TLS, en-têtes de sécurité, cookies, CORS et chaîne de redirections.

Usage :
  vigie <adresse> [options]

Options :
  -o, --output <format>       Format de sortie : text (défaut), json, html, sarif
      --json                  Raccourci pour --output json
      --output-file <chemin>  Écrit le rapport dans un fichier au lieu de la sortie standard
      --fail-on <niveau>      Seuil d'échec : critical (défaut), fail, warn, none
  -h, --help                  Affiche cette aide
  -v, --version               Affiche la version

Codes de sortie :
  0  audit réussi, aucun constat au niveau demandé
  1  constat au niveau demandé par --fail-on
  2  erreur d'arguments ou d'exécution

Exemples :
  vigie exemple.fr
  vigie exemple.fr --output html --output-file rapport.html
  vigie exemple.fr --output sarif --output-file vigie.sarif --fail-on warn
  vigie exemple.fr --json --fail-on none`;
}

module.exports = {
  FORMATS,
  SEUILS,
  ErreurUsage,
  analyserArguments,
  codeSortie,
  texteAide,
};
