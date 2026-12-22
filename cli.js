#!/usr/bin/env node
/**
 * Vigie en ligne de commande.
 *
 *   vigie exemple.fr
 *   vigie exemple.fr --json
 *   vigie exemple.fr --output html --output-file rapport.html
 *   vigie exemple.fr --output sarif --fail-on warn
 *
 * L'outil tourne sans configuration, sans clé et sans déploiement : c'est ce
 * qui permet de le tester en une commande pendant un entretien.
 *
 * Le shebang ci-dessus n'est pas décoratif. `package.json` déclare ce fichier
 * comme binaire via `bin`, et npm se contente de le **lier** : sans shebang,
 * l'installation réussit, le fichier est bien présent, et l'exécution ne
 * produit rien. Aucun message d'erreur — c'est ce qui rend le défaut si
 * difficile à voir, et il n'apparaît qu'à l'installation par npx, pas dans le
 * dépôt où l'on lance toujours `node cli.js`.
 */
const fs = require('node:fs');
const { auditer } = require('./lib');
const { analyserArguments, codeSortie, texteAide, ErreurUsage } = require('./lib/options');
const { ORDRE_STATUT, rendreTexte, rendreJson, rendreHtml, rendreSarif } = require('./lib/render');
const { version } = require('./package.json');

function rendre(rapport, options, date) {
  const avecVersion = { version, date };
  switch (options.format) {
    case 'json':
      return rendreJson(rapport);
    case 'html':
      return rendreHtml(rapport, avecVersion);
    case 'sarif':
      return rendreSarif(rapport, avecVersion);
    case 'text':
    default: {
      const couleurs = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR && !options.sortie;
      return rendreTexte(rapport, { couleurs });
    }
  }
}

async function main(argv = process.argv.slice(2)) {
  let options;
  try {
    options = analyserArguments(argv);
  } catch (err) {
    if (err instanceof ErreurUsage) {
      console.error(`Erreur : ${err.message}`);
      console.error('Essayez « vigie --help ».');
      process.exitCode = 2;
      return;
    }
    throw err;
  }

  if (options.aide) {
    console.log(texteAide(version));
    return;
  }
  if (options.version) {
    console.log(version);
    return;
  }
  if (!options.cible) {
    console.error(texteAide(version));
    process.exitCode = 1;
    return;
  }

  try {
    const rapport = await auditer(options.cible);
    let sortie = rendre(rapport, options, new Date());
    if (!sortie.endsWith('\n')) sortie += '\n';

    if (options.sortie) {
      fs.writeFileSync(options.sortie, sortie, 'utf8');
      console.log(`Rapport ${options.format} écrit dans ${options.sortie}`);
    } else {
      process.stdout.write(sortie);
    }

    // Le code de sortie est ce qui rend l'outil utilisable dans une chaîne CI :
    // « aucun écart » ne doit pas se confondre avec « à revoir ».
    process.exitCode = codeSortie(rapport, options.failOn);
  } catch (err) {
    console.error(`  Échec : ${err.message}`);
    if (err.code) console.error(`  (${err.code})`);
    process.exitCode = 2;
  }
}

if (require.main === module) {
  main();
}

module.exports = { main, ORDRE_STATUT };