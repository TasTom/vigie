// @vitest-environment node
/*
 * Tests de la couche CLI de Vigie : options, code de sortie et rendus.
 *
 * Aucun réseau ici non plus : les rendus reçoivent un rapport construit à la
 * main, ce qui permet de vérifier l'échappement HTML, la structure SARIF et
 * les seuils de sortie sans dépendre d'un site public.
 */
import { describe, it, expect } from 'vitest';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ici = path.dirname(fileURLToPath(import.meta.url));
const racine = path.resolve(ici, '..');

const {
  ErreurUsage,
  analyserArguments,
  codeSortie,
  texteAide,
} = require('../lib/options.js');
const {
  rendreTexte,
  rendreJson,
  rendreHtml,
  rendreSarif,
  echapperHtml,
} = require('../lib/render.js');
const { version } = require('../package.json');

const DATE = new Date('2026-12-22T10:00:00.000Z');

/** Rapport minimal reproduisant la forme produite par `auditer()`. */
function rapportExemple(surcharge = {}) {
  return {
    url: 'https://exemple.fr/',
    urlFinale: 'https://exemple.fr/',
    redirections: null,
    statutHttp: 200,
    score: 74,
    verdict: 'Incomplet',
    commentaire: 'Plusieurs défenses manquent.',
    critique: false,
    familles: [
      { id: 'entetes', nom: 'En-têtes de sécurité', nombre: 3 },
      { id: 'cookies', nom: 'Cookies', nombre: 1 },
    ],
    checks: [
      {
        id: 'hsts',
        titre: 'HSTS',
        famille: 'entetes',
        statut: 'fail',
        severite: 'elevee',
        resume: 'Aucun durcissement du transport par cet en-tête.',
        detail: 'Sans cet en-tête, la première requête peut partir en HTTP.',
        preuve: null,
        correction: 'Strict-Transport-Security: max-age=31536000; includeSubDomains',
      },
      {
        id: 'nosniff',
        titre: 'Type MIME verrouillé',
        famille: 'entetes',
        statut: 'warn',
        severite: 'faible',
        resume: 'Le navigateur peut deviner le type.',
        detail: 'Un fichier text/plain peut être exécuté comme du JavaScript.',
        preuve: 'x-content-type-options: nosniff',
        correction: 'X-Content-Type-Options: nosniff',
      },
      {
        id: 'csp',
        titre: 'Content-Security-Policy',
        famille: 'entetes',
        statut: 'pass',
        severite: 'elevee',
        resume: 'Politique présente.',
        detail: 'Détail.',
        preuve: "default-src 'self'",
        correction: null,
      },
      {
        id: 'cookie-secure',
        titre: 'Cookie Secure',
        famille: 'cookies',
        statut: 'info',
        severite: 'info',
        resume: 'Aucun cookie détecté.',
        detail: 'Détail.',
        preuve: null,
        correction: null,
      },
    ],
    synthese: { total: 4, echecs: 1, avertissements: 1, conformes: 1, critiques: 0 },
    dureeMs: 120,
    ...surcharge,
  };
}

describe('analyserArguments', () => {
  it('applique les valeurs par défaut', () => {
    const options = analyserArguments(['exemple.fr']);
    expect(options).toEqual({
      cible: 'exemple.fr',
      format: 'text',
      failOn: 'critical',
      sortie: null,
      aide: false,
      version: false,
    });
  });

  it('accepte --json, --output et -o', () => {
    expect(analyserArguments(['exemple.fr', '--json']).format).toBe('json');
    expect(analyserArguments(['exemple.fr', '--output', 'html']).format).toBe('html');
    expect(analyserArguments(['exemple.fr', '-o', 'sarif']).format).toBe('sarif');
    expect(analyserArguments(['--output=json', 'exemple.fr']).format).toBe('json');
  });

  it('accepte --fail-on et --output-file sous leurs deux formes', () => {
    const a = analyserArguments(['exemple.fr', '--fail-on', 'warn', '--output-file', 'rapport.html']);
    expect(a.failOn).toBe('warn');
    expect(a.sortie).toBe('rapport.html');
    const b = analyserArguments(['--fail-on=fail', '--output-file=out.sarif', 'exemple.fr']);
    expect(b.failOn).toBe('fail');
    expect(b.sortie).toBe('out.sarif');
  });

  it('reconnaît --help et --version', () => {
    expect(analyserArguments(['--help']).aide).toBe(true);
    expect(analyserArguments(['-h']).aide).toBe(true);
    expect(analyserArguments(['--version']).version).toBe(true);
    expect(analyserArguments(['-v']).version).toBe(true);
  });

  it('accepte une cible commençant par un tiret après --', () => {
    const options = analyserArguments(['--', '-exemple.fr']);
    expect(options.cible).toBe('-exemple.fr');
  });

  it('refuse les options inconnues et les valeurs invalides', () => {
    expect(() => analyserArguments(['exemple.fr', '--inconnu'])).toThrow(ErreurUsage);
    expect(() => analyserArguments(['exemple.fr', '--output', 'pdf'])).toThrow(ErreurUsage);
    expect(() => analyserArguments(['exemple.fr', '--fail-on', 'jamais'])).toThrow(ErreurUsage);
    expect(() => analyserArguments(['exemple.fr', '--output'])).toThrow(ErreurUsage);
    expect(() => analyserArguments(['exemple.fr', '--output-file'])).toThrow(ErreurUsage);
    expect(() => analyserArguments(['a.fr', 'b.fr'])).toThrow(ErreurUsage);
  });
});

describe('codeSortie — seuils de --fail-on', () => {
  const avecCritique = rapportExemple({ critique: true });

  it('critical ne sort en 1 que sur un constat critique', () => {
    expect(codeSortie(rapportExemple(), 'critical')).toBe(0);
    expect(codeSortie(avecCritique, 'critical')).toBe(1);
    expect(codeSortie(rapportExemple())).toBe(0);
  });

  it('fail sort en 1 dès qu’un constat est en échec', () => {
    expect(codeSortie(rapportExemple(), 'fail')).toBe(1);
    expect(codeSortie(rapportExemple({ checks: rapportExemple().checks.filter((c) => c.statut !== 'fail') }), 'fail')).toBe(0);
  });

  it('warn sort en 1 sur un échec ou un avertissement', () => {
    expect(codeSortie(rapportExemple(), 'warn')).toBe(1);
    const sansProbleme = rapportExemple({ checks: rapportExemple().checks.filter((c) => c.statut === 'pass' || c.statut === 'info') });
    expect(codeSortie(sansProbleme, 'warn')).toBe(0);
  });

  it('none ne fait jamais échouer la commande', () => {
    expect(codeSortie(avecCritique, 'none')).toBe(0);
    expect(codeSortie(rapportExemple(), 'none')).toBe(0);
  });
});

describe('rendreTexte', () => {
  it('rend le rapport sans séquence ANSI quand les couleurs sont désactivées', () => {
    const texte = rendreTexte(rapportExemple());
    expect(texte).not.toContain('\u001b[');
    expect(texte).toContain('74 / 100 — Incomplet');
    expect(texte).toContain('EN-TÊTES DE SÉCURITÉ');
    expect(texte).toContain('Strict-Transport-Security');
    expect(texte).toContain('1 écart(s) · 1 à durcir · 1 conforme(s)');
  });

  it('émet des couleurs ANSI quand elles sont demandées', () => {
    expect(rendreTexte(rapportExemple(), { couleurs: true })).toContain('\u001b[');
  });

  it('signale un constat critique', () => {
    const texte = rendreTexte(rapportExemple({ critique: true, verdict: 'Critique' }));
    expect(texte).toContain('Constat critique');
  });
});

describe('rendreJson', () => {
  it('produit un JSON relisible et fidèle', () => {
    const json = rendreJson(rapportExemple());
    expect(JSON.parse(json)).toEqual(rapportExemple());
    expect(json).toContain('\n  "score": 74');
  });
});

describe('echapperHtml et rendreHtml', () => {
  it('échappe les caractères dangereux', () => {
    expect(echapperHtml(`<a href="x" data-y='z'>&`)).toBe('&lt;a href=&quot;x&quot; data-y=&#39;z&#39;&gt;&amp;');
  });

  it('produit une page autonome avec le score, les familles et les corrections', () => {
    const html = rendreHtml(rapportExemple(), { version: '1.1.0', date: DATE });
    expect(html.startsWith('<!doctype html>')).toBe(true);
    expect(html).toContain('<html lang="fr">');
    expect(html).toContain('<title>Rapport Vigie — https://exemple.fr/</title>');
    expect(html).toContain('74');
    expect(html).toContain('Incomplet');
    expect(html).toContain('En-têtes de sécurité');
    expect(html).toContain('Cookies');
    expect(html).toContain('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    expect(html).toContain('X-Content-Type-Options: nosniff');
    expect(html).toContain('>Constats<');
    expect(html).toContain('v1.1.0');
    expect(html).not.toContain('<script');
    expect(html).not.toContain('http://');
  });

  it('échappe toute donnée provenant du site audité', () => {
    const piegeuse = rapportExemple({
      urlFinale: 'https://exemple.fr/"><script>alert(1)</script>',
      commentaire: '<img src=x onerror=alert(1)>',
      checks: [
        {
          id: 'x',
          titre: '<script>alert("titre")</script>',
          famille: 'entetes',
          statut: 'fail',
          severite: 'elevee',
          resume: '<b>résumé</b>',
          detail: '"><svg onload=alert(1)>',
          preuve: '"><img src=x onerror=alert(1)>',
          correction: '<script>correction</script>',
        },
      ],
    });
    const html = rendreHtml(piegeuse, { version: '1.1.0', date: DATE });
    expect(html).not.toContain('<script');
    expect(html).not.toContain('<img src=x');
    expect(html).not.toContain('<svg onload');
    expect(html).toContain('&lt;script&gt;alert(&quot;titre&quot;)&lt;/script&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });

  it('affiche l’alerte critique quand le rapport est critique', () => {
    const html = rendreHtml(rapportExemple({ critique: true, verdict: 'Critique', score: 40 }), { version: '1.1.0', date: DATE });
    expect(html).toContain('Constat critique');
    expect(html).toContain('score-card critique');
  });
});

describe('rendreSarif', () => {
  it('produit un journal SARIF 2.1.0 valide', () => {
    const sarif = JSON.parse(rendreSarif(rapportExemple(), { version: '1.1.0', date: DATE }));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif-2.1.0');
    expect(sarif.runs).toHaveLength(1);
    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe('Vigie');
    expect(run.tool.driver.version).toBe('1.1.0');
    expect(run.tool.driver.informationUri).toBe('https://github.com/TasTom/vigie');
    expect(run.properties.score).toBe(74);
    expect(run.properties.cible).toBe('https://exemple.fr/');
  });

  it('ne remonte que les constats en échec ou à durcir', () => {
    const run = JSON.parse(rendreSarif(rapportExemple(), { version: '1.1.0', date: DATE })).runs[0];
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual(['hsts', 'nosniff']);
    expect(run.results).toHaveLength(2);
    expect(run.results.map((r) => r.ruleId)).toEqual(['hsts', 'nosniff']);
    expect(run.results.map((r) => r.level)).toEqual(['error', 'warning']);
    expect(run.results[0].ruleIndex).toBe(0);
    expect(run.results[1].ruleIndex).toBe(1);
  });

  it('décrit chaque résultat avec sa localisation, sa preuve et sa correction', () => {
    const run = JSON.parse(rendreSarif(rapportExemple(), { version: '1.1.0', date: DATE })).runs[0];
    const [hsts, nosniff] = run.results;
    expect(hsts.message.text).toContain('HSTS');
    expect(hsts.locations[0].physicalLocation.artifactLocation.uri).toBe('https://exemple.fr/');
    expect(hsts.properties.correction).toContain('Strict-Transport-Security');
    expect(nosniff.properties.preuve).toBe('x-content-type-options: nosniff');
    expect(run.tool.driver.rules[1].shortDescription.text).toBe('Type MIME verrouillé');
    expect(run.tool.driver.rules[1].properties.severite).toBe('faible');
  });

  it('reste valide quand aucun constat n’est à corriger', () => {
    const sansProbleme = rapportExemple({
      checks: rapportExemple().checks.filter((c) => c.statut === 'pass' || c.statut === 'info'),
    });
    const run = JSON.parse(rendreSarif(sansProbleme, { version: '1.1.0', date: DATE })).runs[0];
    expect(run.results).toEqual([]);
    expect(run.tool.driver.rules).toEqual([]);
  });
});

describe('cli.js — options sans réseau', () => {
  const cli = path.join(racine, 'cli.js');
  const lancer = (args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });

  it('--version affiche la version du paquet', () => {
    const r = lancer(['--version']);
    expect(r.status).toBe(0);
    expect(r.stdout.trim()).toBe(version);
  });

  it('--help explique les options et les codes de sortie', () => {
    const r = lancer(['--help']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Usage :');
    expect(r.stdout).toContain('--output-file');
    expect(r.stdout).toContain('--fail-on');
    expect(r.stdout).toContain('sarif');
  });

  it('refuse une option inconnue avec le code 2', () => {
    const r = lancer(['exemple.fr', '--inconnu']);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('Option inconnue');
  });

  it('affiche l’aide sur la sortie d’erreur quand l’adresse manque', () => {
    const r = lancer([]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('Usage :');
    expect(texteAide(version)).toContain('vigie <adresse>');
  });
});
