/**
 * Mise en forme des rapports Vigie.
 *
 * Le moteur d'analyse renvoie un objet brut ; ce module le transforme en
 * texte lisible, en JSON, en page HTML autonome ou en SARIF 2.1.0 pour les
 * outils d'analyse de code. Aucune fonction ici ne fait d'entrée/sortie :
 * elles reçoivent un rapport et rendent une chaîne, ce qui les rend testables
 * sans réseau ni terminal.
 */

const ORDRE_STATUT = { fail: 0, warn: 1, pass: 2, info: 3 };

const STATUTS = {
  fail: { symbole: '✕', libelle: 'Échec', classe: 'fail' },
  warn: { symbole: '!', libelle: 'À durcir', classe: 'warn' },
  pass: { symbole: '✓', libelle: 'Conforme', classe: 'pass' },
  info: { symbole: 'i', libelle: 'Info', classe: 'info' },
};

const GRAVITES = {
  critique: 'Critique',
  elevee: 'Élevée',
  moyenne: 'Moyenne',
  faible: 'Faible',
  info: 'Information',
};

/** Échappe une valeur pour insertion dans du HTML ou un attribut. */
function echapperHtml(valeur) {
  return String(valeur == null ? '' : valeur)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function dateLisible(date) {
  try {
    return new Intl.DateTimeFormat('fr-FR', {
      dateStyle: 'long',
      timeStyle: 'short',
      timeZone: 'Europe/Paris',
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

function verifierRapport(rapport) {
  if (!rapport || typeof rapport !== 'object') {
    throw new TypeError('Rapport invalide');
  }
  return rapport;
}

function checksParFamille(rapport) {
  const familles = Array.isArray(rapport.familles) ? rapport.familles : [];
  const checks = Array.isArray(rapport.checks) ? rapport.checks : [];
  return familles
    .map((famille) => {
      const items = checks
        .filter((check) => check.famille === famille.id)
        .slice()
        .sort((a, b) => (ORDRE_STATUT[a.statut] ?? 9) - (ORDRE_STATUT[b.statut] ?? 9));
      return { id: famille.id, nom: famille.nom || famille.id, items };
    })
    .filter((famille) => famille.items.length > 0);
}

// ---------------------------------------------------------------------------
// Texte (terminal)
// ---------------------------------------------------------------------------

/**
 * Rend le rapport pour un terminal. Les couleurs ANSI ne sont émises que si
 * `couleurs` est vrai : l'appelant décide selon TTY, NO_COLOR et output-file.
 */
function rendreTexte(rapport, { couleurs = false } = {}) {
  verifierRapport(rapport);

  const ESC = String.fromCharCode(27) + '[';
  const peinture = (code, texte) => (couleurs ? `${ESC}${code}m${texte}${ESC}0m` : texte);
  const gras = (t) => peinture('1', t);
  const rouge = (t) => peinture('31', t);
  const jaune = (t) => peinture('33', t);
  const vert = (t) => peinture('32', t);
  const gris = (t) => peinture('90', t);
  const teintes = { fail: rouge, warn: jaune, pass: vert, info: gris };

  const lignes = ['', gras(rapport.urlFinale), ''];

  const teinteScore = rapport.critique ? rouge : rapport.score >= 75 ? vert : jaune;
  lignes.push(`  ${teinteScore(gras(String(rapport.score)))} / 100 — ${gras(rapport.verdict)}`);
  lignes.push(`  ${rapport.commentaire}`);
  lignes.push('');

  if (rapport.critique) {
    lignes.push(rouge(gras('  ⚠ Constat critique : à traiter avant tout le reste.')));
    lignes.push('');
  }

  for (const famille of checksParFamille(rapport)) {
    lignes.push(`  ${gras(famille.nom.toUpperCase())}`);
    for (const check of famille.items) {
      const statut = STATUTS[check.statut] || STATUTS.info;
      const teinte = teintes[check.statut] || gris;
      const ligne = `    ${teinte(statut.symbole)} ${check.titre}`;
      lignes.push(check.statut === 'pass' ? gris(ligne) : ligne);
      if (check.statut !== 'pass') {
        lignes.push(`      ${check.resume}`);
        if (check.correction) lignes.push(`      ${gris('→ ' + check.correction)}`);
      }
    }
    lignes.push('');
  }

  const synthese = rapport.synthese || {};
  lignes.push(gris(`  ${synthese.echecs ?? 0} écart(s) · ${synthese.avertissements ?? 0} à durcir · ${synthese.conformes ?? 0} conforme(s)`));
  lignes.push('');

  return lignes.join('\n');
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

function rendreJson(rapport) {
  verifierRapport(rapport);
  return JSON.stringify(rapport, null, 2);
}

// ---------------------------------------------------------------------------
// HTML autonome
// ---------------------------------------------------------------------------

const FEUILLE_STYLE = `
:root {
  --fond: #070d13;
  --panneau: #0e1822;
  --panneau-clair: #13212e;
  --bord: #1f3344;
  --texte: #e8f0f7;
  --texte-doux: #93a8ba;
  --accent: #35c9b5;
  --accent-doux: rgba(53, 201, 181, .12);
  --fail: #ff6b6b;
  --fail-doux: rgba(255, 107, 107, .12);
  --warn: #f6b756;
  --warn-doux: rgba(246, 183, 86, .12);
  --pass: #4fd68f;
  --pass-doux: rgba(79, 214, 143, .1);
  --info: #7fb4e8;
  --info-doux: rgba(127, 180, 232, .1);
  --mono: ui-monospace, "SFMono-Regular", "Cascadia Mono", Consolas, monospace;
  --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
html { color-scheme: dark; }
body { margin: 0; background: radial-gradient(1200px 600px at 15% -10%, #102432 0%, var(--fond) 60%); color: var(--texte); font-family: var(--sans); line-height: 1.55; }
a { color: var(--accent); }
.page { max-width: 980px; margin: 0 auto; padding: 40px 24px 64px; }
.entete { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding-bottom: 24px; border-bottom: 1px solid var(--bord); }
.marque { display: flex; align-items: center; gap: 10px; font-family: var(--mono); font-size: 13px; letter-spacing: .22em; text-transform: uppercase; color: var(--texte-doux); }
.marque strong { color: var(--accent); font-weight: 700; }
.date { font-family: var(--mono); font-size: 12px; color: var(--texte-doux); }
.cible { margin: 28px 0 20px; font-size: clamp(22px, 4vw, 34px); font-weight: 700; letter-spacing: -.02em; overflow-wrap: anywhere; }
.cible small { display: block; margin-top: 6px; font-family: var(--mono); font-size: 12px; font-weight: 400; letter-spacing: .04em; color: var(--texte-doux); }
.score-card { display: grid; grid-template-columns: auto 1fr; gap: 24px; align-items: center; padding: 26px; border: 1px solid var(--bord); border-radius: 16px; background: linear-gradient(160deg, var(--panneau-clair), var(--panneau)); }
.score-card.critique { border-color: rgba(255, 107, 107, .5); }
.score { display: flex; align-items: baseline; gap: 6px; font-family: var(--mono); }
.score .valeur { font-size: 72px; font-weight: 700; line-height: 1; letter-spacing: -.04em; }
.score .sur { font-size: 18px; color: var(--texte-doux); }
.score.solide .valeur { color: var(--pass); }
.score.correct .valeur { color: var(--accent); }
.score.incomplet .valeur { color: var(--warn); }
.score.faible .valeur, .score.critique .valeur { color: var(--fail); }
.verdict h2 { margin: 0 0 6px; font-size: 22px; }
.verdict p { margin: 0; color: var(--texte-doux); }
.alerte { margin-top: 16px; padding: 12px 16px; border-radius: 10px; border: 1px solid rgba(255, 107, 107, .45); background: var(--fail-doux); color: #ffc9c9; font-weight: 600; }
.synthese { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0 36px; }
.tuile { padding: 14px 16px; border: 1px solid var(--bord); border-radius: 12px; background: var(--panneau); }
.tuile .nombre { font-family: var(--mono); font-size: 26px; font-weight: 700; }
.tuile .libelle { font-family: var(--mono); font-size: 11px; letter-spacing: .12em; text-transform: uppercase; color: var(--texte-doux); }
.tuile.fail .nombre { color: var(--fail); }
.tuile.warn .nombre { color: var(--warn); }
.tuile.pass .nombre { color: var(--pass); }
.tuile.info .nombre { color: var(--info); }
.famille { margin-top: 32px; }
.famille h3 { margin: 0 0 12px; font-family: var(--mono); font-size: 12px; letter-spacing: .16em; text-transform: uppercase; color: var(--texte-doux); }
.check { display: grid; grid-template-columns: 34px 1fr; gap: 12px; padding: 16px 18px; margin-bottom: 10px; border: 1px solid var(--bord); border-left-width: 3px; border-radius: 12px; background: var(--panneau); }
.check.fail { border-left-color: var(--fail); }
.check.warn { border-left-color: var(--warn); }
.check.pass { border-left-color: var(--pass); }
.check.info { border-left-color: var(--info); }
.pastille { display: inline-flex; align-items: center; justify-content: center; width: 26px; height: 26px; border-radius: 7px; font-family: var(--mono); font-weight: 700; font-size: 14px; }
.check.fail .pastille { color: var(--fail); background: var(--fail-doux); }
.check.warn .pastille { color: var(--warn); background: var(--warn-doux); }
.check.pass .pastille { color: var(--pass); background: var(--pass-doux); }
.check.info .pastille { color: var(--info); background: var(--info-doux); }
.check h4 { margin: 2px 0 0; font-size: 16px; display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.etiquette { font-family: var(--mono); font-size: 10px; letter-spacing: .08em; text-transform: uppercase; padding: 2px 7px; border-radius: 999px; border: 1px solid currentColor; font-weight: 500; }
.check.pass .etiquette { color: var(--pass); }
.check.fail .etiquette { color: var(--fail); }
.check.warn .etiquette { color: var(--warn); }
.check.info .etiquette { color: var(--info); }
.gravite { font-family: var(--mono); font-size: 11px; color: var(--texte-doux); }
.check .resume { margin: 6px 0 0; color: var(--texte); }
.check.pass .resume { color: var(--texte-doux); }
.check .detail { margin: 8px 0 0; color: var(--texte-doux); font-size: 14px; }
.preuve { display: block; margin-top: 10px; padding: 8px 10px; border-radius: 8px; background: #0a131c; border: 1px solid var(--bord); font-family: var(--mono); font-size: 12px; color: #b9d4e8; overflow-wrap: anywhere; white-space: pre-wrap; }
.correction { margin-top: 10px; padding: 9px 12px; border-radius: 8px; background: var(--accent-doux); border: 1px solid rgba(53, 201, 181, .3); font-size: 13.5px; }
.correction strong { font-family: var(--mono); font-size: 10.5px; letter-spacing: .12em; text-transform: uppercase; color: var(--accent); display: block; margin-bottom: 2px; }
.correction code { font-family: var(--mono); font-size: 12.5px; overflow-wrap: anywhere; }
.pied { margin-top: 44px; padding-top: 20px; border-top: 1px solid var(--bord); color: var(--texte-doux); font-size: 12.5px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; }
.pied p { margin: 0; max-width: 640px; }
@media (max-width: 640px) {
  .page { padding: 24px 16px 48px; }
  .score-card { grid-template-columns: 1fr; gap: 12px; }
  .score .valeur { font-size: 56px; }
  .synthese { grid-template-columns: repeat(2, 1fr); }
}
@media print {
  :root { --fond: #fff; --panneau: #fff; --panneau-clair: #fff; --bord: #d5dce3; --texte: #111; --texte-doux: #4b5a68; }
  body { background: #fff; }
  .page { max-width: none; padding: 0; }
  .check, .tuile, .score-card { break-inside: avoid; }
}
`;

function classeScore(rapport) {
  if (rapport.critique) return 'critique';
  if (rapport.score >= 90) return 'solide';
  if (rapport.score >= 75) return 'correct';
  if (rapport.score >= 50) return 'incomplet';
  return 'faible';
}

function rendreCheckHtml(check) {
  const statut = STATUTS[check.statut] || STATUTS.info;
  const gravite = check.severite && check.statut !== 'pass'
    ? `<span class="gravite">gravité ${echapperHtml(GRAVITES[check.severite] || check.severite)}</span>`
    : '';
  const preuve = check.preuve
    ? `<code class="preuve">${echapperHtml(check.preuve)}</code>`
    : '';
  const correction = check.correction && check.statut !== 'pass'
    ? `<div class="correction"><strong>Correction suggérée</strong><code>${echapperHtml(check.correction)}</code></div>`
    : '';
  const detail = check.detail && check.statut !== 'pass'
    ? `<p class="detail">${echapperHtml(check.detail)}</p>`
    : '';
  const resume = check.statut === 'pass'
    ? ''
    : `<p class="resume">${echapperHtml(check.resume)}</p>`;

  return `<article class="check ${statut.classe}">
  <div><span class="pastille" aria-hidden="true">${statut.symbole}</span></div>
  <div>
    <h4>${echapperHtml(check.titre)} <span class="etiquette">${statut.libelle}</span> ${gravite}</h4>
    ${resume}${detail}${preuve}${correction}
  </div>
</article>`;
}

/**
 * Rend une page HTML complète, sans script ni ressource externe, lisible hors
 * ligne et imprimable.
 */
function rendreHtml(rapport, { version = '1.1.0', date = new Date() } = {}) {
  verifierRapport(rapport);
  const synthese = rapport.synthese || {};
  const familles = checksParFamille(rapport)
    .map((famille) => `<section class="famille">
  <h3>${echapperHtml(famille.nom)}</h3>
  ${famille.items.map(rendreCheckHtml).join('\n  ')}
</section>`)
    .join('\n');

  const alerte = rapport.critique
    ? '<div class="alerte" role="alert">⚠ Constat critique : à traiter avant tout le reste.</div>'
    : '';

  return `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="Vigie ${echapperHtml(version)}">
<title>Rapport Vigie — ${echapperHtml(rapport.urlFinale)}</title>
<style>${FEUILLE_STYLE}</style>
</head>
<body>
<main class="page">
  <header class="entete">
    <div class="marque"><strong>Vigie</strong><span>rapport d’audit de configuration</span></div>
    <div class="date">${echapperHtml(dateLisible(date))} · v${echapperHtml(version)}</div>
  </header>
  <h1 class="cible">${echapperHtml(rapport.urlFinale)}<small>HTTP ${echapperHtml(rapport.statutHttp)} · audit en ${echapperHtml(rapport.dureeMs)} ms</small></h1>
  <section class="score-card ${classeScore(rapport)}">
    <div class="score ${classeScore(rapport)}"><span class="valeur">${echapperHtml(rapport.score)}</span><span class="sur">/ 100</span></div>
    <div class="verdict">
      <h2>${echapperHtml(rapport.verdict)}</h2>
      <p>${echapperHtml(rapport.commentaire)}</p>
      ${alerte}
    </div>
  </section>
  <section class="synthese" aria-label="Synthèse des constats">
    <div class="tuile fail"><div class="nombre">${echapperHtml(synthese.echecs ?? 0)}</div><div class="libelle">Écarts</div></div>
    <div class="tuile warn"><div class="nombre">${echapperHtml(synthese.avertissements ?? 0)}</div><div class="libelle">À durcir</div></div>
    <div class="tuile pass"><div class="nombre">${echapperHtml(synthese.conformes ?? 0)}</div><div class="libelle">Conformes</div></div>
    <div class="tuile info"><div class="nombre">${echapperHtml(synthese.total ?? (Array.isArray(rapport.checks) ? rapport.checks.length : 0))}</div><div class="libelle">Constats</div></div>
  </section>
  ${familles}
  <footer class="pied">
    <p>Vigie vérifie une liste finie de réglages de configuration (TLS, en-têtes, cookies, CORS, redirections). Ce rapport n’est pas un test d’intrusion et un bon score ne garantit pas qu’un site soit sûr.</p>
    <p>Généré par <a href="https://github.com/TasTom/vigie">Vigie</a> · MIT</p>
  </footer>
</main>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0
// ---------------------------------------------------------------------------

const NIVEAU_SARIF = { fail: 'error', warn: 'warning', info: 'note' };

/**
 * Rend un journal SARIF 2.1.0 exploitable par GitHub Code Scanning.
 * Seuls les constats à corriger (fail, warn) deviennent des résultats ;
 * les constats conformes et les informations restent hors du journal.
 */
function rendreSarif(rapport, { version = '1.1.0', date = new Date() } = {}) {
  verifierRapport(rapport);
  const checks = Array.isArray(rapport.checks) ? rapport.checks : [];
  const problemes = checks.filter((check) => check.statut === 'fail' || check.statut === 'warn');

  const regles = [];
  const indexParId = new Map();
  for (const check of problemes) {
    if (indexParId.has(check.id)) continue;
    indexParId.set(check.id, regles.length);
    const aide = [check.resume, check.correction ? `Correction suggérée : ${check.correction}` : null]
      .filter(Boolean)
      .join('\n\n');
    regles.push({
      id: check.id,
      name: check.titre,
      shortDescription: { text: check.titre },
      fullDescription: { text: check.detail || check.resume || check.titre },
      help: { text: aide || check.titre },
      defaultConfiguration: { level: NIVEAU_SARIF[check.statut] || 'warning' },
      properties: {
        famille: check.famille,
        severite: check.severite || null,
        tags: ['security', 'configuration', check.famille].filter(Boolean),
      },
    });
  }

  const resultats = problemes.map((check) => {
    const resultat = {
      ruleId: check.id,
      ruleIndex: indexParId.get(check.id),
      level: NIVEAU_SARIF[check.statut] || 'warning',
      message: { text: `${check.titre} — ${check.resume || ''}`.trim() },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: rapport.urlFinale },
            region: { startLine: 1, startColumn: 1 },
          },
          logicalLocations: [{ fullyQualifiedName: check.famille || 'site', kind: 'resource' }],
        },
      ],
      properties: {
        statut: check.statut,
        severite: check.severite || null,
        famille: check.famille || null,
        preuve: check.preuve == null ? null : String(check.preuve),
        correction: check.correction || null,
      },
    };
    return resultat;
  });

  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'Vigie',
              version,
              informationUri: 'https://github.com/TasTom/vigie',
              rules: regles,
            },
          },
          automationDetails: { id: 'vigie/audit-configuration' },
          invocations: [
            {
              executionSuccessful: true,
              startTimeUtc: date.toISOString(),
              endTimeUtc: date.toISOString(),
              exitCode: 0,
            },
          ],
          results: resultats,
          properties: {
            cible: rapport.urlFinale,
            score: rapport.score,
            verdict: rapport.verdict,
            critique: Boolean(rapport.critique),
            synthese: rapport.synthese || null,
          },
        },
      ],
    },
    null,
    2,
  );
}

module.exports = {
  ORDRE_STATUT,
  STATUTS,
  echapperHtml,
  rendreTexte,
  rendreJson,
  rendreHtml,
  rendreSarif,
};
