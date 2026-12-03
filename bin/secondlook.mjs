#!/usr/bin/env node
// SecondLook on the command line: check .eml or .txt files, e.g. in a helpdesk or SOC triage script.
//   secondlook message.eml [more files...]     human-readable result
//   secondlook --json message.eml              machine-readable result
//   cat message.txt | secondlook -             read from standard input
// Exit code: 0 = no clear warning signs, 1 = take a careful look, 2 = stop and verify, 3 = usage error.
import { readFileSync } from 'node:fs';
import { analyze, LEVELS, STRENGTH_LABEL } from '../src/core/analyze.js';
import { buildReport } from '../src/core/report.js';
import { defang } from '../src/core/url.js';

const args = process.argv.slice(2);
const json = args.includes('--json');
const report = args.includes('--report');
const files = args.filter((a) => !a.startsWith('--') || a === '-');
if (!files.length || args.includes('--help')) {
  console.log('Usage: secondlook [--json|--report] <file.eml|file.txt|->...');
  process.exit(files.length ? 0 : 3);
}

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const LEVEL_COLOR = { high: 31, medium: 33, low: 32 };
const RANK = { low: 0, medium: 1, high: 2 };
let worst = 0;
const results = [];

for (const file of files) {
  let text;
  try { text = file === '-' ? readFileSync(0, 'utf8') : readFileSync(file, 'utf8'); }
  catch (e) { console.error(`secondlook: cannot read ${file}: ${e.message}`); process.exit(3); }
  const r = analyze(text);
  worst = Math.max(worst, RANK[r.level]);
  if (json) {
    results.push({
      file, level: r.level, title: LEVELS[r.level].title, score: r.score, playbook: r.playbook?.id || null,
      signals: r.active.map((s) => ({ id: s.id, strength: s.strength, title: s.title, evidence: defang(s.evidence || '') })),
      links: r.links.map((l) => ({ url: defang(l.raw), owner: l.domain, official: l.official?.name || null, findings: l.findings.map((f) => f.id) })),
    });
  } else if (report) {
    console.log(buildReport(r));
  } else {
    console.log(`\n${c(1, file)}  ${c(`1;${LEVEL_COLOR[r.level]}`, LEVELS[r.level].title.toUpperCase())}  (score ${r.score})`);
    if (r.playbook) console.log(`  Looks like: ${r.playbook.name}`);
    for (const s of r.active) console.log(`  ${c(LEVEL_COLOR[{ strong: 'high', moderate: 'medium', weak: 'low' }[s.strength]], `[${STRENGTH_LABEL[s.strength]}]`.padEnd(16))} ${s.title}${s.evidence ? c(2, `  "${defang(s.evidence).slice(0, 70)}"`) : ''}`);
    if (!r.active.length) console.log('  No clear warning signs. That is not proof it is safe.');
  }
}
if (json) console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
process.exit(worst);
