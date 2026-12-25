#!/usr/bin/env node
// Usage: node cli.mjs [--lang tr|en] [--json] <jar or folder>...
import { readFile, readdir, stat } from 'node:fs/promises';
import { basename, join } from 'node:path';
import './scanner.js';

const { scan, RULES, LEVELS } = globalThis.JarLens;
const TEXT = {
  en: { none: 'No findings', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical', more: 'more', note: 'No findings does not prove that a mod is safe. A finding does not prove that it is harmful.' },
  tr: { none: 'Bulgu yok', low: 'Düşük', medium: 'Orta', high: 'Yüksek', critical: 'Kritik', more: 'tane daha', note: 'Bulgu olmaması modun güvenli olduğunu kanıtlamaz. Bulgu olması da zararlı olduğunu kanıtlamaz.' },
};

const args = process.argv.slice(2);
let lang = 'en';
let json = false;
const targets = [];
while (args.length) {
  const arg = args.shift();
  if (arg === '--lang') lang = args.shift();
  else if (arg === '--json') json = true;
  else targets.push(arg);
}
if (!targets.length || !TEXT[lang]) {
  console.error('Usage: node cli.mjs [--lang tr|en] [--json] <jar or folder>...');
  process.exit(2);
}

const files = [];
try {
  for (const target of targets) {
    if ((await stat(target)).isDirectory()) {
      for (const name of (await readdir(target)).sort()) if (/\.jar$/i.test(name)) files.push(join(target, name));
    } else files.push(target);
  }
} catch (error) {
  console.error(error.message);
  process.exit(2);
}

const results = [];
for (const file of files) results.push(await scan(basename(file), new Uint8Array(await readFile(file))));

if (json) console.log(JSON.stringify(results, null, 2));
else {
  const t = TEXT[lang];
  for (const result of results) {
    console.log(`\n[${t[result.level]}] ${result.name}`);
    for (const finding of result.findings) {
      const [title, detail] = RULES[finding.rule][lang];
      console.log(`  - ${t[finding.level]}: ${title}\n    ${detail}`);
      for (const place of finding.places.slice(0, 3)) console.log(`      ${place.path}: ${place.evidence}`);
      if (finding.count > 3) console.log(`      +${finding.count - 3} ${t.more}`);
    }
  }
  console.log(`\n${t.note}`);
}
// Exit code 1 lets scripts stop on high or critical results.
process.exitCode = results.some((r) => LEVELS.indexOf(r.level) >= 3) ? 1 : 0;
