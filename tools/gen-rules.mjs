#!/usr/bin/env node
// Gera src/rules_data.rs a partir do catálogo de regras do protótipo (rules.mjs).
// Uso: node tools/gen-rules.mjs <caminho/para/rules.mjs> > src/rules_data.rs
//
// As expressões regulares do JavaScript são convertidas para a sintaxe aceita
// pelos crates `regex` / `fancy-regex`:
//   - "\/" vira "/";
//   - "[" literal dentro de uma classe de caracteres vira "\[" (o Rust aceita classes aninhadas);
//   - "\uXXXX" vira "\x{XXXX}";
//   - a flag "i" vira o prefixo "(?i)";
//   - "\\w", "\\d" e "\\b" viram as formas ASCII (como no JavaScript).
//
// O pt-BR (títulos, descrições, grupos e rótulos) sai deste catálogo. As traduções ficam
// em src/i18n/rules.en.json e src/i18n/rules.es.json, indexadas pelo id da regra; este
// script só confere se estão completas e avisa na saída de erro (o `cargo test` falha
// enquanto faltar alguma).
import { pathToFileURL, fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const src = process.argv[2];
if (!src) {
  console.error('uso: node tools/gen-rules.mjs <rules.mjs>');
  process.exit(2);
}
const { RULES, TYPES, SEVERITIES, RATINGS } = await import(pathToFileURL(path.resolve(src)).href);

function convert(re) {
  if (!re) return null;
  const s = re.source;
  let out = '';
  let inClass = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\') {
      const n = s[i + 1];
      i++;
      if (n === '/') out += '/';
      else if (n === 'u') { out += `\\x{${s.slice(i + 1, i + 5)}}`; i += 4; }
      // em JavaScript, \\w, \\d e \\b são ASCII; no Rust seriam Unicode (e bem mais lentos)
      else if (n === 'w') out += inClass ? '0-9A-Za-z_' : '[0-9A-Za-z_]';
      else if (n === 'd') out += inClass ? '0-9' : '[0-9]';
      else if (n === 'b' && !inClass) out += '(?-u:\\b)';
      else if ('WDB'.includes(n)) throw new Error('classe negada sem conversão: \\' + n + ' em ' + s);
      else out += '\\' + n;
      continue;
    }
    if (inClass) {
      if (c === '[') { out += '\\['; continue; }
      if (c === ']') inClass = false;
      if ((c === '&' && s[i + 1] === '&') || (c === '~' && s[i + 1] === '~')) throw new Error('operador de conjunto em classe: ' + s);
      out += c;
      continue;
    }
    if (c === '[') {
      inClass = true;
      out += c;
      // "]" logo após "[" ou "[^" é literal em JS apenas quando escapado; nada a fazer
      continue;
    }
    out += c;
  }
  return (re.flags.includes('i') ? '(?i)' : '') + out;
}

const raw = (s) => {
  if (s == null) return 'None';
  let h = '#';
  while (s.includes('"' + h)) h += '#';
  return `Some(r${h}"${s}"${h})`;
};
const str = (s) => JSON.stringify(String(s));
const list = (a) => `&[${(a || []).map(str).join(', ')}]`;

let o = '';
o += '// ARQUIVO GERADO por tools/gen-rules.mjs a partir do catálogo de regras do Molosk.\n';
o += '// Não edite à mão: altere o catálogo de origem e gere de novo.\n';
o += '#![allow(clippy::all)]\n';
o += 'use crate::rules::{RatingDef, RuleDef, SeverityDef, TypeDef};\n\n';

o += 'pub static TYPES: &[TypeDef] = &[\n';
for (const [id, t] of Object.entries(TYPES)) o += `    TypeDef { id: ${str(id)}, label: ${str(t.label)}, plural: ${str(t.plural)}, about: ${str(t.about)} },\n`;
o += '];\n\n';

o += 'pub static SEVERITIES: &[SeverityDef] = &[\n';
for (const [id, t] of Object.entries(SEVERITIES)) o += `    SeverityDef { id: ${str(id)}, label: ${str(t.label)}, qodana: ${str(t.qodana)}, rank: ${t.rank} },\n`;
o += '];\n\n';

o += 'pub static RATINGS: &[RatingDef] = &[\n';
for (const [id, t] of Object.entries(RATINGS)) o += `    RatingDef { id: ${str(id)}, label: ${str(t.label)}, about: ${str(t.about)} },\n`;
o += '];\n\n';

o += 'pub static RULES: &[RuleDef] = &[\n';
for (const r of RULES) {
  o += '    RuleDef {\n';
  o += `        id: ${str(r.id)},\n`;
  o += `        kind: ${str(r.type)},\n`;
  o += `        sev: ${str(r.sev)},\n`;
  o += `        group: ${str(r.group)},\n`;
  o += `        title: ${str(r.title)},\n`;
  o += `        why: ${str(r.why)},\n`;
  o += `        langs: ${list(r.langs)},\n`;
  o += `        ext: ${list(r.ext)},\n`;
  o += `        re: ${raw(convert(r.re))},\n`;
  o += `        not: ${raw(convert(r.not))},\n`;
  o += `        cap: ${r.cap ? `Some(${str(r.cap)})` : 'None'},\n`;
  o += `        func: ${r.fn ? `Some(${str(r.fn)})` : 'None'},\n`;
  o += `        max: ${r.max || 5},\n`;
  o += `        min: ${r.min || 10},\n`;
  o += `        keep_comments: ${!!r.keepComments},\n`;
  o += `        file: ${!!r.file},\n`;
  o += `        combo: ${!!r.combo},\n`;
  o += '    },\n';
}
o += '];\n';
process.stdout.write(o);

// traduções: tudo o que existe no catálogo precisa existir em cada idioma, e nada além disso
const i18nDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'i18n');
const expected = {
  rules: RULES.map((r) => r.id),
  groups: [...new Set(RULES.map((r) => r.group))],
  types: Object.keys(TYPES),
  severities: Object.keys(SEVERITIES),
  ratings: Object.keys(RATINGS),
};
for (const lang of ['en', 'es']) {
  const file = path.join(i18nDir, `rules.${lang}.json`);
  let tr;
  try {
    tr = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    console.error(`aviso: não foi possível ler ${file}: ${e.message}`);
    continue;
  }
  for (const [section, ids] of Object.entries(expected)) {
    const have = Object.keys(tr[section] || {});
    const missing = ids.filter((id) => !have.includes(id));
    const extra = have.filter((id) => !ids.includes(id));
    if (missing.length) console.error(`aviso: rules.${lang}.json sem tradução em "${section}": ${missing.join(', ')}`);
    if (extra.length) console.error(`aviso: rules.${lang}.json tem em "${section}" o que não existe no catálogo: ${extra.join(', ')}`);
  }
}
