#!/usr/bin/env node
// Generates src/rules_data.rs from the prototype's rule catalog (rules.mjs).
// Usage: node tools/gen-rules.mjs <path/to/rules.mjs> > src/rules_data.rs
//
// JavaScript regular expressions are converted to the syntax accepted by the
// `regex` / `fancy-regex` crates:
//   - "\/" becomes "/";
//   - a literal "[" inside a character class becomes "\[" (Rust accepts nested classes);
//   - "\uXXXX" becomes "\x{XXXX}";
//   - the "i" flag becomes the "(?i)" prefix;
//   - "\\w", "\\d" and "\\b" become their ASCII forms (as in JavaScript).
//
// The pt-BR text (titles, descriptions, groups and labels) comes from this catalog. The
// translations live in src/i18n/rules.<language>.json, keyed by rule id;
// this script only checks that they are complete and warns on stderr (`cargo test` fails
// while any is missing).
import { pathToFileURL, fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const src = process.argv[2];
if (!src) {
  console.error('usage: node tools/gen-rules.mjs <rules.mjs>');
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
      // in JavaScript, \\w, \\d and \\b are ASCII; in Rust they would be Unicode (and much slower)
      else if (n === 'w') out += inClass ? '0-9A-Za-z_' : '[0-9A-Za-z_]';
      else if (n === 'd') out += inClass ? '0-9' : '[0-9]';
      else if (n === 'b' && !inClass) out += '(?-u:\\b)';
      else if ('WDB'.includes(n)) throw new Error('negated class with no conversion: \\' + n + ' in ' + s);
      else out += '\\' + n;
      continue;
    }
    if (inClass) {
      if (c === '[') { out += '\\['; continue; }
      if (c === ']') inClass = false;
      if ((c === '&' && s[i + 1] === '&') || (c === '~' && s[i + 1] === '~')) throw new Error('set operator in class: ' + s);
      out += c;
      continue;
    }
    if (c === '[') {
      inClass = true;
      out += c;
      // "]" right after "[" or "[^" is literal in JS only when escaped; nothing to do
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
o += '// GENERATED FILE: produced by tools/gen-rules.mjs from the Molosk rule catalog.\n';
o += '// Do not edit by hand: change the source catalog and regenerate.\n';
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

// translations: everything in the catalog must exist in each language, and nothing else
const i18nDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'i18n');
const expected = {
  rules: RULES.map((r) => r.id),
  groups: [...new Set(RULES.map((r) => r.group))],
  types: Object.keys(TYPES),
  severities: Object.keys(SEVERITIES),
  ratings: Object.keys(RATINGS),
};
for (const lang of ['en', 'es', 'de', 'fr', 'zh-CN']) {
  const file = path.join(i18nDir, `rules.${lang}.json`);
  let tr;
  try {
    tr = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    console.error(`warning: could not read ${file}: ${e.message}`);
    continue;
  }
  for (const [section, ids] of Object.entries(expected)) {
    const have = Object.keys(tr[section] || {});
    const missing = ids.filter((id) => !have.includes(id));
    const extra = have.filter((id) => !ids.includes(id));
    if (missing.length) console.error(`warning: rules.${lang}.json is missing translations in "${section}": ${missing.join(', ')}`);
    if (extra.length) console.error(`warning: rules.${lang}.json has entries in "${section}" that are not in the catalog: ${extra.join(', ')}`);
  }
}
