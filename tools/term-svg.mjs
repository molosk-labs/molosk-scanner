#!/usr/bin/env node
// Renders a captured terminal output (text with ANSI color codes) as a self-contained SVG.
// Used for the "in action" image of the README: the input is the real output of `molosk scan`.
//
//   FORCE_COLOR=1 molosk scan . > scan.ansi
//   node tools/term-svg.mjs scan.ansi --title "molosk scan ." [--omit 31-73] [--cols 112] > docs/assets/scan.svg
//
// --omit A-B replaces lines A to B (1-based, inclusive) with one "N lines omitted" marker line.
import { readFileSync } from 'node:fs';

const args = process.argv.slice(2);
const file = args.find((a) => !a.startsWith('--'));
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
if (!file) {
  console.error('usage: term-svg.mjs <capture.ansi> [--title TEXT] [--omit A-B] [--cols N]');
  process.exit(2);
}
const title = opt('title', '');
const cols = Number(opt('cols', 112));
const omit = opt('omit', '').split('-').map(Number);

const FG = { 30: '#5c6773', 31: '#ff6b6b', 32: '#6fdc8c', 33: '#f0c674', 34: '#6cb6ff', 35: '#d2a8ff', 36: '#5ed6ff', 37: '#d7e0ea', 90: '#7d8b99', 97: '#ffffff' };
const BG = { 41: '#c0392b', 42: '#2e9e5b', 43: '#b58900', 44: '#2b6cb0' };
const TEXT = '#d7e0ea';
const DIM = '#7d8b99';
// spaces become no-break spaces: SVG text collapses ordinary ones, which would break the column alignment
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/ /g, '\u00a0');

// one line -> list of { text, bold, dim, underline, fg, bg }
function parse(line) {
  const runs = [];
  let st = {};
  const re = /\x1b\[([0-9;]*)m/g;
  let last = 0;
  let m;
  const push = (text) => {
    if (text) runs.push({ text, ...st });
  };
  while ((m = re.exec(line))) {
    push(line.slice(last, m.index));
    last = re.lastIndex;
    for (const code of (m[1] || '0').split(';').map(Number)) {
      if (code === 0) st = {};
      else if (code === 1) st = { ...st, bold: true };
      else if (code === 2) st = { ...st, dim: true };
      else if (code === 4) st = { ...st, underline: true };
      else if (FG[code]) st = { ...st, fg: FG[code] };
      else if (BG[code]) st = { ...st, bg: BG[code] };
    }
  }
  push(line.slice(last));
  return runs;
}

let lines = readFileSync(file, 'utf8').replace(/\r/g, '').replace(/\n+$/, '').split('\n');
if (omit.length === 2 && omit[0] >= 1 && omit[1] >= omit[0]) {
  const n = omit[1] - omit[0] + 1;
  lines.splice(omit[0] - 1, n, `\x1b[2m    ⋮  ${n} lines omitted\x1b[0m`);
}

const CW = 7.8; // character width of a 13px monospace font
const LH = 18;
const PAD = 18;
const BAR = 34;
const width = Math.round(PAD * 2 + cols * CW);
const height = BAR + PAD + lines.length * LH + PAD - 4;

const out = [];
out.push(`<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(title || 'terminal output')}">`);
out.push(`<rect width="${width}" height="${height}" rx="10" fill="#0b1220"/>`);
out.push(`<path d="M0 10a10 10 0 0 1 10-10h${width - 20}a10 10 0 0 1 10 10v${BAR - 10}H0z" fill="#131c2e"/>`);
out.push('<circle cx="20" cy="17" r="6" fill="#ff5f57"/><circle cx="40" cy="17" r="6" fill="#febc2e"/><circle cx="60" cy="17" r="6" fill="#28c840"/>');
const FONT = `font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace" font-size="13"`;
if (title) out.push(`<text x="${width / 2}" y="22" text-anchor="middle" ${FONT} fill="${DIM}">${esc(title)}</text>`);
out.push(`<g ${FONT}>`);
lines.forEach((line, i) => {
  const y = BAR + PAD + i * LH + 10;
  let col = 0;
  const spans = [];
  for (const r of parse(line)) {
    let text = r.text;
    if (col + text.length > cols) text = text.slice(0, Math.max(0, cols - col - 1)) + '…';
    if (!text) continue;
    const x = (PAD + col * CW).toFixed(1);
    const w = (text.length * CW).toFixed(1);
    if (r.bg) out.push(`<rect x="${x}" y="${y - 12}" width="${w}" height="16" rx="2" fill="${r.bg}"/>`);
    const fill = r.fg || (r.dim ? DIM : TEXT);
    const attrs = [`x="${x}"`, `textLength="${w}"`, `fill="${fill}"`];
    if (r.bold) attrs.push('font-weight="700"');
    if (r.underline) attrs.push('text-decoration="underline"');
    spans.push(`<tspan ${attrs.join(' ')}>${esc(text)}</tspan>`);
    col += text.length;
    if (col >= cols) break;
  }
  if (spans.length) out.push(`<text y="${y}">${spans.join('')}</text>`);
});
out.push('</g></svg>');
process.stdout.write(out.join('\n') + '\n');
