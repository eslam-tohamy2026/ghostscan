#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const G = require('./ghostscan.js');

const args = process.argv.slice(2);
const opt = { json: false, fix: false, failOn: 'medium', comments: false, exclude: [], files: [] };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--json') opt.json = true;
  else if (a === '--fix') opt.fix = true;
  else if (a === '--remove-comments') opt.comments = true;
  else if (a === '--fail-on') opt.failOn = args[++i];
  else if (a === '--exclude') opt.exclude.push(...args[++i].split(',').map(s => s.trim()).filter(Boolean));
  else if (a === '-h' || a === '--help') { help(); process.exit(0); }
  else if (a === '-v' || a === '--version') { console.log(require('./package.json').version); process.exit(0); }
  else if (a === '--') { opt.files.push(...args.slice(i + 1)); break; }
  else if (a.startsWith('-') && a.length > 1) { console.error('ghostscan: unknown option ' + a + ' (try --help)'); process.exit(2); }
  else opt.files.push(a);
}
function help() {
  console.log(`ghostscan - find invisible and look-alike characters hiding in text

Usage: ghostscan [options] [file|dir ...]     (reads stdin if no path)
  --json              machine-readable output
  --fix               rewrite files with hidden characters removed
  --remove-comments   with --fix, also delete HTML comments
  --fail-on LEVEL     exit 1 at this severity or above: high | medium | low | none (default medium)
  --exclude NAMES     skip files/dirs with these names (comma-separated, e.g. --exclude vendor,fixtures)
  -v, --version       print version

Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage or read error.
With --fix and no path, the cleaned text is written to stdout.
UTF-8, UTF-16LE and UTF-16BE files are all scanned; a file that is not
valid UTF-8 is scanned with replacement characters and a warning.`);
}
if (!['high', 'medium', 'low', 'none'].includes(opt.failOn)) { console.error('bad --fail-on'); process.exit(2); }

if (opt.files.length === 0 && process.stdin.isTTY) { help(); process.exit(2); }
let readErrors = 0, skippedLarge = 0, skippedBinary = 0;
const SKIP = new Set(['node_modules', '.git', 'dist', 'build', '.next', ...opt.exclude]);
function walk(p, out) {
  let st; try { st = fs.lstatSync(p); } catch (e) { console.error('ghostscan: cannot read ' + p); readErrors++; return; }
  if (st.isSymbolicLink()) {
    try { st = fs.statSync(p); } catch (e) { console.error('ghostscan: cannot read ' + p); readErrors++; return; }
    if (st.isDirectory()) return; // never follow symlinked directories (loops)
  }
  if (st.isDirectory()) {
    for (const n of fs.readdirSync(p)) if (!SKIP.has(n)) walk(path.join(p, n), out);
  } else if (st.size > 5e6) { skippedLarge++; }
  else out.push(p);
}
function isText(buf) {
  const n = Math.min(buf.length, 4096);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return false;
  return true;
}
// Decode a file buffer. UTF-16 (LE/BE, by BOM) is decoded properly instead
// of being skipped as binary; a UTF-8 BOM is stripped; invalid UTF-8 is
// reported so a file that decodes differently elsewhere is not silently
// scanned with replacement characters.
function decodeBuffer(buf, name) {
  if (buf.length >= 2 && buf[0] === 0xFF && buf[1] === 0xFE) return { text: buf.slice(2).toString('utf16le') };
  if (buf.length >= 2 && buf[0] === 0xFE && buf[1] === 0xFF) {
    const sw = Buffer.alloc(buf.length - 2);
    for (let i = 0; i + 1 < sw.length; i += 2) { sw[i] = buf[2 + i + 1]; sw[i + 1] = buf[2 + i]; }
    return { text: sw.toString('utf16le') };
  }
  if (buf.length >= 3 && buf[0] === 0xEF && buf[1] === 0xBB && buf[2] === 0xBF) buf = buf.slice(3);
  let invalid = false;
  try { new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch (e) { invalid = true; }
  if (invalid) console.error('ghostscan: ' + name + ': not valid UTF-8, scanning with replacement characters');
  return { text: buf.toString('utf8') };
}

const inputs = [];
if (opt.files.length === 0) inputs.push({ name: '<stdin>', text: fs.readFileSync(0, 'utf8') });
else {
  const list = []; opt.files.forEach(f => walk(f, list));
  for (const f of list) {
    const b = fs.readFileSync(f);
    const is16 = b.length >= 2 && ((b[0] === 0xFF && b[1] === 0xFE) || (b[0] === 0xFE && b[1] === 0xFF));
    if (!is16 && !isText(b)) { skippedBinary++; continue; }
    inputs.push({ name: f, text: decodeBuffer(b, f).text });
  }
}

let worst = 0, total = 0; const report = [];
for (const inp of inputs) {
  const r = G.scan(inp.text);
  if (opt.fix && inp.name === '<stdin>') { process.stdout.write(G.clean(inp.text, { removeComments: opt.comments })); continue; }
  if (r.clean) continue;
  total += r.findings.length;
  worst = Math.max(worst, G.SEV[r.worst]);
  report.push({ file: inp.name, worst: r.worst, findings: r.findings.map(f => ({ line: f.line, col: f.col, type: f.type, severity: f.severity, label: f.label, count: f.count, decoded: f.decoded || undefined, word: f.word, suggested: f.suggested, comment: f.comment })) });
  if (opt.fix) fs.writeFileSync(inp.name, G.clean(inp.text, { removeComments: opt.comments }));
}
if (opt.fix && inputs.length === 1 && inputs[0].name === '<stdin>') { /* cleaned text already on stdout */ }
else if (opt.json) console.log(JSON.stringify({ scanned: inputs.length, findings: total, files: report }, null, 2));
else {
  const color = process.stdout.isTTY ? { high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[90m', off: '\x1b[0m' } : { high: '', medium: '', low: '', off: '' };
  for (const f of report) for (const x of f.findings) {
    let line = `${f.file}:${x.line}:${x.col}  ${color[x.severity]}${x.severity.toUpperCase().padEnd(6)}${color.off} ${x.label}` + (x.count > 1 ? ` x${x.count}` : '');
    if (x.decoded) line += `\n    hidden message: "${G.printable(x.decoded)}"`;
    if (x.word) line += `: "${x.word}" -> "${x.suggested}"`;
    if (x.comment) line += `: <!-- ${x.comment.replace(/\s+/g, ' ').slice(0, 120)} -->`;
    console.log(line);
  }
  let summary = `\nScanned ${inputs.length} file(s), ${total} finding(s)${opt.fix ? ' (cleaned)' : ''}.`;
  const skipped = [];
  if (skippedLarge) skipped.push(skippedLarge + ' over 5 MB');
  if (skippedBinary) skipped.push(skippedBinary + ' binary');
  if (skipped.length) summary += ` Skipped ${skipped.join(', ')}.`;
  console.log(summary);
}
const need = { high: 3, medium: 2, low: 1, none: 99 }[opt.failOn];
process.exit(readErrors ? 2 : (!opt.fix && worst >= need ? 1 : 0));
