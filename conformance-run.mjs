#!/usr/bin/env node
/**
 * Conformance runner for draft-durga-pquip-pqc-agentic-delegation (Node 18+, no dependencies).
 *
 * Feeds every case to an implementation under test and compares its verdict and JSON-RPC code
 * with the expected ones. The implementation is any command that reads ONE case `input` object
 * (CONFORMANCE.md §1.1) as JSON on stdin and prints `{"verdict": "...", "code": N}` on stdout.
 *
 *   node conformance-run.mjs [--vectors FILE]... [--only ID[,ID]] [--normative-only] [--json] -- CMD [ARGS...]
 *
 * With no --vectors it runs vectors.json (Appendix A of -02, adapted to the input format) and
 * vectors-v2.json. Exit code: 0 if every case matches, 1 if any case mismatches, 2 on usage error.
 * Meant to be dropped into an implementation's CI as is.
 */
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

const CODES = { VALID: 0, MALFORMED: -32091, KID_MISMATCH: -32092, PQ_NONCE_REPLAYED: -32093, CALL_BINDING_MISMATCH: -32094,
  AUDIENCE_MISMATCH: -32095, POLICY_OR_GRANT_INVALID: -32096, SIGNATURE_INVALID: -32098, EXPIRED: -32099 };

function usage(msg) { if (msg) console.error(msg); console.error('usage: node conformance-run.mjs [--vectors FILE]... [--only ID,..] [--normative-only] [--json] -- CMD [ARGS...]'); process.exit(2); }
const argv = process.argv.slice(2);
const sep = argv.indexOf('--');
if (sep < 0 || sep === argv.length - 1) usage('missing "-- CMD"');
const opts = argv.slice(0, sep); const cmd = argv.slice(sep + 1);
const files = []; let only = null; let normativeOnly = false; let asJson = false;
for (let i = 0; i < opts.length; i++) {
  const o = opts[i];
  if (o === '--vectors') files.push(opts[++i]);
  else if (o === '--only') only = new Set(String(opts[++i]).split(','));
  else if (o === '--normative-only') normativeOnly = true;
  else if (o === '--json') asJson = true;
  else usage(`unknown option ${o}`);
}
const here = (f) => new URL(`./${f}`, import.meta.url).pathname;
if (!files.length) files.push(here('vectors.json'), here('vectors-v2.json'));

/** RFC 8785 for the subset of vectors.json (v1 cases carry the envelope as a parsed object). */
function jcs(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
}
/** vectors.json (v1) case → v2 case shape. Its envelopes are canonical, so JCS of the object is the received text. */
function fromV1(doc, c) {
  const k = doc.keys[c.keys];
  return {
    id: `v1/${c.id}`, description: c.description, status: 'normative', basis: '-02 Appendix A',
    expected: { verdict: c.expected, code: CODES[c.expected] },
    input: { mode: 'standalone', envelope_text: jcs(c.envelope), verification_time_unix: c.verification_time_unix,
      trust_bundle: [{ ed25519_public_key_hex: k.ed25519_public_key_hex, ml_dsa_65_public_key_hex: k.ml_dsa_65_public_key_hex, root_for_audiences: [] }] },
  };
}

const cases = [];
for (const f of files) {
  const doc = JSON.parse(fs.readFileSync(f, 'utf8'));
  for (const c of doc.cases) cases.push(c.input ? c : fromV1(doc, c));
}
const selected = cases.filter((c) => (!only || only.has(c.id)) && (!normativeOnly || c.status !== 'proposed'));
if (!selected.length) usage('no cases selected');

const results = [];
for (const c of selected) {
  const r = spawnSync(cmd[0], cmd.slice(1), { input: JSON.stringify(c.input), encoding: 'utf8', timeout: 60_000, maxBuffer: 16 << 20 });
  let got = null; let err = '';
  if (r.error) err = String(r.error.message || r.error);
  else {
    const line = String(r.stdout || '').trim().split('\n').filter(Boolean).at(-1) || '';
    try { got = JSON.parse(line); } catch { err = `unparseable stdout: ${line.slice(0, 200)}`; }
    if (got && (typeof got.verdict !== 'string' || !Number.isInteger(got.code))) { err = `bad output shape: ${line.slice(0, 200)}`; got = null; }
  }
  const pass = !!got && got.verdict === c.expected.verdict && got.code === c.expected.code;
  results.push({ id: c.id, status: c.status, expected: c.expected, got, pass, error: err, stderr: String(r.stderr || '').trim().split('\n').at(-1) || '' });
}

const failed = results.filter((r) => !r.pass);
if (asJson) console.log(JSON.stringify({ total: results.length, passed: results.length - failed.length, failed: failed.length, results }, null, 2));
else {
  const w = Math.max(...results.map((r) => r.id.length));
  for (const r of results) {
    const exp = `${r.expected.verdict} ${r.expected.code}`;
    const got = r.got ? `${r.got.verdict} ${r.got.code}` : `ERROR ${r.error}`;
    console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.id.padEnd(w)}  expected ${exp.padEnd(32)} got ${got}${r.status === 'proposed' ? '  [proposed]' : ''}${!r.pass && r.stderr ? `\n      ${r.stderr}` : ''}`);
  }
  console.log(`\n${results.length - failed.length}/${results.length} cases match${failed.length ? `; ${failed.length} mismatch` : ''}`);
}
process.exit(failed.length ? 1 : 0);
