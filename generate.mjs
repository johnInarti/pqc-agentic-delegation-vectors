#!/usr/bin/env node
/**
 * Test vectors for draft-durga-pquip-pqc-agentic-delegation (target: -02).
 *
 * The -02 text is not published yet (2026-11-23). These vectors follow the
 * normative changes the author announced for -02 in his reply of 2026-11-19:
 *   - PreImage = "PQ-AGENTIC-DELEGATION-V1" || 0x00 || UTF8(JCS(envelope_without_signatures))
 *     (no SHAKE256 pre-hash; domain prefix and 0x00 separator kept)
 *   - the signature member is named exactly "signatures" = { ed25519, ml_dsa_65 },
 *     each unpadded base64url (RFC 4648 §5); both are structurally mandatory
 *   - kid = "shake256:" || base64url(SHAKE256_256(Ed25519_pk_32B || ML_DSA_65_pk_1952B))
 *   - integer iat / exp with exp > iat; verification at a fixed verification_time_utc
 *     with a 60 s skew allowance
 *
 * Choices this file makes where the draft is silent (listed in README as open questions):
 *   - ML-DSA-65 is pure ML-DSA (FIPS 204 §5.2) with an EMPTY context string, signed in the
 *     deterministic variant (rnd = 0^32) so every byte of the vectors is reproducible.
 *   - Ed25519 is pure Ed25519 (RFC 8032 §5.1), no context, no prehash.
 *   - Keys come from fixed 32-byte seeds (Ed25519 private key; ML-DSA-65 keygen seed xi).
 *
 * Same signing library as our production x402 receipts (@noble/post-quantum). The vectors are
 * re-verified independently by verify-rust/ (fips204 + ed25519-dalek) and verify.py (stdlib).
 *
 * Usage: npm install && node generate.mjs [out.json]
 *        (inside the FractalAI repo it falls back to ../../frontend/node_modules)
 */
import fs from 'node:fs';
import { createRequire } from 'node:module';
const local = new URL('./node_modules/@noble/post-quantum/package.json', import.meta.url);
const require = createRequire(fs.existsSync(local) ? new URL('./package.json', import.meta.url)
  : new URL('../../frontend/package.json', import.meta.url));
const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa.js');
const { ed25519 } = require('@noble/curves/ed25519');
const { shake256, sha3_256 } = require('@noble/hashes/sha3');
const { sha256 } = require('@noble/hashes/sha256');

const DOMAIN = 'PQ-AGENTIC-DELEGATION-V1';
const SKEW_S = 60;
const enc = new TextEncoder();
const hex = (b) => Buffer.from(b).toString('hex');
const b64u = (b) => Buffer.from(b).toString('base64url'); // unpadded
const seq = (start) => Uint8Array.from({ length: 32 }, (_, i) => (start + i) & 0xff);

/** RFC 8785 JCS for the subset used here (objects, arrays, strings, safe integers, booleans). */
function jcs(v) {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('only safe integers in these vectors');
    return JSON.stringify(v);
  }
  if (typeof v === 'string') return JSON.stringify(v); // ES JSON.stringify string escaping == JCS
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  const keys = Object.keys(v);
  for (const k of keys) if (!/^[\x20-\x7e]+$/.test(k)) throw new Error(`non-ASCII member name ${k}`);
  // ASCII names: UTF-16 code-unit order == byte order
  return `{${keys.sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
}

function preImage(envelope) {
  const { signatures, ...rest } = envelope; // eslint-disable-line no-unused-vars
  const body = enc.encode(jcs(rest));
  const out = new Uint8Array(DOMAIN.length + 1 + body.length);
  out.set(enc.encode(DOMAIN), 0); out[DOMAIN.length] = 0x00; out.set(body, DOMAIN.length + 1);
  return { jcs: jcs(rest), bytes: out };
}

function compositeKid(edPk, mlPk) {
  const cat = new Uint8Array(edPk.length + mlPk.length);
  cat.set(edPk, 0); cat.set(mlPk, edPk.length);
  return `shake256:${b64u(shake256(cat, { dkLen: 32 }))}`;
}

function keyset(edSeed, mlSeed) {
  const edPk = ed25519.getPublicKey(edSeed);
  const ml = ml_dsa65.keygen(mlSeed);
  return { edSeed, edPk, mlSeed, mlPk: ml.publicKey, mlSk: ml.secretKey, kid: compositeKid(edPk, ml.publicKey) };
}

function sign(envelope, k, { mlKey = k } = {}) {
  const { bytes } = preImage(envelope);
  return {
    ...envelope,
    signatures: {
      ed25519: b64u(ed25519.sign(bytes, k.edSeed)),
      ml_dsa_65: b64u(ml_dsa65.sign(bytes, mlKey.mlSk, { extraEntropy: false })),
    },
  };
}

// ---- keys -------------------------------------------------------------------
const K = keyset(seq(0x00), seq(0x20));       // invoker composite key
const K2 = keyset(seq(0x40), seq(0x60));      // unrelated second key (for the wrong-key case)

const IAT = 1795478400;                       // 2026-11-24T00:00:00Z
const EXP = IAT + 300;
const VERIFY_AT = IAT + 120;                  // 2026-11-24T00:02:00Z
const iso = (s) => new Date(s * 1000).toISOString().replace('.000Z', 'Z');

// Hop digests H_i are opaque 32-byte values here (this file does not build Grant_i).
const H1 = `shake256:${b64u(shake256(enc.encode('grant-1'), { dkLen: 32 }))}`;
const H2 = `shake256:${b64u(shake256(enc.encode('grant-2'), { dkLen: 32 }))}`;

const base = {
  pq_profile: 'durga-pquip-agentic-v1',
  suite_id: 'HYBRID-ED25519-MLDSA65-SHAKE256',
  policy_epoch: 42,
  policy_manifest_sha256: hex(sha256(enc.encode('policy-manifest-v42'))),
  invoker_pq_kid: K.kid,
  hop_chain_digests: [H1, H2],
  effective_scope: ['mcp:tool:erp.ledger.read', 'mcp:max_rows:100'],
  clean_context_root: `sha256:${hex(sha256(enc.encode('clean-context')))}`,
  iat: IAT,
  exp: EXP,
  nonce: 'b4f2e8a1-9c3d-4e7b-8a2f-1d5c6e7f8a9b',
};

const good = sign(base, K);
const clone = (o) => JSON.parse(JSON.stringify(o));

const cases = [];
const add = (id, description, envelope, expected, extra = {}) => {
  const pi = preImage(envelope);
  cases.push({
    id, description, expected,
    verification_time_utc: iso(extra.verifyAt ?? VERIFY_AT),
    verification_time_unix: extra.verifyAt ?? VERIFY_AT,
    keys: extra.keys ?? 'invoker',
    envelope,
    intermediate: {
      jcs_without_signatures: pi.jcs,
      preimage_hex: hex(pi.bytes),
      preimage_sha256: hex(sha256(pi.bytes)),
      envelope_jcs_sha256: hex(sha256(enc.encode(jcs(envelope)))), // §5 item 4 digest coverage
    },
  });
};

add('pos-01', 'Valid two-hop envelope; both signatures over the identical pre-image.', good, 'VALID');

{ const e = clone(good); delete e.signatures.ml_dsa_65;
  add('neg-01', 'ml_dsa_65 stripped (downgrade). Malformed on every path, whatever the trust bundle says.', e, 'MALFORMED'); }
{ const e = clone(good); delete e.signatures.ed25519;
  add('neg-02', 'ed25519 stripped. Malformed.', e, 'MALFORMED'); }
{ const e = clone(good); e.effective_scope = ['mcp:tool:erp.ledger.write', 'mcp:max_rows:100'];
  add('neg-03', 'effective_scope changed after signing; signatures untouched. Both fail.', e, 'SIGNATURE_INVALID'); }
{ const e = sign(base, K, { mlKey: K2 });
  add('neg-04', 'Ed25519 by the invoker, ML-DSA-65 by an unrelated key. Hybrid must fail if either fails.', e, 'SIGNATURE_INVALID'); }
{ const e = clone(base); const cat = new Uint8Array([...K.mlPk, ...K.edPk]);
  e.invoker_pq_kid = `shake256:${b64u(shake256(cat, { dkLen: 32 }))}`;
  add('neg-05', 'kid derived with ML-DSA-65 pk FIRST (wrong order), correctly signed. kid does not match the keys.', sign(e, K), 'KID_MISMATCH'); }
add('neg-06', 'Valid envelope checked after exp + 60 s skew.', good, 'EXPIRED', { verifyAt: EXP + SKEW_S + 1 });
add('pos-02', 'Valid envelope checked at exp + 60 s exactly (inside the skew allowance).', good, 'VALID', { verifyAt: EXP + SKEW_S });
{ const e = clone(good); e.signatures.ed25519 += '==';
  add('neg-08', 'ed25519 value carries base64 padding. Unpadded base64url is required.', e, 'MALFORMED'); }
{ const e = clone(base); e.exp = e.iat;
  add('neg-09', 'exp == iat, correctly signed. exp > iat is required.', sign(e, K), 'MALFORMED'); }
{ const e = clone(good); e.suite_id = 'ED25519';
  add('neg-10', 'suite_id rewritten to a classical name; it is inside the pre-image, so both signatures fail.', e, 'SIGNATURE_INVALID'); }
{ const e = clone(good); e.signatures.ml_dsa_65 = b64u(ml_dsa65.sign(preImage(base).bytes, K.mlSk, { extraEntropy: false, context: enc.encode(DOMAIN) }));
  add('neg-11', 'ML-DSA-65 signed with ctx = "PQ-AGENTIC-DELEGATION-V1" instead of the empty ctx. Fails under the empty-ctx reading (see open question 1).', e, 'SIGNATURE_INVALID'); }

const keyOut = (k) => ({
  ed25519_seed_hex: hex(k.edSeed), ed25519_public_key_hex: hex(k.edPk),
  ml_dsa_65_keygen_seed_hex: hex(k.mlSeed), ml_dsa_65_public_key_hex: hex(k.mlPk),
  composite_kid: k.kid,
});

const doc = {
  name: 'draft-durga-pquip-pqc-agentic-delegation test vectors',
  target_revision: '-02 (rules as announced by the author on 2026-11-19; -02 text not yet published)',
  produced_by: 'FractalAI (KPITAPP SAS) — interop/durga-pqc-agentic-delegation/generate.mjs',
  rules: {
    preimage: '"PQ-AGENTIC-DELEGATION-V1" || 0x00 || UTF8(JCS(envelope minus "signatures"))',
    jcs: 'RFC 8785; vectors use only ASCII member names, strings and safe integers',
    ed25519: 'RFC 8032 pure Ed25519 over the pre-image',
    ml_dsa_65: 'FIPS 204 pure ML-DSA-65 over the pre-image, ctx = empty, deterministic (rnd = 0^32)',
    encoding: 'unpadded base64url (RFC 4648 §5)',
    kid: '"shake256:" || base64url(SHAKE256(Ed25519_pk_32 || ML_DSA_65_pk_1952, 32 bytes))',
    clock: 'VALID iff verification_time in [iat - 60, exp + 60]; exp > iat required',
    verification_order: 'MALFORMED (structure, encoding, lengths, iat/exp) → KID_MISMATCH → SIGNATURE_INVALID (either fails) → EXPIRED / NOT_YET_VALID → VALID',
  },
  keys: { invoker: keyOut(K), unrelated: keyOut(K2) },
  hop_digest_inputs: { H1: 'SHAKE256("grant-1", 32)', H2: 'SHAKE256("grant-2", 32)' },
  cases,
};
const out = process.argv[2] || new URL('./vectors.json', import.meta.url).pathname;
fs.writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${cases.length} cases to ${out}`);
