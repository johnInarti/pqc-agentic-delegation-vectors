#!/usr/bin/env node
/**
 * v2 conformance vectors for draft-durga-pquip-pqc-agentic-delegation-02.
 *
 * Builds `vectors-v2.json` following CONFORMANCE.md (case format §1, procedure §2). The v1 file
 * (`vectors.json`, Appendix A of -02) is not touched. Every byte is reproducible: ML-DSA-65 runs
 * deterministic (rnd = 0^32) except in the hedged case, which uses a FIXED non-zero rnd.
 *
 * TEST KEYS ONLY: every key below comes from a public fixed seed.
 *
 * Usage: npm install && node generate-v2.mjs [out.json]
 */
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(new URL('./package.json', import.meta.url));
const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa.js');
const { ed25519 } = require('@noble/curves/ed25519');
const { shake256 } = require('@noble/hashes/sha3');
const { sha256 } = require('@noble/hashes/sha256');

const DOMAIN = 'PQ-AGENTIC-DELEGATION-V1';
const enc = new TextEncoder();
const hex = (b) => Buffer.from(b).toString('hex');
const b64u = (b) => Buffer.from(b).toString('base64url');
const seq = (start) => Uint8Array.from({ length: 32 }, (_, i) => (start + i) & 0xff);
const clone = (o) => JSON.parse(JSON.stringify(o));

/** RFC 8785 for the subset used here: null, booleans, safe integers, strings, arrays, objects with ASCII names. */
function jcs(v) {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') { if (!Number.isSafeInteger(v)) throw new Error(`not a safe integer: ${v}`); return JSON.stringify(v); }
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  const keys = Object.keys(v);
  for (const k of keys) if (!/^[\x20-\x7e]+$/.test(k)) throw new Error(`non-ASCII member name ${k}`);
  return `{${keys.sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
}
const withoutSigs = (o) => { const { signatures, ...rest } = o; return rest; }; // eslint-disable-line no-unused-vars
function preImage(obj) {
  const body = enc.encode(jcs(withoutSigs(obj)));
  const out = new Uint8Array(DOMAIN.length + 1 + body.length);
  out.set(enc.encode(DOMAIN), 0); out[DOMAIN.length] = 0; out.set(body, DOMAIN.length + 1);
  return out;
}
const kidOf = (edPk, mlPk) => `shake256:${b64u(shake256(new Uint8Array([...edPk, ...mlPk]), { dkLen: 32 }))}`;
function keyset(name, edSeed, mlSeed) {
  const edPk = ed25519.getPublicKey(edSeed); const ml = ml_dsa65.keygen(mlSeed);
  return { name, edSeed, edPk, mlSeed, mlPk: ml.publicKey, mlSk: ml.secretKey, kid: kidOf(edPk, ml.publicKey) };
}
function sign(obj, k, { mlKey = k, rnd = false, ctx } = {}) {
  const m = preImage(obj);
  const opts = { extraEntropy: rnd };
  if (ctx) opts.context = ctx;
  return { ...withoutSigs(obj), signatures: { ed25519: b64u(ed25519.sign(m, k.edSeed)), ml_dsa_65: b64u(ml_dsa65.sign(m, mlKey.mlSk, opts)) } };
}
const hopDigest = (grant) => `shake256:${b64u(shake256(enc.encode(jcs(grant)), { dkLen: 32 }))}`;
const sha256Tagged = (s) => `sha256:${hex(sha256(enc.encode(s)))}`;

// ---- keys ---------------------------------------------------------------------------------------
const K = keyset('invoker', seq(0x00), seq(0x20));       // same invoker key as vectors.json
const K2 = keyset('unrelated', seq(0x40), seq(0x60));    // same unrelated key as vectors.json (neg-04)
const R = keyset('root', seq(0x80), seq(0xa0));          // root authority for AUD
const I = keyset('intermediate', seq(0xc0), seq(0xe0));  // intermediate agent
const X = keyset('outsider', seq(0x10), seq(0x30));      // NOT in any trust bundle

// ---- constants ----------------------------------------------------------------------------------
const IAT = 1795478400;            // 2026-11-24T00:00:00Z (as vectors.json)
const EXP = IAT + 300;
const AT = IAT + 120;              // reference clock (as vectors.json)
const AUD = 'mcp://erp-gateway.corp.example/v1';
const TOOL = 'erp.ledger.read';
const ARGS_TEXT = '{ "limit": 50, "account": "4000" }';   // deliberately not canonical: the PEP must JCS it
const ARGS_JCS = '{"account":"4000","limit":50}';
const POLICY = { policy_epoch: 42, policy_manifest_sha256: hex(sha256(enc.encode('policy-manifest-v42'))) };
const READ = 'mcp:tool:erp.ledger.read';
const OPAQUE_H1 = `shake256:${b64u(shake256(enc.encode('grant-1'), { dkLen: 32 }))}`;  // as vectors.json
const OPAQUE_H2 = `shake256:${b64u(shake256(enc.encode('grant-2'), { dkLen: 32 }))}`;

const entry = (k, roots = []) => ({ ed25519_public_key_hex: hex(k.edPk), ml_dsa_65_public_key_hex: hex(k.mlPk), root_for_audiences: roots });
const BUNDLE_STANDALONE = [entry(K)];
const BUNDLE_PEP = [entry(R, [AUD]), entry(I), entry(K), entry(K2)];
const CALL = { pep_audience: AUD, tool_name: TOOL, arguments_present: true, arguments_text: ARGS_TEXT };

// ---- envelopes ----------------------------------------------------------------------------------
const baseStandalone = {
  pq_profile: 'durga-pquip-agentic-v1', suite_id: 'HYBRID-ED25519-MLDSA65-SHAKE256', ...POLICY,
  invoker_pq_kid: K.kid, hop_chain_digests: [OPAQUE_H1, OPAQUE_H2], effective_scope: [READ, 'mcp:max_rows:100'],
  clean_context_root: `sha256:${hex(sha256(enc.encode('clean-context')))}`, iat: IAT, exp: EXP,
  nonce: 'b4f2e8a1-9c3d-4e7b-8a2f-1d5c6e7f8a9b',
};
const good = sign(baseStandalone, K);   // == pos-01 of vectors.json

function grant({ id, hop, issuer, subject, parent, scope, iat, exp, policy = POLICY, aud = AUD }) {
  return sign({
    pq_profile: 'durga-pquip-agentic-v1', record_type: 'session_grant', suite_id: 'HYBRID-ED25519-MLDSA65-SHAKE256',
    grant_id: `urn:uuid:${id}`, hop_index: hop, issuer_pq_kid: issuer.kid, subject_pq_kid: subject.kid,
    parent_grant_digest: parent, audience: aud, granted_scope: scope, ...policy, iat, exp,
  }, issuer);
}
/** Build a 2-grant chain R → I → K (overridable) and the PEP envelope that references it. */
function chain({ g1 = {}, g2 = {}, env = {}, mutateG2 } = {}) {
  const G1 = grant({ id: '7c9e6679-7425-40de-944b-e07fc1f90ae7', hop: 1, issuer: R, subject: I, parent: null,
    scope: [READ, 'mcp:max_rows:100'], iat: IAT - 600, exp: IAT + 3600, ...g1 });
  const H1 = hopDigest(G1);
  let G2 = grant({ id: '9b2d1c3e-5f60-4a71-8b92-a3b4c5d6e7f8', hop: 2, issuer: I, subject: K, parent: H1,
    scope: [READ, 'mcp:max_rows:100'], iat: IAT - 300, exp: IAT + 1800, ...g2 });
  if (mutateG2) G2 = mutateG2(G2);
  const H2 = hopDigest(G2);
  const E = sign({
    ...baseStandalone, hop_chain_digests: [H1, H2], effective_scope: [READ, 'mcp:max_rows:50'],
    audience: AUD, tool_name: TOOL, tool_args_sha256: sha256Tagged(ARGS_JCS), ...env,
  }, K);
  return { G1, G2, H1, H2, E, grants: { [H1]: jcs(G1), [H2]: jcs(G2) } };
}

// ---- cases --------------------------------------------------------------------------------------
const cases = [];
const V = { VALID: 0, MALFORMED: -32091, KID_MISMATCH: -32092, CALL_BINDING_MISMATCH: -32094, AUDIENCE_MISMATCH: -32095,
  POLICY_OR_GRANT_INVALID: -32096, SIGNATURE_INVALID: -32098, EXPIRED: -32099 };
function add(id, description, basis, verdict, input, { status = 'normative', obj, extra = {} } = {}) {
  if (!(verdict in V)) throw new Error(verdict);
  const intermediate = { ...extra };
  if (obj) {
    intermediate.jcs_without_signatures = jcs(withoutSigs(obj));
    intermediate.preimage_sha256 = hex(sha256(preImage(obj)));
    if (obj.signatures) intermediate.envelope_jcs_sha256 = hex(sha256(enc.encode(jcs(obj))));
  }
  cases.push({ id, description, basis, status, expected: { verdict, code: V[verdict] }, input, intermediate });
}
const sa = (envelope_text, over = {}) => ({ mode: 'standalone', envelope_text, verification_time_unix: AT, trust_bundle: BUNDLE_STANDALONE, ...over });
const pep = (c, over = {}) => ({ mode: 'pep', envelope_text: jcs(c.E), verification_time_unix: AT, trust_bundle: BUNDLE_PEP,
  active_policy: POLICY, grants: c.grants, call: CALL, ...over });
const chainExtra = (c) => ({ H1: c.H1, H2: c.H2, grant_1_jcs_sha256: hex(sha256(enc.encode(jcs(c.G1)))), grant_2_jcs_sha256: hex(sha256(enc.encode(jcs(c.G2)))) });

// --- Step 1: MALFORMED (structure and encoding) -----------------------------------------------------
const goodText = jcs(good);
add('m-01', 'Duplicate top-level member "nonce" in the received text. A parser that keeps the last value would see a valid envelope.',
  '-02 §5 rule 1, rule 6.1', 'MALFORMED', sa(goodText.replace('{', '{"nonce":"00000000-0000-0000-0000-000000000000",')), { obj: good });
add('m-02', 'Duplicate "ed25519" inside "signatures" (first copy is a valid signature, second is the same value).',
  '-02 §5 rule 1, rule 6.1', 'MALFORMED', sa(goodText.replace('"signatures":{', `"signatures":{"ed25519":${JSON.stringify(good.signatures.ed25519)},`)), { obj: good });
{ const e = sign({ ...baseStandalone, sig: 'legacy' }, K);
  add('m-03', 'Legacy member "sig" present next to "signatures"; signatures are valid over the pre-image that includes it.',
    '-02 §5 rule 1', 'MALFORMED', sa(jcs(e)), { obj: e }); }
{ const e = sign({ ...baseStandalone, signature: 'legacy' }, K);
  add('m-04', 'Legacy member "signature" present next to "signatures"; signatures are valid over the pre-image that includes it.',
    '-02 §5 rule 1', 'MALFORMED', sa(jcs(e)), { obj: e }); }
add('m-05', '"signatures" member absent.', '-02 §5 rule 1', 'MALFORMED', sa(jcs(withoutSigs(good))));
add('m-06', 'iat = 1795478400.5 (not an integer).', '-02 §5 rule 1 (safe integers), rule 5', 'MALFORMED',
  sa(goodText.replace(`"iat":${IAT}`, `"iat":${IAT}.5`)));
add('m-07', 'exp = 9007199254740992 = 2^53 (outside [0, 2^53 - 1]).', '-02 §5 rule 1', 'MALFORMED',
  sa(goodText.replace(`"exp":${EXP}`, '"exp":9007199254740992')));
add('m-08', 'iat = -1 (negative).', '-02 §5 rule 1', 'MALFORMED', sa(goodText.replace(`"iat":${IAT}`, '"iat":-1')));
{ const short = b64u(Buffer.from(good.signatures.ed25519, 'base64url').subarray(0, 63));
  const e = { ...good, signatures: { ...good.signatures, ed25519: short } };
  add('m-09', 'Ed25519 signature decodes to 63 bytes (84 characters).', '-02 §5 rule 2', 'MALFORMED', sa(jcs(e)), { obj: e }); }
{ const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const s = good.signatures.ed25519; const last = A.indexOf(s.at(-1));
  if (last & 0b001111) throw new Error('expected zero pad bits in the good signature');
  const bad = s.slice(0, -1) + A[last | 0b000001];
  if (Buffer.compare(Buffer.from(bad, 'base64url'), Buffer.from(s, 'base64url')) !== 0) throw new Error('lenient decode should be identical');
  const e = { ...good, signatures: { ...good.signatures, ed25519: bad } };
  add('m-10', 'Ed25519 signature with a NON-ZERO unused trailing bit in its last character. A lenient base64 decoder returns the same 64 valid bytes; canonical decoding rejects it.',
    '-02 §5 rule 2 ("zero trailing pad bits")', 'MALFORMED', sa(jcs(e)), { obj: e, extra: { lenient_decode_equals_valid_signature: true } }); }
{ const m = good.signatures.ml_dsa_65; const e = { ...good, signatures: { ...good.signatures, ml_dsa_65: `${m.slice(0, 2000)} ${m.slice(2000)}` } };
  add('m-11', 'Space inside the ML-DSA-65 base64url string.', '-02 §5 rule 2 ("whitespace ... MUST be rejected")', 'MALFORMED', sa(jcs(e)), { obj: e }); }
{ const { nonce, ...rest } = baseStandalone; const e = sign(rest, K); // eslint-disable-line no-unused-vars
  add('m-12', 'Required member "nonce" absent; signatures valid over what is present.', '-02 §4.1, §5 rule 6.1 ("missing required fields")', 'MALFORMED', sa(jcs(e)), { obj: e }); }
{ const e = sign({ ...baseStandalone, hop_chain_digests: [OPAQUE_H1, OPAQUE_H2.slice(0, -1)] }, K);
  add('m-13', 'hop_chain_digests[1] has 42 base64url characters after "shake256:"; signatures valid.', '-02 §4.3 rule 1 note (syntax)', 'MALFORMED', sa(jcs(e)), { obj: e }); }

add('m-14', 'Unknown extra member "x_ratio": 1.5. The -02 JCS profile allows only safe integers, at any depth.',
  '-02 §5 rule 1 (JCS profile)', 'MALFORMED', sa(goodText.replace('{', '{"x_ratio":1.5,')), { obj: good });

// --- Positive standalone cases ---------------------------------------------------------------------
{ const e = sign(baseStandalone, K, { rnd: seq(0x55) });
  if (e.signatures.ml_dsa_65 === good.signatures.ml_dsa_65) throw new Error('hedged signature should differ');
  add('p-01', 'Hedged ML-DSA-65 (FIPS 204 Algorithm 2 with rnd = 55 56 … 74, fixed so the bytes reproduce). Verifiers MUST accept it.',
    '-02 §5 rule 2', 'VALID', sa(jcs(e)), { obj: e, extra: { ml_dsa_65_rnd_hex: hex(seq(0x55)) } }); }
{ const e = sign({ ...baseStandalone, hop_chain_digests: [] }, K);
  add('p-02', 'Single-hop envelope (empty hop_chain_digests).', '-02 §3.1, §5', 'VALID', sa(jcs(e)), { obj: e }); }
add('s-01', 'Valid envelope received pretty-printed, with members in non-sorted order. Signatures cover JCS(U), not the received octets.',
  '-02 §5 rule 1', 'VALID', sa(JSON.stringify(Object.fromEntries(Object.entries(good).reverse()), null, 2)), { obj: good });
add('s-02', 'Valid envelope whose "nonce" is written with a JSON escape (\\u0062 for "b"). The parsed value, and so JCS, is unchanged.',
  '-02 §5 rule 1 (RFC 8785)', 'VALID', sa(goodText.replace('"nonce":"b4f2', '"nonce":"\\u0062' + '4f2')), { obj: good });

// --- Clock -------------------------------------------------------------------------------------------
add('t-01', 'Verified at iat - 60 exactly (inside the skew allowance).', '-02 §5 rule 5', 'VALID', sa(goodText, { verification_time_unix: IAT - 60 }), { obj: good });
add('t-02', 'Verified at iat - 61 (before the skew allowance).', '-02 §5 rule 5', 'EXPIRED', sa(goodText, { verification_time_unix: IAT - 61 }), { obj: good });

// --- Verification order --------------------------------------------------------------------------------
{ const e = { ...good, effective_scope: ['mcp:tool:erp.ledger.write', 'mcp:max_rows:100'] };
  add('o-01', 'Tampered after signing AND verified after exp + 60. Signature check comes before the clock.',
    '-02 §5 rule 6 (3 before 4)', 'SIGNATURE_INVALID', sa(jcs(e), { verification_time_unix: EXP + 61 }), { obj: e }); }
{ const e = { ...good, invoker_pq_kid: kidOf(K.mlPk, K.edPk) };
  add('o-02', 'kid built with the keys reversed AND signatures no longer valid (kid is inside the pre-image). KID_MISMATCH comes first.',
    '-02 §5 rule 6 (2 before 3)', 'KID_MISMATCH', sa(jcs(e)), { obj: e }); }
{ const e = { ...good, signatures: { ...good.signatures, ed25519: `${good.signatures.ed25519}==` } };
  add('o-03', 'Padded Ed25519 signature AND verified after exp + 60. MALFORMED comes first.', '-02 §5 rule 6 (1 before 4)', 'MALFORMED',
    sa(jcs(e), { verification_time_unix: EXP + 61 }), { obj: e }); }

// --- PEP mode: chain (§4.3) ------------------------------------------------------------------------------
{ const c = chain();
  add('g-pos-01', 'Valid 3-agent chain: root R grants I, I grants the invoker; envelope call-bound to the live call; max_rows attenuated 100 → 100 → 50; tool arguments received non-canonical.',
    '-02 §4.2, §4.3 rules 1-2', 'VALID', pep(c), { obj: c.E, extra: { ...chainExtra(c), tool_args_jcs: ARGS_JCS } }); }
{ const e = sign({ ...baseStandalone, hop_chain_digests: [], effective_scope: [READ, 'mcp:max_rows:50'], audience: AUD, tool_name: TOOL, tool_args_sha256: sha256Tagged(ARGS_JCS) }, K);
  add('g-pos-02', 'k = 1: empty hop chain; the invoker is itself a root authority for the audience.', '-02 §4.3 rule 2 (k = 1)', 'VALID',
    { mode: 'pep', envelope_text: jcs(e), verification_time_unix: AT, trust_bundle: [entry(K, [AUD])], active_policy: POLICY, grants: {}, call: CALL },
    { obj: e, status: 'proposed', extra: { note: 'root configured per audience; see CONFORMANCE.md open question 4' } }); }
{ const e = sign({ ...baseStandalone, hop_chain_digests: [], effective_scope: [READ, 'mcp:max_rows:50'], audience: AUD, tool_name: TOOL, tool_args_sha256: sha256Tagged(ARGS_JCS) }, K);
  add('g-00', 'k = 1 and the invoker is NOT a root authority for the audience.', '-02 §4.3 rule 2 (k = 1)', 'POLICY_OR_GRANT_INVALID',
    { mode: 'pep', envelope_text: jcs(e), verification_time_unix: AT, trust_bundle: BUNDLE_PEP, active_policy: POLICY, grants: {}, call: CALL }, { obj: e }); }
{ const c = chain(); const g = { [c.H1]: c.grants[c.H1] };
  add('g-01', 'H_2 is not in the witness store (unresolvable grant).', '-02 §4.3 rule 3, §5 rule 6.5', 'POLICY_OR_GRANT_INVALID', pep(c, { grants: g }), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ mutateG2: (G) => ({ ...G, grant_id: 'urn:uuid:00000000-0000-4000-8000-000000000000' }) });
  add('g-02', 'Grant 2 altered after signing (grant_id); stored under its new digest, so it resolves, but its signatures fail.',
    '-02 §4.3 rule 2', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, status: 'proposed', extra: { ...chainExtra(c), note: 'error code for a bad grant signature: open question 3' } }); }
{ const c = chain({ g2: { parent: OPAQUE_H1 } });
  add('g-03', 'Grant 2 parent_grant_digest is not H_1.', '-02 §4.3 rule 2(b)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ g2: { issuer: K2 } });
  add('g-04', 'Grant 2 is issued (and validly signed) by a trusted key that is not Grant 1\'s subject.', '-02 §4.3 rule 2(b)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ g2: { subject: K2 } });
  add('g-05', 'Grant 2 subject is not the invoker.', '-02 §4.3 rule 2(c)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ g1: { issuer: I } });
  add('g-06', 'Grant 1 is issued by a trusted key that is not a root authority for the audience.', '-02 §4.3 rule 2(a)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ g2: { exp: IAT + 3601 } });
  add('g-07', 'Grant 2 expires 1 s after Grant 1 (time containment broken).', '-02 §4.3 rule 2(d)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ g2: { scope: [READ, 'mcp:tool:erp.ledger.write', 'mcp:max_rows:100'] } });
  add('g-08', 'Grant 2 adds a capability (erp.ledger.write) that Grant 1 does not hold.', '-02 §4.3 rule 2(e)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ g2: { scope: [READ, 'mcp:max_rows:200'] } });
  add('g-09', 'Grant 2 raises mcp:max_rows from 100 to 200.', '-02 §4.3 rule 2(e) (integer <=)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const s = ['mcp:tool:erp.ledger', 'mcp:max_rows:100']; const c = chain({ g1: { scope: s }, g2: { scope: s } });
  add('g-10', 'Grants hold "mcp:tool:erp.ledger"; the envelope asks for "mcp:tool:erp.ledger.read". Prefix matching would accept it.',
    '-02 §4.3 rule 2(e) ("never by string-prefix matching")', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ env: { effective_scope: [READ] } });
  add('g-11', 'Grants bound mcp:max_rows to 100; the envelope omits the limit. Plain set inclusion passes, but the call is now unbounded.',
    'CONFORMANCE.md scope rule [proposed]; -02 §4.3 rule 2(e) is silent', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, status: 'proposed', extra: chainExtra(c) }); }
{ const c = chain({ g1: { iat: IAT - 1000 }, g2: { iat: IAT - 900, exp: IAT - 200 } });
  add('g-12', 'Grant 2 expired: verification time is later than Grant 2 exp + 60 (the envelope itself is fresh).',
    '-02 §4.3 rule 3 (eviction at exp + 60)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, status: 'proposed', extra: chainExtra(c) }); }
{ const c = chain({ env: { policy_epoch: 41 } });
  add('g-13', 'Envelope signed under policy_epoch 41; the PEP enforces 42 (grants carry 42).', '-02 §5 rule 6.5', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ g2: { policy: { ...POLICY, policy_epoch: 41 } } });
  add('g-14', 'Grant 2 carries policy_epoch 41; the envelope and the PEP use 42.', '-02 §4.3 rule 3 (epoch change invalidates)', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ g1: { issuer: X } });
  add('g-15', 'Grant 1 is issued by a key that is in no trust-bundle entry.', '-02 §4.3 rule 2', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain(); const bad = { ...c.E, effective_scope: [READ, 'mcp:max_rows:60'] };
  add('o-04', 'Envelope tampered after signing AND the PEP enforces another policy epoch. SIGNATURE_INVALID comes first.',
    '-02 §5 rule 6 (3 before 5)', 'SIGNATURE_INVALID', pep(c, { envelope_text: jcs(bad), active_policy: { ...POLICY, policy_epoch: 43 } }), { obj: bad, extra: chainExtra(c) }); }

{ const c = chain({ g2: { iat: IAT + 200 } });
  add('g-16', 'Grant 2 is not yet valid: its iat - 60 is later than the verification time (time containment holds).',
    '-02 §5 rule 5 ("Every envelope and SessionGrant")', 'POLICY_OR_GRANT_INVALID', pep(c), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain(); const g = { ...c.grants, [c.H2]: JSON.stringify(c.G2, null, 1) };
  add('g-17', 'Grant 2 served pretty-printed: its JCS still hashes to H_2, but the served octets are not the canonical ones.',
    'CONFORMANCE.md step 5.2 item 3 [proposed]; -02 §4.3 rules 1 and 3 disagree', 'POLICY_OR_GRANT_INVALID', pep(c, { grants: g }),
    { obj: c.E, status: 'proposed', extra: { ...chainExtra(c), note: 'open question 8' } }); }

// --- PEP mode: call binding (§4.2) -------------------------------------------------------------------------
{ const c = chain();
  add('c-01', 'The PEP is configured as another audience.', '-02 §4.2', 'AUDIENCE_MISMATCH', pep(c, { call: { ...CALL, pep_audience: 'mcp://other-gateway.corp.example/v1' } }), { obj: c.E, extra: chainExtra(c) });
  add('c-02', 'The dispatched tool is erp.ledger.write; the envelope is bound to erp.ledger.read.', '-02 §4.2', 'CALL_BINDING_MISMATCH', pep(c, { call: { ...CALL, tool_name: 'erp.ledger.write' } }), { obj: c.E, extra: chainExtra(c) });
  add('c-03', 'The dispatched arguments differ (account 4001).', '-02 §4.2', 'CALL_BINDING_MISMATCH', pep(c, { call: { ...CALL, arguments_text: '{"account":"4001","limit":50}' } }), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain({ env: { tool_args_sha256: sha256Tagged('{}') } });
  add('c-04', 'Arguments omitted; the envelope binds sha256(JCS({})).', '-02 §4.2 (omitted = {})', 'VALID', pep(c, { call: { ...CALL, arguments_present: false, arguments_text: '' } }),
    { obj: c.E, extra: { ...chainExtra(c), empty_object_sha256: sha256Tagged('{}') } });
  add('c-05', 'Arguments sent as an explicit null; the envelope binds {}. null and {} are distinct.', '-02 §4.2 ("MUST NOT be coerced")', 'CALL_BINDING_MISMATCH',
    pep(c, { call: { ...CALL, arguments_present: true, arguments_text: 'null' } }), { obj: c.E, extra: chainExtra(c) }); }
{ const c = chain(); const { audience, ...rest } = withoutSigs(c.E); const e = sign(rest, K); // eslint-disable-line no-unused-vars
  add('c-06', 'A call is being dispatched but the (validly signed) envelope has no "audience".', '-02 §4.2 ("MUST require three call-binding members")', 'MALFORMED', pep(c, { envelope_text: jcs(e) }), { obj: e }); }

// --- Detached receipt_ref (§4.4) ---------------------------------------------------------------------------
{ const c = chain(); const octets = jcs(c.E); const uri = `https://witness.corp.example/v1/envelopes/${hex(sha256(enc.encode(octets))).slice(0, 16)}`;
  const hdr = (sha) => jcs({ pq_profile: 'durga-pquip-agentic-v1', receipt_ref: { uri, sha256: sha } });
  const base = { mode: 'pep', verification_time_unix: AT, trust_bundle: BUNDLE_PEP, active_policy: POLICY, grants: c.grants, call: CALL };
  const goodSha = hex(sha256(enc.encode(octets)));
  add('r-01', 'receipt_ref header; the witness serves the canonical octets of a valid envelope whose SHA-256 matches.', '-02 §4.4', 'VALID',
    { ...base, header_text: hdr(goodSha), witness_envelopes: { [uri]: octets } }, { obj: c.E, extra: { ...chainExtra(c), receipt_sha256: goodSha } });
  const other = jcs(sign({ ...withoutSigs(c.E), nonce: 'c5a3f9b2-0d4e-4f8c-9b3a-2e6d7f8a9b0c' }, K));
  add('r-02', 'receipt_ref header; the witness serves a different (itself valid) envelope, so the SHA-256 does not match.', '-02 §4.4', 'MALFORMED',
    { ...base, header_text: hdr(goodSha), witness_envelopes: { [uri]: other } }, { status: 'proposed', extra: { note: 'error code: open question 2' } });
  const pretty = JSON.stringify(c.E, null, 1);
  add('r-03', 'receipt_ref header whose sha256 matches the served octets, but those octets are not the JCS serialization (pretty-printed).',
    'CONFORMANCE.md step 0.4 [proposed]; -02 §4.4 is ambiguous', 'MALFORMED',
    { ...base, header_text: hdr(hex(sha256(enc.encode(pretty)))), witness_envelopes: { [uri]: pretty } }, { status: 'proposed', extra: { note: 'open question 1' } }); }

// ---- output -------------------------------------------------------------------------------------------
const keyOut = (k) => ({ ed25519_seed_hex: hex(k.edSeed), ed25519_public_key_hex: hex(k.edPk), ml_dsa_65_keygen_seed_hex: hex(k.mlSeed), ml_dsa_65_public_key_hex: hex(k.mlPk), composite_kid: k.kid });
const ids = new Set(); for (const c of cases) { if (ids.has(c.id)) throw new Error(`duplicate id ${c.id}`); ids.add(c.id); }
const doc = {
  name: 'draft-durga-pquip-pqc-agentic-delegation-02 conformance vectors, v2',
  target_revision: '-02 (published 2026-11-26)',
  procedure: 'CONFORMANCE.md in this repository',
  produced_by: 'generate-v2.mjs (@noble/post-quantum 0.6.1, @noble/curves 1.2.0, @noble/hashes 1.3.2)',
  warning: 'TEST KEYS ONLY: every key comes from a public fixed seed. Never use them in production.',
  keys: { invoker: keyOut(K), unrelated: keyOut(K2), root: keyOut(R), intermediate: keyOut(I), outsider_not_in_any_bundle: keyOut(X) },
  cases,
};
const out = process.argv[2] || new URL('./vectors-v2.json', import.meta.url).pathname;
fs.writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${cases.length} cases to ${out}`);
