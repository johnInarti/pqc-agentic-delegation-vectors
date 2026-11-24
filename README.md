# Test vectors for draft-durga-pquip-pqc-agentic-delegation

This folder holds hybrid Ed25519 + ML-DSA-65 test vectors for
[draft-durga-pquip-pqc-agentic-delegation](https://datatracker.ietf.org/doc/draft-durga-pquip-pqc-agentic-delegation/).
They were prepared for the cross-verification proposed by the draft's author on 2026-11-19.

Author: John Edward Romo Sanchez (FractalAI / KPITAPP): independent review and test vectors.
License: Apache-2.0 (see `LICENSE`).

**Status (2026-11-24):** -02 is not published yet; the latest revision is -01 (16 Nov 2026).
The vectors follow the normative changes the author announced for -02 by email. They must
be re-checked against the -02 text once it is out. Section numbers below refer to -01.

## What the vectors encode

| Rule | Value used |
|---|---|
| Pre-image | `"PQ-AGENTIC-DELEGATION-V1" \|\| 0x00 \|\| UTF8(JCS(envelope without "signatures"))`, with no SHAKE256 pre-hash |
| JCS | RFC 8785. The vectors use only ASCII member names, strings and safe integers |
| Signatures | `signatures = { "ed25519", "ml_dsa_65" }`, both over the identical pre-image, unpadded base64url (RFC 4648 §5); both mandatory |
| Ed25519 | RFC 8032 pure Ed25519 |
| ML-DSA-65 | FIPS 204 pure ML-DSA-65, **empty ctx**, deterministic variant (rnd = 0^32) so every byte reproduces |
| kid | `"shake256:" \|\| base64url(SHAKE256(Ed25519_pk_32 \|\| ML_DSA_65_pk_1952, 32 bytes))` (Ed25519 first) |
| Clock | `exp > iat` (integers); VALID iff `verification_time` ∈ [`iat − 60`, `exp + 60`] |
| Envelope | Section 4 example, with `timestamp_ms` replaced by `iat` / `exp` |

Keys are derived from fixed seeds: Ed25519 private key `00 01 … 1f`, ML-DSA-65 keygen seed ξ `20 21 … 3f`.
The unrelated key uses `40…5f` and `60…7f`.

> **TEST KEYS ONLY. Never use these seeds, or any key derived from them, in production.** They are
> public by design, so that anyone can reproduce every byte of the vectors.

## Cases

| id | expected | what it checks |
|---|---|---|
| pos-01 | VALID | two-hop envelope, both signatures valid |
| pos-02 | VALID | verified at exactly `exp + 60` (skew boundary) |
| neg-01 | MALFORMED | `ml_dsa_65` stripped: downgrade is rejected by structure alone |
| neg-02 | MALFORMED | `ed25519` stripped |
| neg-03 | SIGNATURE_INVALID | `effective_scope` changed after signing |
| neg-04 | SIGNATURE_INVALID | ML-DSA-65 made with an unrelated key; the hybrid fails if either fails |
| neg-05 | KID_MISMATCH | kid derived with the ML-DSA-65 pk first |
| neg-06 | EXPIRED | verified at `exp + 61` |
| neg-08 | MALFORMED | padded base64 (`==`) |
| neg-09 | MALFORMED | `exp == iat` |
| neg-10 | SIGNATURE_INVALID | `suite_id` rewritten to a classical name (it is inside the pre-image) |
| neg-11 | SIGNATURE_INVALID | ML-DSA-65 signed with ctx = the domain string instead of the empty ctx |

Each case carries `jcs_without_signatures`, `preimage_hex`, `preimage_sha256` and
`envelope_jcs_sha256` (the §5 item 4 digest), so a mismatch can be located byte by byte.

## How it was checked

Three independent implementations:

1. `generate.mjs` builds the vectors with `@noble/post-quantum` 0.6.1 and `@noble/curves`, the
   same library versions that FractalAI's x402 response-receipt signer uses. That signer runs at
   small scale; the related x402 change (x402-foundation/x402#3783) is an open proposal, not a merged
   standard. Two runs give byte-identical output.
2. `verify-rust/` uses `fips204` 0.4.6 (the crate the FractalAI node uses) and
   `ed25519-dalek` 2.2.0, and shares no code with the generator. It rebuilds JCS and the pre-image
   from each envelope and evaluates every case against `expected`. It also regenerates both keys
   from the seeds and re-signs pos-01 deterministically. **Both signatures come out byte-identical to
   the noble ones.**
3. `verify.py` uses the Python standard library only. It rebuilds the intermediates and the kid
   and checks the structural rules.

Sabotage check: each of these makes both verifiers fail, as it should: one changed character in a
signature, one changed byte in an intermediate, or one wrong `expected`.

```bash
npm install && node generate.mjs                          # writes vectors.json (Node 18+)
(cd verify-rust && cargo run --release -- ../vectors.json)
python3 verify.py vectors.json
```

Expected result: `generate.mjs` reproduces `vectors.json` byte for byte (sha256 `977912058c05b6be…`), and
both verifiers end with `ALL PASS`.

## Open questions for the author (-01 is silent on these)

1. **FIPS 204 context string.** Is ML-DSA-65 used with an empty ctx, or should the domain string
   go into ctx rather than (or as well as) the message prefix? neg-11 shows the two readings do
   not interoperate.
2. **Hedged or deterministic ML-DSA.** Both verify the same way. Deterministic signing is only
   needed to make vectors byte-reproducible. The spec could say verifiers MUST accept both.
3. **kid text encoding.** The -01 example shows hex after `shake256:`; the -02 email says
   base64url. These vectors use base64url.
4. **Grant_i and H_i.** §3.1 item 2 defines `H_i = SHAKE256(JCS(Grant_i) || Sig_ML-DSA-65)`, but
   Grant_i has no schema yet. These vectors treat the hop digests as opaque 32-byte values.
5. **Error reporting.** §4 has a single code (-32098) for signature and epoch failures. Distinct
   codes for MALFORMED, KID_MISMATCH, SIGNATURE_INVALID and EXPIRED would make vectors checkable
   by outcome, not just pass/fail.
6. **Clock window.** Is the 60 s skew applied on both sides (`iat − 60`, `exp + 60`)? pos-02 and
   neg-06 assume it is.
