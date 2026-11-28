# Conformance procedure and v2 vectors for draft-durga-pquip-pqc-agentic-delegation-02

This document turns the normative text of
[draft-durga-pquip-pqc-agentic-delegation-02](https://datatracker.ietf.org/doc/draft-durga-pquip-pqc-agentic-delegation/)
(Sections 4.1 to 4.4 and 5) into one deterministic verification procedure and a machine-readable
test suite, `vectors-v2.json`. Where -02 leaves a choice open, this document says so and states the
reading the vectors use (marked **[proposed]**). Those points are collected under "Open questions"
so the draft can settle them.

`vectors.json` (the 12 cases in Appendix A of -02, SHA-256 `977912058c05b6be…`) is unchanged and
stays the baseline. `vectors-v2.json` adds cases for rules that the 12 cases do not exercise:
duplicate members and legacy names, integer ranges, canonical base64url, hedged ML-DSA-65,
non-canonical input serialization, verification order, SessionGrant chains, call binding (§4.2),
and the detached receipt_ref mode (§4.4).

> **TEST KEYS ONLY.** Every key in these vectors comes from a public fixed seed.

## 1. Case format

Each case in `vectors-v2.json` is:

```json
{
  "id": "g-pos-01",
  "description": "…",
  "basis": "-02 §4.3 rule 2",
  "status": "normative | proposed",
  "expected": { "verdict": "VALID", "code": 0 },
  "input": { … },
  "intermediate": { … }
}
```

`input` is the whole verifier input; an implementation needs nothing else. `intermediate` holds
debugging values (JCS strings, pre-image digests, hop digests) and is not part of the input.

### 1.1 `input` members

| member | type | meaning |
|---|---|---|
| `mode` | `"standalone"` or `"pep"` | `standalone`: steps 1 to 4 only (single-envelope harness, -02 §4.3 rule 1 note). `pep`: steps 1 to 5 (live Policy Enforcement Point). |
| `envelope_text` | string | The exact received octets of the envelope as a UTF-8 string. It may contain duplicate members, whitespace or any member order: verifiers MUST parse it, not assume it is canonical. Absent in receipt_ref cases. |
| `header_text` | string | Present only in receipt_ref cases: the exact octets of the detached `{ "pq_profile", "receipt_ref" }` object (§4.4). |
| `witness_envelopes` | object | Present only in receipt_ref cases: `uri` → exact octets served by the configured witness for that URI. |
| `verification_time_unix` | integer | The verifier's reference clock (§5 rule 5). |
| `trust_bundle` | array | Entries `{ "ed25519_public_key_hex", "ml_dsa_65_public_key_hex", "root_for_audiences": [string] }`. The kid of an entry is DERIVED from its two keys (§5 rule 3); entries carry no kid of their own. |
| `active_policy` | object | `{ "policy_epoch", "policy_manifest_sha256" }` the PEP enforces (pep mode). |
| `grants` | object | The Guardrail Witness store: hop digest `H_i` → exact octets of the signed SessionGrant (pep mode). A digest that is not a key here is unresolvable. |
| `call` | object or null | The live call being dispatched (pep mode): `{ "pep_audience", "tool_name", "arguments_present", "arguments_text" }`. `arguments_text` is the exact JSON text of `params.arguments`; when `arguments_present` is false the arguments were omitted. `null`: no call binding is profiled. |

### 1.2 Output

A verifier returns exactly one of:

| verdict | code |
|---|---|
| `VALID` | 0 |
| `MALFORMED` | -32091 |
| `KID_MISMATCH` | -32092 |
| `POLICY_OR_GRANT_INVALID` | -32096 |
| `CALL_BINDING_MISMATCH` | -32094 |
| `AUDIENCE_MISMATCH` | -32095 |
| `SIGNATURE_INVALID` | -32098 |
| `EXPIRED` | -32099 |

(PQ_NONCE_REPLAYED, -32093, needs replay-cache state across calls and is not exercised.)

## 2. Verification procedure

The steps run in this order and stop at the first failure (-02 §5 rule 6). Each negative case
fails exactly one step, except the `o-*` cases, which combine failures from different steps on
purpose to test the order.

### Step 0: detached reference (receipt_ref cases only)

1. Parse `header_text` (same parsing rules as step 1.1). It MUST be an object with `pq_profile`
   (string) and `receipt_ref` = `{ "uri": string, "sha256": 64 lowercase hex }`; else MALFORMED.
2. Look up `witness_envelopes[uri]`.
3. The SHA-256 of the fetched octets MUST equal `receipt_ref.sha256`; else **MALFORMED [proposed]**.
   -02 §4.4 says the verifier checks `SHA-256(UTF8(JCS(envelope)))` "before parsing", which cannot be
   done literally: computing JCS requires parsing. This procedure hashes the fetched octets and
   then requires (step 0.4) that those octets ARE the JCS serialization.
4. The fetched octets MUST be exactly `UTF8(JCS(parsed envelope))`; else **MALFORMED [proposed]**.
5. Continue at step 1 with the fetched octets as `envelope_text`.

### Step 1: MALFORMED (-32091)

1. `envelope_text` MUST parse as one JSON value (RFC 8259) with no duplicate member names in any
   object at any depth. Parsers that keep the last duplicate silently (most do) are not enough.
2. The value MUST be an object. It MUST NOT contain a member named `sig` or `signature` (§5 rule 1).
3. `signatures` MUST be present and MUST be an object whose `ed25519` and `ml_dsa_65` members are both
   present and are strings.
4. These members MUST be present with these types: `pq_profile` (string), `suite_id` (string),
   `policy_epoch` (integer), `policy_manifest_sha256` (string), `invoker_pq_kid` (string),
   `hop_chain_digests` (array of strings), `effective_scope` (array of strings),
   `clean_context_root` (string), `iat` (integer), `exp` (integer), `nonce` (string).
   When `call` is not null, also `audience`, `tool_name` and `tool_args_sha256` (strings) (§4.2).
5. Every number anywhere in the envelope, including in members this procedure does not name, MUST
   be a JSON number token with no fraction and no exponent, in [0, 2^53 − 1] (§5 rule 1 restricts the
   whole JCS profile). `1795478400.5`, `-1` and `9007199254740992` are MALFORMED. Member names MUST
   be ASCII.
6. `invoker_pq_kid` and every entry of `hop_chain_digests` MUST match `^shake256:[A-Za-z0-9_-]{43}$`.
   When present, `tool_args_sha256` MUST match `^sha256:[0-9a-f]{64}$`.
7. Both signatures MUST be canonical unpadded base64url (RFC 4648 §5): alphabet `A–Z a–z 0–9 - _`
   only, no `=`, no whitespace, unused trailing bits zero, and decoded lengths exactly 64 (Ed25519,
   86 characters) and 3,309 (ML-DSA-65, 4,412 characters) bytes.
8. `exp > iat`.

### Step 2: KID_MISMATCH (-32092)

For each trust-bundle entry, derive
`kid = "shake256:" || base64url(SHAKE256(Ed25519_pk_32 || ML_DSA_65_pk_1952, 32 bytes))`.
`invoker_pq_kid` MUST equal the kid of some entry; else KID_MISMATCH. That entry's keys are the
invoker's keys.

Limitation: -02 resolves a trust-bundle entry for the workload principal and then compares its
recomputed kid. The case format has no principal identifier, so here KID_MISMATCH means "no entry
derives this kid". A verifier that derives kids in the wrong key order fails `v1/neg-05` and every
valid case alike, so the suite still catches it, but not through neg-05 alone.

### Step 3: SIGNATURE_INVALID (-32098)

`U` = the parsed envelope without its top-level `signatures` member.
`PreImage = ASCII("PQ-AGENTIC-DELEGATION-V1") || 0x00 || UTF8(JCS(U))` (RFC 8785).
Both pure Ed25519 (RFC 8032) and pure ML-DSA-65 (FIPS 204 Algorithm 3, ctx = "") MUST verify over
PreImage under the invoker's keys; else SIGNATURE_INVALID. Verifiers MUST accept hedged and
deterministic ML-DSA-65 signatures alike (§5 rule 2).

The signatures cover the JCS form, not the received octets: an envelope received with extra
whitespace or another member order is still VALID (case `s-01`).

### Step 4: EXPIRED (-32099)

`iat − 60 ≤ verification_time_unix ≤ exp + 60`; else EXPIRED.

Standalone mode ends here with VALID.

### Step 5 (pep mode): POLICY_OR_GRANT_INVALID, CALL_BINDING_MISMATCH, AUDIENCE_MISMATCH

-02 does not order the checks inside step 5, so every step-5 case fails exactly one of them.

**5.1 Policy.** The envelope's `policy_epoch` and `policy_manifest_sha256` MUST equal
`active_policy`; else POLICY_OR_GRANT_INVALID.

**5.2 Chain** (-02 §4.3 rules 1 to 3). Let `k − 1 = len(hop_chain_digests)`.

- If `k − 1 = 0`: the invoker's trust-bundle entry MUST list the envelope's `audience` in
  `root_for_audiences`; else POLICY_OR_GRANT_INVALID. (-02 says "a configured root authority for
  effective_scope"; roots are configured per audience everywhere else in §4.3, so this procedure
  uses the audience. See open question 4.)
- Else, for i = 1 … k − 1, with `H_i = hop_chain_digests[i−1]`:
  1. `grants[H_i]` MUST exist; else POLICY_OR_GRANT_INVALID (unresolvable).
  2. The grant octets MUST parse under the step-1.1 rules, MUST NOT contain `sig` or `signature`
     (§5 rule 1 applies to "an invocation envelope or a SessionGrant"), MUST meet the number rule of
     step 1.5, and carry `pq_profile`,
     `record_type = "session_grant"`, `suite_id`, `grant_id`, `hop_index` (integer), `issuer_pq_kid`,
     `subject_pq_kid`, `parent_grant_digest` (null or a hop-digest string), `audience`,
     `granted_scope` (array of strings), `policy_epoch`, `policy_manifest_sha256`, `iat`, `exp`,
     `signatures` (as in steps 1.3 and 1.7), with `exp > iat`. A defective grant is
     **POLICY_OR_GRANT_INVALID [proposed]**: the envelope itself is well formed, and -02 lists
     "unresolvable/revoked SessionGrant" under -32096.
  3. `"shake256:" || base64url(SHAKE256(UTF8(JCS(Grant_i)), 32 bytes))`, computed over the
     whole parsed grant INCLUDING `signatures`, MUST equal `H_i`, and **[proposed]** the served
     octets MUST be exactly `UTF8(JCS(Grant_i))`. -02 defines H_i over JCS (§4.3 rule 1) but has the
     PEP recompute it "over the response bytes" (rule 3); both hold only for canonical octets
     (case `g-17`, open question 8).
  4. `issuer_pq_kid` MUST be the derived kid of some trust-bundle entry, and both grant signatures
     MUST verify under that entry's keys over
     `"PQ-AGENTIC-DELEGATION-V1" || 0x00 || UTF8(JCS(Grant_i without signatures))`.
  5. The grant's `policy_epoch` and `policy_manifest_sha256` MUST equal `active_policy`.
  6. The grant's own time window: `Grant_i.iat − 60 ≤ verification_time_unix ≤ Grant_i.exp + 60`
     (§5 rule 5 applies to "every envelope and SessionGrant"; §4.3 rule 3 evicts at exp + 60).
  7. Linkage: for i = 1, `parent_grant_digest` MUST be null and the issuer's entry MUST list
     `Grant_1.audience` in `root_for_audiences`. For i > 1, `parent_grant_digest = H_{i−1}` and
     `issuer_pq_kid = Grant_{i−1}.subject_pq_kid`.
  8. Time containment: `Grant_{i−1}.iat ≤ Grant_i.iat < Grant_i.exp ≤ Grant_{i−1}.exp`.
  9. Scope containment: `granted_scope_{i−1} ⊇ granted_scope_i` (rule below).

  Then `Grant_{k−1}.subject_pq_kid` MUST equal `invoker_pq_kid`, and
  `granted_scope_{k−1} ⊇ effective_scope`. Any failure in this list is POLICY_OR_GRANT_INVALID.

**Scope containment rule (A ⊇ B).** A token whose last `:`-separated component is a decimal
integer with no leading zeros (`mcp:max_rows:100`) is a numeric limit named by the rest
(`mcp:max_rows`). Every other token is a capability. A ⊇ B iff:

- every capability in B is in A, compared as exact strings (never by prefix:
  `mcp:tool:erp.ledger` does NOT cover `mcp:tool:erp.ledger.read`);
- every limit `n:v` in B has a limit `n:w` in A with `v ≤ w` (integer comparison);
- **[proposed]** every limit named in A is also named in B. Without this, dropping
  `mcp:max_rows:100` from a delegated scope turns a bounded capability into an unbounded one while
  passing a plain set-inclusion test (case `g-11`).

**5.3 Call binding** (-02 §4.2), when `call` is not null:

1. The envelope's `audience` MUST equal `call.pep_audience`; else AUDIENCE_MISMATCH.
2. The envelope's `tool_name` MUST equal `call.tool_name`; else CALL_BINDING_MISMATCH.
3. `tool_args_sha256` MUST equal `"sha256:" || hex(SHA-256(UTF8(JCS(arguments))))`, where
   `arguments` is the parsed `call.arguments_text`, or `{}` when `arguments_present` is false. An
   explicit `null` and `{}` are different inputs. Else CALL_BINDING_MISMATCH.

Then VALID.

## 3. Open questions for -03

1. **§4.4 hash "before parsing".** The verifier cannot compute `JCS(envelope)` before parsing.
   Proposed text: "The verifier fetches the referenced octets, verifies that SHA-256 of the fetched
   octets equals receipt_ref.sha256, parses them, and rejects them as MALFORMED unless they are
   exactly the JCS serialization of the parsed envelope."
2. **Error code for a receipt_ref digest mismatch.** Not specified. Vectors use MALFORMED.
3. **Error code for a defective SessionGrant** (bad grant signature, unknown issuer, broken
   linkage). §5 rule 6 lists SIGNATURE_INVALID only for the terminal PreImage and puts
   "unresolvable/revoked SessionGrant" under -32096. Vectors use -32096 for every grant failure.
4. **k = 1 root authority.** §4.3 rule 2 says "invoker_pq_kid MUST itself be a configured root
   authority for effective_scope"; roots are configured per audience in (a). Vectors use the
   envelope's audience.
5. **Omitted numeric limits** (see the scope containment rule).
6. **Envelope versus last grant.** -02 does not require the envelope's `iat`/`exp` to lie inside
   `Grant_{k−1}`'s, nor the envelope's `audience` to equal the grants' `audience`. Vectors do not
   test either; both look like they should be required.
7. **Order inside step 5.** Policy, chain and call-binding failures have no defined order, so two
   implementations can return different codes for an input that fails two of them.
8. **H_i over received octets or over JCS.** §4.3 rule 1 defines H_i over `JCS(Grant_i)`; rule 3
   says the PEP "recomputes H_i over the response bytes". These agree only when the witness serves
   canonical octets. Proposed: the witness MUST serve exactly the JCS octets (case `g-17`).

The following were found while writing the independent Rust verifier (`conformance-rust/`):

9. **The JCS profile of §5 rule 1 omits `null` and nested objects**, yet every first SessionGrant
   carries `"parent_grant_digest": null` and H_i hashes the nested `signatures` object. Read
   literally, every Grant_1 is outside the profile.
10. **Extra members.** Nothing says whether unknown members, or members other than `ed25519` and
    `ml_dsa_65` inside `signatures`, are allowed. Unsigned extras inside `signatures` leave the
    signatures valid but change H_i and the receipt_ref digest, so one signed object gets many
    digests. Suggest: `signatures` MUST have exactly those two members.
11. **`suite_id` and `pq_profile` are never checked.** neg-10 requires a rewritten `suite_id` to be
    SIGNATURE_INVALID, so no step rejects an unknown suite, and §5 rule 3 defines the kid only for
    HYBRID-ED25519-MLDSA65-SHAKE256. The trust bundle MUST bind `suite_id` to the keys, but no check
    uses that binding.
12. **`hop_index`** is required but its value is never tied to the position i.
13. **Audience of later grants.** Only Grant_1.audience is checked (against the root). Grants 2 … k−1
    may name any audience.
14. **Tool arguments.** No verdict is defined for `params.arguments` that do not parse, carry
    duplicate members, or hold numbers outside the JCS profile. A JavaScript verifier will
    canonicalize `{"x":1.5}` where a strict one refuses. The Rust verifier returns MALFORMED.
15. **Ed25519 strictness.** "Pure Ed25519 (RFC 8032)" does not say whether non-canonical point
    encodings or small-order keys are rejected; ed25519-dalek `verify` and @noble (ZIP-215 by
    default) differ on crafted inputs. Suggest pinning the RFC 8032 §5.1.7 checks and adding vectors.
16. **Scope token grammar.** Treating any token ending in `:<integer>` as a limit makes a versioned
    tool name such as `mcp:tool:billing:2` a limit that "covers" `mcp:tool:billing:1`. Duplicate
    limit names in one scope are undefined. Suggest a reserved limit namespace.
17. **Hop-digest and kid syntax** do not require canonical base64url (zero unused bits), unlike
    the signatures.
18. **Lone surrogate escapes** (`"\ud800"`) are valid RFC 8259 and accepted by JavaScript, but not
    I-JSON. The Rust verifier rejects them. Unless pinned, implementations diverge.
19. **Digest encodings are mixed:** `policy_manifest_sha256` and `receipt_ref.sha256` are bare hex,
    `clean_context_root` and `tool_args_sha256` carry `sha256:`. It is unclear whether the
    "64 hex zeros" value of `clean_context_root` carries the prefix.
