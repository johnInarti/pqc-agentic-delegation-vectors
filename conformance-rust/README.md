# pq-agentic-conformance (Rust)

An independent reference verifier for
[draft-durga-pquip-pqc-agentic-delegation-02](https://datatracker.ietf.org/doc/draft-durga-pquip-pqc-agentic-delegation/).
It implements, in order, steps 0 to 5 of the verification procedure in
[`../CONFORMANCE.md`](../CONFORMANCE.md) §2, including the readings marked **[proposed]**.
It was written from the draft text and CONFORMANCE.md only, without reading the
JavaScript generator or the vector files, so that the two implementations can disagree.
After the first cross-check (62/62), two checks were added by the maintainer to follow the -02
text more closely: a grant's own `iat − 60` bound (§5 rule 5) and canonical served grant octets
(CONFORMANCE.md step 5.2 item 3). Both came from this verifier's own review of the draft.

> TEST KEYS ONLY. The tests use the public fixed seeds printed in Appendix A of -02.

## Build

```sh
cargo build --release          # binary: target/release/pq-agentic-verify
cargo test --release           # unit tests + Appendix A reconstruction
```

`Cargo.lock` pins the resolved versions; after the first fetch, `cargo build --release --offline` works.

## Protocol

* **stdin**: one JSON object, the `input` member of a case (CONFORMANCE.md §1.1). A whole
  case object `{ "id", ..., "input": { ... } }` is also accepted; its `input` is used.
* **stdout**: exactly one line, `{"verdict":"<VERDICT>","code":<int>}`, using the table in
  CONFORMANCE.md §1.2.
* **stderr**: one line giving the verdict and the step that decided it, for example
  `MALFORMED: step 1: 1.1 parse: duplicate member name "nonce" at byte 669`.
* **exit code**: `0` whenever a verdict was produced, negative verdicts included; `2` when
  stdin is unusable (not UTF-8, not strict JSON, or missing or ill-typed harness members such
  as `mode`, `verification_time_unix`, `trust_bundle`, or `active_policy` in pep mode). Nothing
  is printed on stdout in that case.

Example:

```sh
target/release/pq-agentic-verify < case-input.json
# {"verdict":"VALID","code":0}        (stdout)
# VALID: all steps passed               (stderr)
```

## What is implemented by hand

* `src/json.rs`: strict RFC 8259 parser. Rejects duplicate member names at any depth (after
  unescaping), keeps each number's lexeme, decodes `\uXXXX` and surrogate pairs, rejects lone
  surrogates, a BOM, raw control characters and trailing data.
* `src/jcs.rs`: RFC 8785 serializer. Members sorted by UTF-16 code units; strings escaped as
  ECMAScript `JSON.stringify` does. Numbers: the draft's integers only (envelopes, grants), or
  exact safe integers (tool arguments). Any other number is refused (MALFORMED), never guessed.
* `src/b64.rs`: canonical unpadded base64url (no `=`, no whitespace, zero trailing bits, exact
  decoded lengths 64 and 3,309).
* `src/scope.rs`: scope containment with the [proposed] omitted-limit rule.
* `src/verify.rs`: steps 0 to 5.

## Crates

| crate | use |
|---|---|
| `fips204` 0.4.6 (`ml-dsa-65` only, no default features) | ML-DSA-65 verify (FIPS 204 Algorithm 3, `ctx = ""`) |
| `ed25519-dalek` 2.2.0 | pure Ed25519 verify (RFC 8032, `VerifyingKey::verify`) |
| `sha2` 0.10 | SHA-256 |
| `sha3` 0.10 | SHAKE256 with 32-byte output |
| `rand_core` 0.6 (dev only) | zero / fixed RNG to produce deterministic and hedged test signatures |

No JSON crate is used: the harness wrapper is read with the same strict parser.

## License

Apache-2.0
