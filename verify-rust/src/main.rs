//! Independent verifier for vectors.json.
//!
//! Shares no code with generate.mjs. From the envelope alone it rebuilds JCS, the pre-image,
//! the composite kid and the §5 item 4 digest. It checks each against the published
//! intermediates, verifies both signatures with fips204 and ed25519-dalek, applies the
//! clock rule and compares the outcome with `expected`.
//! It also regenerates the keys from the seeds and re-signs pos-01 in deterministic mode, so
//! the signatures are compared byte for byte, not just verified.
//!
//! Usage: cargo run --release -- ../vectors.json

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature as EdSig, Signer, SigningKey, Verifier as _, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

const DOMAIN: &[u8] = b"PQ-AGENTIC-DELEGATION-V1";
const SKEW: i64 = 60;

/// RFC 8785 for ASCII member names, strings, integers, bools, null.
fn jcs(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let i = n.as_i64().expect("vectors use integers only");
            assert!(i.unsigned_abs() <= (1u64 << 53) - 1, "integer outside I-JSON range");
            out.push_str(&i.to_string());
        }
        Value::String(s) => jcs_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 { out.push(','); }
                jcs(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            for k in &keys { assert!(k.bytes().all(|b| (0x20..=0x7e).contains(&b)), "non-ASCII member name"); }
            keys.sort(); // ASCII: byte order == UTF-16 order
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 { out.push(','); }
                jcs_string(k, out);
                out.push(':');
                jcs(&m[*k], out);
            }
            out.push('}');
        }
    }
}

fn jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{09}' => out.push_str("\\t"),
            '\u{0a}' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\u{0d}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn shake32(data: &[u8]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(data);
    let mut o = [0u8; 32];
    h.finalize_xof().read(&mut o);
    o
}

fn preimage(env: &Map<String, Value>) -> (String, Vec<u8>) {
    let mut rest = env.clone();
    rest.remove("signatures");
    let mut s = String::new();
    jcs(&Value::Object(rest), &mut s);
    let mut p = DOMAIN.to_vec();
    p.push(0x00);
    p.extend_from_slice(s.as_bytes());
    (s, p)
}

fn b64u_strict(s: &str) -> Option<Vec<u8>> {
    if s.contains('=') { return None; }
    let b = URL_SAFE_NO_PAD.decode(s).ok()?;
    // Canonical: re-encoding must give the same text (zero trailing pad bits).
    if URL_SAFE_NO_PAD.encode(&b) != s { return None; }
    Some(b)
}

struct Keys { ed: VerifyingKey, ml: ml_dsa_65::PublicKey, ed_pk: Vec<u8>, ml_pk: Vec<u8> }

fn keys_from(k: &Value) -> Keys {
    let ed_pk = hex::decode(k["ed25519_public_key_hex"].as_str().unwrap()).unwrap();
    let ml_pk = hex::decode(k["ml_dsa_65_public_key_hex"].as_str().unwrap()).unwrap();
    let ed = VerifyingKey::from_bytes(&ed_pk.clone().try_into().unwrap()).unwrap();
    let ml = ml_dsa_65::PublicKey::try_from_bytes(ml_pk.clone().try_into().unwrap()).unwrap();
    Keys { ed, ml, ed_pk, ml_pk }
}

fn evaluate(env: &Map<String, Value>, k: &Keys, now: i64) -> &'static str {
    // 1. structure
    let Some(Value::Object(sigs)) = env.get("signatures") else { return "MALFORMED" };
    if sigs.len() != 2 { return "MALFORMED"; }
    let (Some(Value::String(e)), Some(Value::String(m))) = (sigs.get("ed25519"), sigs.get("ml_dsa_65")) else { return "MALFORMED" };
    let (Some(eb), Some(mb)) = (b64u_strict(e), b64u_strict(m)) else { return "MALFORMED" };
    if eb.len() != 64 || mb.len() != 3309 { return "MALFORMED"; }
    let (Some(iat), Some(exp)) = (env.get("iat").and_then(Value::as_i64), env.get("exp").and_then(Value::as_i64)) else { return "MALFORMED" };
    if exp <= iat { return "MALFORMED"; }
    // 2. kid
    let mut cat = k.ed_pk.clone();
    cat.extend_from_slice(&k.ml_pk);
    let kid = format!("shake256:{}", URL_SAFE_NO_PAD.encode(shake32(&cat)));
    if env.get("invoker_pq_kid").and_then(Value::as_str) != Some(kid.as_str()) { return "KID_MISMATCH"; }
    // 3. both signatures over the identical pre-image
    let (_, p) = preimage(env);
    let ed_ok = k.ed.verify(&p, &EdSig::from_bytes(&eb.try_into().unwrap())).is_ok();
    let ml_ok = k.ml.verify(&p, &mb.try_into().unwrap(), &[]);
    if !(ed_ok && ml_ok) { return "SIGNATURE_INVALID"; }
    // 4. clock
    if now > exp + SKEW { return "EXPIRED"; }
    if now < iat - SKEW { return "NOT_YET_VALID"; }
    "VALID"
}

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "../vectors.json".into());
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut fails = 0;

    // Keys: regenerate from seeds with fips204 / dalek, compare with the published public keys and kid.
    for name in ["invoker", "unrelated"] {
        let k = &doc["keys"][name];
        let ed_seed: [u8; 32] = hex::decode(k["ed25519_seed_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let ml_seed: [u8; 32] = hex::decode(k["ml_dsa_65_keygen_seed_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes().to_vec();
        let (ml_pk, _) = ml_dsa_65::KG::keygen_from_seed(&ml_seed);
        let ml_pk = ml_pk.into_bytes().to_vec();
        let mut cat = ed_pk.clone();
        cat.extend_from_slice(&ml_pk);
        let kid = format!("shake256:{}", URL_SAFE_NO_PAD.encode(shake32(&cat)));
        let ok = hex::encode(&ed_pk) == k["ed25519_public_key_hex"].as_str().unwrap()
            && hex::encode(&ml_pk) == k["ml_dsa_65_public_key_hex"].as_str().unwrap()
            && kid == k["composite_kid"].as_str().unwrap();
        println!("keys/{name:<9} regenerated from seeds, pk + kid identical: {}", if ok { "ok" } else { "MISMATCH" });
        if !ok { fails += 1; }
    }

    for c in doc["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let env = c["envelope"].as_object().unwrap();
        let keys = keys_from(&doc["keys"][c["keys"].as_str().unwrap()]);
        let now = c["verification_time_unix"].as_i64().unwrap();
        let (s, p) = preimage(env);
        let i = &c["intermediate"];
        let mut full = String::new();
        jcs(&Value::Object(env.clone()), &mut full);
        let inter_ok = s == i["jcs_without_signatures"].as_str().unwrap()
            && hex::encode(&p) == i["preimage_hex"].as_str().unwrap()
            && hex::encode(Sha256::digest(&p)) == i["preimage_sha256"].as_str().unwrap()
            && hex::encode(Sha256::digest(full.as_bytes())) == i["envelope_jcs_sha256"].as_str().unwrap();
        let got = evaluate(env, &keys, now);
        let want = c["expected"].as_str().unwrap();
        let ok = inter_ok && got == want;
        if !ok { fails += 1; }
        println!("{id:<7} expected {want:<17} got {got:<17} intermediates {} {}", if inter_ok { "ok" } else { "MISMATCH" }, if ok { "PASS" } else { "FAIL" });
    }

    // Byte-for-byte: re-sign pos-01 with keys derived here, deterministic ML-DSA (rnd = 0^32), empty ctx.
    let c = &doc["cases"][0];
    let env = c["envelope"].as_object().unwrap();
    let (_, p) = preimage(env);
    let k = &doc["keys"]["invoker"];
    let ed_seed: [u8; 32] = hex::decode(k["ed25519_seed_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let ml_seed: [u8; 32] = hex::decode(k["ml_dsa_65_keygen_seed_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let ed_sig = URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&ed_seed).sign(&p).to_bytes());
    let (_, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&ml_seed);
    let ml_sig = URL_SAFE_NO_PAD.encode(ml_sk.try_sign_with_seed(&[0u8; 32], &p, &[]).unwrap());
    let same_ed = ed_sig == env["signatures"]["ed25519"].as_str().unwrap();
    let same_ml = ml_sig == env["signatures"]["ml_dsa_65"].as_str().unwrap();
    println!("pos-01  re-signed here: ed25519 byte-identical {}, ml_dsa_65 byte-identical {}", same_ed, same_ml);
    if !(same_ed && same_ml) { fails += 1; }

    println!("{}", if fails == 0 { "ALL PASS" } else { "FAILURES" });
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
