//! The verification procedure of CONFORMANCE.md §2, steps 0 to 5, in order,
//! stopping at the first failure (-02 §5 rule 6).

use crate::jcs::{self, NumberPolicy};
use crate::json::{self, strict_uint, Value};
use crate::{b64, hex, scope};
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub const DOMAIN: &[u8] = b"PQ-AGENTIC-DELEGATION-V1";
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const SKEW: i128 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Malformed,
    KidMismatch,
    PolicyOrGrantInvalid,
    CallBindingMismatch,
    AudienceMismatch,
    SignatureInvalid,
    Expired,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Valid => "VALID",
            Verdict::Malformed => "MALFORMED",
            Verdict::KidMismatch => "KID_MISMATCH",
            Verdict::PolicyOrGrantInvalid => "POLICY_OR_GRANT_INVALID",
            Verdict::CallBindingMismatch => "CALL_BINDING_MISMATCH",
            Verdict::AudienceMismatch => "AUDIENCE_MISMATCH",
            Verdict::SignatureInvalid => "SIGNATURE_INVALID",
            Verdict::Expired => "EXPIRED",
        }
    }
    pub fn code(self) -> i32 {
        match self {
            Verdict::Valid => 0,
            Verdict::Malformed => -32091,
            Verdict::KidMismatch => -32092,
            Verdict::PolicyOrGrantInvalid => -32096,
            Verdict::CallBindingMismatch => -32094,
            Verdict::AudienceMismatch => -32095,
            Verdict::SignatureInvalid => -32098,
            Verdict::Expired => -32099,
        }
    }
}

// ---------------------------------------------------------------------------
// Verifier input (CONFORMANCE.md §1.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Standalone,
    Pep,
}

#[derive(Debug, Clone)]
pub struct TrustEntry {
    pub ed25519_pk: [u8; ED25519_PK_LEN],
    pub ml_dsa_65_pk: Vec<u8>,
    pub root_for_audiences: Vec<String>,
    /// Derived (§5 rule 3), never taken from the input.
    pub kid: String,
}

#[derive(Debug, Clone)]
pub struct Call {
    pub pep_audience: String,
    pub tool_name: String,
    pub arguments_present: bool,
    pub arguments_text: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Input {
    pub mode: Mode,
    pub envelope_text: Option<String>,
    pub header_text: Option<String>,
    pub witness_envelopes: Vec<(String, String)>,
    pub verification_time_unix: i128,
    pub trust_bundle: Vec<TrustEntry>,
    pub active_policy: Option<(u64, String)>,
    pub grants: Vec<(String, String)>,
    pub call: Option<Call>,
}

fn opt_member<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    match v.get(k) {
        None | Some(Value::Null) => None,
        Some(x) => Some(x),
    }
}

fn string_map(v: Option<&Value>, what: &str) -> Result<Vec<(String, String)>, String> {
    match v {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, x)| x.as_str().map(|s| (k.clone(), s.to_string())).ok_or_else(|| format!("{}[{:?}] is not a string", what, k)))
            .collect(),
        Some(_) => Err(format!("{} is not an object", what)),
    }
}

fn input_integer(v: &Value, what: &str) -> Result<i128, String> {
    let lex = match v {
        Value::Number(l) => l.as_str(),
        _ => return Err(format!("{} is not a number", what)),
    };
    let (neg, digits) = match lex.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, lex),
    };
    let u = strict_uint(digits).ok_or_else(|| format!("{} = {} is not an integer", what, lex))?;
    Ok(if neg { -(u as i128) } else { u as i128 })
}

impl Input {
    /// Build the verifier input from the parsed stdin value. Accepts either the
    /// `input` object itself or a whole case object carrying an `input` member.
    /// Errors here mean the harness input is unusable (exit code 2).
    pub fn from_value(top: &Value) -> Result<Input, String> {
        let v = match top.get("input") {
            Some(inner @ Value::Object(_)) if top.get("mode").is_none() => inner,
            _ => top,
        };
        if v.as_object().is_none() {
            return Err("input is not an object".into());
        }
        let mode = match v.get("mode").and_then(Value::as_str) {
            Some("standalone") => Mode::Standalone,
            Some("pep") => Mode::Pep,
            _ => return Err("mode must be \"standalone\" or \"pep\"".into()),
        };
        let get_str = |k: &str| -> Result<Option<String>, String> {
            match opt_member(v, k) {
                None => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(format!("{} is not a string", k)),
            }
        };
        let envelope_text = get_str("envelope_text")?;
        let header_text = get_str("header_text")?;
        if envelope_text.is_none() && header_text.is_none() {
            return Err("neither envelope_text nor header_text is present".into());
        }
        let witness_envelopes = string_map(v.get("witness_envelopes"), "witness_envelopes")?;
        let verification_time_unix = input_integer(
            v.get("verification_time_unix").ok_or("verification_time_unix missing")?,
            "verification_time_unix",
        )?;

        let mut trust_bundle = Vec::new();
        let tb = v.get("trust_bundle").and_then(Value::as_array).ok_or("trust_bundle missing or not an array")?;
        for (i, e) in tb.iter().enumerate() {
            let ed_hex = e.get("ed25519_public_key_hex").and_then(Value::as_str).ok_or(format!("trust_bundle[{}].ed25519_public_key_hex", i))?;
            let ml_hex = e.get("ml_dsa_65_public_key_hex").and_then(Value::as_str).ok_or(format!("trust_bundle[{}].ml_dsa_65_public_key_hex", i))?;
            let ed = hex::decode(ed_hex).map_err(|x| format!("trust_bundle[{}] ed25519 key: {}", i, x))?;
            let ml = hex::decode(ml_hex).map_err(|x| format!("trust_bundle[{}] ml-dsa-65 key: {}", i, x))?;
            if ed.len() != ED25519_PK_LEN || ml.len() != MLDSA65_PK_LEN {
                return Err(format!("trust_bundle[{}]: key lengths {} / {} (want 32 / 1952)", i, ed.len(), ml.len()));
            }
            let roots = match opt_member(e, "root_for_audiences") {
                None => vec![],
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|x| x.as_str().map(str::to_string).ok_or(format!("trust_bundle[{}].root_for_audiences has a non-string", i)))
                    .collect::<Result<Vec<_>, _>>()?,
                Some(_) => return Err(format!("trust_bundle[{}].root_for_audiences is not an array", i)),
            };
            let mut edpk = [0u8; 32];
            edpk.copy_from_slice(&ed);
            let kid = derive_kid(&edpk, &ml);
            trust_bundle.push(TrustEntry { ed25519_pk: edpk, ml_dsa_65_pk: ml, root_for_audiences: roots, kid });
        }

        let active_policy = match opt_member(v, "active_policy") {
            None => None,
            Some(ap) => {
                let ep = input_integer(ap.get("policy_epoch").ok_or("active_policy.policy_epoch missing")?, "active_policy.policy_epoch")?;
                if ep < 0 {
                    return Err("active_policy.policy_epoch is negative".into());
                }
                let m = ap.get("policy_manifest_sha256").and_then(Value::as_str).ok_or("active_policy.policy_manifest_sha256 missing")?;
                Some((ep as u64, m.to_string()))
            }
        };
        if mode == Mode::Pep && active_policy.is_none() {
            return Err("pep mode needs active_policy".into());
        }
        let grants = string_map(v.get("grants"), "grants")?;

        let call = match opt_member(v, "call") {
            None => None,
            Some(c) => {
                let pep_audience = c.get("pep_audience").and_then(Value::as_str).ok_or("call.pep_audience missing")?.to_string();
                let tool_name = c.get("tool_name").and_then(Value::as_str).ok_or("call.tool_name missing")?.to_string();
                let arguments_present = match c.get("arguments_present") {
                    Some(Value::Bool(b)) => *b,
                    _ => return Err("call.arguments_present missing or not a boolean".into()),
                };
                let arguments_text = match c.get("arguments_text") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(_) => return Err("call.arguments_text is not a string".into()),
                };
                if arguments_present && arguments_text.is_none() {
                    return Err("call.arguments_present is true but arguments_text is missing".into());
                }
                Some(Call { pep_audience, tool_name, arguments_present, arguments_text })
            }
        };

        Ok(Input {
            mode,
            envelope_text,
            header_text,
            witness_envelopes,
            verification_time_unix,
            trust_bundle,
            active_policy,
            grants,
            call,
        })
    }
}

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

pub fn shake256_32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// §5 rule 3: "shake256:" || base64url(SHAKE256(Ed25519_pk_32 || ML_DSA_65_pk_1952, 256 bits)).
pub fn derive_kid(ed: &[u8; 32], ml: &[u8]) -> String {
    format!("shake256:{}", b64::encode(&shake256_32(&[ed, ml])))
}

/// "PQ-AGENTIC-DELEGATION-V1" || 0x00 || JCSBytes(U)
pub fn preimage(jcs_u: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(DOMAIN.len() + 1 + jcs_u.len());
    p.extend_from_slice(DOMAIN);
    p.push(0);
    p.extend_from_slice(jcs_u.as_bytes());
    p
}

pub fn without_signatures(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.iter().filter(|(k, _)| k != "signatures").cloned().collect()),
        other => other.clone(),
    }
}

/// Pure Ed25519 (RFC 8032) and pure ML-DSA-65 (FIPS 204 Alg. 3, ctx = "").
pub fn verify_hybrid(entry: &TrustEntry, msg: &[u8], ed_sig: &[u8], ml_sig: &[u8]) -> Result<(), String> {
    use ed25519_dalek::Verifier as _;
    use fips204::traits::{SerDes as _, Verifier as _};
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&entry.ed25519_pk).map_err(|e| format!("Ed25519 public key unusable: {}", e))?;
    let sig_arr: [u8; ED25519_SIG_LEN] = ed_sig.try_into().map_err(|_| "Ed25519 signature length")?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    vk.verify(msg, &sig).map_err(|_| "Ed25519 verification failed".to_string())?;

    let pk_arr: [u8; MLDSA65_PK_LEN] = entry.ml_dsa_65_pk.as_slice().try_into().map_err(|_| "ML-DSA-65 key length")?;
    let pk = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|e| format!("ML-DSA-65 public key unusable: {}", e))?;
    let ml_arr: [u8; MLDSA65_SIG_LEN] = ml_sig.try_into().map_err(|_| "ML-DSA-65 signature length")?;
    if !pk.verify(msg, &ml_arr, &[]) {
        return Err("ML-DSA-65 verification failed (ctx = \"\")".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Structural checks shared by envelopes and SessionGrants
// ---------------------------------------------------------------------------

/// -02 §5 rule 1 restricts the JCS profile to ASCII member names and integers
/// in [0, 2^53-1]. Enforced over the whole received object, at every depth.
fn check_profile_restrictions(v: &Value, path: &str) -> Result<(), String> {
    match v {
        Value::Number(l) => {
            if strict_uint(l).is_none() {
                return Err(format!("{}: number {} is not an integer in [0, 2^53-1]", path, l));
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                check_profile_restrictions(x, &format!("{}[{}]", path, i))?;
            }
        }
        Value::Object(m) => {
            for (k, x) in m {
                if !k.is_ascii() {
                    return Err(format!("{}: member name {:?} is not ASCII", path, k));
                }
                check_profile_restrictions(x, &format!("{}.{}", path, k))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn req_str<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    match v.get(k) {
        None => Err(format!("missing member {}", k)),
        Some(Value::String(s)) => Ok(s),
        Some(x) => Err(format!("{} must be a string, got {}", k, x.kind())),
    }
}

fn req_int(v: &Value, k: &str) -> Result<u64, String> {
    match v.get(k) {
        None => Err(format!("missing member {}", k)),
        Some(Value::Number(l)) => strict_uint(l).ok_or_else(|| format!("{} = {} is not an integer in [0, 2^53-1]", k, l)),
        Some(x) => Err(format!("{} must be an integer, got {}", k, x.kind())),
    }
}

fn req_str_array(v: &Value, k: &str) -> Result<Vec<String>, String> {
    match v.get(k) {
        None => Err(format!("missing member {}", k)),
        Some(Value::Array(a)) => a
            .iter()
            .enumerate()
            .map(|(i, x)| x.as_str().map(str::to_string).ok_or_else(|| format!("{}[{}] must be a string", k, i)))
            .collect(),
        Some(x) => Err(format!("{} must be an array, got {}", k, x.kind())),
    }
}

/// `^shake256:[A-Za-z0-9_-]{43}$`
pub fn is_shake_id(s: &str) -> bool {
    match s.strip_prefix("shake256:") {
        Some(r) => r.len() == 43 && r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        None => false,
    }
}

/// `^sha256:[0-9a-f]{64}$`
pub fn is_sha256_ref(s: &str) -> bool {
    s.strip_prefix("sha256:").map_or(false, |r| hex::is_lower_hex(r, 64))
}

/// Steps 1.2 (object, no legacy members), 1.3 and 1.7 (signatures).
/// Returns the decoded (ed25519, ml_dsa_65) signature bytes.
fn check_object_and_signatures(v: &Value) -> Result<(Vec<u8>, Vec<u8>), String> {
    if v.as_object().is_none() {
        return Err(format!("top-level value is {}, not an object", v.kind()));
    }
    for legacy in ["sig", "signature"] {
        if v.get(legacy).is_some() {
            return Err(format!("legacy member {:?} present (§5 rule 1)", legacy));
        }
    }
    let sigs = match v.get("signatures") {
        None => return Err("missing member signatures".into()),
        Some(s @ Value::Object(_)) => s,
        Some(x) => return Err(format!("signatures must be an object, got {}", x.kind())),
    };
    let ed = req_str(sigs, "ed25519").map_err(|e| format!("signatures: {}", e))?;
    let ml = req_str(sigs, "ml_dsa_65").map_err(|e| format!("signatures: {}", e))?;
    Ok((ed.to_string().into_bytes(), ml.to_string().into_bytes()))
}

fn decode_signatures(ed: &[u8], ml: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let ed = std::str::from_utf8(ed).unwrap();
    let ml = std::str::from_utf8(ml).unwrap();
    let e = b64::decode_exact(ed, ED25519_SIG_LEN).map_err(|x| format!("signatures.ed25519: {}", x))?;
    let m = b64::decode_exact(ml, MLDSA65_SIG_LEN).map_err(|x| format!("signatures.ml_dsa_65: {}", x))?;
    Ok((e, m))
}

// ---------------------------------------------------------------------------
// The procedure
// ---------------------------------------------------------------------------

type Fail = (Verdict, String);

fn fail<T>(v: Verdict, step: &str, why: impl std::fmt::Display) -> Result<T, Fail> {
    Err((v, format!("step {}: {}", step, why)))
}

struct Envelope {
    value: Value,
    invoker_kid: String,
    hop_chain: Vec<String>,
    effective_scope: Vec<String>,
    policy_epoch: u64,
    policy_manifest: String,
    iat: u64,
    exp: u64,
    audience: Option<String>,
    tool_name: Option<String>,
    tool_args_sha256: Option<String>,
    ed_sig: Vec<u8>,
    ml_sig: Vec<u8>,
}

/// Returns (verdict, one-line reason).
pub fn verify(input: &Input) -> (Verdict, String) {
    match run(input) {
        Ok(()) => (Verdict::Valid, "all steps passed".into()),
        Err((v, why)) => (v, why),
    }
}

fn run(input: &Input) -> Result<(), Fail> {
    use Verdict::*;

    // ---- Step 0: detached reference -------------------------------------
    let envelope_text: String = match &input.header_text {
        Some(h) => step0(input, h)?,
        None => input.envelope_text.clone().expect("checked in Input::from_value"),
    };

    // ---- Step 1: MALFORMED ----------------------------------------------
    let env = step1(&envelope_text, input.call.is_some()).or_else(|e| fail(Malformed, "1", e))?;

    // ---- Step 2: KID_MISMATCH -------------------------------------------
    let entry = match input.trust_bundle.iter().find(|e| e.kid == env.invoker_kid) {
        Some(e) => e,
        None => return fail(KidMismatch, "2", format!("invoker_pq_kid {} matches no trust-bundle entry's derived kid", env.invoker_kid)),
    };

    // ---- Step 3: SIGNATURE_INVALID --------------------------------------
    let u = without_signatures(&env.value);
    let jcs_u = jcs::serialize(&u, NumberPolicy::DraftUint).or_else(|e| fail(Malformed, "3 (JCS)", e))?;
    let pre = preimage(&jcs_u);
    verify_hybrid(entry, &pre, &env.ed_sig, &env.ml_sig).or_else(|e| fail(SignatureInvalid, "3", e))?;

    // ---- Step 4: EXPIRED ------------------------------------------------
    let t = input.verification_time_unix;
    if !(env.iat as i128 - SKEW <= t && t <= env.exp as i128 + SKEW) {
        return fail(Expired, "4", format!("verification_time {} outside [iat-60, exp+60] = [{}, {}]", t, env.iat as i128 - SKEW, env.exp as i128 + SKEW));
    }
    if input.mode == Mode::Standalone {
        return Ok(());
    }

    // ---- Step 5.1: policy -----------------------------------------------
    let (ap_epoch, ap_manifest) = input.active_policy.as_ref().expect("checked in Input::from_value");
    if env.policy_epoch != *ap_epoch || env.policy_manifest != *ap_manifest {
        return fail(PolicyOrGrantInvalid, "5.1", "envelope policy_epoch/policy_manifest_sha256 differ from active_policy");
    }

    // ---- Step 5.2: chain ------------------------------------------------
    step5_chain(input, &env, entry).or_else(|e| fail(PolicyOrGrantInvalid, "5.2", e))?;

    // ---- Step 5.3: call binding -----------------------------------------
    if let Some(call) = &input.call {
        let aud = env.audience.as_deref().expect("required by step 1.4 when call is present");
        if aud != call.pep_audience {
            return fail(AudienceMismatch, "5.3.1", format!("audience {:?} != pep_audience {:?}", aud, call.pep_audience));
        }
        let tn = env.tool_name.as_deref().unwrap();
        if tn != call.tool_name {
            return fail(CallBindingMismatch, "5.3.2", format!("tool_name {:?} != dispatched {:?}", tn, call.tool_name));
        }
        let args_jcs = if call.arguments_present {
            let text = call.arguments_text.as_deref().unwrap();
            let parsed = json::parse(text).or_else(|e| fail(Malformed, "5.3.3", format!("arguments_text does not parse: {}", e)))?;
            jcs::serialize(&parsed, NumberPolicy::SafeInteger).or_else(|e| fail(Malformed, "5.3.3", format!("arguments cannot be canonicalized: {}", e)))?
        } else {
            "{}".to_string()
        };
        let want = format!("sha256:{}", hex::encode(&Sha256::digest(args_jcs.as_bytes())));
        let got = env.tool_args_sha256.as_deref().unwrap();
        if got != want {
            return fail(CallBindingMismatch, "5.3.3", format!("tool_args_sha256 {} != recomputed {} over {}", got, want, truncate(&args_jcs)));
        }
    }
    Ok(())
}

fn truncate(s: &str) -> String {
    if s.len() <= 80 {
        s.to_string()
    } else {
        let mut end = 80;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &s[..end])
    }
}

fn step0(input: &Input, header_text: &str) -> Result<String, Fail> {
    use Verdict::Malformed;
    let h = json::parse(header_text).or_else(|e| fail(Malformed, "0.1", format!("header_text: {}", e)))?;
    if h.as_object().is_none() {
        return fail(Malformed, "0.1", "header is not an object");
    }
    req_str(&h, "pq_profile").or_else(|e| fail(Malformed, "0.1", e))?;
    let rr = match h.get("receipt_ref") {
        Some(r @ Value::Object(_)) => r,
        _ => return fail(Malformed, "0.1", "receipt_ref missing or not an object"),
    };
    let uri = req_str(rr, "uri").or_else(|e| fail(Malformed, "0.1", format!("receipt_ref: {}", e)))?;
    let sha = req_str(rr, "sha256").or_else(|e| fail(Malformed, "0.1", format!("receipt_ref: {}", e)))?;
    if !hex::is_lower_hex(sha, 64) {
        return fail(Malformed, "0.1", "receipt_ref.sha256 is not 64 lowercase hex characters");
    }
    let fetched = match input.witness_envelopes.iter().find(|(k, _)| k == uri) {
        Some((_, v)) => v.clone(),
        None => return fail(Malformed, "0.2", format!("witness serves nothing for {:?}", uri)),
    };
    let digest = hex::encode(&Sha256::digest(fetched.as_bytes()));
    if digest != sha {
        return fail(Malformed, "0.3", format!("SHA-256 of fetched octets {} != receipt_ref.sha256 {}", digest, sha));
    }
    let parsed = json::parse(&fetched).or_else(|e| fail(Malformed, "0.4", format!("fetched envelope: {}", e)))?;
    let canon = jcs::serialize(&parsed, NumberPolicy::DraftUint).or_else(|e| fail(Malformed, "0.4", e))?;
    if canon != fetched {
        return fail(Malformed, "0.4", "fetched octets are not the JCS serialization of the parsed envelope");
    }
    Ok(fetched)
}

fn step1(text: &str, call_present: bool) -> Result<Envelope, String> {
    // 1.1
    let v = json::parse(text).map_err(|e| format!("1.1 parse: {}", e))?;
    // 1.2, 1.3
    let (ed_raw, ml_raw) = check_object_and_signatures(&v)?;
    // 1.4, 1.5
    req_str(&v, "pq_profile")?;
    req_str(&v, "suite_id")?;
    let policy_epoch = req_int(&v, "policy_epoch")?;
    let policy_manifest = req_str(&v, "policy_manifest_sha256")?.to_string();
    let invoker_kid = req_str(&v, "invoker_pq_kid")?.to_string();
    let hop_chain = req_str_array(&v, "hop_chain_digests")?;
    let effective_scope = req_str_array(&v, "effective_scope")?;
    req_str(&v, "clean_context_root")?;
    let iat = req_int(&v, "iat")?;
    let exp = req_int(&v, "exp")?;
    req_str(&v, "nonce")?;
    let opt = |k: &str| -> Result<Option<String>, String> {
        match v.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(x) => Err(format!("{} must be a string, got {}", k, x.kind())),
        }
    };
    let audience = opt("audience")?;
    let tool_name = opt("tool_name")?;
    let tool_args_sha256 = opt("tool_args_sha256")?;
    if call_present {
        for (k, x) in [("audience", &audience), ("tool_name", &tool_name), ("tool_args_sha256", &tool_args_sha256)] {
            if x.is_none() {
                return Err(format!("call binding is profiled but {} is missing (§4.2)", k));
            }
        }
    }
    // §5 rule 1 JCS profile, whole object
    check_profile_restrictions(&v, "$")?;
    // 1.6
    if !is_shake_id(&invoker_kid) {
        return Err(format!("invoker_pq_kid {:?} does not match ^shake256:[A-Za-z0-9_-]{{43}}$", invoker_kid));
    }
    for (i, h) in hop_chain.iter().enumerate() {
        if !is_shake_id(h) {
            return Err(format!("hop_chain_digests[{}] {:?} does not match ^shake256:[A-Za-z0-9_-]{{43}}$", i, h));
        }
    }
    if let Some(t) = &tool_args_sha256 {
        if !is_sha256_ref(t) {
            return Err(format!("tool_args_sha256 {:?} does not match ^sha256:[0-9a-f]{{64}}$", t));
        }
    }
    // 1.7
    let (ed_sig, ml_sig) = decode_signatures(&ed_raw, &ml_raw)?;
    // 1.8
    if exp <= iat {
        return Err(format!("exp {} <= iat {}", exp, iat));
    }
    Ok(Envelope {
        value: v,
        invoker_kid,
        hop_chain,
        effective_scope,
        policy_epoch,
        policy_manifest,
        iat,
        exp,
        audience,
        tool_name,
        tool_args_sha256,
        ed_sig,
        ml_sig,
    })
}

struct Grant {
    issuer: String,
    subject: String,
    parent: Option<String>,
    audience: String,
    scope: Vec<String>,
    iat: u64,
    exp: u64,
}

/// Step 5.2 items 2-6 for one grant. Linkage, time and scope containment are
/// checked by the caller.
fn check_grant<'a>(input: &'a Input, i: usize, h_i: &str, text: &str) -> Result<(Grant, &'a TrustEntry), String> {
    let at = |e: String| format!("Grant_{} ({}): {}", i, h_i, e);
    // 2. structure
    let g = json::parse(text).map_err(|e| at(format!("does not parse: {}", e)))?;
    let (ed_raw, ml_raw) = check_object_and_signatures(&g).map_err(at)?;
    req_str(&g, "pq_profile").map_err(at)?;
    match req_str(&g, "record_type").map_err(at)? {
        "session_grant" => {}
        other => return Err(at(format!("record_type {:?} != \"session_grant\"", other))),
    }
    req_str(&g, "suite_id").map_err(at)?;
    req_str(&g, "grant_id").map_err(at)?;
    req_int(&g, "hop_index").map_err(at)?;
    let issuer = req_str(&g, "issuer_pq_kid").map_err(at)?.to_string();
    let subject = req_str(&g, "subject_pq_kid").map_err(at)?.to_string();
    let parent = match g.get("parent_grant_digest") {
        None => return Err(at("missing member parent_grant_digest".into())),
        Some(Value::Null) => None,
        Some(Value::String(s)) if is_shake_id(s) => Some(s.clone()),
        Some(_) => return Err(at("parent_grant_digest must be null or a hop-digest string".into())),
    };
    let audience = req_str(&g, "audience").map_err(at)?.to_string();
    let scope = req_str_array(&g, "granted_scope").map_err(at)?;
    let pe = req_int(&g, "policy_epoch").map_err(at)?;
    let pm = req_str(&g, "policy_manifest_sha256").map_err(at)?.to_string();
    let iat = req_int(&g, "iat").map_err(at)?;
    let exp = req_int(&g, "exp").map_err(at)?;
    check_profile_restrictions(&g, "$").map_err(at)?;
    let (ed_sig, ml_sig) = decode_signatures(&ed_raw, &ml_raw).map_err(at)?;
    if exp <= iat {
        return Err(at(format!("exp {} <= iat {}", exp, iat)));
    }
    // 3. hop digest over JCS of the whole parsed grant, signatures included
    let full = jcs::serialize(&g, NumberPolicy::DraftUint).map_err(at)?;
    let digest = format!("shake256:{}", b64::encode(&shake256_32(&[full.as_bytes()])));
    if digest != h_i {
        return Err(at(format!("recomputed digest {} != H_{}", digest, i)));
    }
    // 3b. the served octets must BE that JCS serialization (-02 §4.3 rule 3 recomputes H_i over the
    //     response bytes; rule 1 defines it over JCS(Grant_i); both hold only for canonical octets).
    if full != text {
        return Err(at("served grant octets are not the JCS serialization of the grant".into()));
    }
    // 4. issuer and signatures
    let entry = input
        .trust_bundle
        .iter()
        .find(|e| e.kid == issuer)
        .ok_or_else(|| at(format!("issuer_pq_kid {} is not in the trust bundle", issuer)))?;
    let u = jcs::serialize(&without_signatures(&g), NumberPolicy::DraftUint).map_err(at)?;
    verify_hybrid(entry, &preimage(&u), &ed_sig, &ml_sig).map_err(|e| at(format!("grant signature: {}", e)))?;
    // 5. policy
    let (ap_epoch, ap_manifest) = input.active_policy.as_ref().unwrap();
    if pe != *ap_epoch || pm != *ap_manifest {
        return Err(at("policy_epoch/policy_manifest_sha256 differ from active_policy".into()));
    }
    // 6. time window of the grant itself (-02 §5 rule 5 applies to "every envelope and SessionGrant")
    if input.verification_time_unix > exp as i128 + SKEW {
        return Err(at(format!("evicted: verification_time {} > exp+60 = {}", input.verification_time_unix, exp as i128 + SKEW)));
    }
    if input.verification_time_unix < iat as i128 - SKEW {
        return Err(at(format!("not yet valid: verification_time {} < iat-60 = {}", input.verification_time_unix, iat as i128 - SKEW)));
    }
    Ok((Grant { issuer, subject, parent, audience, scope, iat, exp }, entry))
}

fn step5_chain(input: &Input, env: &Envelope, invoker_entry: &TrustEntry) -> Result<(), String> {
    if env.hop_chain.is_empty() {
        let aud = env.audience.as_deref().ok_or("k = 1 but the envelope carries no audience to look up a root authority for")?;
        if !invoker_entry.root_for_audiences.iter().any(|a| a == aud) {
            return Err(format!("k = 1: invoker is not a configured root for audience {:?}", aud));
        }
        return Ok(());
    }
    let mut prev: Option<(Grant, &str)> = None;
    for (idx, h_i) in env.hop_chain.iter().enumerate() {
        let i = idx + 1;
        // 1. resolvable
        let text = input
            .grants
            .iter()
            .find(|(k, _)| k == h_i)
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| format!("H_{} {} is unresolvable", i, h_i))?;
        let (g, issuer_entry) = check_grant(input, i, h_i, text)?;
        match &prev {
            None => {
                // 7. root linkage
                if g.parent.is_some() {
                    return Err("Grant_1.parent_grant_digest is not null".into());
                }
                if !issuer_entry.root_for_audiences.iter().any(|a| *a == g.audience) {
                    return Err(format!("Grant_1 issuer is not a configured root for audience {:?}", g.audience));
                }
            }
            Some((p, h_prev)) => {
                // 7. linkage
                if g.parent.as_deref() != Some(*h_prev) {
                    return Err(format!("Grant_{}.parent_grant_digest != H_{}", i, i - 1));
                }
                if g.issuer != p.subject {
                    return Err(format!("Grant_{}.issuer_pq_kid != Grant_{}.subject_pq_kid", i, i - 1));
                }
                // 8. time containment
                if !(p.iat <= g.iat && g.iat < g.exp && g.exp <= p.exp) {
                    return Err(format!("Grant_{} [{}, {}] not inside Grant_{} [{}, {}]", i, g.iat, g.exp, i - 1, p.iat, p.exp));
                }
                // 9. scope containment
                scope::contains(&p.scope, &g.scope).map_err(|e| format!("granted_scope_{} does not contain granted_scope_{}: {}", i - 1, i, e))?;
            }
        }
        prev = Some((g, h_i.as_str()));
    }
    let (last, _) = prev.unwrap();
    if last.subject != env.invoker_kid {
        return Err("Grant_{k-1}.subject_pq_kid != invoker_pq_kid".into());
    }
    scope::contains(&last.scope, &env.effective_scope).map_err(|e| format!("granted_scope_{{k-1}} does not contain effective_scope: {}", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_regexes() {
        assert!(is_shake_id("shake256:Qt3Mq24FBMFRRMWa99aWzTaVje903FhKHP9jGUmtfsg"));
        assert!(!is_shake_id("shake256:Qt3Mq24FBMFRRMWa99aWzTaVje903FhKHP9jGUmtfs"));
        assert!(!is_shake_id("shake256:Qt3Mq24FBMFRRMWa99aWzTaVje903FhKHP9jGUmtfsg="));
        assert!(!is_shake_id("shake256:Qt3Mq24FBMFRRMWa99aWzTaVje903FhKHP9jGUmtf+g"));
        assert!(!is_shake_id("SHAKE256:Qt3Mq24FBMFRRMWa99aWzTaVje903FhKHP9jGUmtfsg"));
        assert!(is_sha256_ref("sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"));
        assert!(!is_sha256_ref("sha256:44136FA355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"));
        assert!(!is_sha256_ref("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"));
    }
}
