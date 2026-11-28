//! End-to-end tests built ONLY from values printed in -02 (§4.1, §4.2, §4.3,
//! §4.4, Appendix A). Nothing here is read from the JavaScript generator.

use fips204::traits::{KeyGen, SerDes, Signer};
use pq_agentic_conformance::verify::{self, derive_kid, preimage, Call, Input, Mode, TrustEntry};
use pq_agentic_conformance::{b64, hex, jcs, json, Verdict};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

/// rnd = 0^32: the FIPS 204 deterministic variant.
struct ZeroRng;
impl RngCore for ZeroRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        d.fill(0)
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> {
        d.fill(0);
        Ok(())
    }
}
impl CryptoRng for ZeroRng {}

/// Fixed non-zero "randomness" for a hedged signature.
struct FixedRng(u8);
impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        self.0 as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 as u64
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        d.fill(self.0)
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> {
        d.fill(self.0);
        Ok(())
    }
}
impl CryptoRng for FixedRng {}

fn seq(start: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = start + i as u8;
    }
    s
}

struct Key {
    ed: ed25519_dalek::SigningKey,
    ml: fips204::ml_dsa_65::PrivateKey,
    ed_pk: [u8; 32],
    ml_pk: Vec<u8>,
    kid: String,
}

fn key(ed_seed: u8, ml_seed: u8) -> Key {
    let ed = ed25519_dalek::SigningKey::from_bytes(&seq(ed_seed));
    let (ml_pk, ml) = fips204::ml_dsa_65::KG::keygen_from_seed(&seq(ml_seed));
    let ml_pk = ml_pk.into_bytes().to_vec();
    let ed_pk = ed.verifying_key().to_bytes();
    let kid = derive_kid(&ed_pk, &ml_pk);
    Key { ed, ml, ed_pk, ml_pk, kid }
}

fn invoker() -> Key {
    key(0x00, 0x20)
}
fn other() -> Key {
    key(0x40, 0x60)
}

fn entry(k: &Key, roots: &[&str]) -> TrustEntry {
    TrustEntry {
        ed25519_pk: k.ed_pk,
        ml_dsa_65_pk: k.ml_pk.clone(),
        root_for_audiences: roots.iter().map(|s| s.to_string()).collect(),
        kid: k.kid.clone(),
    }
}

fn sign_ed(k: &Key, msg: &[u8]) -> String {
    use ed25519_dalek::Signer as _;
    b64::encode(&k.ed.sign(msg).to_bytes())
}
fn sign_ml(k: &Key, msg: &[u8], ctx: &[u8]) -> String {
    b64::encode(&k.ml.try_sign_with_rng(&mut ZeroRng, msg, ctx).unwrap())
}

/// Sign an unsigned JSON object text and return the signed object's JCS text.
fn sign_object(unsigned: &str, k: &Key) -> String {
    let u = json::parse(unsigned).unwrap();
    let pre = preimage(&jcs::serialize(&u, jcs::NumberPolicy::DraftUint).unwrap());
    let ed = sign_ed(k, &pre);
    let ml = sign_ml(k, &pre, &[]);
    with_sigs(unsigned, &ed, &ml)
}

fn with_sigs(unsigned: &str, ed: &str, ml: &str) -> String {
    let body = unsigned.trim().strip_suffix('}').unwrap();
    format!(r#"{},"signatures":{{"ed25519":"{}","ml_dsa_65":"{}"}}}}"#, body, ed, ml)
}

/// A witness serves grants as their JCS octets (CONFORMANCE.md step 5.2 item 3).
fn canon(text: &str) -> String {
    jcs::serialize(&json::parse(text).unwrap(), jcs::NumberPolicy::DraftUint).unwrap()
}

fn hop_digest(grant_text: &str) -> String {
    let v = json::parse(grant_text).unwrap();
    let j = jcs::serialize(&v, jcs::NumberPolicy::DraftUint).unwrap();
    format!("shake256:{}", b64::encode(&verify::shake256_32(&[j.as_bytes()])))
}

const MANIFEST: &str = "9c4b37f6cb2804f06d7f7305bce8366803301b1abc164a3db8f47ee9305a9d6b";
const T: i128 = 1795478520;
const AUD: &str = "mcp://erp-gateway.corp.example/v1";

/// The §4.1 envelope without signatures, pretty-printed in the draft's member order.
fn pos01_unsigned() -> String {
    format!(
        r#"{{
  "pq_profile": "durga-pquip-agentic-v1",
  "suite_id": "HYBRID-ED25519-MLDSA65-SHAKE256",
  "policy_epoch": 42,
  "policy_manifest_sha256": "{MANIFEST}",
  "invoker_pq_kid": "shake256:Qt3Mq24FBMFRRMWa99aWzTaVje903FhKHP9jGUmtfsg",
  "hop_chain_digests": [
    "shake256:RuZtVPq70uO7LyXaMpe3rmw2IoGiGb1wvPqxIBm0J0s",
    "shake256:5heJ6HWZI1ISn4U_Jb4ZyH0bhW1v8IyphEvmlfTHraU"
  ],
  "effective_scope": ["mcp:tool:erp.ledger.read", "mcp:max_rows:100"],
  "clean_context_root": "sha256:d32b15460f85e3674deaf7b30216b1ca6f5cd97a1834959dbf26d53aa90913eb",
  "iat": 1795478400,
  "exp": 1795478700,
  "nonce": "b4f2e8a1-9c3d-4e7b-8a2f-1d5c6e7f8a9b"
}}"#
    )
}

/// Appendix A.1 JCSBytes(U), RFC 8792 folding removed by hand.
const A1_JCS: &str = concat!(
    r#"{"clean_context_root":"sha256:d32b15460f85e3674deaf7b30216b1ca"#,
    r#"6f5cd97a1834959dbf26d53aa90913eb","effective_scope":"#,
    r#"["mcp:tool:erp.ledger.read","mcp:max_rows:100"],"exp":1795478700,"#,
    r#""hop_chain_digests":["shake256:RuZtVPq70uO7LyXaMpe3rmw2IoGiGb1w"#,
    r#"vPqxIBm0J0s","shake256:5heJ6HWZI1ISn4U_Jb4ZyH0bhW1v8IyphEvmlfTH"#,
    r#"raU"],"iat":1795478400,"invoker_pq_kid":"shake256:Qt3Mq24FBMFRR"#,
    r#"MWa99aWzTaVje903FhKHP9jGUmtfsg","nonce":"b4f2e8a1-9c3d-4e7b-8a2"#,
    r#"f-1d5c6e7f8a9b","policy_epoch":42,"policy_manifest_sha256":"#,
    r#""9c4b37f6cb2804f06d7f7305bce8366803301b1abc164a3db8f47ee9305a9d"#,
    r#"6b","pq_profile":"durga-pquip-agentic-v1","suite_id":"#,
    r#""HYBRID-ED25519-MLDSA65-SHAKE256"}"#
);

const ED_SIG_POS01: &str = "O40r8kY_Yy3xFatrWeoLTcBmcxw2eEyHpdBMOVudvUttvedp_a55TUmxc-ircRUrRXNecWOt3FsvEdvHscaZDQ";

fn standalone(envelope_text: String, tb: Vec<TrustEntry>, t: i128) -> Input {
    Input {
        mode: Mode::Standalone,
        envelope_text: Some(envelope_text),
        header_text: None,
        witness_envelopes: vec![],
        verification_time_unix: t,
        trust_bundle: tb,
        active_policy: None,
        grants: vec![],
        call: None,
    }
}

fn pos01_signed() -> String {
    sign_object(&pos01_unsigned(), &invoker())
}

#[test]
fn appendix_a_keys_kid_jcs_and_signatures() {
    let k = invoker();
    assert_eq!(hex::encode(&k.ed_pk), "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
    let mlhex = hex::encode(&k.ml_pk);
    assert!(mlhex.starts_with("01b24276275667002e40e968"), "{}", &mlhex[..24]);
    assert!(mlhex.ends_with("d5aef2362e1ab0f1b"), "{}", &mlhex[mlhex.len() - 24..]);
    assert_eq!(k.kid, "shake256:Qt3Mq24FBMFRRMWa99aWzTaVje903FhKHP9jGUmtfsg");
    assert_eq!(other().kid, "shake256:Q3t0W6caFUBxKIpURq4-OkDmQ6n3LWjQondxkb9ggc8");

    let u = json::parse(&pos01_unsigned()).unwrap();
    let j = jcs::serialize(&u, jcs::NumberPolicy::DraftUint).unwrap();
    assert_eq!(j, A1_JCS);
    assert_eq!(j.len(), 640);
    let pre = preimage(&j);
    assert_eq!(pre.len(), 665);
    assert_eq!(hex::encode(&Sha256::digest(&pre)), "3bf9cd62d2007ae27333d867445602acef921ba398f6502e54422497cb3da512");
    assert_eq!(hex::encode(&pre[..24]), "50512d4147454e5449432d44454c45474154494f4e2d5631");

    assert_eq!(sign_ed(&k, &pre), ED_SIG_POS01);
    let ml = sign_ml(&k, &pre, &[]);
    assert_eq!(ml.len(), 4412);
    assert!(ml.starts_with("RutDY8nyXFdSdRTBQNc7A_s1sKxIjGYiK2SI5Qo1JjcpX0zd"), "{}", &ml[..48]);
    assert!(ml.ends_with("LHXG1ZmgY2foLIbYnqFrM0AAAAAAAAAAAAAAAAABg4UHCQq"), "{}", &ml[ml.len() - 48..]);

    // §4.4 / Appendix A full-envelope digest and Table 1 size
    let full = jcs::serialize(&json::parse(&pos01_signed()).unwrap(), jcs::NumberPolicy::DraftUint).unwrap();
    assert_eq!(hex::encode(&Sha256::digest(full.as_bytes())), "22704037cf91df04f6cb5c55a6a730d01ed117802e4a00f1ae41a9f4042ddd6a");
    eprintln!("pos-01 full JCS envelope: {} bytes (Table 1 says 5,204)", full.len());
    eprintln!("ml-dsa suffix printed in draft has {} chars (says 48)", "LHXG1ZmgY2foLIbYnqFrM0AAAAAAAAAAAAAAAAABg4UHCQq".len());
    eprintln!("ml-dsa prefix printed in draft has {} chars (says 48)", "RutDY8nyXFdSdRTBQNc7A_s1sKxIjGYiK2SI5Qo1JjcpX0zd".len());
}

#[test]
fn standalone_baseline_cases() {
    let tb = vec![entry(&invoker(), &[])];
    let v = |text: String, t: i128| verify::verify(&standalone(text, tb.clone(), t)).0;

    assert_eq!(v(pos01_signed(), T), Verdict::Valid); // pos-01
    assert_eq!(v(pos01_signed(), 1795478760), Verdict::Valid); // pos-02 exp+60
    assert_eq!(v(pos01_signed(), 1795478761), Verdict::Expired); // neg-06
    assert_eq!(v(pos01_signed(), 1795478339), Verdict::Expired); // iat-61
    assert_eq!(v(pos01_signed(), 1795478340), Verdict::Valid); // iat-60

    // non-canonical received serialization is still VALID (s-01)
    let pretty = {
        let u = pos01_unsigned();
        let pre = preimage(&jcs::serialize(&json::parse(&u).unwrap(), jcs::NumberPolicy::DraftUint).unwrap());
        let k = invoker();
        format!(
            "{}  ,\n \"signatures\" : {{ \"ml_dsa_65\" : \"{}\", \"ed25519\":\"{}\" }} \n}}\n",
            u.trim().strip_suffix('}').unwrap(),
            sign_ml(&k, &pre, &[]),
            sign_ed(&k, &pre)
        )
    };
    assert_eq!(v(pretty, T), Verdict::Valid);

    // neg-01 / neg-02: a signature stripped
    let s = pos01_signed();
    let ml_only = s.replace(&format!(r#""ed25519":"{}","#, ED_SIG_POS01), "");
    assert_eq!(v(ml_only, T), Verdict::Malformed);
    let start = s.find(r#","ml_dsa_65":""#).unwrap();
    let end = s[start + 1..].find('}').unwrap() + start + 1;
    let ed_only = format!("{}{}", &s[..start], &s[end..]);
    assert_eq!(v(ed_only, T), Verdict::Malformed);

    // neg-03: scope mutated after signing
    assert_eq!(v(s.replace("mcp:max_rows:100", "mcp:max_rows:1000"), T), Verdict::SignatureInvalid);
    // neg-10: suite_id rewritten
    assert_eq!(v(s.replace("HYBRID-ED25519-MLDSA65-SHAKE256", "Ed25519"), T), Verdict::SignatureInvalid);
    // neg-08: padding
    assert_eq!(v(s.replace(ED_SIG_POS01, &format!("{}==", ED_SIG_POS01)), T), Verdict::Malformed);
    // non-canonical trailing bits on the ed25519 signature (last char 'Q' -> 'R')
    let bad_bits = ED_SIG_POS01.replace("HscaZDQ", "HscaZDR");
    assert_eq!(v(s.replace(ED_SIG_POS01, &bad_bits), T), Verdict::Malformed);
    // neg-09: exp == iat (signed, so only step 1.8 fails)
    let neg09 = sign_object(&pos01_unsigned().replace("1795478700", "1795478400"), &invoker());
    assert_eq!(v(neg09, T), Verdict::Malformed);
    // integer rule
    let pos01_ml = {
        let v = json::parse(&s).unwrap();
        v.get("signatures").unwrap().get("ml_dsa_65").unwrap().as_str().unwrap().to_string()
    };
    for bad in ["1795478400.5", "-1", "9007199254740992", "1.7954784e9"] {
        // cannot be signed (no JCS form); attach pos-01's signatures, step 1 must fail first
        let t = with_sigs(&pos01_unsigned().replace("\"iat\": 1795478400", &format!("\"iat\": {}", bad)), ED_SIG_POS01, &pos01_ml);
        assert_eq!(v(t, T), Verdict::Malformed, "{}", bad);
    }
    // duplicate member (even with identical value)
    let dup = s.replacen("\"nonce\"", "\"nonce\":\"x\",\"nonce\"", 1);
    assert_eq!(v(dup, T), Verdict::Malformed);
    // duplicate inside signatures
    let dup2 = s.replacen("\"ed25519\"", &format!("\"ed25519\":\"{}\",\"ed25519\"", ED_SIG_POS01), 1);
    assert_eq!(v(dup2, T), Verdict::Malformed);
    // legacy members
    assert_eq!(v(s.replacen("{", "{\"sig\":\"x\",", 1), T), Verdict::Malformed);
    assert_eq!(v(s.replacen("{", "{\"signature\":{},", 1), T), Verdict::Malformed);

    // neg-04: ml_dsa_65 signed by the unrelated key
    let u = pos01_unsigned();
    let pre = preimage(&jcs::serialize(&json::parse(&u).unwrap(), jcs::NumberPolicy::DraftUint).unwrap());
    let neg04 = with_sigs(&u, &sign_ed(&invoker(), &pre), &sign_ml(&other(), &pre, &[]));
    assert_eq!(v(neg04, T), Verdict::SignatureInvalid);
    // neg-11: non-empty ctx
    let neg11 = with_sigs(&u, &sign_ed(&invoker(), &pre), &sign_ml(&invoker(), &pre, b"PQ-AGENTIC-DELEGATION-V1"));
    assert_eq!(v(neg11, T), Verdict::SignatureInvalid);
    // hedged ML-DSA-65 accepted
    let hedged = b64::encode(&invoker().ml.try_sign_with_rng(&mut FixedRng(0xa5), &pre, &[]).unwrap());
    assert_ne!(hedged, sign_ml(&invoker(), &pre, &[]));
    assert_eq!(v(with_sigs(&u, &sign_ed(&invoker(), &pre), &hedged), T), Verdict::Valid);

    // neg-05: kid derived with keys reversed -> KID_MISMATCH before any signature check
    let k = invoker();
    let rev = format!("shake256:{}", b64::encode(&verify::shake256_32(&[&k.ml_pk, &k.ed_pk])));
    let neg05 = sign_object(&u.replace("shake256:Qt3Mq24FBMFRRMWa99aWzTaVje903FhKHP9jGUmtfsg", &rev), &invoker());
    assert_eq!(v(neg05, T), Verdict::KidMismatch);
}

#[test]
fn receipt_ref_mode() {
    let tb = vec![entry(&invoker(), &[])];
    let canonical = jcs::serialize(&json::parse(&pos01_signed()).unwrap(), jcs::NumberPolicy::DraftUint).unwrap();
    let uri = "https://witness.corp.example/v1/envelopes/22704037cf91df04";
    let mk = |served: &str, sha: &str| Input {
        mode: Mode::Standalone,
        envelope_text: None,
        header_text: Some(format!(r#"{{"pq_profile":"durga-pquip-agentic-v1","receipt_ref":{{"uri":"{}","sha256":"{}"}}}}"#, uri, sha)),
        witness_envelopes: vec![(uri.to_string(), served.to_string())],
        verification_time_unix: T,
        trust_bundle: tb.clone(),
        active_policy: None,
        grants: vec![],
        call: None,
    };
    let sha = hex::encode(&Sha256::digest(canonical.as_bytes()));
    assert_eq!(verify::verify(&mk(&canonical, &sha)).0, Verdict::Valid);
    // wrong digest
    let wrong = format!("{}0", &sha[..63]);
    assert_eq!(verify::verify(&mk(&canonical, &wrong)).0, Verdict::Malformed);
    // uppercase digest
    assert_eq!(verify::verify(&mk(&canonical, &sha.to_uppercase())).0, Verdict::Malformed);
    // non-canonical served octets whose own SHA-256 is in the header
    let pretty = format!("{}\n", canonical);
    let psha = hex::encode(&Sha256::digest(pretty.as_bytes()));
    assert_eq!(verify::verify(&mk(&pretty, &psha)).0, Verdict::Malformed);
}

// ---------------------------------------------------------------------------
// PEP mode: Grant_1 issued by the "unrelated" key (the §4.3 example issuer)
// to the invoker.
// ---------------------------------------------------------------------------

fn grant_unsigned(issuer: &str, subject: &str, parent: Option<&str>, scope: &[&str], iat: u64, exp: u64, hop: u64) -> String {
    let scope_json: Vec<String> = scope.iter().map(|s| format!("\"{}\"", s)).collect();
    format!(
        r#"{{"pq_profile":"durga-pquip-agentic-v1","record_type":"session_grant","suite_id":"HYBRID-ED25519-MLDSA65-SHAKE256","grant_id":"urn:uuid:7c9e6679-7425-40de-944b-e07fc1f90ae7","hop_index":{hop},"issuer_pq_kid":"{issuer}","subject_pq_kid":"{subject}","parent_grant_digest":{parent},"audience":"{AUD}","granted_scope":[{scope}],"policy_epoch":42,"policy_manifest_sha256":"{MANIFEST}","iat":{iat},"exp":{exp}}}"#,
        parent = parent.map(|p| format!("\"{}\"", p)).unwrap_or("null".into()),
        scope = scope_json.join(",")
    )
}

fn envelope_unsigned(hops: &[String], scope: &[&str], args_sha: &str) -> String {
    let hops_json: Vec<String> = hops.iter().map(|s| format!("\"{}\"", s)).collect();
    let scope_json: Vec<String> = scope.iter().map(|s| format!("\"{}\"", s)).collect();
    format!(
        r#"{{"pq_profile":"durga-pquip-agentic-v1","suite_id":"HYBRID-ED25519-MLDSA65-SHAKE256","policy_epoch":42,"policy_manifest_sha256":"{MANIFEST}","invoker_pq_kid":"{kid}","hop_chain_digests":[{h}],"effective_scope":[{s}],"clean_context_root":"sha256:{z}","iat":1795478400,"exp":1795478700,"nonce":"n-1","audience":"{AUD}","tool_name":"erp.ledger.read","tool_args_sha256":"{args_sha}"}}"#,
        kid = invoker().kid,
        h = hops_json.join(","),
        s = scope_json.join(","),
        z = "0".repeat(64)
    )
}

fn args_sha(text: &str) -> String {
    let j = jcs::serialize(&json::parse(text).unwrap(), jcs::NumberPolicy::SafeInteger).unwrap();
    format!("sha256:{}", hex::encode(&Sha256::digest(j.as_bytes())))
}

struct Pep {
    grants: Vec<(String, String)>,
    tb: Vec<TrustEntry>,
    envelope: String,
    call: Option<Call>,
}

impl Pep {
    fn run(&self) -> (Verdict, String) {
        verify::verify(&Input {
            mode: Mode::Pep,
            envelope_text: Some(self.envelope.clone()),
            header_text: None,
            witness_envelopes: vec![],
            verification_time_unix: T,
            trust_bundle: self.tb.clone(),
            active_policy: Some((42, MANIFEST.to_string())),
            grants: self.grants.clone(),
            call: self.call.clone(),
        })
    }
}

fn call(args: Option<&str>) -> Option<Call> {
    Some(Call {
        pep_audience: AUD.into(),
        tool_name: "erp.ledger.read".into(),
        arguments_present: args.is_some(),
        arguments_text: args.map(str::to_string),
    })
}

fn one_hop(grant_scope: &[&str], eff_scope: &[&str], args_text: &str) -> Pep {
    let root = other();
    let inv = invoker();
    let g1 = sign_object(&grant_unsigned(&root.kid, &inv.kid, None, grant_scope, 1795478400, 1795478700, 1), &root);
    let h1 = hop_digest(&g1);
    let env = sign_object(&envelope_unsigned(&[h1.clone()], eff_scope, &args_sha(args_text)), &inv);
    Pep { grants: vec![(h1, canon(&g1))], tb: vec![entry(&root, &[AUD]), entry(&inv, &[])], envelope: env, call: call(Some(args_text)) }
}

const SCOPE: &[&str] = &["mcp:tool:erp.ledger.read", "mcp:max_rows:100"];
const ARGS: &str = r#"{"account":"4000","limit":50}"#;

#[test]
fn pep_one_grant() {
    let p = one_hop(SCOPE, SCOPE, ARGS);
    assert_eq!(p.run().0, Verdict::Valid, "{}", p.run().1);

    // narrower limit is fine; wider is not; dropping it is not [proposed]
    assert_eq!(one_hop(SCOPE, &["mcp:tool:erp.ledger.read", "mcp:max_rows:10"], ARGS).run().0, Verdict::Valid);
    assert_eq!(one_hop(SCOPE, &["mcp:tool:erp.ledger.read", "mcp:max_rows:101"], ARGS).run().0, Verdict::PolicyOrGrantInvalid);
    assert_eq!(one_hop(SCOPE, &["mcp:tool:erp.ledger.read"], ARGS).run().0, Verdict::PolicyOrGrantInvalid);
    // prefix is not containment
    assert_eq!(
        one_hop(&["mcp:tool:erp.ledger", "mcp:max_rows:100"], SCOPE, ARGS).run().0,
        Verdict::PolicyOrGrantInvalid
    );

    // call binding
    let mut q = one_hop(SCOPE, SCOPE, ARGS);
    q.call = call(Some(r#" { "limit" : 50 , "account":"4000" } "#)); // same JCS
    assert_eq!(q.run().0, Verdict::Valid);
    q.call = call(Some(r#"{"account":"4000","limit":51}"#));
    assert_eq!(q.run().0, Verdict::CallBindingMismatch);
    q.call = call(Some(r#"{"account":"4000","limit":50,"limit":50}"#));
    assert_eq!(q.run().0, Verdict::Malformed);
    let mut c = call(Some(ARGS)).unwrap();
    c.tool_name = "erp.ledger.write".into();
    q.call = Some(c);
    assert_eq!(q.run().0, Verdict::CallBindingMismatch);
    let mut c = call(Some(ARGS)).unwrap();
    c.pep_audience = "mcp://other/v1".into();
    q.call = Some(c);
    assert_eq!(q.run().0, Verdict::AudienceMismatch);

    // omitted arguments == {} ; explicit null != {}
    let mut e = one_hop(SCOPE, SCOPE, "{}");
    e.call = call(None);
    assert_eq!(e.run().0, Verdict::Valid);
    e.call = call(Some("null"));
    assert_eq!(e.run().0, Verdict::CallBindingMismatch);

    // unresolvable grant
    let mut u = one_hop(SCOPE, SCOPE, ARGS);
    u.grants.clear();
    assert_eq!(u.run().0, Verdict::PolicyOrGrantInvalid);
    // non-canonical grant octets: same JCS digest, but not the octets a witness must serve
    let mut n = one_hop(SCOPE, SCOPE, ARGS);
    n.grants[0].1 = format!(" {}\n", n.grants[0].1.replacen(",", " , ", 3));
    assert_eq!(n.run().0, Verdict::PolicyOrGrantInvalid);
    // grant issuer not a root for the audience
    let mut r = one_hop(SCOPE, SCOPE, ARGS);
    r.tb[0].root_for_audiences.clear();
    assert_eq!(r.run().0, Verdict::PolicyOrGrantInvalid);
    // grant issuer unknown
    let mut r = one_hop(SCOPE, SCOPE, ARGS);
    r.tb.remove(0);
    assert_eq!(r.run().0, Verdict::PolicyOrGrantInvalid);
    // call present but envelope lacks call binding members -> MALFORMED
    let inv = invoker();
    let mut m = one_hop(SCOPE, SCOPE, ARGS);
    let unsigned = envelope_unsigned(&[m.grants[0].0.clone()], SCOPE, &args_sha(ARGS));
    let stripped = unsigned.replace(&format!(r#","tool_args_sha256":"{}""#, args_sha(ARGS)), "");
    m.envelope = sign_object(&stripped, &inv);
    assert_eq!(m.run().0, Verdict::Malformed);
    m.call = None; // not profiled: fine
    assert_eq!(m.run().0, Verdict::Valid);
}

#[test]
fn pep_two_grants_and_k1() {
    let root = other();
    let mid = key(0x80, 0xa0);
    let inv = invoker();
    let g1 = sign_object(&grant_unsigned(&root.kid, &mid.kid, None, &["a", "b", "mcp:max_rows:100"], 1795478000, 1795479000, 1), &root);
    let h1 = hop_digest(&g1);
    let mk = |scope2: &[&str], iat2: u64, exp2: u64, parent: &str| {
        let g2 = sign_object(&grant_unsigned(&mid.kid, &inv.kid, Some(parent), scope2, iat2, exp2, 2), &mid);
        let h2 = hop_digest(&g2);
        let env = sign_object(&envelope_unsigned(&[h1.clone(), h2.clone()], &["a", "mcp:max_rows:5"], &args_sha("{}")), &inv);
        Pep {
            grants: vec![(h1.clone(), canon(&g1)), (h2, canon(&g2))],
            tb: vec![entry(&root, &[AUD]), entry(&mid, &[]), entry(&inv, &[])],
            envelope: env,
            call: call(None),
        }
    };
    let ok = mk(&["a", "mcp:max_rows:50"], 1795478400, 1795478700, &h1);
    assert_eq!(ok.run().0, Verdict::Valid, "{}", ok.run().1);
    assert_eq!(mk(&["a", "c", "mcp:max_rows:50"], 1795478400, 1795478700, &h1).run().0, Verdict::PolicyOrGrantInvalid);
    assert_eq!(mk(&["a", "mcp:max_rows:500"], 1795478400, 1795478700, &h1).run().0, Verdict::PolicyOrGrantInvalid);
    assert_eq!(mk(&["a", "mcp:max_rows:50"], 1795477999, 1795478700, &h1).run().0, Verdict::PolicyOrGrantInvalid);
    assert_eq!(mk(&["a", "mcp:max_rows:50"], 1795478400, 1795479001, &h1).run().0, Verdict::PolicyOrGrantInvalid);
    let spliced = "shake256:RuZtVPq70uO7LyXaMpe3rmw2IoGiGb1wvPqxIBm0J0s";
    assert_eq!(mk(&["a", "mcp:max_rows:50"], 1795478400, 1795478700, spliced).run().0, Verdict::PolicyOrGrantInvalid);

    // k = 1: invoker must be root for the envelope audience
    let env = sign_object(&envelope_unsigned(&[], &["a"], &args_sha("{}")), &inv);
    let mut p = Pep { grants: vec![], tb: vec![entry(&inv, &[AUD])], envelope: env, call: call(None) };
    assert_eq!(p.run().0, Verdict::Valid);
    p.tb[0].root_for_audiences = vec!["mcp://elsewhere".into()];
    assert_eq!(p.run().0, Verdict::PolicyOrGrantInvalid);
}

#[test]
fn draft_sizes_report() {
    // Not assertions about the draft: prints measured sizes for the report.
    let root = other();
    let inv = invoker();
    let g = sign_object(&grant_unsigned(&root.kid, &inv.kid, None, SCOPE, 1795478400, 1795478700, 1), &root);
    let gj = jcs::serialize(&json::parse(&g).unwrap(), jcs::NumberPolicy::DraftUint).unwrap();
    eprintln!("§4.3 example grant, signed, JCS: {} bytes (Table 1 says 5,221)", gj.len());
    let base = jcs::serialize(&json::parse(&pos01_signed()).unwrap(), jcs::NumberPolicy::DraftUint).unwrap().len();
    let per = r#","shake256:RuZtVPq70uO7LyXaMpe3rmw2IoGiGb1wvPqxIBm0J0s""#.len();
    eprintln!("1-hop (0 digests): {} bytes (Table 1 says 5,092)", base - 2 * per + 1);
    eprintln!("10-hop (9 digests): {} bytes (Table 1 says 5,652)", base + 7 * per);
}
