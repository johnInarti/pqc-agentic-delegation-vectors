//! RFC 8785 JSON Canonicalization Scheme serializer.
//!
//! Members are sorted by their UTF-16 code units; strings are escaped exactly
//! as ECMAScript `JSON.stringify` does. Numbers are only serialized when the
//! result is certain (see [`NumberPolicy`]); anything else is an error, which
//! the verifier maps to MALFORMED instead of guessing at ECMAScript's
//! Number-to-String algorithm.

use crate::json::{strict_uint, Value, MAX_SAFE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumberPolicy {
    /// Only the draft's integers: lexeme `0|[1-9][0-9]*`, value <= 2^53-1
    /// (-02 §5 rule 1). Used for envelopes, SessionGrants and headers.
    DraftUint,
    /// Any lexeme whose exact value is an integer of magnitude <= 2^53-1
    /// (so `1e3` -> `1000`, `-0` -> `0`, `2.50e1` -> `25`). Used for tool
    /// arguments, which the draft does not restrict.
    SafeInteger,
}

pub fn serialize(v: &Value, policy: NumberPolicy) -> Result<String, String> {
    let mut out = String::new();
    write(v, policy, &mut out)?;
    Ok(out)
}

fn write(v: &Value, policy: NumberPolicy, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(lex) => out.push_str(&number(lex, policy)?),
        Value::String(s) => string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(it, policy, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<&(String, Value)> = members.iter().collect();
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, val)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(k, out);
                out.push(':');
                write(val, policy, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn number(lex: &str, policy: NumberPolicy) -> Result<String, String> {
    match policy {
        NumberPolicy::DraftUint => strict_uint(lex)
            .map(|v| v.to_string())
            .ok_or_else(|| format!("number {} is not an integer in [0, 2^53-1]", lex)),
        NumberPolicy::SafeInteger => exact_safe_integer(lex)
            .map(|v| v.to_string())
            .ok_or_else(|| format!("number {} is not exactly a safe integer; refusing to guess its JCS form", lex)),
    }
}

/// Exact value of a JSON number lexeme when it is an integer with
/// |v| <= 2^53-1; None otherwise. No floating point is involved.
pub fn exact_safe_integer(lex: &str) -> Option<i64> {
    let (neg, rest) = match lex.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, lex),
    };
    let (mant, exp) = match rest.find(['e', 'E']) {
        Some(p) => (&rest[..p], rest[p + 1..].parse::<i64>().ok()?),
        None => (rest, 0i64),
    };
    let (int_part, frac_part) = match mant.find('.') {
        Some(p) => (&mant[..p], &mant[p + 1..]),
        None => (mant, ""),
    };
    let mut digits: String = format!("{}{}", int_part, frac_part);
    let mut e = exp.checked_sub(frac_part.len() as i64)?;
    // strip leading zeros
    let trimmed = digits.trim_start_matches('0').to_string();
    if trimmed.is_empty() {
        return Some(0); // covers -0, 0.0, 0e5 ...
    }
    digits = trimmed;
    // drop trailing zeros into the exponent
    while digits.ends_with('0') {
        digits.pop();
        e += 1;
    }
    if e < 0 {
        return None; // non-zero fractional part
    }
    if digits.len() as i64 + e > 16 {
        return None;
    }
    let mut v: u64 = digits.parse().ok()?;
    for _ in 0..e {
        v = v.checked_mul(10)?;
    }
    if v > MAX_SAFE {
        return None;
    }
    Some(if neg { -(v as i64) } else { v as i64 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn jcs(s: &str) -> Result<String, String> {
        serialize(&parse(s).unwrap(), NumberPolicy::SafeInteger)
    }

    #[test]
    fn sorts_and_strips_whitespace() {
        assert_eq!(jcs(r#" { "b" : [ 1 , true ,null ], "a":{"z":"", "y":false} } "#).unwrap(),
                   r#"{"a":{"y":false,"z":""},"b":[1,true,null]}"#);
        assert_eq!(jcs("{}").unwrap(), "{}");
        assert_eq!(jcs("[]").unwrap(), "[]");
    }

    #[test]
    fn utf16_order_not_utf8_order() {
        // U+1F600 is 0xD83D 0xDE00 in UTF-16, so it sorts BEFORE U+FF61,
        // although its UTF-8 bytes (F0 ..) sort after U+FF61 (EF BD A1).
        let out = jcs("{\"\u{ff61}\":1,\"\u{1F600}\":2}").unwrap();
        assert_eq!(out, "{\"\u{1F600}\":2,\"\u{ff61}\":1}");
        // RFC 8785 §3.2.3 example ordering
        let out = jcs("{\"\u{20ac}\":1,\"\\r\":2,\"\u{fb33}\":3,\"1\":4,\"\u{1f600}\":5,\"\u{80}\":6,\"\u{f6}\":7}").unwrap();
        assert_eq!(out, "{\"\\r\":2,\"1\":4,\"\u{80}\":6,\"\u{f6}\":7,\"\u{20ac}\":1,\"\u{1f600}\":5,\"\u{fb33}\":3}");
    }

    #[test]
    fn string_escaping_like_json_stringify() {
        let out = jcs(r#""\u0000\u0001\u001f \" \\ \/ \b\f\n\r\t \u007f \u2028 é 😀""#).unwrap();
        assert_eq!(out, "\"\\u0000\\u0001\\u001f \\\" \\\\ / \\b\\f\\n\\r\\t \u{7f} \u{2028} é 😀\"");
        // lowercase hex
        assert_eq!(jcs(r#""\u001B""#).unwrap(), r#""\u001b""#);
    }

    #[test]
    fn numbers() {
        assert_eq!(jcs("1795478400").unwrap(), "1795478400");
        assert_eq!(jcs("1e3").unwrap(), "1000");
        assert_eq!(jcs("-0").unwrap(), "0");
        assert_eq!(jcs("2.50e1").unwrap(), "25");
        assert_eq!(jcs("-42").unwrap(), "-42");
        assert_eq!(jcs("9007199254740991").unwrap(), "9007199254740991");
        assert!(jcs("9007199254740992").is_err());
        assert!(jcs("1.5").is_err());
        assert!(jcs("1e-1").is_err());
        assert!(jcs("1e400").is_err());
        // draft policy is stricter
        let d = |s: &str| serialize(&parse(s).unwrap(), NumberPolicy::DraftUint);
        assert_eq!(d("[0,42]").unwrap(), "[0,42]");
        assert!(d("1e3").is_err());
        assert!(d("-1").is_err());
        assert!(d("-0").is_err());
        assert!(d("1795478400.5").is_err());
    }

    #[test]
    fn empty_object_digest_matches_draft() {
        use sha2::{Digest, Sha256};
        let h = Sha256::digest(jcs("{ }").unwrap().as_bytes());
        assert_eq!(crate::hex::encode(&h), "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a");
    }
}
