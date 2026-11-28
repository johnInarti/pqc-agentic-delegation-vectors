//! Scope containment (CONFORMANCE.md §2 step 5.2, -02 §4.3 rule 2(e)).
//!
//! A token whose last `:`-separated component is a decimal integer with no
//! leading zeros is a numeric limit named by the rest; every other token is a
//! capability. A token without any `:` is always a capability.
//!
//! A ⊇ B iff
//! * every capability in B is in A (exact string compare, never prefix);
//! * every limit n:v in B has a limit n:w in A with v <= w;
//! * [proposed] every limit named in A is also named in B.

use std::cmp::Ordering;

#[derive(Debug, PartialEq, Eq)]
pub enum Token<'a> {
    Capability(&'a str),
    Limit { name: &'a str, value: &'a str },
}

fn is_decimal_no_leading_zero(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

pub fn classify(tok: &str) -> Token<'_> {
    match tok.rfind(':') {
        Some(p) if is_decimal_no_leading_zero(&tok[p + 1..]) => Token::Limit { name: &tok[..p], value: &tok[p + 1..] },
        _ => Token::Capability(tok),
    }
}

/// Compare two canonical decimal strings (no leading zeros) of any length.
fn cmp_dec(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Returns Ok(()) when A ⊇ B, Err(reason) otherwise.
pub fn contains(a: &[String], b: &[String]) -> Result<(), String> {
    let ta: Vec<Token> = a.iter().map(|s| classify(s)).collect();
    let tb: Vec<Token> = b.iter().map(|s| classify(s)).collect();
    for t in &tb {
        match t {
            Token::Capability(c) => {
                if !ta.iter().any(|x| matches!(x, Token::Capability(y) if y == c)) {
                    return Err(format!("capability {:?} not granted", c));
                }
            }
            Token::Limit { name, value } => {
                let ok = ta.iter().any(|x| match x {
                    Token::Limit { name: n2, value: w } => n2 == name && cmp_dec(value, w) != Ordering::Greater,
                    _ => false,
                });
                if !ok {
                    return Err(format!("limit {}:{} not covered", name, value));
                }
            }
        }
    }
    for t in &ta {
        if let Token::Limit { name, .. } = t {
            if !tb.iter().any(|x| matches!(x, Token::Limit { name: n2, .. } if n2 == name)) {
                return Err(format!("[proposed] limit {:?} dropped from delegated scope", name));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn classification() {
        assert_eq!(classify("mcp:max_rows:100"), Token::Limit { name: "mcp:max_rows", value: "100" });
        assert_eq!(classify("mcp:max_rows:0"), Token::Limit { name: "mcp:max_rows", value: "0" });
        assert_eq!(classify("mcp:max_rows:0100"), Token::Capability("mcp:max_rows:0100"));
        assert_eq!(classify("mcp:max_rows:-1"), Token::Capability("mcp:max_rows:-1"));
        assert_eq!(classify("mcp:max_rows:1e3"), Token::Capability("mcp:max_rows:1e3"));
        assert_eq!(classify("mcp:max_rows:"), Token::Capability("mcp:max_rows:"));
        assert_eq!(classify("mcp:tool:erp.ledger.read"), Token::Capability("mcp:tool:erp.ledger.read"));
        assert_eq!(classify("100"), Token::Capability("100"));
        assert_eq!(classify(":5"), Token::Limit { name: "", value: "5" });
    }

    #[test]
    fn capabilities_exact_not_prefix() {
        assert!(contains(&v(&["mcp:tool:erp.ledger.read"]), &v(&["mcp:tool:erp.ledger.read"])).is_ok());
        assert!(contains(&v(&["mcp:tool:erp.ledger"]), &v(&["mcp:tool:erp.ledger.read"])).is_err());
        assert!(contains(&v(&["mcp:tool:erp.ledger.read"]), &v(&["mcp:tool:erp.ledger"])).is_err());
        assert!(contains(&v(&["a", "b"]), &v(&["b"])).is_ok());
        assert!(contains(&v(&["a"]), &v(&[])).is_ok());
        assert!(contains(&v(&[]), &v(&["a"])).is_err());
    }

    #[test]
    fn limits_integer_compare() {
        let a = v(&["t", "mcp:max_rows:100"]);
        assert!(contains(&a, &v(&["t", "mcp:max_rows:100"])).is_ok());
        assert!(contains(&a, &v(&["t", "mcp:max_rows:99"])).is_ok());
        assert!(contains(&a, &v(&["t", "mcp:max_rows:101"])).is_err());
        // integer, not string, comparison: "9" < "100"
        assert!(contains(&a, &v(&["t", "mcp:max_rows:9"])).is_ok());
        assert!(contains(&v(&["mcp:max_rows:9"]), &v(&["mcp:max_rows:10"])).is_err());
        // very large values do not overflow
        assert!(contains(&v(&["n:99999999999999999999999"]), &v(&["n:99999999999999999999998"])).is_ok());
        assert!(contains(&v(&["n:99999999999999999999998"]), &v(&["n:99999999999999999999999"])).is_err());
        // limit under another name does not cover
        assert!(contains(&v(&["mcp:max_cols:100"]), &v(&["mcp:max_rows:1", "mcp:max_cols:1"])).is_err());
    }

    #[test]
    fn proposed_omitted_limit_rule() {
        // dropping the limit from the delegated scope is a widening
        assert!(contains(&v(&["t", "mcp:max_rows:100"]), &v(&["t"])).is_err());
        // adding a limit not present upstream: B has a limit A lacks -> not covered
        assert!(contains(&v(&["t"]), &v(&["t", "mcp:max_rows:5"])).is_err());
    }
}
