//! Strict RFC 8259 JSON parser.
//!
//! * rejects duplicate member names in any object at any depth (names are
//!   compared after unescaping, so `"a"` and `"a"` collide);
//! * keeps every number's lexical form untouched;
//! * decodes `\uXXXX` escapes, combining surrogate pairs and rejecting lone
//!   surrogates (they cannot be represented in UTF-8 and JCS cannot emit them);
//! * rejects a leading BOM, trailing garbage, raw control characters inside
//!   strings, and anything RFC 8259 does not allow (trailing commas, leading
//!   zeros, `+1`, `.5`, `NaN`, single quotes, comments ...).

use std::collections::HashSet;

/// Maximum nesting depth accepted (protects the recursive parser's stack).
pub const MAX_DEPTH: usize = 256;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// The exact lexeme as it appeared in the input, e.g. `1e3`, `-0`, `10.50`.
    Number(String),
    String(String),
    Array(Vec<Value>),
    /// Members in received order. Names are unique (enforced by the parser).
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Object(m) => m.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
}

/// 2^53 - 1
pub const MAX_SAFE: u64 = 9_007_199_254_740_991;

/// The draft's "integer": a lexeme with no sign, no fraction, no exponent, no
/// leading zero, and a value in [0, 2^53 - 1].
pub fn strict_uint(lexeme: &str) -> Option<u64> {
    let b = lexeme.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    if b.len() > 16 {
        return None;
    }
    let v: u64 = lexeme.parse().ok()?;
    if v > MAX_SAFE {
        None
    } else {
        Some(v)
    }
}

pub fn parse(text: &str) -> Result<Value, String> {
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    if text.starts_with('\u{feff}') {
        return Err("byte order mark before JSON text".into());
    }
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(format!("trailing data at byte {}", p.i));
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{} at byte {}", what, self.i))
    }
    fn lit(&mut self, word: &str, v: Value) -> Result<Value, String> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            self.err("invalid literal")
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return self.err("nesting too deep");
        }
        match self.peek() {
            None => self.err("unexpected end of input"),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.lit("true", Value::Bool(true)),
            Some(b'f') => self.lit("false", Value::Bool(false)),
            Some(b'n') => self.lit("null", Value::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            Some(_) => self.err("unexpected character"),
        }
    }
    fn object(&mut self, depth: usize) -> Result<Value, String> {
        self.i += 1; // '{'
        let mut members: Vec<(String, Value)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return self.err("expected member name");
            }
            let name = self.string()?;
            if !seen.insert(name.clone()) {
                return Err(format!("duplicate member name {:?} at byte {}", name, self.i));
            }
            self.ws();
            if self.peek() != Some(b':') {
                return self.err("expected ':'");
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth + 1)?;
            members.push((name, v));
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Object(members));
                }
                _ => return self.err("expected ',' or '}'"),
            }
        }
    }
    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.i += 1; // '['
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Array(items));
                }
                _ => return self.err("expected ',' or ']'"),
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.s.len() {
            return self.err("truncated \\u escape");
        }
        let mut v = 0u32;
        for k in 0..4 {
            let c = self.s[self.i + k];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return self.err("bad hex digit in \\u escape"),
            };
            v = v * 16 + d as u32;
        }
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = match self.peek() {
                None => return self.err("unterminated string"),
                Some(c) => c,
            };
            match c {
                b'"' => {
                    self.i += 1;
                    // Input was a &str and we only split at ASCII boundaries.
                    return String::from_utf8(out).map_err(|_| "invalid UTF-8 in string".to_string());
                }
                b'\\' => {
                    self.i += 1;
                    let e = match self.peek() {
                        None => return self.err("truncated escape"),
                        Some(e) => e,
                    };
                    self.i += 1;
                    let ch: char = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..=0xDBFF).contains(&hi) {
                                if !(self.s[self.i..].starts_with(b"\\u")) {
                                    return self.err("lone high surrogate");
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return self.err("high surrogate not followed by low surrogate");
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&hi) {
                                return self.err("lone low surrogate");
                            } else {
                                hi
                            };
                            match char::from_u32(cp) {
                                Some(ch) => ch,
                                None => return self.err("invalid code point"),
                            }
                        }
                        _ => return self.err("invalid escape"),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                0x00..=0x1f => return self.err("unescaped control character in string"),
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }
    fn digits(&mut self) -> usize {
        let start = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        self.i - start
    }
    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.i += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return self.err("leading zero in number");
                }
            }
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return self.err("invalid number"),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return self.err("digit expected after '.'");
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return self.err("digit expected in exponent");
            }
        }
        let lex = std::str::from_utf8(&self.s[start..self.i]).unwrap().to_string();
        Ok(Value::Number(lex))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_rejected_at_any_depth() {
        assert!(parse(r#"{"a":1,"a":1}"#).is_err());
        assert!(parse(r#"{"x":{"b":1,"b":2}}"#).is_err());
        assert!(parse(r#"[{"ok":1},{"c":[{"d":0,"d":0}]}]"#).is_err());
        // escaped spelling of the same name is still a duplicate
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
        // same name in sibling objects is fine
        assert!(parse(r#"[{"a":1},{"a":2}]"#).is_ok());
        assert!(parse(r#"{"a":{"a":1}}"#).is_ok());
    }

    #[test]
    fn number_lexemes_preserved() {
        for lex in ["1795478400", "1795478400.5", "1e3", "-1", "-0", "0", "1E+2", "10.50", "9007199254740992"] {
            let v = parse(lex).unwrap();
            assert_eq!(v, Value::Number(lex.to_string()), "{}", lex);
        }
        for bad in ["01", "+1", ".5", "1.", "1e", "-", "1e+", "NaN", "Infinity", "0x10", "--1"] {
            assert!(parse(bad).is_err(), "{} should fail", bad);
        }
    }

    #[test]
    fn strict_uint_rule() {
        assert_eq!(strict_uint("1795478400"), Some(1795478400));
        assert_eq!(strict_uint("0"), Some(0));
        assert_eq!(strict_uint("9007199254740991"), Some(MAX_SAFE));
        for bad in ["9007199254740992", "1795478400.5", "1e3", "-1", "-0", "01", "", "18446744073709551616"] {
            assert_eq!(strict_uint(bad), None, "{}", bad);
        }
    }

    #[test]
    fn escapes_and_surrogates() {
        let v = parse(r#""\"\\\/\b\f\n\r\téA""#).unwrap();
        assert_eq!(v, Value::String("\"\\/\u{8}\u{c}\n\r\té A".replace(' ', "")));
        let v = parse(r#""😀""#).unwrap();
        assert_eq!(v, Value::String("\u{1F600}".into()));
        let v = parse(r#""😀""#).unwrap();
        assert_eq!(v, Value::String("\u{1F600}".into()));
        // raw non-ASCII passes through
        assert_eq!(parse("\"ñ😀\"").unwrap(), Value::String("ñ😀".into()));
        assert!(parse(r#""\ud83d""#).is_err());
        assert!(parse(r#""\ud83dx""#).is_err());
        assert!(parse(r#""\ude00""#).is_err());
        assert!(parse(r#""\ud83dA""#).is_err());
        assert!(parse(r#""\x41""#).is_err());
        assert!(parse(r#""\u00g1""#).is_err());
        assert!(parse("\"a\u{1}b\"").is_err());
        assert!(parse("\"a\nb\"").is_err());
        assert!(parse("\"abc").is_err());
    }

    #[test]
    fn structure_errors() {
        assert!(parse("").is_err());
        assert!(parse("{} {}").is_err());
        assert!(parse("[1,]").is_err());
        assert!(parse(r#"{"a":1,}"#).is_err());
        assert!(parse("{'a':1}").is_err());
        assert!(parse("\u{feff}{}").is_err());
        assert!(parse("{\u{a0}}").is_err()); // NBSP is not JSON whitespace
        assert!(parse(" \t\r\n{ } \n").is_ok());
        assert!(parse("tru").is_err());
        let deep = "[".repeat(MAX_DEPTH + 2) + &"]".repeat(MAX_DEPTH + 2);
        assert!(parse(&deep).is_err());
    }
}
