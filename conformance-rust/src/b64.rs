//! Canonical unpadded base64url (RFC 4648 §5), plus hex helpers.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4 + 2) / 3);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        let chars = chunk.len() + 1;
        for k in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize] as char);
        }
    }
    out
}

fn sextet(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    } as u32)
}

/// Decode canonical unpadded base64url. Rejects any character outside the
/// alphabet (including '=', '+', '/', whitespace), a length of 1 mod 4, and
/// non-zero unused trailing bits.
pub fn decode_canonical(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() % 4 == 1 {
        return Err(format!("base64url length {} is impossible", b.len()));
    }
    let mut out = Vec::with_capacity(b.len() * 3 / 4);
    for chunk in b.chunks(4) {
        let mut n = 0u32;
        for (k, &c) in chunk.iter().enumerate() {
            let v = sextet(c).ok_or_else(|| format!("character {:?} not in unpadded base64url alphabet", c as char))?;
            n |= v << (18 - 6 * k);
        }
        let bytes = chunk.len() * 6 / 8; // 4->3, 3->2, 2->1
        for k in 0..bytes {
            out.push((n >> (16 - 8 * k)) as u8);
        }
        let used_bits = chunk.len() * 6;
        let unused = used_bits - bytes * 8;
        if unused > 0 {
            let mask = (1u32 << unused) - 1;
            if (n >> (24 - used_bits)) & mask != 0 {
                return Err("non-zero unused trailing bits (non-canonical base64url)".into());
            }
        }
    }
    Ok(out)
}

/// Decode and require an exact decoded length.
pub fn decode_exact(s: &str, len: usize) -> Result<Vec<u8>, String> {
    let v = decode_canonical(s)?;
    if v.len() != len {
        return Err(format!("decoded length {} != {}", v.len(), len));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_lengths() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n as u8).map(|x| x.wrapping_mul(37).wrapping_add(11)).collect();
            let e = encode(&data);
            assert!(!e.contains('='));
            assert_eq!(decode_canonical(&e).unwrap(), data);
        }
        assert_eq!(encode(&[0u8; 64]).len(), 86);
        assert_eq!(encode(&[0u8; 3309]).len(), 4412);
        assert_eq!(encode(&[0u8; 32]).len(), 43);
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn rejects_non_canonical() {
        assert!(decode_canonical("AA==").is_err()); // padding
        assert!(decode_canonical("AA=").is_err());
        assert!(decode_canonical("A A").is_err()); // whitespace
        assert!(decode_canonical("AA\n").is_err());
        assert!(decode_canonical("+/AA").is_err()); // standard alphabet
        assert!(decode_canonical("A").is_err()); // 1 mod 4
        assert!(decode_canonical("AB").is_err()); // 'B' leaves trailing bits set
        assert_eq!(decode_canonical("AQ").unwrap(), vec![1]);
        assert!(decode_canonical("AAB").is_err()); // trailing 2 bits set
        assert_eq!(decode_canonical("AAE").unwrap(), vec![0, 1]);
        assert!(decode_exact(&encode(&[0u8; 63]), 64).is_err());
        assert!(decode_exact(&encode(&[0u8; 65]), 64).is_err());
        assert!(decode_exact(&encode(&[0u8; 64]), 64).is_ok());
        // a 64-byte value whose 86th char has non-zero trailing bits
        let mut s = encode(&[0u8; 64]);
        s.pop();
        s.push('B');
        assert!(decode_exact(&s, 64).is_err());
    }
}
