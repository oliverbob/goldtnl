//! RFC 6238 TOTP verification (SHA-1, 6 digits, 30s step) for the dashboard
//! 2FA gate. Deliberately minimal: verify-only, no enrollment server.

const STEP: u64 = 30;

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.chars() {
        if c == '=' || c.is_whitespace() {
            continue;
        }
        let up = c.to_ascii_uppercase() as u8;
        let idx = ALPHA.iter().position(|&a| a == up)? as u32;
        acc = (acc << 5) | idx;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn hotp(key: &[u8], counter: u64) -> u32 {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    type H = Hmac<Sha1>;
    let mut msg = [0u8; 8];
    msg.copy_from_slice(&counter.to_be_bytes());
    let mut mac = H::new_from_slice(key).expect("hmac key");
    mac.update(&msg);
    let digest = mac.finalize().into_bytes();
    let off = (digest[19] & 0x0f) as usize;
    let code = ((digest[off] as u32) << 24)
        | ((digest[off + 1] as u32) << 16)
        | ((digest[off + 2] as u32) << 8)
        | (digest[off + 3] as u32);
    code % 1_000_000
}

/// Verify a 6-digit code against the secret, allowing ±1 step of drift.
pub fn verify(secret_b32: &str, code: &str) -> bool {
    let key = match base32_decode(secret_b32) {
        Some(k) if !k.is_empty() => k,
        _ => return false,
    };
    let code: u32 = match code.trim().parse() {
        Ok(c) if code.trim().len() == 6 => c,
        _ => return false,
    };
    let step = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / STEP)
        .unwrap_or(0);
    for drift in [0i64, 1, -1] {
        if hotp(&key, (step as i64 + drift) as u64) == code {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    // "MYSECRET" base32-encoded, for a known-vector sanity check of base32 only.
    #[test]
    fn base32_roundtrip() {
        let k = base32_decode("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(k, b"Hello!");
    }

    #[test]
    fn verify_rejects_garbage() {
        assert!(!verify("JBSWY3DPEHPK3PXP", "000000"));
        assert!(!verify("", "123456"));
    }
}
/// Base32 (RFC 4648, no padding) for otpauth URIs.
pub fn base32_encode(data: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHA[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHA[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}
