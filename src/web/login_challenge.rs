//! Challenge-response admin login: single-use nonce store and PBKDF2 key cache.
//!
//! The passcode never crosses the wire. The client derives
//! `key = PBKDF2-HMAC-SHA256(passcode, salt, iterations)` and sends
//! `proof = hex(HMAC-SHA256(key, nonce))`. Nothing here is ever logged.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// PBKDF2 iteration count advertised to clients.
pub(crate) const ADMIN_LOGIN_PBKDF2_ITERATIONS: u32 = 20_000;
/// Nonce lifetime.
pub(crate) const LOGIN_NONCE_TTL: Duration = Duration::from_secs(60);
/// Max outstanding nonces.
pub(crate) const LOGIN_NONCE_MAX: usize = 256;

/// Bounded in-memory map of outstanding login nonces.
#[derive(Default)]
pub(crate) struct LoginChallengeStore {
    issued: HashMap<String, Instant>,
}

impl LoginChallengeStore {
    /// Mint a nonce at `now`, evicting expired then oldest entries to stay bounded.
    pub(crate) fn issue(&mut self, now: Instant) -> String {
        self.issued
            .retain(|_, t| now.saturating_duration_since(*t) < LOGIN_NONCE_TTL);
        while self.issued.len() >= LOGIN_NONCE_MAX {
            let Some(oldest) = self
                .issued
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.issued.remove(&oldest);
        }
        let nonce = crate::util::generate_random_hex(16);
        self.issued.insert(nonce.clone(), now);
        nonce
    }

    /// Consume `nonce`; true only if it was outstanding and unexpired.
    pub(crate) fn consume(&mut self, nonce: &str, now: Instant) -> bool {
        match self.issued.remove(nonce) {
            Some(t) => now.saturating_duration_since(t) < LOGIN_NONCE_TTL,
            None => false,
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.issued.len()
    }
}

/// Cached derived key keyed by salt (recomputed when salt changes).
#[derive(Default)]
pub(crate) struct LoginKeyCache {
    entry: Option<([u8; 16], [u8; 32])>,
}

impl LoginKeyCache {
    pub(crate) fn key_for(&mut self, passcode: &str, salt: [u8; 16]) -> [u8; 32] {
        if let Some((s, k)) = &self.entry {
            if *s == salt {
                return *k;
            }
        }
        let k = crate::util::pbkdf2_hmac_sha256(
            passcode.as_bytes(),
            &salt,
            ADMIN_LOGIN_PBKDF2_ITERATIONS,
        );
        self.entry = Some((salt, k));
        k
    }
}

/// Expected proof hex for `nonce` under `key`.
pub(crate) fn expected_proof(key: &[u8; 32], nonce: &str) -> String {
    crate::util::hex_lower(&crate::util::hmac_sha256(key, nonce.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_is_single_use() {
        let mut s = LoginChallengeStore::default();
        let now = Instant::now();
        let n = s.issue(now);
        assert_eq!(n.len(), 32);
        assert!(s.consume(&n, now));
        assert!(!s.consume(&n, now));
        assert!(!s.consume("deadbeef", now));
    }

    #[test]
    fn nonce_expires_after_ttl() {
        let mut s = LoginChallengeStore::default();
        let now = Instant::now();
        let n = s.issue(now);
        assert!(!s.consume(&n, now + LOGIN_NONCE_TTL));
        let n2 = s.issue(now);
        assert!(s.consume(&n2, now + LOGIN_NONCE_TTL - Duration::from_secs(1)));
    }

    #[test]
    fn store_is_bounded_and_evicts_expired_then_oldest() {
        let mut s = LoginChallengeStore::default();
        let t0 = Instant::now();
        let first = s.issue(t0);
        for i in 1..LOGIN_NONCE_MAX {
            s.issue(t0 + Duration::from_millis(i as u64));
        }
        assert_eq!(s.len(), LOGIN_NONCE_MAX);
        let later = t0 + Duration::from_secs(1);
        s.issue(later);
        assert_eq!(s.len(), LOGIN_NONCE_MAX);
        assert!(!s.consume(&first, later), "oldest evicted");
        let far = t0 + Duration::from_secs(120);
        s.issue(far);
        assert_eq!(s.len(), 1, "expired evicted first");
    }

    #[test]
    fn key_cache_recomputes_on_salt_change() {
        let mut c = LoginKeyCache::default();
        let k1 = c.key_for("pw", [1; 16]);
        assert_eq!(k1, c.key_for("pw", [1; 16]));
        assert_ne!(k1, c.key_for("pw", [2; 16]));
    }

    #[test]
    fn proof_matches_client_helper() {
        let salt = [7u8; 16];
        let mut c = LoginKeyCache::default();
        let key = c.key_for("secret", salt);
        let nonce = "00112233445566778899aabbccddeeff";
        assert_eq!(
            expected_proof(&key, nonce),
            crate::util::compute_login_proof(
                "secret",
                &crate::util::hex_lower(&salt),
                nonce,
                ADMIN_LOGIN_PBKDF2_ITERATIONS
            )
        );
    }
}
