//! Challenge-response admin login: single-use nonce store and PBKDF2 key cache.
//!
//! The passcode never crosses the wire. The client derives
//! `key = PBKDF2-HMAC-SHA256(passcode, salt, iterations)` and sends
//! `proof = hex(HMAC-SHA256(key, nonce))`. Nothing here is ever logged.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// PBKDF2 iteration count advertised to clients.
pub(crate) const ADMIN_LOGIN_PBKDF2_ITERATIONS: u32 = 20_000;
/// Nonce lifetime.
pub(crate) const LOGIN_NONCE_TTL: Duration = Duration::from_secs(60);
/// Max outstanding nonces globally.
pub(crate) const LOGIN_NONCE_MAX: usize = 256;
/// Max outstanding nonces allowed per canonical peer IP so one client cannot flush others.
pub(crate) const LOGIN_NONCE_MAX_PER_IP: usize = 8;

/// Bounded, per-IP-isolated in-memory map of outstanding login nonces.
#[derive(Default)]
pub(crate) struct LoginChallengeStore {
    issued: HashMap<String, (IpAddr, Instant)>,
}

impl LoginChallengeStore {
    fn evict_oldest_for_ip(&mut self, ip: IpAddr) {
        let Some(oldest) = self
            .issued
            .iter()
            .filter(|(_, (entry_ip, _))| *entry_ip == ip)
            .min_by_key(|(_, (_, t))| *t)
            .map(|(k, _)| k.clone())
        else {
            return;
        };
        self.issued.remove(&oldest);
    }

    fn evict_one_fairly(&mut self) {
        let mut per_ip: HashMap<IpAddr, (usize, Instant, &str)> = HashMap::new();
        for (nonce, (ip, ts)) in &self.issued {
            per_ip
                .entry(*ip)
                .and_modify(|(cnt, oldest_ts, oldest_nonce)| {
                    *cnt += 1;
                    if *ts < *oldest_ts {
                        *oldest_ts = *ts;
                        *oldest_nonce = nonce.as_str();
                    }
                })
                .or_insert((1, *ts, nonce.as_str()));
        }
        let Some(victim) = per_ip
            .into_values()
            .max_by_key(|(cnt, oldest_ts, _)| (*cnt, Reverse(*oldest_ts)))
            .map(|(_, _, nonce)| nonce.to_string())
        else {
            return;
        };
        self.issued.remove(&victim);
    }

    /// Mint a nonce bound to `peer_ip` at `now`, isolating per-IP quotas and evicting fairly.
    pub(crate) fn issue(&mut self, peer_ip: IpAddr, now: Instant) -> String {
        let ip = super::canonical_peer_ip(peer_ip);
        self.issued
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < LOGIN_NONCE_TTL);
        while self
            .issued
            .values()
            .filter(|(entry_ip, _)| *entry_ip == ip)
            .count()
            >= LOGIN_NONCE_MAX_PER_IP
        {
            self.evict_oldest_for_ip(ip);
        }
        while self.issued.len() >= LOGIN_NONCE_MAX {
            self.evict_one_fairly();
        }
        let nonce = crate::util::generate_random_hex(16);
        self.issued.insert(nonce.clone(), (ip, now));
        nonce
    }

    /// Consume `nonce`; true only if it was issued to the same canonical `peer_ip` and unexpired.
    /// Cross-IP guesses return `false` without removing the rightful owner's nonce.
    pub(crate) fn consume(&mut self, nonce: &str, peer_ip: IpAddr, now: Instant) -> bool {
        let ip = super::canonical_peer_ip(peer_ip);
        let Some((stored_ip, _)) = self.issued.get(nonce) else {
            return false;
        };
        if *stored_ip != ip {
            return false;
        }
        match self.issued.remove(nonce) {
            Some((_, t)) => now.saturating_duration_since(t) < LOGIN_NONCE_TTL,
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

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn nonce_is_single_use() {
        let mut s = LoginChallengeStore::default();
        let now = Instant::now();
        let p = ip("192.0.2.10");
        let n = s.issue(p, now);
        assert_eq!(n.len(), 32);
        assert!(s.consume(&n, p, now));
        assert!(!s.consume(&n, p, now));
        assert!(!s.consume("deadbeef", p, now));
    }

    #[test]
    fn nonce_expires_after_ttl() {
        let mut s = LoginChallengeStore::default();
        let now = Instant::now();
        let p = ip("192.0.2.10");
        let n = s.issue(p, now);
        assert!(!s.consume(&n, p, now + LOGIN_NONCE_TTL));
        let n2 = s.issue(p, now);
        assert!(s.consume(&n2, p, now + LOGIN_NONCE_TTL - Duration::from_secs(1)));
    }

    #[test]
    fn store_is_bounded_and_evicts_expired_then_fairly() {
        let mut s = LoginChallengeStore::default();
        let t0 = Instant::now();
        let first_ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        let first = s.issue(first_ip, t0);
        for i in 1..LOGIN_NONCE_MAX {
            let p = IpAddr::V4(std::net::Ipv4Addr::from(
                u32::from(std::net::Ipv4Addr::new(192, 0, 2, 1)) + i as u32,
            ));
            s.issue(p, t0 + Duration::from_millis(i as u64));
        }
        assert_eq!(s.len(), LOGIN_NONCE_MAX);
        let later = t0 + Duration::from_secs(1);
        let extra_ip = ip("198.51.100.1");
        s.issue(extra_ip, later);
        assert_eq!(s.len(), LOGIN_NONCE_MAX);
        assert!(!s.consume(&first, first_ip, later), "oldest evicted");
        let far = t0 + Duration::from_secs(120);
        s.issue(extra_ip, far);
        assert_eq!(s.len(), 1, "expired evicted first");
    }

    #[test]
    fn single_ip_flood_cannot_evict_victim_nonce_and_cross_ip_consume_fails() {
        let mut s = LoginChallengeStore::default();
        let t0 = Instant::now();
        let victim = ip("192.0.2.10");
        let victim_v6_mapped = ip("::ffff:192.0.2.10");
        let attacker = ip("192.0.2.99");

        let victim_nonce = s.issue(victim, t0);
        for i in 0..320u64 {
            s.issue(attacker, t0 + Duration::from_millis(i));
        }
        let attacker_count = s
            .issued
            .values()
            .filter(|(entry_ip, _)| *entry_ip == attacker)
            .count();
        assert_eq!(attacker_count, LOGIN_NONCE_MAX_PER_IP);
        // Cross-IP consume must return false WITHOUT deleting the victim's nonce.
        assert!(!s.consume(&victim_nonce, attacker, t0 + Duration::from_secs(1)));
        // IPv4-mapped IPv6 matches the canonical IPv4 owner and consumes cleanly.
        assert!(s.consume(
            &victim_nonce,
            victim_v6_mapped,
            t0 + Duration::from_secs(1)
        ));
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
