//! Persistent HMAC-SHA256 signed Admin login cookies (`idis_admin`) that survive
//! process restarts, upgrades, and on-demand socket-activation wakeups while keeping
//! the signing key strictly out of `idis.yaml` and debug bundles.
//!
//! Cookie wire format: `v1.<jti>.<iat>.<exp>.<sig_hex>`
//! - `jti`: 32 lowercase hex chars (128-bit random session identifier)
//! - `iat`: Unix epoch seconds when issued
//! - `exp`: Unix epoch seconds when expired (`iat + ttl_secs`)
//! - `sig_hex`: 64 lowercase hex chars = `HMAC-SHA256(derived_key, "v1.<jti>.<iat>.<exp>")`
//!
//! Key derivation:
//! - Explicit `--web-admin-token`: binds `SHA256("idis-admin-cookie-v1\0" || host_secret || "\0explicit:" || admin_token)`
//!   so changing the admin password immediately invalidates all previously issued cookies.
//! - Auto-generated admin token (non-loopback without explicit token): binds
//!   `SHA256("idis-admin-cookie-v1\0" || host_secret || "\0auto")` so logged-in browsers stay
//!   authenticated across idle-exit / on-demand socket-activation wakeups.

use crate::util::{
    ct_eq, decode_hex_32, generate_random_hex, hex_lower, hmac_sha256, sha256,
    write_file_atomic_private,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::warn;

const MAX_REVOKED_IDS: usize = 512;
const MAX_CLOCK_SKEW_SECS: u64 = 300;
const MAX_REVOKED_TTL_SECS: u64 = 366 * 86_400;
const COOKIE_VERSION: &str = "v1";
/// Minimum age (seconds since `iat`) before an authenticated admin request rotates the cookie jti.
pub(super) const ADMIN_SESSION_ROTATE_SECS: u64 = 900;
/// Seconds the pre-rotation jti stays accepted (covers in-flight / parallel requests).
pub(super) const ADMIN_SESSION_ROTATE_GRACE_SECS: u64 = 30;
const MAX_GRACE_IDS: usize = 64;

/// A freshly rotated admin cookie plus its remaining lifetime for `Max-Age`.
pub(super) struct RotatedCookie {
    pub(super) cookie: String,
    pub(super) max_age_secs: u64,
}

struct GraceEntry {
    jti: String,
    until: u64,
    exp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RevokedCookieEntry {
    jti: String,
    exp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthStoreDisk {
    secret_hex: String,
    #[serde(default)]
    revoked_before: u64,
    #[serde(default)]
    revoked_ids: Vec<RevokedCookieEntry>,
}

/// Companion `0600` key file path next to `idis.yaml` (never inside `idis.yaml`).
pub(super) fn auth_key_path_for(config_path: Option<&Path>) -> Option<PathBuf> {
    let cfg = config_path?;
    let stem = cfg
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("idis");
    Some(cfg.with_file_name(format!("{stem}.auth.key")))
}

pub(super) struct PersistentAuthStore {
    path: Option<PathBuf>,
    secret_bytes: [u8; 32],
    secret_hex: String,
    revoked_before: u64,
    revoked_ids: Vec<RevokedCookieEntry>,
    // In-memory only: a restart loses the grace list, so a just-rotated old cookie simply stays
    // valid until its `exp` unless revoked (acceptable; the absolute lifetime is unchanged).
    grace_ids: Vec<GraceEntry>,
    rotate_secs: u64,
    grace_secs: u64,
}

fn rotation_timing(admin_token: Option<&str>, default: (u64, u64)) -> (u64, u64) {
    #[cfg(debug_assertions)]
    {
        // Test-only knob (debug builds): `IDIS_TEST_ADMIN_ROTATE=<rotate>,<grace>,<admin_token>`
        // applies only to the server whose admin token matches, so parallel tests are unaffected.
        if let Ok(v) = std::env::var("IDIS_TEST_ADMIN_ROTATE") {
            let parts: Vec<&str> = v.splitn(3, ',').collect();
            if let [r, g, tok] = parts[..] {
                if let (Ok(r), Ok(g), true) =
                    (r.parse::<u64>(), g.parse::<u64>(), admin_token == Some(tok))
                {
                    return (r, g);
                }
            }
        }
    }
    let _ = admin_token;
    default
}

impl PersistentAuthStore {
    pub(super) fn load_or_create(path: Option<PathBuf>, now: u64) -> Self {
        if let Some(ref p) = path {
            crate::user_config::sweep_stale_tmp_files(p);
            if let Ok(raw) = fs::read_to_string(p) {
                if let Ok(mut disk) = serde_json::from_str::<AuthStoreDisk>(&raw) {
                    if let Some(bytes) = decode_hex_32(&disk.secret_hex) {
                        disk.revoked_ids.retain(|e| e.exp > now);
                        return Self {
                            path,
                            secret_bytes: bytes,
                            secret_hex: disk.secret_hex.to_ascii_lowercase(),
                            revoked_before: disk.revoked_before,
                            revoked_ids: disk.revoked_ids,
                            grace_ids: Vec::new(),
                            rotate_secs: ADMIN_SESSION_ROTATE_SECS,
                            grace_secs: ADMIN_SESSION_ROTATE_GRACE_SECS,
                        };
                    }
                }
                warn!(
                    "Ignoring unreadable/corrupt auth key file {}; generating a fresh cookie signing key",
                    p.display()
                );
            }
        }
        let (secret_hex, secret_bytes) = generate_secret_32();
        let store = Self {
            path,
            secret_bytes,
            secret_hex,
            revoked_before: 0,
            revoked_ids: Vec::new(),
            grace_ids: Vec::new(),
            rotate_secs: ADMIN_SESSION_ROTATE_SECS,
            grace_secs: ADMIN_SESSION_ROTATE_GRACE_SECS,
        };
        store.persist();
        store
    }

    /// Stable per-install 16-byte salt for the admin login PBKDF2 (not secret-revealing).
    pub(super) fn login_salt(&self) -> [u8; 16] {
        let mac = hmac_sha256(&self.secret_bytes, b"idis-admin-login-salt-v1");
        let mut out = [0u8; 16];
        out.copy_from_slice(&mac[..16]);
        out
    }

    fn derive_signing_key(&self, admin_token: Option<&str>, admin_token_explicit: bool) -> [u8; 32] {
        let mut material = Vec::with_capacity(96);
        material.extend_from_slice(b"idis-admin-cookie-v1\0");
        material.extend_from_slice(&self.secret_bytes);
        if admin_token_explicit {
            if let Some(tok) = admin_token {
                material.extend_from_slice(b"\0explicit:");
                material.extend_from_slice(tok.as_bytes());
                return sha256(&material);
            }
        }
        material.extend_from_slice(b"\0auto");
        sha256(&material)
    }

    pub(super) fn issue_admin_cookie(
        &self,
        now: u64,
        ttl_secs: u64,
        admin_token: Option<&str>,
        admin_token_explicit: bool,
    ) -> String {
        let jti = generate_random_hex(16);
        let ttl = ttl_secs.max(1);
        let exp = now.saturating_add(ttl);
        let payload = format!("{COOKIE_VERSION}.{jti}.{now}.{exp}");
        let key = self.derive_signing_key(admin_token, admin_token_explicit);
        let sig = hex_lower(&hmac_sha256(&key, payload.as_bytes()));
        format!("{payload}.{sig}")
    }

    pub(super) fn verify_admin_cookie(
        &mut self,
        token: &str,
        now: u64,
        max_ttl_secs: u64,
        admin_token: Option<&str>,
        admin_token_explicit: bool,
    ) -> bool {
        let Some(parsed) = parse_signed_cookie(token) else {
            return false;
        };
        if parsed.exp <= parsed.iat {
            return false;
        }
        if parsed.iat > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return false;
        }
        let effective_exp = parsed
            .exp
            .min(parsed.iat.saturating_add(max_ttl_secs.max(1)));
        if now >= effective_exp {
            return false;
        }
        if parsed.iat < self.revoked_before {
            return false;
        }
        self.sweep_grace(now);
        self.revoked_ids.retain(|e| e.exp > now);
        if self.revoked_ids.iter().any(|e| e.jti == parsed.jti) {
            return false;
        }
        let key = self.derive_signing_key(admin_token, admin_token_explicit);
        let expected_sig = hex_lower(&hmac_sha256(&key, parsed.payload.as_bytes()));
        ct_eq(parsed.sig, &expected_sig)
    }

    /// Verify `token` and, when valid and older than the rotation interval, mint a replacement
    /// with a fresh jti, `iat = now` and the SAME `exp` (never extends the session). The old jti
    /// moves to the grace list under the same lock, so concurrent requests rotate only once.
    pub(super) fn verify_and_rotate(
        &mut self,
        token: &str,
        now: u64,
        max_ttl_secs: u64,
        admin_token: Option<&str>,
        admin_token_explicit: bool,
    ) -> (bool, Option<RotatedCookie>) {
        if !self.verify_admin_cookie(token, now, max_ttl_secs, admin_token, admin_token_explicit) {
            return (false, None);
        }
        let Some(parsed) = parse_signed_cookie(token) else {
            return (false, None);
        };
        let (rotate_secs, grace_secs) =
            rotation_timing(admin_token, (self.rotate_secs, self.grace_secs));
        let effective_exp = parsed
            .exp
            .min(parsed.iat.saturating_add(max_ttl_secs.max(1)));
        let due = now.saturating_sub(parsed.iat) >= rotate_secs;
        if !due || self.grace_ids.iter().any(|g| g.jti == parsed.jti) || effective_exp <= now {
            return (true, None);
        }
        let jti = generate_random_hex(16);
        let payload = format!("{COOKIE_VERSION}.{jti}.{now}.{effective_exp}");
        let key = self.derive_signing_key(admin_token, admin_token_explicit);
        let sig = hex_lower(&hmac_sha256(&key, payload.as_bytes()));
        self.grace_ids.push(GraceEntry {
            jti: parsed.jti.to_string(),
            until: now.saturating_add(grace_secs),
            exp: effective_exp,
        });
        if self.grace_ids.len() > MAX_GRACE_IDS {
            self.flush_grace(now, true);
        }
        (
            true,
            Some(RotatedCookie {
                cookie: format!("{payload}.{sig}"),
                max_age_secs: effective_exp - now,
            }),
        )
    }

    /// Move grace entries whose window elapsed (or all, when `all`) into the revocation table.
    fn flush_grace(&mut self, now: u64, all: bool) {
        let (done, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.grace_ids)
            .into_iter()
            .partition(|g| all || g.until <= now);
        self.grace_ids = keep;
        if done.is_empty() {
            return;
        }
        for g in done {
            self.push_revoked(g.jti, g.exp, now);
        }
        self.persist();
    }

    fn sweep_grace(&mut self, now: u64) {
        self.flush_grace(now, false);
    }

    fn push_revoked(&mut self, jti: String, exp: u64, now: u64) {
        self.revoked_ids.retain(|e| e.exp > now);
        if exp <= now || self.revoked_ids.iter().any(|e| e.jti == jti) {
            return;
        }
        let capped_exp = exp.min(now.saturating_add(MAX_REVOKED_TTL_SECS));
        self.revoked_ids.push(RevokedCookieEntry {
            jti,
            exp: capped_exp,
        });
        if self.revoked_ids.len() > MAX_REVOKED_IDS {
            // Keep the longest-lived revocations so active revocations are never dropped early.
            self.revoked_ids
                .sort_by_key(|a| std::cmp::Reverse(a.exp));
            self.revoked_ids.truncate(MAX_REVOKED_IDS);
        }
    }

    pub(super) fn revoke_cookie(
        &mut self,
        token: &str,
        now: u64,
        admin_token: Option<&str>,
        admin_token_explicit: bool,
    ) {
        let Some(parsed) = parse_signed_cookie(token) else {
            return;
        };
        // Security: verify the HMAC signature before inserting into `revoked_ids` so an attacker
        // cannot forge far-future `exp` cookies to evict genuine revocations or churn disk state.
        let key = self.derive_signing_key(admin_token, admin_token_explicit);
        let expected_sig = hex_lower(&hmac_sha256(&key, parsed.payload.as_bytes()));
        if !ct_eq(parsed.sig, &expected_sig) {
            return;
        }
        // Logout must also kill any grace-listed pre-rotation ids of this session.
        self.flush_grace(now, true);
        self.push_revoked(parsed.jti.to_string(), parsed.exp, now);
        self.persist();
    }

    /// Rotate the host signing secret and advance `revoked_before` so every previously issued
    /// admin cookie across all browsers becomes invalid immediately (including after restarts).
    pub(super) fn revoke_all(&mut self, now: u64) {
        let (secret_hex, secret_bytes) = generate_secret_32();
        self.secret_hex = secret_hex;
        self.secret_bytes = secret_bytes;
        self.revoked_before = now;
        self.revoked_ids.clear();
        self.grace_ids.clear();
        self.persist();
    }

    fn persist(&self) {
        let Some(ref path) = self.path else {
            return;
        };
        let disk = AuthStoreDisk {
            secret_hex: self.secret_hex.clone(),
            revoked_before: self.revoked_before,
            revoked_ids: self.revoked_ids.clone(),
        };
        let Ok(content) = serde_json::to_string_pretty(&disk) else {
            return;
        };
        if let Err(e) = write_file_atomic_private(path, content.as_bytes()) {
            warn!("Failed to persist auth key file {}: {e:#}", path.display());
        }
    }
}

struct ParsedCookie<'a> {
    jti: &'a str,
    iat: u64,
    exp: u64,
    payload: &'a str,
    sig: &'a str,
}

fn parse_signed_cookie(token: &str) -> Option<ParsedCookie<'_>> {
    let last_dot = token.rfind('.')?;
    let payload = &token[..last_dot];
    let sig = &token[last_dot + 1..];
    if sig.len() != 64 || !sig.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut parts = payload.split('.');
    let ver = parts.next()?;
    let jti = parts.next()?;
    let iat_s = parts.next()?;
    let exp_s = parts.next()?;
    if parts.next().is_some() || ver != COOKIE_VERSION {
        return None;
    }
    if !(16..=64).contains(&jti.len()) || !jti.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let iat = iat_s.parse::<u64>().ok()?;
    let exp = exp_s.parse::<u64>().ok()?;
    Some(ParsedCookie {
        jti,
        iat,
        exp,
        payload,
        sig,
    })
}

fn generate_secret_32() -> (String, [u8; 32]) {
    let arr: [u8; 32] = crate::util::generate_random_bytes();
    (hex_lower(&arr), arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_700_000_000;
    const TTL: u64 = 720 * 3600;

    fn rot_store() -> (PersistentAuthStore, String) {
        let s = PersistentAuthStore::load_or_create(None, T0);
        let tok = s.issue_admin_cookie(T0, TTL, Some("t"), true);
        (s, tok)
    }

    fn vr(s: &mut PersistentAuthStore, tok: &str, now: u64) -> (bool, Option<RotatedCookie>) {
        s.verify_and_rotate(tok, now, TTL, Some("t"), true)
    }

    fn ok(s: &mut PersistentAuthStore, tok: &str, now: u64) -> bool {
        s.verify_admin_cookie(tok, now, TTL, Some("t"), true)
    }

    #[test]
    fn rotation_not_before_interval() {
        let (mut s, tok) = rot_store();
        let (valid, rot) = vr(&mut s, &tok, T0 + ADMIN_SESSION_ROTATE_SECS - 1);
        assert!(valid && rot.is_none());
    }

    #[test]
    fn rotation_clamps_exp_when_ttl_lowered() {
        let (mut s, tok) = rot_store();
        let short_ttl = 3600u64;
        let (v1, r1) = s.verify_and_rotate(&tok, T0 + 900, short_ttl, Some("t"), true);
        assert!(v1);
        let r1 = r1.expect("first rotation due");
        assert_eq!(parse_signed_cookie(&r1.cookie).unwrap().exp, T0 + short_ttl);
        assert_eq!(r1.max_age_secs, 2700);

        let (v2, r2) = s.verify_and_rotate(&r1.cookie, T0 + 1800, short_ttl, Some("t"), true);
        assert!(v2);
        let r2 = r2.expect("second rotation due");
        assert_eq!(parse_signed_cookie(&r2.cookie).unwrap().exp, T0 + short_ttl);
        assert_eq!(r2.max_age_secs, 1800);

        let (v3, r3) = s.verify_and_rotate(&r2.cookie, T0 + 2700, short_ttl, Some("t"), true);
        assert!(v3);
        let r3 = r3.expect("third rotation due");
        assert_eq!(parse_signed_cookie(&r3.cookie).unwrap().exp, T0 + short_ttl);
        assert_eq!(r3.max_age_secs, 900);

        assert!(!s.verify_admin_cookie(&r3.cookie, T0 + short_ttl, short_ttl, Some("t"), true));
    }

    #[test]
    fn rotation_keeps_exp_changes_jti_and_validates() {
        let (mut s, tok) = rot_store();
        let now = T0 + ADMIN_SESSION_ROTATE_SECS;
        let (valid, rot) = vr(&mut s, &tok, now);
        assert!(valid);
        let rot = rot.expect("rotation due");
        let old = parse_signed_cookie(&tok).unwrap();
        let new = parse_signed_cookie(&rot.cookie).unwrap();
        assert_ne!(old.jti, new.jti);
        assert_eq!(old.exp, new.exp);
        assert_eq!(new.iat, now);
        assert_eq!(rot.max_age_secs, old.exp - now);
        assert!(ok(&mut s, &rot.cookie, now));
    }

    #[test]
    fn old_id_accepted_in_grace_rejected_after_and_no_re_rotation() {
        let (mut s, tok) = rot_store();
        let now = T0 + ADMIN_SESSION_ROTATE_SECS;
        assert!(vr(&mut s, &tok, now).1.is_some());
        let (valid, again) = vr(&mut s, &tok, now + 1);
        assert!(valid && again.is_none(), "grace request must not re-rotate");
        assert!(ok(&mut s, &tok, now + ADMIN_SESSION_ROTATE_GRACE_SECS - 1));
        assert!(!ok(&mut s, &tok, now + ADMIN_SESSION_ROTATE_GRACE_SECS));
        assert!(s.revoked_ids.iter().any(|e| e.jti == parse_signed_cookie(&tok).unwrap().jti));
    }

    #[test]
    fn revoke_all_and_logout_kill_grace_ids() {
        let (mut s, tok) = rot_store();
        let now = T0 + ADMIN_SESSION_ROTATE_SECS;
        let new = vr(&mut s, &tok, now).1.unwrap().cookie;
        s.revoke_cookie(&new, now + 1, Some("t"), true);
        assert!(!ok(&mut s, &tok, now + 2), "logout must kill grace id");
        assert!(!ok(&mut s, &new, now + 2));

        let (mut s, tok) = rot_store();
        let new = vr(&mut s, &tok, now).1.unwrap().cookie;
        s.revoke_all(now + 1);
        assert!(!ok(&mut s, &tok, now + 2), "revoke_all must kill grace id");
        assert!(!ok(&mut s, &new, now + 2));
    }

    #[test]
    fn sha256_and_hmac_sha256_match_rfc_vectors() {
        // FIPS 180-4 SHA-256("abc")
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 6: key > 64 bytes (131 bytes of 0xaa)
        let long_key = [0xaa_u8; 131];
        assert_eq!(
            hex_lower(&hmac_sha256(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn signed_cookie_survives_restart_enforces_ttl_password_change_and_revocation() {
        let dir = std::env::temp_dir().join(format!(
            "idis-auth-store-test-{}",
            generate_random_hex(8)
        ));
        let cfg_path = dir.join("idis.yaml");
        let key_path = auth_key_path_for(Some(&cfg_path)).unwrap();
        assert_eq!(key_path, dir.join("idis.auth.key"));

        let now = 1_750_000_000_u64;
        let ttl_30d = 720 * 3600;
        let s1 = PersistentAuthStore::load_or_create(Some(key_path.clone()), now);
        let tok_auto = s1.issue_admin_cookie(now, ttl_30d, Some("ephemeral-boot-1"), false);
        let tok_explicit = s1.issue_admin_cookie(now, ttl_30d, Some("my-static-pass"), true);

        // Simulate full process restart: reload key file from disk.
        let mut s2 = PersistentAuthStore::load_or_create(Some(key_path.clone()), now + 600);
        // Auto-token mode: survives restart even though new boot generated a different random admin token!
        assert!(s2.verify_admin_cookie(
            &tok_auto,
            now + 600,
            ttl_30d,
            Some("ephemeral-boot-2"),
            false
        ));
        // Switching to explicit password invalidates prior auto-mode cookie.
        assert!(!s2.verify_admin_cookie(
            &tok_auto,
            now + 600,
            ttl_30d,
            Some("my-static-pass"),
            true
        ));
        // Explicit password mode: survives restart with same password, fails when password changes.
        assert!(s2.verify_admin_cookie(
            &tok_explicit,
            now + 600,
            ttl_30d,
            Some("my-static-pass"),
            true
        ));
        assert!(!s2.verify_admin_cookie(
            &tok_explicit,
            now + 600,
            ttl_30d,
            Some("rotated-pass"),
            true
        ));

        // Shortening TTL immediately rejects cookies older than new max_ttl_secs.
        assert!(!s2.verify_admin_cookie(
            &tok_explicit,
            now + 2 * 3600,
            3600,
            Some("my-static-pass"),
            true
        ));
        // Expiration past `exp` fails.
        assert!(!s2.verify_admin_cookie(
            &tok_explicit,
            now + ttl_30d,
            ttl_30d,
            Some("my-static-pass"),
            true
        ));

        // Forged cookies with bogus signatures MUST NOT pollute the revocation list.
        let forged = format!(
            "v1.deadbeefdeadbeefdeadbeefdeadbeef.{}.{}.{}",
            now,
            u64::MAX,
            "0".repeat(64)
        );
        s2.revoke_cookie(&forged, now + 600, Some("my-static-pass"), true);
        assert!(
            s2.revoked_ids.is_empty(),
            "forged unsigned cookie must be rejected by revoke_cookie"
        );

        // Logout revokes a single cookie persistently across another restart.
        s2.revoke_cookie(&tok_explicit, now + 600, Some("my-static-pass"), true);
        let mut s3 = PersistentAuthStore::load_or_create(Some(key_path.clone()), now + 700);
        assert!(!s3.verify_admin_cookie(
            &tok_explicit,
            now + 700,
            ttl_30d,
            Some("my-static-pass"),
            true
        ));
        assert!(s3.verify_admin_cookie(
            &tok_auto,
            now + 700,
            ttl_30d,
            Some("ephemeral-boot-3"),
            false
        ));

        // Global revoke_all rotates key and invalidates all cookies across restarts.
        s3.revoke_all(now + 800);
        let mut s4 = PersistentAuthStore::load_or_create(Some(key_path.clone()), now + 900);
        assert!(!s4.verify_admin_cookie(
            &tok_auto,
            now + 900,
            ttl_30d,
            Some("ephemeral-boot-4"),
            false
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
