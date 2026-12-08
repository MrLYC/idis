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

use super::http::{ct_eq, generate_random_hex};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::warn;

const MAX_REVOKED_IDS: usize = 512;
const MAX_CLOCK_SKEW_SECS: u64 = 300;
const COOKIE_VERSION: &str = "v1";

static AUTH_KEY_SAVE_SEQ: AtomicU64 = AtomicU64::new(1);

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
        };
        store.persist();
        store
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
        self.revoked_ids.retain(|e| e.exp > now);
        if self.revoked_ids.iter().any(|e| e.jti == parsed.jti) {
            return false;
        }
        let key = self.derive_signing_key(admin_token, admin_token_explicit);
        let expected_sig = hex_lower(&hmac_sha256(&key, parsed.payload.as_bytes()));
        ct_eq(parsed.sig, &expected_sig)
    }

    pub(super) fn revoke_cookie(&mut self, token: &str, now: u64) {
        let Some(parsed) = parse_signed_cookie(token) else {
            return;
        };
        self.revoked_ids.retain(|e| e.exp > now);
        if parsed.exp <= now {
            return;
        }
        if self.revoked_ids.iter().any(|e| e.jti == parsed.jti) {
            return;
        }
        self.revoked_ids.push(RevokedCookieEntry {
            jti: parsed.jti.to_string(),
            exp: parsed.exp,
        });
        if self.revoked_ids.len() > MAX_REVOKED_IDS {
            // Keep the longest-lived revocations so active revocations are never dropped early.
            self.revoked_ids
                .sort_by_key(|a| std::cmp::Reverse(a.exp));
            self.revoked_ids.truncate(MAX_REVOKED_IDS);
        }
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
        if let Err(e) = write_secret_file_atomic(path, content.as_bytes()) {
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
    let hex = generate_random_hex(32);
    let bytes = decode_hex_32(&hex).unwrap_or([0x5a; 32]);
    (hex, bytes)
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let b = trimmed.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_secret_file_atomic(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("idis.auth.key");
    let pid = std::process::id();
    let (tmp_path, mut f) = loop {
        let seq = AUTH_KEY_SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!("{base_name}.{pid}.{seq}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = f.write_all(content).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}

/// Pure-Rust FIPS 180-4 SHA-256 (zero external crate additions).
pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
        0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
        0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
        0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
        0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
        0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9 + 63) & !63);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = msg.as_chunks::<64>();
    for chunk in blocks {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub(super) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for (i, b) in k_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Logout revokes a single cookie persistently across another restart.
        s2.revoke_cookie(&tok_explicit, now + 600);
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
