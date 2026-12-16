//! Shared low-level cryptographic, encoding, time, and atomic private-file utilities.
//!
//! Consolidates SHA-256, HMAC-SHA256, constant-time equality, hex helpers, CSPRNG,
//! and cross-platform atomic `0o600` file writes into one audited module.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Current Unix timestamp in whole seconds.
#[inline]
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decode a single ASCII hexadecimal nibble.
#[inline]
pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encode raw bytes as lowercase hexadecimal.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a 64-character hex string into 32 bytes.
pub fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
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

/// Cryptographically secure random byte array from OS CSPRNG (fails closed).
pub fn generate_random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).expect("OS CSPRNG unavailable for cryptographic secret generation");
    buf
}

/// Cryptographically secure random lowercase hex string of `num_bytes * 2` characters (fails closed).
pub fn generate_random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).expect("OS CSPRNG unavailable for cryptographic token generation");
    hex_lower(&buf)
}

/// Constant-time string equality check for secrets / tokens / MAC tags.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff = ab.len() ^ bb.len();
    let max_len = ab.len().max(bb.len());
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

/// Pure-Rust FIPS 180-4 SHA-256 (zero external crate additions).
pub fn sha256(data: &[u8]) -> [u8; 32] {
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
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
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
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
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
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for b in block_key {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 64 + 32];
    for (i, b) in block_key.iter().enumerate() {
        outer[i] = *b ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Atomically write `content` to `path` with owner-only (`0o600` on Unix) permissions,
/// `O_EXCL` temp file creation, `fsync`, and Windows-safe existing-target replacement.
pub fn write_file_atomic_private(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("idis.tmp");
    let pid = std::process::id();
    let (tmp_path, mut f) = loop {
        let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!(".{base_name}.{pid}.{seq}.tmp"));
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

    #[cfg(unix)]
    {
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
    }
    #[cfg(windows)]
    {
        // Rust's `std::fs::rename` on Windows uses `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` /
        // `SetFileInformationByHandle(FileRenameInfo)` so replacing an existing file is single-step
        // atomic with ZERO `NotFound` gap for concurrent readers. Retry briefly only on transient
        // sharing locks (`ERROR_SHARING_VIOLATION` = 32 / `ERROR_ACCESS_DENIED` = 5), never when
        // target is a directory.
        let mut last_err = None;
        for attempt in 0..8u32 {
            if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "cannot atomically overwrite a directory with a file",
                )
                .into());
            }
            match fs::rename(&tmp_path, path) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e)
                    if matches!(e.raw_os_error(), Some(5 | 32)) && attempt + 1 < 8 =>
                {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(2 * (attempt as u64 + 1)));
                }
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = last_err {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
    }
    Ok(())
}

/// Create a private `0o700` temporary staging directory with 128-bit random entropy using
/// exclusive `create_dir` (prevents predictable `/tmp` symlink/TOCTOU hijacking).
pub fn create_private_temp_dir(prefix: &str) -> anyhow::Result<std::path::PathBuf> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..16 {
        let rand = generate_random_hex(16);
        let candidate = base.join(format!("{prefix}-{pid}-{rand}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        #[cfg(not(unix))]
        {
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    anyhow::bail!("无法创建安全临时目录（重试耗尽）")
}

/// PBKDF2-HMAC-SHA256 (RFC 8018) producing a single 32-byte block (`dkLen = 32`).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut first = Vec::with_capacity(salt.len() + 4);
    first.extend_from_slice(salt);
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &first);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    out
}

/// Admin login proof: lowercase hex of `HMAC-SHA256(PBKDF2(passcode, salt, iters), nonce_ascii)`.
/// Shared by the server verifier and every Rust client (CLI, tests).
pub fn compute_login_proof(passcode: &str, salt_hex: &str, nonce: &str, iterations: u32) -> String {
    let salt = decode_hex_vec(salt_hex).unwrap_or_default();
    let key = pbkdf2_hmac_sha256(passcode.as_bytes(), &salt, iterations);
    hex_lower(&hmac_sha256(&key, nonce.as_bytes()))
}

/// Decode an even-length hex string (either case) into bytes.
pub fn decode_hex_vec(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2)
        .map(|p| Some(hex_nibble(p[0])? << 4 | hex_nibble(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_hex_and_atomic_private_io_work() {
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(ct_eq("abc123", "abc123"));
        assert!(!ct_eq("abc123", "abc124"));
        assert!(!ct_eq("abc", "abcd"));

        let h = generate_random_hex(32);
        assert_eq!(h.len(), 64);
        assert!(decode_hex_32(&h).is_some());
        assert!(decode_hex_32("not-hex").is_none());

        let dir = create_private_temp_dir("idis-util-test").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        let target = dir.join("secret.txt");
        write_file_atomic_private(&target, b"v1").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v1");
        write_file_atomic_private(&target, b"v2-replaced").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2-replaced");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pbkdf2_matches_known_vectors() {
        let h = |n| hex_lower(&pbkdf2_hmac_sha256(b"password", b"salt", n));
        assert_eq!(h(1), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
        assert_eq!(h(2), "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
        assert_eq!(h(4096), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    }

    #[test]
    fn login_proof_fixed_cross_check_vector() {
        let proof = compute_login_proof(
            "test-passcode",
            "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff",
            20000,
        );
        assert_eq!(proof, "b83e935a663b76f7d8ed1711f9a0b02484a59858b714ca3e59541ccfdd56e32a");
        assert_eq!(decode_hex_vec("0aFf"), Some(vec![0x0a, 0xff]));
        assert_eq!(decode_hex_vec("abc"), None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// `hex_nibble` accepts exactly the 22 ASCII hex digits and decodes to < 16.
    #[kani::proof]
    fn hex_nibble_exact() {
        let b: u8 = kani::any();
        match hex_nibble(b) {
            Some(n) => {
                assert!(n < 16);
                assert!(b.is_ascii_hexdigit());
            }
            None => assert!(!b.is_ascii_hexdigit()),
        }
    }
}
