#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuseErr {
    SchemeDenied(String),
    InvalidToken,
    TokenExpired,
    TokenReplayed,
    ActionMismatch,
    JournalIo(String),
    CorruptJournal(String),
}

impl fmt::Display for FuseErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FuseErr::SchemeDenied(s) => write!(f, "scheme denied: {}", s),
            FuseErr::InvalidToken => write!(f, "invalid token"),
            FuseErr::TokenExpired => write!(f, "token expired"),
            FuseErr::TokenReplayed => write!(f, "token replayed"),
            FuseErr::ActionMismatch => write!(f, "action mismatch"),
            FuseErr::JournalIo(e) => write!(f, "journal I/O error: {}", e),
            FuseErr::CorruptJournal(e) => write!(f, "corrupt replay journal: {}", e),
        }
    }
}

impl std::error::Error for FuseErr {}

pub struct SchemeAllowlist {
    allowed: Vec<String>,
}

impl SchemeAllowlist {
    pub fn default_sandbox() -> Self {
        Self {
            allowed: vec![
                "memory:".to_string(),
                "pipe:".to_string(),
                "pipi:".to_string(),
                "/temple/sandbox/".to_string(),
            ],
        }
    }

    pub fn check_scheme_access(&self, target: &str) -> Result<(), FuseErr> {
        if target.is_empty() {
            return Err(FuseErr::SchemeDenied(target.to_string()));
        }
        if target.split('/').any(|segment| segment == "..") {
            return Err(FuseErr::SchemeDenied(target.to_string()));
        }
        if target.starts_with("disk:") || target.starts_with("pci:") {
            return Err(FuseErr::SchemeDenied(target.to_string()));
        }
        if self.allowed.iter().any(|prefix| target.starts_with(prefix)) {
            Ok(())
        } else {
            Err(FuseErr::SchemeDenied(target.to_string()))
        }
    }
}

pub struct ActionProposal {
    pub id: String,
    pub target: String,
    pub action_sha256: [u8; 32],
}

pub struct HumanGoToken {
    pub nonce: u64,
    pub action_sha256: [u8; 32],
    pub expires_at_ms: u64,
    pub mac: [u8; 16],
}

pub struct FuseGuard {
    secret: Vec<u8>,
    consumed_nonces: HashSet<u64>,
    journal_path: Option<PathBuf>,
}

impl FuseGuard {
    pub fn new(secret: Vec<u8>) -> Self {
        Self {
            secret,
            consumed_nonces: HashSet::new(),
            journal_path: None,
        }
    }

    /// Opens a crash-durable `FuseGuard` backed by a write-ahead fsynced replay journal.
    ///
    /// - Removes any leftover sibling `.tmp` file from an interrupted prior crash.
    /// - If `path` exists, strictly parses header `TFJ1` and every nonce line (fail-closed
    ///   with `FuseErr::CorruptJournal` on any truncation/corruption).
    /// - If `path` is absent, atomically creates and fsyncs an empty `TFJ1\n` journal
    ///   so write-ability is verified before accepting any token.
    pub fn open_with_journal(
        secret: Vec<u8>,
        path: impl Into<PathBuf>,
    ) -> Result<Self, FuseErr> {
        let path = path.into();
        let tmp = sibling_tmp_path(&path);
        if tmp.exists() {
            fs::remove_file(&tmp).map_err(|e| FuseErr::JournalIo(e.to_string()))?;
            sync_parent_dir(&path)?;
        }

        let mut consumed_nonces = HashSet::new();
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| FuseErr::CorruptJournal(format!("unreadable journal: {e}")))?;
            consumed_nonces = parse_journal_strict(&raw)?;
        } else {
            write_journal_durable(&path, &consumed_nonces)?;
        }

        Ok(Self {
            secret,
            consumed_nonces,
            journal_path: Some(path),
        })
    }

    pub fn mint_human_go(
        &self,
        nonce: u64,
        action_sha256: [u8; 32],
        expires_at_ms: u64,
    ) -> HumanGoToken {
        let mac = self.compute_mac(nonce, &action_sha256, expires_at_ms);
        HumanGoToken {
            nonce,
            action_sha256,
            expires_at_ms,
            mac,
        }
    }

    pub fn verify_and_consume(
        &mut self,
        token: &HumanGoToken,
        expected_action: [u8; 32],
        now_ms: u64,
    ) -> Result<(), FuseErr> {
        if now_ms > token.expires_at_ms {
            return Err(FuseErr::TokenExpired);
        }
        if self.consumed_nonces.contains(&token.nonce) {
            return Err(FuseErr::TokenReplayed);
        }
        let expected_mac = self.compute_mac(token.nonce, &token.action_sha256, token.expires_at_ms);
        if !constant_time_eq(&expected_mac, &token.mac) {
            return Err(FuseErr::InvalidToken);
        }
        if token.action_sha256 != expected_action {
            return Err(FuseErr::ActionMismatch);
        }
        if let Some(ref path) = self.journal_path {
            let mut projected = self.consumed_nonces.clone();
            projected.insert(token.nonce);
            write_journal_durable(path, &projected)?;
        }
        self.consumed_nonces.insert(token.nonce);
        Ok(())
    }

    /// Persists all consumed HumanGoToken nonces to a durable journal file so
    /// replay protection survives daemon or process restarts.
    pub fn save_replay_journal(&self, path: &Path) -> Result<(), String> {
        write_journal_durable(path, &self.consumed_nonces).map_err(|e| e.to_string())
    }

    /// Loads consumed HumanGoToken nonces from a durable journal file.
    /// Returns the number of nonces merged into this guard.
    pub fn load_replay_journal(&mut self, path: &Path) -> Result<usize, String> {
        let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let parsed = parse_journal_strict(&raw).map_err(|e| e.to_string())?;
        let mut loaded = 0usize;
        for nonce in parsed {
            if self.consumed_nonces.insert(nonce) {
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    fn compute_mac(&self, nonce: u64, action_sha256: &[u8; 32], expires_at_ms: u64) -> [u8; 16] {
        let mut msg = Vec::with_capacity(8 + 32 + 8 + 8);
        msg.extend_from_slice(b"TFG-GO-1");
        msg.extend_from_slice(&nonce.to_le_bytes());
        msg.extend_from_slice(action_sha256);
        msg.extend_from_slice(&expires_at_ms.to_le_bytes());
        let full = hmac_sha256(&self.secret, &msg);
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

fn sibling_tmp_path(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

fn sync_parent_dir(path: &Path) -> Result<(), FuseErr> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir = File::open(parent).map_err(|e| FuseErr::JournalIo(e.to_string()))?;
    dir.sync_all().map_err(|e| FuseErr::JournalIo(e.to_string()))?;
    Ok(())
}

fn parse_journal_strict(raw: &str) -> Result<HashSet<u64>, FuseErr> {
    if !raw.ends_with('\n') {
        return Err(FuseErr::CorruptJournal(
            "journal missing trailing newline (possible partial write)".to_string(),
        ));
    }
    let mut lines = raw.lines();
    if lines.next() != Some("TFJ1") {
        return Err(FuseErr::CorruptJournal(
            "invalid replay journal header (expected TFJ1)".to_string(),
        ));
    }
    let mut nonces = HashSet::new();
    for line in lines {
        if line.is_empty() {
            return Err(FuseErr::CorruptJournal(
                "unexpected empty line in replay journal".to_string(),
            ));
        }
        let nonce: u64 = line
            .parse()
            .map_err(|_| FuseErr::CorruptJournal(format!("invalid nonce: {line}")))?;
        nonces.insert(nonce);
    }
    Ok(nonces)
}

fn write_journal_durable(path: &Path, nonces: &HashSet<u64>) -> Result<(), FuseErr> {
    let mut sorted: Vec<u64> = nonces.iter().copied().collect();
    sorted.sort_unstable();
    let mut out = String::from("TFJ1\n");
    for n in sorted {
        out.push_str(&format!("{n}\n"));
    }
    let tmp = sibling_tmp_path(path);
    let write_res = (|| -> Result<(), FuseErr> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| FuseErr::JournalIo(e.to_string()))?;
        f.write_all(out.as_bytes())
            .map_err(|e| FuseErr::JournalIo(e.to_string()))?;
        f.sync_all().map_err(|e| FuseErr::JournalIo(e.to_string()))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| FuseErr::JournalIo(e.to_string()))?;
        sync_parent_dir(path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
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
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256_bytes(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Vec::with_capacity(64 + bytes.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(bytes);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = [0u8; 64 + 32];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

fn constant_time_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> FuseGuard {
        FuseGuard::new(b"test-secret".to_vec())
    }

    fn action() -> [u8; 32] {
        [7u8; 32]
    }

    #[test]
    fn permits_memory_scheme() {
        assert!(SchemeAllowlist::default_sandbox()
            .check_scheme_access("memory:buf")
            .is_ok());
    }

    #[test]
    fn permits_pipe_scheme() {
        assert!(SchemeAllowlist::default_sandbox()
            .check_scheme_access("pipe:out")
            .is_ok());
    }

    #[test]
    fn permits_pipi_scheme() {
        assert!(SchemeAllowlist::default_sandbox()
            .check_scheme_access("pipi:run")
            .is_ok());
    }

    #[test]
    fn permits_sandbox_path() {
        assert!(SchemeAllowlist::default_sandbox()
            .check_scheme_access("/temple/sandbox/a.txt")
            .is_ok());
    }

    #[test]
    fn denies_disk_scheme() {
        assert!(matches!(
            SchemeAllowlist::default_sandbox().check_scheme_access("disk:/dev/sda"),
            Err(FuseErr::SchemeDenied(_))
        ));
    }

    #[test]
    fn denies_pci_scheme() {
        assert!(matches!(
            SchemeAllowlist::default_sandbox().check_scheme_access("pci:0000:00:1f.0"),
            Err(FuseErr::SchemeDenied(_))
        ));
    }

    #[test]
    fn denies_etc_path() {
        assert!(matches!(
            SchemeAllowlist::default_sandbox().check_scheme_access("/etc/passwd"),
            Err(FuseErr::SchemeDenied(_))
        ));
    }

    #[test]
    fn denies_traversal() {
        assert!(matches!(
            SchemeAllowlist::default_sandbox()
                .check_scheme_access("/temple/sandbox/../secret"),
            Err(FuseErr::SchemeDenied(_))
        ));
    }

    #[test]
    fn denies_empty_target() {
        assert!(matches!(
            SchemeAllowlist::default_sandbox().check_scheme_access(""),
            Err(FuseErr::SchemeDenied(_))
        ));
    }

    #[test]
    fn valid_token_mint_and_consume() {
        let mut g = guard();
        let token = g.mint_human_go(1, action(), 1000);
        assert!(g.verify_and_consume(&token, action(), 999).is_ok());
    }

    #[test]
    fn exact_expiry_boundary_is_valid() {
        let mut g = guard();
        let token = g.mint_human_go(2, action(), 1000);
        assert!(g.verify_and_consume(&token, action(), 1000).is_ok());
    }

    #[test]
    fn expired_token_rejected() {
        let mut g = guard();
        let token = g.mint_human_go(3, action(), 1000);
        assert_eq!(
            g.verify_and_consume(&token, action(), 1001),
            Err(FuseErr::TokenExpired)
        );
    }

    #[test]
    fn replay_rejected() {
        let mut g = guard();
        let token = g.mint_human_go(4, action(), 1000);
        assert!(g.verify_and_consume(&token, action(), 999).is_ok());
        assert_eq!(
            g.verify_and_consume(&token, action(), 999),
            Err(FuseErr::TokenReplayed)
        );
    }

    #[test]
    fn wrong_action_hash_rejected() {
        let mut g = guard();
        let token = g.mint_human_go(5, action(), 1000);
        assert_eq!(
            g.verify_and_consume(&token, [9u8; 32], 999),
            Err(FuseErr::ActionMismatch)
        );
    }

    #[test]
    fn tampered_mac_rejected() {
        let mut g = guard();
        let mut token = g.mint_human_go(6, action(), 1000);
        token.mac[0] ^= 1;
        assert_eq!(
            g.verify_and_consume(&token, action(), 999),
            Err(FuseErr::InvalidToken)
        );
    }

    #[test]
    fn tampered_nonce_rejected() {
        let mut g = guard();
        let mut token = g.mint_human_go(7, action(), 1000);
        token.nonce += 1;
        assert_eq!(
            g.verify_and_consume(&token, action(), 999),
            Err(FuseErr::InvalidToken)
        );
    }

    #[test]
    fn wrong_secret_rejected() {
        let g1 = guard();
        let mut g2 = FuseGuard::new(b"other-secret".to_vec());
        let token = g1.mint_human_go(8, action(), 1000);
        assert_eq!(
            g2.verify_and_consume(&token, action(), 999),
            Err(FuseErr::InvalidToken)
        );
    }

    #[test]
    fn failed_verification_does_not_burn_nonce() {
        let mut g = guard();
        let mut token = g.mint_human_go(9, action(), 1000);
        token.mac[0] ^= 1;
        assert!(g.verify_and_consume(&token, action(), 999).is_err());
        token.mac[0] ^= 1;
        assert!(g.verify_and_consume(&token, action(), 999).is_ok());
    }

    #[test]
    fn replay_journal_survives_restart() {
        let path = std::env::temp_dir().join(format!(
            "temple-fuses-replay-{}.journal",
            std::process::id()
        ));
        let mut g1 = guard();
        let token = g1.mint_human_go(42, action(), 5000);
        assert!(g1.verify_and_consume(&token, action(), 1000).is_ok());
        g1.save_replay_journal(&path).unwrap();

        let mut g2 = guard();
        let loaded = g2.load_replay_journal(&path).unwrap();
        assert_eq!(loaded, 1);
        assert_eq!(
            g2.verify_and_consume(&token, action(), 1000),
            Err(FuseErr::TokenReplayed)
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn hmac_sha256_rfc4231_vector() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            &mac[..8],
            &[0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e]
        );
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "temple-fuses-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn verify_and_consume_auto_persists_without_manual_save() {
        let dir = temp_test_dir("autopersist");
        let jpath = dir.join("replay.journal");
        let token = {
            let mut g1 = FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath).unwrap();
            let t = g1.mint_human_go(101, action(), 5000);
            assert!(g1.verify_and_consume(&t, action(), 1000).is_ok());
            t
            // g1 dropped with NO manual save_replay_journal call!
        };

        let mut g2 = FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath).unwrap();
        assert_eq!(
            g2.verify_and_consume(&token, action(), 1000),
            Err(FuseErr::TokenReplayed)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_startup_creates_when_absent_and_fails_closed_on_corrupt_or_truncated() {
        let dir = temp_test_dir("corrupt");
        let jpath = dir.join("replay.journal");
        assert!(!jpath.exists());
        let _g = FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath).unwrap();
        assert_eq!(fs::read_to_string(&jpath).unwrap(), "TFJ1\n");

        // Corrupt header fails closed
        fs::write(&jpath, "BADH\n42\n").unwrap();
        assert!(matches!(
            FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath),
            Err(FuseErr::CorruptJournal(_))
        ));

        // Truncated write missing trailing newline fails closed
        fs::write(&jpath, "TFJ1\n42").unwrap();
        assert!(matches!(
            FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath),
            Err(FuseErr::CorruptJournal(_))
        ));

        // Garbage nonce fails closed
        fs::write(&jpath, "TFJ1\nnot-a-u64\n").unwrap();
        assert!(matches!(
            FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath),
            Err(FuseErr::CorruptJournal(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn fault_injection_readonly_dir_fails_closed_without_consuming() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_test_dir("fault-ro");
        let jpath = dir.join("replay.journal");
        let mut g = FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath).unwrap();
        let token = g.mint_human_go(202, action(), 5000);

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let err = g.verify_and_consume(&token, action(), 1000);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(matches!(err, Err(FuseErr::JournalIo(_))));
        // Token must NOT have been consumed in memory when durable write failed!
        assert!(g.verify_and_consume(&token, action(), 1000).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_leftover_tmp_file_cleaned_while_committed_journal_preserved() {
        let dir = temp_test_dir("crashtmp");
        let jpath = dir.join("replay.journal");
        let tmp_path = sibling_tmp_path(&jpath);

        let token = {
            let mut g1 = FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath).unwrap();
            let t = g1.mint_human_go(303, action(), 5000);
            g1.verify_and_consume(&t, action(), 1000).unwrap();
            t
        };
        // Simulate partial temp file left behind by power loss before rename
        fs::write(&tmp_path, "TFJ1\n999\nPARTIAL").unwrap();
        assert!(tmp_path.exists());

        let mut g2 = FuseGuard::open_with_journal(b"test-secret".to_vec(), &jpath).unwrap();
        assert!(!tmp_path.exists());
        assert_eq!(
            g2.verify_and_consume(&token, action(), 1000),
            Err(FuseErr::TokenReplayed)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
