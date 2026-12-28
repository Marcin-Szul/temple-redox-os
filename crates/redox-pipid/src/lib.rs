#![forbid(unsafe_code)]

//! `redox-pipid` (M5)
//!
//! Pure-`std` Redox VFS scheme packet router for the `pipi:` scheme.
//! Reuses `temple-wire` (`TPW1` framing, 1 MiB limit, CRC32 + MAC verification)
//! and `temple-fuses` (`SchemeAllowlist` blocking `disk:`/`pci:` and `FuseGuard`
//! enforcing single-use `HumanGoToken` authorization on write/apply proposals).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use temple_fuses::{ActionProposal, FuseErr, FuseGuard, HumanGoToken, SchemeAllowlist};
use temple_wire::{decode_frame, encode_frame, SchemeOp, WireErr, WireFrame, MAX_FRAME_BYTES};

/// Overhead added by `temple-wire` around the payload:
/// MAGIC (4) + op (1) + seq (8) + len (4) + CRC32 (4) + MAC (16) = 37 bytes.
pub const WIRE_FRAME_OVERHEAD: usize = 4 + 1 + 8 + 4 + 4 + 16;

/// Maximum encoded `TPW1` frame length in bytes (`MAX_FRAME_BYTES` payload + overhead).
pub const MAX_ENCODED_FRAME_BYTES: usize = MAX_FRAME_BYTES + WIRE_FRAME_OVERHEAD;

/// Maximum permitted Red STOP completion time in microseconds.
pub const RED_STOP_SLA_US: u64 = 10_000;

/// Character-stream mode reported by `fstat` for `pipi:` endpoints.
pub const SCHEME_STAT_MODE: u16 = 0o020_600;

/// Supported `pipi:` scheme endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipiEndpoint {
    Status,
    Ask,
    Revolver,
    Forge,
}

impl PipiEndpoint {
    /// Parses a canonical `pipi:` scheme path into a [`PipiEndpoint`].
    pub fn from_path(path: &str) -> Result<Self, SchemeErr> {
        match path {
            "pipi:status" => Ok(Self::Status),
            "pipi:ask" => Ok(Self::Ask),
            "pipi:revolver" => Ok(Self::Revolver),
            "pipi:forge" => Ok(Self::Forge),
            other => Err(SchemeErr::InvalidPath(other.to_string())),
        }
    }

    /// Returns the canonical `pipi:` scheme path for this endpoint.
    pub fn as_path(self) -> &'static str {
        match self {
            Self::Status => "pipi:status",
            Self::Ask => "pipi:ask",
            Self::Revolver => "pipi:revolver",
            Self::Forge => "pipi:forge",
        }
    }

    /// Maps this endpoint to its corresponding `temple-wire` [`SchemeOp`].
    pub fn to_scheme_op(self) -> SchemeOp {
        match self {
            Self::Status => SchemeOp::Status,
            Self::Ask => SchemeOp::Ask,
            Self::Revolver => SchemeOp::Revolver,
            Self::Forge => SchemeOp::Forge,
        }
    }

    /// Maps a `temple-wire` [`SchemeOp`] back to its [`PipiEndpoint`].
    pub fn from_scheme_op(op: SchemeOp) -> Self {
        match op {
            SchemeOp::Status => Self::Status,
            SchemeOp::Ask => Self::Ask,
            SchemeOp::Revolver => Self::Revolver,
            SchemeOp::Forge => Self::Forge,
        }
    }

    /// Returns `true` if writes to this endpoint require a single-use `HumanGoToken`.
    pub fn requires_human_go(self) -> bool {
        matches!(self, Self::Forge)
    }
}

/// Typed errors returned by [`PipiScheme`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemeErr {
    InvalidPath(String),
    BadHandle(usize),
    Stopped,
    Wire(WireErr),
    Fuse(FuseErr),
    OpMismatch { expected: SchemeOp, actual: SchemeOp },
    BufferTooSmall { required: usize, provided: usize },
    HandleExhausted,
}

impl fmt::Display for SchemeErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(f, "invalid pipi path: {path}"),
            Self::BadHandle(id) => write!(f, "invalid handle: {id}"),
            Self::Stopped => write!(f, "scheme stopped by Red STOP"),
            Self::Wire(err) => write!(f, "wire error: {err}"),
            Self::Fuse(err) => write!(f, "fuse error: {err}"),
            Self::OpMismatch { expected, actual } => {
                write!(f, "opcode mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::BufferTooSmall { required, provided } => {
                write!(
                    f,
                    "buffer too small: required {required} bytes, provided {provided}"
                )
            }
            Self::HandleExhausted => write!(f, "handle table exhausted"),
        }
    }
}

impl std::error::Error for SchemeErr {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wire(err) => Some(err),
            Self::Fuse(err) => Some(err),
            _ => None,
        }
    }
}

impl From<WireErr> for SchemeErr {
    fn from(err: WireErr) -> Self {
        Self::Wire(err)
    }
}

impl From<FuseErr> for SchemeErr {
    fn from(err: FuseErr) -> Self {
        Self::Fuse(err)
    }
}

/// Metadata returned by [`PipiScheme::fstat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemeStat {
    pub mode: u16,
    pub size: u64,
    pub endpoint: PipiEndpoint,
    pub pending_rx: usize,
    pub pending_tx: usize,
}

/// Outcome of a `pipi:` scheme write operation.
pub enum WriteOutcome {
    /// Frame passed wire, opcode, and fuse checks and was accepted into the receive queue.
    Accepted { bytes: usize, seq: u64 },
    /// Write represents a mutating/apply proposal and requires a single-use `HumanGoToken`.
    RequiresApproval(ActionProposal),
}

impl fmt::Debug for WriteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted { bytes, seq } => f
                .debug_struct("Accepted")
                .field("bytes", bytes)
                .field("seq", seq)
                .finish(),
            Self::RequiresApproval(proposal) => f
                .debug_struct("RequiresApproval")
                .field("id", &proposal.id)
                .field("target", &proposal.target)
                .field("action_sha256", &proposal.action_sha256)
                .finish(),
        }
    }
}

struct HandleEntry {
    endpoint: PipiEndpoint,
    flags: usize,
    rx_queue: VecDeque<WireFrame>,
    tx_queue: VecDeque<WireFrame>,
}

/// Pure-`std` Redox VFS scheme router for `pipi:`.
pub struct PipiScheme {
    wire_key: Vec<u8>,
    allowlist: SchemeAllowlist,
    fuse_guard: FuseGuard,
    handles: BTreeMap<usize, HandleEntry>,
    next_handle: usize,
    stopped: AtomicBool,
    red_stop_recorded: AtomicBool,
    last_red_stop_us: AtomicU64,
}

impl PipiScheme {
    /// Creates a new `PipiScheme` with default sandbox allowlist (`disk:`/`pci:` blocked).
    pub fn new(wire_key: Vec<u8>, fuse_secret: Vec<u8>) -> Self {
        Self {
            wire_key,
            allowlist: SchemeAllowlist::default_sandbox(),
            fuse_guard: FuseGuard::new(fuse_secret),
            handles: BTreeMap::new(),
            next_handle: 1,
            stopped: AtomicBool::new(false),
            red_stop_recorded: AtomicBool::new(false),
            last_red_stop_us: AtomicU64::new(0),
        }
    }

    /// Returns `true` if Red STOP has been triggered.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Returns the elapsed microseconds recorded by the most recent Red STOP, if triggered.
    pub fn red_stop_elapsed_us(&self) -> Option<u64> {
        if self.red_stop_recorded.load(Ordering::SeqCst) {
            Some(self.last_red_stop_us.load(Ordering::SeqCst))
        } else {
            None
        }
    }

    /// Returns the number of currently open handles.
    pub fn active_handles(&self) -> usize {
        self.handles.len()
    }

    /// Returns the total number of queued RX and TX frames across all handles.
    pub fn pending_frame_count(&self) -> usize {
        self.handles
            .values()
            .map(|h| h.rx_queue.len().saturating_add(h.tx_queue.len()))
            .sum()
    }

    /// Provides read-only access to the embedded [`FuseGuard`].
    pub fn fuse_guard(&self) -> &FuseGuard {
        &self.fuse_guard
    }

    /// Provides mutable access to the embedded [`FuseGuard`].
    pub fn fuse_guard_mut(&mut self) -> &mut FuseGuard {
        &mut self.fuse_guard
    }

    /// Validates a target path/URI against the sandbox [`SchemeAllowlist`].
    ///
    /// Blocks `disk:`, `pci:`, traversal (`..`), empty targets, and non-allowlisted paths.
    pub fn check_target(&self, target: &str) -> Result<(), SchemeErr> {
        self.allowlist.check_scheme_access(target)?;
        Ok(())
    }

    /// Opens a handle on one of `pipi:status`, `pipi:ask`, `pipi:revolver`, or `pipi:forge`.
    pub fn open(&mut self, path: &str, flags: usize) -> Result<usize, SchemeErr> {
        self.ensure_running()?;
        self.check_target(path)?;
        let endpoint = PipiEndpoint::from_path(path)?;

        let id = self.next_handle;
        let next = id.checked_add(1).ok_or(SchemeErr::HandleExhausted)?;
        self.next_handle = next;

        self.handles.insert(
            id,
            HandleEntry {
                endpoint,
                flags,
                rx_queue: VecDeque::new(),
                tx_queue: VecDeque::new(),
            },
        );
        Ok(id)
    }

    /// Reads the next queued outgoing `TPW1` frame for `id` into `buf`.
    ///
    /// Every outgoing frame is encoded and re-verified (length, CRC32, and MAC)
    /// before being copied into `buf`. Returns `Ok(0)` if no frame is queued.
    pub fn read(&mut self, id: usize, buf: &mut [u8]) -> Result<usize, SchemeErr> {
        self.ensure_running()?;
        let entry = self.handles.get_mut(&id).ok_or(SchemeErr::BadHandle(id))?;
        let Some(frame) = entry.tx_queue.front() else {
            return Ok(0);
        };

        let encoded = encode_and_verify(frame, &self.wire_key)?;
        if buf.len() < encoded.len() {
            return Err(SchemeErr::BufferTooSmall {
                required: encoded.len(),
                provided: buf.len(),
            });
        }

        buf[..encoded.len()].copy_from_slice(&encoded);
        let _ = entry.tx_queue.pop_front();
        Ok(encoded.len())
    }

    /// Writes an incoming `TPW1` frame to `id` with no `HumanGoToken`.
    ///
    /// Writes targeting `pipi:forge` return [`WriteOutcome::RequiresApproval`] with
    /// an [`ActionProposal`] without mutating the queue.
    pub fn write(&mut self, id: usize, buf: &[u8]) -> Result<WriteOutcome, SchemeErr> {
        self.write_authorized(id, buf, None, 0)
    }

    /// Writes an incoming `TPW1` frame to `id`, optionally presenting a single-use
    /// [`HumanGoToken`] validated against `now_ms`.
    pub fn write_authorized(
        &mut self,
        id: usize,
        buf: &[u8],
        token: Option<&HumanGoToken>,
        now_ms: u64,
    ) -> Result<WriteOutcome, SchemeErr> {
        self.ensure_running()?;
        if !self.handles.contains_key(&id) {
            return Err(SchemeErr::BadHandle(id));
        }
        if buf.len() > MAX_ENCODED_FRAME_BYTES {
            return Err(SchemeErr::Wire(WireErr::FrameTooLarge(buf.len())));
        }

        let frame = decode_frame(buf, &self.wire_key)?;
        let endpoint = self.handles.get(&id).ok_or(SchemeErr::BadHandle(id))?.endpoint;
        let expected_op = endpoint.to_scheme_op();
        if frame.op != expected_op {
            return Err(SchemeErr::OpMismatch {
                expected: expected_op,
                actual: frame.op,
            });
        }

        let action_sha256 = compute_action_sha256(endpoint, &frame);
        if endpoint.requires_human_go() {
            match token {
                None => {
                    let proposal = ActionProposal {
                        id: format!("forge-{}", frame.seq),
                        target: endpoint.as_path().to_string(),
                        action_sha256,
                    };
                    return Ok(WriteOutcome::RequiresApproval(proposal));
                }
                Some(tok) => {
                    self.fuse_guard
                        .verify_and_consume(tok, action_sha256, now_ms)?;
                }
            }
        } else if let Some(tok) = token {
            self.fuse_guard
                .verify_and_consume(tok, action_sha256, now_ms)?;
        }

        let seq = frame.seq;
        let entry = self.handles.get_mut(&id).ok_or(SchemeErr::BadHandle(id))?;
        entry.rx_queue.push_back(frame);
        Ok(WriteOutcome::Accepted {
            bytes: buf.len(),
            seq,
        })
    }

    /// Returns metadata for open handle `id`.
    pub fn fstat(&self, id: usize) -> Result<SchemeStat, SchemeErr> {
        self.ensure_running()?;
        let entry = self.handles.get(&id).ok_or(SchemeErr::BadHandle(id))?;
        let next_size = entry
            .tx_queue
            .front()
            .map(|frame| frame.payload.len().saturating_add(WIRE_FRAME_OVERHEAD) as u64)
            .unwrap_or(0);
        Ok(SchemeStat {
            mode: SCHEME_STAT_MODE,
            size: next_size,
            endpoint: entry.endpoint,
            pending_rx: entry.rx_queue.len(),
            pending_tx: entry.tx_queue.len(),
        })
    }

    /// Copies the canonical path for open handle `id` into `buf`.
    pub fn fpath(&self, id: usize, buf: &mut [u8]) -> Result<usize, SchemeErr> {
        self.ensure_running()?;
        let entry = self.handles.get(&id).ok_or(SchemeErr::BadHandle(id))?;
        let path_bytes = entry.endpoint.as_path().as_bytes();
        if buf.len() < path_bytes.len() {
            return Err(SchemeErr::BufferTooSmall {
                required: path_bytes.len(),
                provided: buf.len(),
            });
        }
        buf[..path_bytes.len()].copy_from_slice(path_bytes);
        Ok(path_bytes.len())
    }

    /// Returns the open flags associated with handle `id`.
    pub fn handle_flags(&self, id: usize) -> Result<usize, SchemeErr> {
        self.ensure_running()?;
        let entry = self.handles.get(&id).ok_or(SchemeErr::BadHandle(id))?;
        Ok(entry.flags)
    }

    /// Closes handle `id` and discards any queued frames belonging to it.
    pub fn close(&mut self, id: usize) -> Result<(), SchemeErr> {
        self.ensure_running()?;
        if self.handles.remove(&id).is_none() {
            return Err(SchemeErr::BadHandle(id));
        }
        Ok(())
    }

    /// Enqueues an outgoing `TPW1` frame for handle `id` after encoding and verifying it.
    pub fn enqueue_tx(&mut self, id: usize, frame: WireFrame) -> Result<usize, SchemeErr> {
        self.ensure_running()?;
        let entry = self.handles.get_mut(&id).ok_or(SchemeErr::BadHandle(id))?;
        let expected_op = entry.endpoint.to_scheme_op();
        if frame.op != expected_op {
            return Err(SchemeErr::OpMismatch {
                expected: expected_op,
                actual: frame.op,
            });
        }

        let encoded = encode_and_verify(&frame, &self.wire_key)?;
        entry.tx_queue.push_back(frame);
        Ok(encoded.len())
    }

    /// Pops the oldest verified incoming `TPW1` frame from handle `id`.
    pub fn pop_rx(&mut self, id: usize) -> Result<Option<WireFrame>, SchemeErr> {
        self.ensure_running()?;
        let entry = self.handles.get_mut(&id).ok_or(SchemeErr::BadHandle(id))?;
        Ok(entry.rx_queue.pop_front())
    }

    /// Triggers an immediate Red STOP:
    /// - sets the atomic stopped flag,
    /// - clears all pending RX/TX queues,
    /// - severs all active handles,
    /// - records and returns elapsed microseconds (`< 10_000 us` SLA).
    pub fn trigger_red_stop(&mut self) -> u64 {
        let start = Instant::now();
        self.stopped.store(true, Ordering::SeqCst);
        for entry in self.handles.values_mut() {
            entry.rx_queue.clear();
            entry.tx_queue.clear();
        }
        self.handles.clear();
        let elapsed = start.elapsed().as_micros();
        let elapsed_us = u64::try_from(elapsed).unwrap_or(u64::MAX);
        self.last_red_stop_us.store(elapsed_us, Ordering::SeqCst);
        self.red_stop_recorded.store(true, Ordering::SeqCst);
        elapsed_us
    }

    fn ensure_running(&self) -> Result<(), SchemeErr> {
        if self.is_stopped() {
            Err(SchemeErr::Stopped)
        } else {
            Ok(())
        }
    }
}

fn encode_and_verify(frame: &WireFrame, key: &[u8]) -> Result<Vec<u8>, SchemeErr> {
    if frame.payload.len() > MAX_FRAME_BYTES {
        return Err(SchemeErr::Wire(WireErr::FrameTooLarge(frame.payload.len())));
    }
    let encoded = encode_frame(frame, key)?;
    let _ = decode_frame(&encoded, key)?;
    Ok(encoded)
}

/// Computes the deterministic SHA-256 action digest bound to `HumanGoToken`.
pub fn compute_action_sha256(endpoint: PipiEndpoint, frame: &WireFrame) -> [u8; 32] {
    let path = endpoint.as_path().as_bytes();
    let mut material = Vec::with_capacity(path.len() + 1 + 8 + 4 + frame.payload.len());
    material.extend_from_slice(path);
    material.push(frame.op as u8);
    material.extend_from_slice(&frame.seq.to_le_bytes());
    material.extend_from_slice(&(frame.payload.len() as u32).to_le_bytes());
    material.extend_from_slice(&frame.payload);
    sha256(&material)
}

/// Pure-`std` FIPS 180-4 SHA-256 digest (zero external crates, zero unsafe).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1,
        0x923f_82a4, 0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
        0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786,
        0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147,
        0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
        0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a,
        0x5b9c_ca4f, 0x682e_6ff3, 0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
        0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let offset = i * 4;
            *slot = u32::from_be_bytes([
                chunk[offset],
                chunk[offset + 1],
                chunk[offset + 2],
                chunk[offset + 3],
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

#[cfg(test)]
mod tests {
    use super::*;

    const WIRE_KEY: &[u8] = b"pipi-wire-key-m5";
    const FUSE_SECRET: &[u8] = b"pipi-fuse-secret-m5";

    fn new_scheme() -> PipiScheme {
        PipiScheme::new(WIRE_KEY.to_vec(), FUSE_SECRET.to_vec())
    }

    fn make_frame(op: SchemeOp, seq: u64, payload: &[u8]) -> WireFrame {
        WireFrame {
            op,
            seq,
            payload: payload.to_vec(),
        }
    }

    fn encode_ok(frame: &WireFrame) -> Vec<u8> {
        encode_frame(frame, WIRE_KEY).expect("valid frame encodes")
    }

    #[test]
    fn endpoint_parses_all_four_valid_paths() {
        assert_eq!(PipiEndpoint::from_path("pipi:status"), Ok(PipiEndpoint::Status));
        assert_eq!(PipiEndpoint::from_path("pipi:ask"), Ok(PipiEndpoint::Ask));
        assert_eq!(
            PipiEndpoint::from_path("pipi:revolver"),
            Ok(PipiEndpoint::Revolver)
        );
        assert_eq!(PipiEndpoint::from_path("pipi:forge"), Ok(PipiEndpoint::Forge));
    }

    #[test]
    fn endpoint_rejects_unknown_paths() {
        for bad in [
            "",
            "pipi:",
            "pipi:unknown",
            "pipi:status/extra",
            "status",
            "memory:buf",
            "/temple/sandbox/a",
        ] {
            assert_eq!(
                PipiEndpoint::from_path(bad),
                Err(SchemeErr::InvalidPath(bad.to_string()))
            );
        }
    }

    #[test]
    fn endpoint_roundtrips_scheme_op() {
        for ep in [
            PipiEndpoint::Status,
            PipiEndpoint::Ask,
            PipiEndpoint::Revolver,
            PipiEndpoint::Forge,
        ] {
            assert_eq!(PipiEndpoint::from_scheme_op(ep.to_scheme_op()), ep);
        }
    }

    #[test]
    fn open_read_write_fstat_fpath_close_lifecycle() {
        let mut scheme = new_scheme();
        let h_status = scheme.open("pipi:status", 0x02).unwrap();
        let h_ask = scheme.open("pipi:ask", 0x01).unwrap();
        let h_rev = scheme.open("pipi:revolver", 0x00).unwrap();
        let h_forge = scheme.open("pipi:forge", 0x03).unwrap();
        assert_eq!(scheme.active_handles(), 4);
        assert_eq!(scheme.handle_flags(h_status).unwrap(), 0x02);

        let mut path_buf = [0u8; 32];
        let n = scheme.fpath(h_ask, &mut path_buf).unwrap();
        assert_eq!(&path_buf[..n], b"pipi:ask");
        let n = scheme.fpath(h_rev, &mut path_buf).unwrap();
        assert_eq!(&path_buf[..n], b"pipi:revolver");
        let n = scheme.fpath(h_forge, &mut path_buf).unwrap();
        assert_eq!(&path_buf[..n], b"pipi:forge");

        let req = make_frame(SchemeOp::Ask, 11, b"hello temple");
        let req_bytes = encode_ok(&req);
        match scheme.write(h_ask, &req_bytes).unwrap() {
            WriteOutcome::Accepted { bytes, seq } => {
                assert_eq!(bytes, req_bytes.len());
                assert_eq!(seq, 11);
            }
            other => panic!("expected Accepted, got {other:?}"),
        }

        let resp = make_frame(SchemeOp::Ask, 12, b"ready");
        let expected_tx_len = scheme.enqueue_tx(h_ask, resp.clone()).unwrap();

        let stat = scheme.fstat(h_ask).unwrap();
        assert_eq!(stat.mode, SCHEME_STAT_MODE);
        assert_eq!(stat.endpoint, PipiEndpoint::Ask);
        assert_eq!(stat.pending_rx, 1);
        assert_eq!(stat.pending_tx, 1);
        assert_eq!(stat.size, expected_tx_len as u64);

        let popped = scheme.pop_rx(h_ask).unwrap().unwrap();
        assert_eq!(popped, req);
        assert!(scheme.pop_rx(h_ask).unwrap().is_none());

        let mut rx_buf = vec![0u8; 128];
        let read_len = scheme.read(h_ask, &mut rx_buf).unwrap();
        assert_eq!(read_len, expected_tx_len);
        assert_eq!(decode_frame(&rx_buf[..read_len], WIRE_KEY).unwrap(), resp);

        assert_eq!(scheme.read(h_ask, &mut rx_buf).unwrap(), 0);

        scheme.close(h_status).unwrap();
        scheme.close(h_ask).unwrap();
        scheme.close(h_rev).unwrap();
        scheme.close(h_forge).unwrap();
        assert_eq!(scheme.active_handles(), 0);
    }

    #[test]
    fn open_denies_disk_scheme() {
        let mut scheme = new_scheme();
        assert!(matches!(
            scheme.open("disk:/dev/sda", 0),
            Err(SchemeErr::Fuse(FuseErr::SchemeDenied(_)))
        ));
        assert!(matches!(
            scheme.check_target("disk:0/part0"),
            Err(SchemeErr::Fuse(FuseErr::SchemeDenied(_)))
        ));
    }

    #[test]
    fn open_denies_pci_scheme() {
        let mut scheme = new_scheme();
        assert!(matches!(
            scheme.open("pci:0000:00:1f.0", 0),
            Err(SchemeErr::Fuse(FuseErr::SchemeDenied(_)))
        ));
        assert!(matches!(
            scheme.check_target("pci:bus0"),
            Err(SchemeErr::Fuse(FuseErr::SchemeDenied(_)))
        ));
    }

    #[test]
    fn open_denies_traversal_and_etc() {
        let mut scheme = new_scheme();
        assert!(matches!(
            scheme.open("pipi:status/../secret", 0),
            Err(SchemeErr::Fuse(FuseErr::SchemeDenied(_)))
        ));
        assert!(matches!(
            scheme.open("/etc/passwd", 0),
            Err(SchemeErr::Fuse(FuseErr::SchemeDenied(_)))
        ));
        assert!(matches!(
            scheme.open("", 0),
            Err(SchemeErr::Fuse(FuseErr::SchemeDenied(_)))
        ));
    }

    #[test]
    fn open_rejects_unknown_pipi_path() {
        let mut scheme = new_scheme();
        assert_eq!(
            scheme.open("pipi:exec", 0),
            Err(SchemeErr::InvalidPath("pipi:exec".to_string()))
        );
    }

    #[test]
    fn invalid_handle_rejected_for_all_ops() {
        let mut scheme = new_scheme();
        let mut buf = [0u8; 64];
        let frame = make_frame(SchemeOp::Status, 1, b"ping");
        let encoded = encode_ok(&frame);

        assert_eq!(scheme.read(999, &mut buf), Err(SchemeErr::BadHandle(999)));
        assert!(matches!(
            scheme.write(999, &encoded),
            Err(SchemeErr::BadHandle(999))
        ));
        assert_eq!(scheme.fstat(999), Err(SchemeErr::BadHandle(999)));
        assert_eq!(scheme.fpath(999, &mut buf), Err(SchemeErr::BadHandle(999)));
        assert_eq!(scheme.handle_flags(999), Err(SchemeErr::BadHandle(999)));
        assert_eq!(scheme.close(999), Err(SchemeErr::BadHandle(999)));
        assert_eq!(
            scheme.enqueue_tx(999, frame),
            Err(SchemeErr::BadHandle(999))
        );
        assert_eq!(scheme.pop_rx(999), Err(SchemeErr::BadHandle(999)));
    }

    #[test]
    fn double_close_rejected() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:status", 0).unwrap();
        scheme.close(h).unwrap();
        assert_eq!(scheme.close(h), Err(SchemeErr::BadHandle(h)));
    }

    #[test]
    fn buffer_too_small_preserves_tx_frame_and_fpath() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:revolver", 0).unwrap();

        let mut tiny_path = [0u8; 4];
        assert_eq!(
            scheme.fpath(h, &mut tiny_path),
            Err(SchemeErr::BufferTooSmall {
                required: "pipi:revolver".len(),
                provided: 4,
            })
        );

        let frame = make_frame(SchemeOp::Revolver, 7, b"state-payload");
        let tx_len = scheme.enqueue_tx(h, frame.clone()).unwrap();
        let mut tiny_rx = [0u8; 8];
        assert_eq!(
            scheme.read(h, &mut tiny_rx),
            Err(SchemeErr::BufferTooSmall {
                required: tx_len,
                provided: 8,
            })
        );

        let mut full_rx = vec![0u8; tx_len];
        assert_eq!(scheme.read(h, &mut full_rx).unwrap(), tx_len);
        assert_eq!(decode_frame(&full_rx, WIRE_KEY).unwrap(), frame);
    }

    #[test]
    fn write_rejects_frame_exceeding_max_bytes_header() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:status", 0).unwrap();
        let mut bytes = encode_ok(&make_frame(SchemeOp::Status, 1, b""));
        bytes[13..17].copy_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());

        assert!(matches!(
            scheme.write(h, &bytes),
            Err(SchemeErr::Wire(WireErr::FrameTooLarge(n))) if n == MAX_FRAME_BYTES + 1
        ));
    }

    #[test]
    fn write_rejects_raw_buffer_exceeding_max_frame_envelope() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:status", 0).unwrap();
        let oversized = vec![0u8; MAX_ENCODED_FRAME_BYTES + 1];

        assert!(matches!(
            scheme.write(h, &oversized),
            Err(SchemeErr::Wire(WireErr::FrameTooLarge(n))) if n == MAX_ENCODED_FRAME_BYTES + 1
        ));
    }

    #[test]
    fn enqueue_tx_rejects_payload_exceeding_max_bytes() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:status", 0).unwrap();
        let oversized = make_frame(SchemeOp::Status, 2, &vec![0xAA; MAX_FRAME_BYTES + 1]);

        assert_eq!(
            scheme.enqueue_tx(h, oversized),
            Err(SchemeErr::Wire(WireErr::FrameTooLarge(MAX_FRAME_BYTES + 1)))
        );
    }

    #[test]
    fn write_accepts_exact_max_frame_payload() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:ask", 0).unwrap();
        let frame = make_frame(SchemeOp::Ask, 99, &vec![0x5A; MAX_FRAME_BYTES]);
        let encoded = encode_ok(&frame);
        assert_eq!(encoded.len(), MAX_ENCODED_FRAME_BYTES);

        match scheme.write(h, &encoded).unwrap() {
            WriteOutcome::Accepted { bytes, seq } => {
                assert_eq!(bytes, MAX_ENCODED_FRAME_BYTES);
                assert_eq!(seq, 99);
            }
            other => panic!("expected Accepted, got {other:?}"),
        }
    }

    #[test]
    fn write_rejects_bad_hmac() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:status", 0).unwrap();
        let frame = make_frame(SchemeOp::Status, 5, b"ok");
        let bad_mac = encode_frame(&frame, b"wrong-wire-key").unwrap();

        assert!(matches!(
            scheme.write(h, &bad_mac),
            Err(SchemeErr::Wire(WireErr::BadMac))
        ));
        assert_eq!(scheme.fstat(h).unwrap().pending_rx, 0);
    }

    #[test]
    fn write_rejects_bad_crc() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:status", 0).unwrap();
        let mut bytes = encode_ok(&make_frame(SchemeOp::Status, 6, b"integrity"));
        bytes[17] ^= 0x01;

        assert!(matches!(
            scheme.write(h, &bytes),
            Err(SchemeErr::Wire(WireErr::BadCrc))
        ));
    }

    #[test]
    fn write_rejects_bad_magic_and_truncated() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:status", 0).unwrap();
        let mut bad_magic = encode_ok(&make_frame(SchemeOp::Status, 1, b"x"));
        bad_magic[0] = b'Z';

        assert!(matches!(
            scheme.write(h, &bad_magic),
            Err(SchemeErr::Wire(WireErr::BadMagic))
        ));
        assert!(matches!(
            scheme.write(h, &bad_magic[..10]),
            Err(SchemeErr::Wire(WireErr::Truncated))
        ));
    }

    #[test]
    fn write_rejects_op_mismatch_preventing_forge_smuggling() {
        let mut scheme = new_scheme();
        let h_status = scheme.open("pipi:status", 0).unwrap();
        let forge_bytes = encode_ok(&make_frame(SchemeOp::Forge, 42, b"apply patch"));

        assert!(matches!(
            scheme.write(h_status, &forge_bytes),
            Err(SchemeErr::OpMismatch {
                expected: SchemeOp::Status,
                actual: SchemeOp::Forge,
            })
        ));
        assert_eq!(scheme.fstat(h_status).unwrap().pending_rx, 0);
    }

    #[test]
    fn forge_write_without_token_returns_action_proposal_and_does_not_enqueue() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:forge", 0).unwrap();
        let frame = make_frame(SchemeOp::Forge, 77, b"patch-kernel-config");
        let encoded = encode_ok(&frame);
        let expected_hash = compute_action_sha256(PipiEndpoint::Forge, &frame);

        match scheme.write(h, &encoded).unwrap() {
            WriteOutcome::RequiresApproval(proposal) => {
                assert_eq!(proposal.id, "forge-77");
                assert_eq!(proposal.target, "pipi:forge");
                assert_eq!(proposal.action_sha256, expected_hash);
            }
            other => panic!("expected RequiresApproval, got {other:?}"),
        }
        assert_eq!(scheme.fstat(h).unwrap().pending_rx, 0);
    }

    #[test]
    fn forge_write_with_valid_human_go_token_succeeds() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:forge", 0).unwrap();
        let frame = make_frame(SchemeOp::Forge, 100, b"deploy-unit");
        let encoded = encode_ok(&frame);
        let action_hash = compute_action_sha256(PipiEndpoint::Forge, &frame);
        let token = scheme.fuse_guard().mint_human_go(1, action_hash, 5_000);

        match scheme.write_authorized(h, &encoded, Some(&token), 4_999).unwrap() {
            WriteOutcome::Accepted { bytes, seq } => {
                assert_eq!(bytes, encoded.len());
                assert_eq!(seq, 100);
            }
            other => panic!("expected Accepted, got {other:?}"),
        }
        assert_eq!(scheme.pop_rx(h).unwrap().unwrap(), frame);
    }

    #[test]
    fn forge_write_single_use_token_replay_denied() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:forge", 0).unwrap();
        let frame = make_frame(SchemeOp::Forge, 200, b"apply-change");
        let encoded = encode_ok(&frame);
        let action_hash = compute_action_sha256(PipiEndpoint::Forge, &frame);
        let token = scheme.fuse_guard().mint_human_go(42, action_hash, 10_000);

        assert!(matches!(
            scheme.write_authorized(h, &encoded, Some(&token), 1_000),
            Ok(WriteOutcome::Accepted { seq: 200, .. })
        ));
        assert!(matches!(
            scheme.write_authorized(h, &encoded, Some(&token), 1_001),
            Err(SchemeErr::Fuse(FuseErr::TokenReplayed))
        ));
        assert_eq!(scheme.fstat(h).unwrap().pending_rx, 1);
    }

    #[test]
    fn forge_write_expired_mismatch_and_invalid_token_denied() {
        let mut scheme = new_scheme();
        let h = scheme.open("pipi:forge", 0).unwrap();
        let frame = make_frame(SchemeOp::Forge, 300, b"apply-v2");
        let encoded = encode_ok(&frame);
        let action_hash = compute_action_sha256(PipiEndpoint::Forge, &frame);

        let expired = scheme.fuse_guard().mint_human_go(1, action_hash, 100);
        assert!(matches!(
            scheme.write_authorized(h, &encoded, Some(&expired), 101),
            Err(SchemeErr::Fuse(FuseErr::TokenExpired))
        ));

        let wrong_action = scheme.fuse_guard().mint_human_go(2, [0xEE; 32], 1_000);
        assert!(matches!(
            scheme.write_authorized(h, &encoded, Some(&wrong_action), 100),
            Err(SchemeErr::Fuse(FuseErr::ActionMismatch))
        ));

        let mut bad_mac = scheme.fuse_guard().mint_human_go(3, action_hash, 1_000);
        bad_mac.mac[0] ^= 0xFF;
        assert!(matches!(
            scheme.write_authorized(h, &encoded, Some(&bad_mac), 100),
            Err(SchemeErr::Fuse(FuseErr::InvalidToken))
        ));
        assert_eq!(scheme.fstat(h).unwrap().pending_rx, 0);
    }

    #[test]
    fn red_stop_severs_handles_clears_queues_rejects_post_stop_and_meets_sla() {
        let mut scheme = new_scheme();
        let h_status = scheme.open("pipi:status", 0).unwrap();
        let h_ask = scheme.open("pipi:ask", 0).unwrap();
        let h_rev = scheme.open("pipi:revolver", 0).unwrap();
        let h_forge = scheme.open("pipi:forge", 0).unwrap();

        let status_bytes = encode_ok(&make_frame(SchemeOp::Status, 1, b"s"));
        let _ = scheme.write(h_status, &status_bytes).unwrap();
        let _ = scheme
            .enqueue_tx(h_ask, make_frame(SchemeOp::Ask, 2, b"a"))
            .unwrap();
        let _ = scheme
            .enqueue_tx(h_rev, make_frame(SchemeOp::Revolver, 3, b"r"))
            .unwrap();
        let _ = scheme
            .enqueue_tx(h_forge, make_frame(SchemeOp::Forge, 4, b"f"))
            .unwrap();

        assert_eq!(scheme.active_handles(), 4);
        assert_eq!(scheme.pending_frame_count(), 4);
        assert!(scheme.red_stop_elapsed_us().is_none());

        let elapsed_us = scheme.trigger_red_stop();
        assert!(scheme.is_stopped());
        assert_eq!(scheme.active_handles(), 0);
        assert_eq!(scheme.pending_frame_count(), 0);
        assert_eq!(scheme.red_stop_elapsed_us(), Some(elapsed_us));
        assert!(
            elapsed_us < RED_STOP_SLA_US,
            "Red STOP exceeded SLA: {elapsed_us} us >= {RED_STOP_SLA_US} us"
        );

        let mut buf = [0u8; 64];
        assert_eq!(scheme.open("pipi:status", 0), Err(SchemeErr::Stopped));
        assert_eq!(scheme.read(h_ask, &mut buf), Err(SchemeErr::Stopped));
        assert!(matches!(
            scheme.write(h_status, &status_bytes),
            Err(SchemeErr::Stopped)
        ));
        assert_eq!(scheme.fstat(h_status), Err(SchemeErr::Stopped));
        assert_eq!(scheme.fpath(h_status, &mut buf), Err(SchemeErr::Stopped));
        assert_eq!(scheme.handle_flags(h_status), Err(SchemeErr::Stopped));
        assert_eq!(scheme.close(h_status), Err(SchemeErr::Stopped));
        assert_eq!(
            scheme.enqueue_tx(h_ask, make_frame(SchemeOp::Ask, 5, b"x")),
            Err(SchemeErr::Stopped)
        );
        assert_eq!(scheme.pop_rx(h_status), Err(SchemeErr::Stopped));
    }

    #[test]
    fn sha256_matches_nist_abc_vector() {
        let digest = sha256(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn session_key_from_bytes_and_file_fail_closed() {
        assert_eq!(SessionKey::from_bytes(&[]), Err(SessionKeyErr::TooShort(0)));
        assert_eq!(
            SessionKey::from_bytes(&[0x42u8; 16]),
            Err(SessionKeyErr::TooShort(16))
        );
        assert_eq!(
            SessionKey::from_bytes(&[0u8; 32]),
            Err(SessionKeyErr::AllZero)
        );
        assert_eq!(
            SessionKey::from_bytes(&[0xA5u8; 32]),
            Err(SessionKeyErr::LowEntropy)
        );

        let diverse: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(13).wrapping_add(5)).collect();
        let sk = SessionKey::from_bytes(&diverse).expect("valid diverse 32-byte key");
        assert_eq!(sk.as_bytes(), diverse.as_slice());

        let tmp = std::env::temp_dir().join(format!("temple_sk_test_{}", std::process::id()));
        let missing = SessionKey::from_file_strict(&tmp);
        assert!(matches!(missing, Err(SessionKeyErr::Io(_))));

        std::fs::write(&tmp, &diverse).expect("write temp key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
            assert!(matches!(
                SessionKey::from_file_strict(&tmp),
                Err(SessionKeyErr::InsecurePermissions(_))
            ));
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o400)).expect("chmod 400");
        }
        let loaded = SessionKey::from_file_strict(&tmp).expect("load strict 0400 key file");
        assert_eq!(loaded.as_bytes(), diverse.as_slice());
        let _ = std::fs::remove_file(&tmp);

        let provisioned = std::env::temp_dir().join(format!("temple_sk_prov_{}", std::process::id()));
        let _ = std::fs::remove_file(&provisioned);
        let gen_key = SessionKey::provision_to_file(&provisioned).expect("CSPRNG provision");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&provisioned)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o400);
        }
        let reloaded = SessionKey::from_file_strict(&provisioned).expect("reload strict");
        assert_eq!(gen_key.as_bytes(), reloaded.as_bytes());
        assert_eq!(gen_key.as_bytes().len(), MIN_SESSION_KEY_BYTES);
        let _ = std::fs::remove_file(&provisioned);

        let missing_parent = std::env::temp_dir()
            .join(format!("temple_sk_nonexistent_{}", std::process::id()))
            .join("session.key");
        assert!(matches!(
            SessionKey::provision_to_file(&missing_parent),
            Err(SessionKeyErr::Io(_))
        ));
    }
}

/// Minimum CSPRNG session key length required for per-boot `TPW1` HMAC-SHA256 authentication.
pub const MIN_SESSION_KEY_BYTES: usize = 32;

/// Minimum distinct byte values required in the first 32 bytes of a session key.
pub const MIN_DISTINCT_KEY_BYTES: usize = 8;

/// Typed errors returned when generating, provisioning, or loading a per-boot [`SessionKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionKeyErr {
    TooShort(usize),
    AllZero,
    LowEntropy,
    InsecurePermissions(u32),
    Io(String),
}

impl fmt::Display for SessionKeyErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(
                f,
                "session key too short: {n} bytes (minimum {MIN_SESSION_KEY_BYTES})"
            ),
            Self::AllZero => write!(f, "session key must not be all zeros"),
            Self::LowEntropy => write!(
                f,
                "session key rejected: fewer than {MIN_DISTINCT_KEY_BYTES} distinct byte values"
            ),
            Self::InsecurePermissions(mode) => write!(
                f,
                "session key permissions too permissive: {mode:#o} (group/other bits must be 0)"
            ),
            Self::Io(msg) => write!(f, "session key IO error: {msg}"),
        }
    }
}

impl std::error::Error for SessionKeyErr {}

/// Per-boot provisioned HMAC-SHA256 session key (closes M8 compile-time key finding).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKey {
    bytes: Vec<u8>,
}

impl SessionKey {
    /// Validates and wraps a CSPRNG session key slice (fail-closed: `>= 32` bytes, non-zero,
    /// and `>= 8` distinct byte values in the first 32 bytes).
    pub fn from_bytes(raw: &[u8]) -> Result<Self, SessionKeyErr> {
        if raw.len() < MIN_SESSION_KEY_BYTES {
            return Err(SessionKeyErr::TooShort(raw.len()));
        }
        if raw.iter().all(|&b| b == 0) {
            return Err(SessionKeyErr::AllZero);
        }
        let mut seen = [false; 256];
        let mut distinct = 0usize;
        for &b in &raw[..MIN_SESSION_KEY_BYTES] {
            if !seen[b as usize] {
                seen[b as usize] = true;
                distinct += 1;
            }
        }
        if distinct < MIN_DISTINCT_KEY_BYTES {
            return Err(SessionKeyErr::LowEntropy);
        }
        Ok(Self {
            bytes: raw.to_vec(),
        })
    }

    /// Generates a fresh 32-byte key from the OS kernel CSPRNG (`/dev/urandom`).
    pub fn generate_os_csprng() -> Result<Self, SessionKeyErr> {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| SessionKeyErr::Io(e.to_string()))?;
        let mut buf = [0u8; MIN_SESSION_KEY_BYTES];
        f.read_exact(&mut buf)
            .map_err(|e| SessionKeyErr::Io(e.to_string()))?;
        Self::from_bytes(&buf)
    }

    /// Atomically provisions a fresh CSPRNG key to `path` using an unpredictable `create_new`
    /// temp file created directly with mode `0o400`, durable `sync_all`, atomic rename, and
    /// mandatory fail-closed parent-directory `sync_all`.
    pub fn provision_to_file(path: &std::path::Path) -> Result<Self, SessionKeyErr> {
        use std::io::{Read, Write};
        let key = Self::generate_os_csprng()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));

        // Draw 16 unpredictable CSPRNG bytes for the temp filename (no predictable PID-only path).
        let mut rand_bytes = [0u8; 16];
        let mut rng = std::fs::File::open("/dev/urandom")
            .map_err(|e| SessionKeyErr::Io(e.to_string()))?;
        rng.read_exact(&mut rand_bytes)
            .map_err(|e| SessionKeyErr::Io(e.to_string()))?;
        let mut rand_hex = String::with_capacity(32);
        for b in &rand_bytes {
            use fmt::Write as _;
            let _ = write!(&mut rand_hex, "{b:02x}");
        }

        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("session.key"),
            std::process::id(),
            rand_hex
        );
        let tmp_path = parent.join(tmp_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o400);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| SessionKeyErr::Io(e.to_string()))?;

        let write_res = (|| -> Result<(), SessionKeyErr> {
            f.write_all(key.as_bytes())
                .map_err(|e| SessionKeyErr::Io(e.to_string()))?;
            f.sync_all()
                .map_err(|e| SessionKeyErr::Io(e.to_string()))?;
            Ok(())
        })();
        drop(f);
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(SessionKeyErr::Io(err.to_string()));
        }

        #[cfg(unix)]
        {
            let dir = std::fs::File::open(parent)
                .map_err(|e| SessionKeyErr::Io(e.to_string()))?;
            dir.sync_all()
                .map_err(|e| SessionKeyErr::Io(e.to_string()))?;
        }
        Ok(key)
    }

    /// Reads and validates a per-boot session key from disk (e.g. `/temple/session.key`).
    pub fn from_file(path: &std::path::Path) -> Result<Self, SessionKeyErr> {
        let data = std::fs::read(path).map_err(|e| SessionKeyErr::Io(e.to_string()))?;
        Self::from_bytes(&data)
    }

    /// Strict loader enforcing Unix mode `mode & 0o077 == 0` (owner-only) in addition to entropy checks.
    pub fn from_file_strict(path: &std::path::Path) -> Result<Self, SessionKeyErr> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(path).map_err(|e| SessionKeyErr::Io(e.to_string()))?;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(SessionKeyErr::InsecurePermissions(mode));
            }
        }
        Self::from_file(path)
    }

    /// Returns the raw session key bytes for `temple-wire` / `temple-fuses` HMAC verification.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionKey([REDACTED; {} bytes])", self.bytes.len())
    }
}
