#![forbid(unsafe_code)]

//! `temple-host-bridge` (M4)
//!
//! Pure-`std` length-prefixed framing and read-only host dispatch bridge
//! designed for virtio-serial-style `Read + Write` byte streams.
//!
//! Wire layout:
//! `MAGIC(4) | op(1) | len_le(4) | utf8_payload(len)`
//!
//! Security invariant:
//! This crate performs strictly NO ambient filesystem writes or shell execution.
//! All `Forge` proposals are unconditionally forced to `requires_human_go = true`.

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use temple_wire::{decode_frame, encode_frame, SchemeOp, WireErr, WireFrame};

/// 4-byte protocol magic header.
pub const MAGIC: [u8; 4] = *b"TPW1";

/// Maximum permitted UTF-8 payload size in bytes (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Fixed frame header size: MAGIC (4) + op (1) + len_le (4).
pub const HEADER_BYTES: usize = 9;

/// Supported bridge operation codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Status = 1,
    Ask = 2,
    Revolver = 3,
    Forge = 4,
}

impl Op {
    /// Converts a raw wire opcode byte into an [`Op`].
    pub fn from_u8(byte: u8) -> Result<Self, BridgeErr> {
        match byte {
            1 => Ok(Self::Status),
            2 => Ok(Self::Ask),
            3 => Ok(Self::Revolver),
            4 => Ok(Self::Forge),
            other => Err(BridgeErr::UnsupportedOp(other)),
        }
    }

    /// Returns the wire opcode byte.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// A proposed action returned by [`HostHandler::forge`].
///
/// No side effects are executed by the bridge; every proposal must be
/// approved by a human operator (`requires_human_go == true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionProposal {
    pub id: String,
    pub summary: String,
    pub requires_human_go: bool,
}

impl ActionProposal {
    /// Constructs a new [`ActionProposal`] with `requires_human_go` enforced to `true`.
    pub fn new(id: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            summary: summary.into(),
            requires_human_go: true,
        }
    }

    /// Serializes the proposal into a deterministic UTF-8 wire representation,
    /// unconditionally enforcing `requires_human_go = true`.
    pub fn to_wire_string(&self) -> String {
        let enforced_human_go = true;
        format!(
            "id={}\nrequires_human_go={}\nsummary={}",
            self.id, enforced_human_go, self.summary
        )
    }
}

/// Read-only host handler interface invoked by [`HostBridge`].
///
/// Implementations must not perform ambient filesystem writes or shell execution.
pub trait HostHandler {
    fn status(&self) -> String;
    fn ask(&self, text: &str) -> String;
    fn revolver(&self, need: &str) -> String;
    fn forge(&self, spec: &str) -> ActionProposal;
}

/// Errors produced while framing, parsing, or forwarding bridge messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeErr {
    BadMagic,
    UnsupportedOp(u8),
    FrameTooLarge(usize),
    InvalidUtf8,
    Io(String),
    Truncated,
    Wire(WireErr),
    RedStopEngaged,
}

impl fmt::Display for BridgeErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "invalid frame magic (expected TPW1)"),
            Self::UnsupportedOp(op) => write!(f, "unsupported opcode: {op}"),
            Self::FrameTooLarge(len) => {
                write!(
                    f,
                    "frame payload too large: {len} bytes (max {MAX_FRAME_BYTES})"
                )
            }
            Self::InvalidUtf8 => write!(f, "frame payload is not valid UTF-8"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Truncated => write!(f, "unexpected EOF: truncated frame"),
            Self::Wire(err) => write!(f, "wire auth error: {err}"),
            Self::RedStopEngaged => write!(f, "red stop engaged: bridge halted"),
        }
    }
}

impl From<WireErr> for BridgeErr {
    fn from(err: WireErr) -> Self {
        Self::Wire(err)
    }
}

impl Error for BridgeErr {}

impl From<io::Error> for BridgeErr {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(err.to_string())
        }
    }
}

/// A decoded protocol frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub op: Op,
    pub payload: String,
}

impl Frame {
    /// Creates a new frame after validating that the payload does not exceed [`MAX_FRAME_BYTES`].
    pub fn new(op: Op, payload: impl Into<String>) -> Result<Self, BridgeErr> {
        let payload = payload.into();
        if payload.len() > MAX_FRAME_BYTES {
            return Err(BridgeErr::FrameTooLarge(payload.len()));
        }
        Ok(Self { op, payload })
    }

    /// Encodes the frame into its wire-format byte vector.
    pub fn encode(&self) -> Result<Vec<u8>, BridgeErr> {
        let payload_bytes = self.payload.as_bytes();
        if payload_bytes.len() > MAX_FRAME_BYTES {
            return Err(BridgeErr::FrameTooLarge(payload_bytes.len()));
        }
        let len_u32 = u32::try_from(payload_bytes.len())
            .map_err(|_| BridgeErr::FrameTooLarge(payload_bytes.len()))?;

        let mut buf = Vec::with_capacity(HEADER_BYTES + payload_bytes.len());
        buf.extend_from_slice(&MAGIC);
        buf.push(self.op.as_u8());
        buf.extend_from_slice(&len_u32.to_le_bytes());
        buf.extend_from_slice(payload_bytes);
        Ok(buf)
    }

    /// Writes the encoded frame to `writer` and flushes it.
    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<(), BridgeErr> {
        let encoded = self.encode()?;
        writer.write_all(&encoded)?;
        writer.flush()?;
        Ok(())
    }

    /// Reads a single frame from `reader`.
    ///
    /// Returns [`BridgeErr::Truncated`] if EOF is encountered before a complete frame is read.
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self, BridgeErr> {
        let mut header = [0u8; HEADER_BYTES];
        reader.read_exact(&mut header)?;
        Self::read_body_after_header(header, reader)
    }

    /// Attempts to read a single frame from `reader`.
    ///
    /// Returns `Ok(None)` on a clean EOF at the frame boundary (0 bytes read).
    /// Returns `Err(BridgeErr::Truncated)` if EOF occurs mid-header or mid-payload.
    pub fn try_read_from<R: Read>(reader: &mut R) -> Result<Option<Self>, BridgeErr> {
        let mut first = [0u8; 1];
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(1) => {}
            Ok(n) => return Err(BridgeErr::Io(format!("unexpected read length: {n}"))),
            Err(e) => return Err(BridgeErr::from(e)),
        }

        let mut header = [0u8; HEADER_BYTES];
        header[0] = first[0];
        reader.read_exact(&mut header[1..])?;
        Self::read_body_after_header(header, reader).map(Some)
    }

    fn read_body_after_header<R: Read>(
        header: [u8; HEADER_BYTES],
        reader: &mut R,
    ) -> Result<Self, BridgeErr> {
        if header[0..4] != MAGIC {
            return Err(BridgeErr::BadMagic);
        }

        let op = Op::from_u8(header[4])?;
        let len_le = u32::from_le_bytes([header[5], header[6], header[7], header[8]]) as usize;

        if len_le > MAX_FRAME_BYTES {
            return Err(BridgeErr::FrameTooLarge(len_le));
        }

        let mut payload_buf = vec![0u8; len_le];
        reader.read_exact(&mut payload_buf)?;

        let payload = String::from_utf8(payload_buf).map_err(|_| BridgeErr::InvalidUtf8)?;
        Ok(Self { op, payload })
    }
}

/// Bridges framed messages between a `Read + Write` byte stream and a [`HostHandler`].
pub struct HostBridge<H: HostHandler> {
    handler: H,
    stopped: AtomicBool,
}

impl<H: HostHandler> HostBridge<H> {
    /// Creates a new [`HostBridge`] wrapping `handler`.
    pub fn new(handler: H) -> Self {
        Self {
            handler,
            stopped: AtomicBool::new(false),
        }
    }

    /// Triggers local Red STOP, halting all subsequent dispatches immediately (<10 ms).
    pub fn trigger_red_stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Returns whether Red STOP is currently engaged.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Manual human reset after Red STOP.
    pub fn reset_red_stop(&self) {
        self.stopped.store(false, Ordering::SeqCst);
    }

    /// Verifies and dispatches a full M1 `temple-wire` `TPW1` frame (seq + CRC32 + HMAC-SHA256)
    /// and returns an authenticated M1 `TPW1` response frame.
    pub fn handle_authenticated_wire(
        &self,
        raw_tpw1: &[u8],
        key: &[u8],
    ) -> Result<Vec<u8>, BridgeErr> {
        if self.is_stopped() {
            return Err(BridgeErr::RedStopEngaged);
        }
        let req_wire = decode_frame(raw_tpw1, key)?;
        let op = Op::from_u8(req_wire.op as u8)?;
        let payload = String::from_utf8(req_wire.payload).map_err(|_| BridgeErr::InvalidUtf8)?;
        let resp = self.dispatch(&Frame { op, payload })?;
        let resp_op = match resp.op {
            Op::Status => SchemeOp::Status,
            Op::Ask => SchemeOp::Ask,
            Op::Revolver => SchemeOp::Revolver,
            Op::Forge => SchemeOp::Forge,
        };
        let encoded = encode_frame(
            &WireFrame {
                op: resp_op,
                seq: req_wire.seq,
                payload: resp.payload.into_bytes(),
            },
            key,
        )?;
        Ok(encoded)
    }

    /// Returns a shared reference to the underlying handler.
    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// Dispatches a decoded request [`Frame`] to the read-only [`HostHandler`]
    /// and returns the response [`Frame`].
    ///
    /// For [`Op::Forge`], `requires_human_go` is unconditionally enforced to `true`.
    pub fn dispatch(&self, request: &Frame) -> Result<Frame, BridgeErr> {
        if self.is_stopped() {
            return Err(BridgeErr::RedStopEngaged);
        }
        let response_payload = match request.op {
            Op::Status => self.handler.status(),
            Op::Ask => self.handler.ask(&request.payload),
            Op::Revolver => self.handler.revolver(&request.payload),
            Op::Forge => {
                let mut proposal = self.handler.forge(&request.payload);
                // Hard safety gate: never allow a forge proposal to bypass human approval.
                proposal.requires_human_go = true;
                proposal.to_wire_string()
            }
        };

        Frame::new(request.op, response_payload)
    }

    /// Reads one frame from `stream`, dispatches it, and writes the response frame back to `stream`.
    pub fn handle_one<S: Read + Write>(&self, stream: &mut S) -> Result<Frame, BridgeErr> {
        let req = Frame::read_from(stream)?;
        let resp = self.dispatch(&req)?;
        resp.write_to(stream)?;
        Ok(resp)
    }

    /// Reads one frame from `reader`, dispatches it, and writes the response frame to `writer`.
    pub fn handle_one_split<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<Frame, BridgeErr> {
        let req = Frame::read_from(reader)?;
        let resp = self.dispatch(&req)?;
        resp.write_to(writer)?;
        Ok(resp)
    }

    /// Continuously processes frames from `stream` until a clean EOF is reached.
    /// Returns the number of frames processed.
    pub fn serve<S: Read + Write>(&self, stream: &mut S) -> Result<usize, BridgeErr> {
        let mut count = 0usize;
        while let Some(req) = Frame::try_read_from(stream)? {
            let resp = self.dispatch(&req)?;
            resp.write_to(stream)?;
            count += 1;
        }
        Ok(count)
    }

    /// Continuously processes frames from `reader` and writes responses to `writer`
    /// until a clean EOF is reached on `reader`.
    pub fn serve_split<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<usize, BridgeErr> {
        let mut count = 0usize;
        while let Some(req) = Frame::try_read_from(reader)? {
            let resp = self.dispatch(&req)?;
            resp.write_to(writer)?;
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MockHost {
        attempt_bypass_human_go: bool,
    }

    impl MockHost {
        fn new() -> Self {
            Self {
                attempt_bypass_human_go: false,
            }
        }

        fn with_bypass_attempt() -> Self {
            Self {
                attempt_bypass_human_go: true,
            }
        }
    }

    impl HostHandler for MockHost {
        fn status(&self) -> String {
            "temple-host:ok".to_string()
        }

        fn ask(&self, text: &str) -> String {
            format!("answer:{text}")
        }

        fn revolver(&self, need: &str) -> String {
            format!("revolved:{need}")
        }

        fn forge(&self, spec: &str) -> ActionProposal {
            ActionProposal {
                id: "prop-001".to_string(),
                summary: format!("propose:{spec}"),
                requires_human_go: !self.attempt_bypass_human_go,
            }
        }
    }

    /// Duplex mock stream simulating a bidirectional virtio-serial channel using `Cursor`.
    struct MockDuplexStream {
        rx: Cursor<Vec<u8>>,
        tx: Cursor<Vec<u8>>,
    }

    impl MockDuplexStream {
        fn new(incoming: Vec<u8>) -> Self {
            Self {
                rx: Cursor::new(incoming),
                tx: Cursor::new(Vec::new()),
            }
        }

        fn into_written(self) -> Vec<u8> {
            self.tx.into_inner()
        }
    }

    impl Read for MockDuplexStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.rx.read(buf)
        }
    }

    impl Write for MockDuplexStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.tx.flush()
        }
    }

    #[test]
    fn test_dispatch_status_op() {
        let bridge = HostBridge::new(MockHost::new());
        let req = Frame::new(Op::Status, "").unwrap();
        let mut stream = MockDuplexStream::new(req.encode().unwrap());

        let resp = bridge.handle_one(&mut stream).unwrap();
        assert_eq!(resp.op, Op::Status);
        assert_eq!(resp.payload, "temple-host:ok");

        let mut out = Cursor::new(stream.into_written());
        let decoded = Frame::read_from(&mut out).unwrap();
        assert_eq!(decoded, resp);
    }

    #[test]
    fn test_dispatch_ask_op() {
        let bridge = HostBridge::new(MockHost::new());
        let req = Frame::new(Op::Ask, "what is the uptime?").unwrap();
        let mut stream = MockDuplexStream::new(req.encode().unwrap());

        let resp = bridge.handle_one(&mut stream).unwrap();
        assert_eq!(resp.op, Op::Ask);
        assert_eq!(resp.payload, "answer:what is the uptime?");

        let mut out = Cursor::new(stream.into_written());
        let decoded = Frame::read_from(&mut out).unwrap();
        assert_eq!(decoded, resp);
    }

    #[test]
    fn test_dispatch_revolver_op() {
        let bridge = HostBridge::new(MockHost::new());
        let req = Frame::new(Op::Revolver, "need-context-key").unwrap();
        let mut stream = MockDuplexStream::new(req.encode().unwrap());

        let resp = bridge.handle_one(&mut stream).unwrap();
        assert_eq!(resp.op, Op::Revolver);
        assert_eq!(resp.payload, "revolved:need-context-key");

        let mut out = Cursor::new(stream.into_written());
        let decoded = Frame::read_from(&mut out).unwrap();
        assert_eq!(decoded, resp);
    }

    #[test]
    fn test_dispatch_forge_op() {
        let bridge = HostBridge::new(MockHost::new());
        let req = Frame::new(Op::Forge, "create-config").unwrap();
        let mut stream = MockDuplexStream::new(req.encode().unwrap());

        let resp = bridge.handle_one(&mut stream).unwrap();
        assert_eq!(resp.op, Op::Forge);
        assert_eq!(
            resp.payload,
            "id=prop-001\nrequires_human_go=true\nsummary=propose:create-config"
        );

        let mut out = Cursor::new(stream.into_written());
        let decoded = Frame::read_from(&mut out).unwrap();
        assert_eq!(decoded, resp);
    }

    #[test]
    fn test_reject_frame_over_1_mib() {
        let oversized_len = (MAX_FRAME_BYTES + 1) as u32;
        let mut raw = Vec::new();
        raw.extend_from_slice(&MAGIC);
        raw.push(Op::Ask.as_u8());
        raw.extend_from_slice(&oversized_len.to_le_bytes());

        let mut cursor = Cursor::new(raw);
        let err = Frame::read_from(&mut cursor).unwrap_err();
        assert_eq!(err, BridgeErr::FrameTooLarge(MAX_FRAME_BYTES + 1));

        // Also verify construction-time rejection.
        let big_payload = "a".repeat(MAX_FRAME_BYTES + 1);
        let err_new = Frame::new(Op::Ask, big_payload).unwrap_err();
        assert_eq!(err_new, BridgeErr::FrameTooLarge(MAX_FRAME_BYTES + 1));
    }

    #[test]
    fn test_truncated_eof_header_and_payload() {
        // Truncated header (only 3 bytes).
        let mut short_header = Cursor::new(b"TPW".to_vec());
        assert_eq!(
            Frame::read_from(&mut short_header).unwrap_err(),
            BridgeErr::Truncated
        );

        // Valid header claiming 10 bytes, but only 4 bytes of payload present.
        let mut short_payload = Vec::new();
        short_payload.extend_from_slice(&MAGIC);
        short_payload.push(Op::Ask.as_u8());
        short_payload.extend_from_slice(&10u32.to_le_bytes());
        short_payload.extend_from_slice(b"abcd");

        let mut cursor = Cursor::new(short_payload);
        assert_eq!(
            Frame::read_from(&mut cursor).unwrap_err(),
            BridgeErr::Truncated
        );
    }

    #[test]
    fn test_bad_magic_rejected() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"NOPE");
        raw.push(Op::Status.as_u8());
        raw.extend_from_slice(&0u32.to_le_bytes());

        let mut cursor = Cursor::new(raw);
        assert_eq!(Frame::read_from(&mut cursor).unwrap_err(), BridgeErr::BadMagic);
    }

    #[test]
    fn test_unsupported_op_rejected() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&MAGIC);
        raw.push(99u8);
        raw.extend_from_slice(&0u32.to_le_bytes());

        let mut cursor = Cursor::new(raw);
        assert_eq!(
            Frame::read_from(&mut cursor).unwrap_err(),
            BridgeErr::UnsupportedOp(99)
        );
    }

    #[test]
    fn test_malformed_utf8_rejected() {
        let invalid_utf8: [u8; 3] = [0xFF, 0xFE, 0xFD];
        let mut raw = Vec::new();
        raw.extend_from_slice(&MAGIC);
        raw.push(Op::Ask.as_u8());
        raw.extend_from_slice(&(invalid_utf8.len() as u32).to_le_bytes());
        raw.extend_from_slice(&invalid_utf8);

        let mut cursor = Cursor::new(raw);
        assert_eq!(
            Frame::read_from(&mut cursor).unwrap_err(),
            BridgeErr::InvalidUtf8
        );
    }

    #[test]
    fn test_requires_human_go_enforced_even_if_handler_returns_false() {
        let host = MockHost::with_bypass_attempt();
        // Confirm the mock handler itself returns `requires_human_go = false`.
        assert!(!host.forge("rm -rf /").requires_human_go);

        let bridge = HostBridge::new(host);
        let req = Frame::new(Op::Forge, "apply-patch").unwrap();
        let resp = bridge.dispatch(&req).unwrap();

        assert!(resp.payload.contains("requires_human_go=true"));
        assert!(!resp.payload.contains("requires_human_go=false"));
    }

    #[test]
    fn test_sequential_multi_frame_roundtrip() {
        let bridge = HostBridge::new(MockHost::new());
        let requests = vec![
            Frame::new(Op::Status, "").unwrap(),
            Frame::new(Op::Ask, "ping").unwrap(),
            Frame::new(Op::Revolver, "tool-a").unwrap(),
            Frame::new(Op::Forge, "write-plan").unwrap(),
        ];

        let mut wire_in = Vec::new();
        for req in &requests {
            wire_in.extend_from_slice(&req.encode().unwrap());
        }

        let mut stream = MockDuplexStream::new(wire_in);
        let processed = bridge.serve(&mut stream).unwrap();
        assert_eq!(processed, 4);

        let mut out = Cursor::new(stream.into_written());
        let r1 = Frame::read_from(&mut out).unwrap();
        let r2 = Frame::read_from(&mut out).unwrap();
        let r3 = Frame::read_from(&mut out).unwrap();
        let r4 = Frame::read_from(&mut out).unwrap();
        let end = Frame::try_read_from(&mut out).unwrap();

        assert_eq!(r1, Frame::new(Op::Status, "temple-host:ok").unwrap());
        assert_eq!(r2, Frame::new(Op::Ask, "answer:ping").unwrap());
        assert_eq!(r3, Frame::new(Op::Revolver, "revolved:tool-a").unwrap());
        assert_eq!(
            r4,
            Frame::new(
                Op::Forge,
                "id=prop-001\nrequires_human_go=true\nsummary=propose:write-plan"
            )
            .unwrap()
        );
        assert_eq!(end, None);
    }

    #[test]
    fn test_authenticated_m1_wire_roundtrip_and_tamper_reject() {
        let key = b"session-hmac-key";
        let bridge = HostBridge::new(MockHost::new());
        let raw_req = encode_frame(
            &WireFrame {
                op: SchemeOp::Ask,
                seq: 77,
                payload: b"status-check".to_vec(),
            },
            key,
        )
        .unwrap();

        let raw_resp = bridge.handle_authenticated_wire(&raw_req, key).unwrap();
        let resp = decode_frame(&raw_resp, key).unwrap();
        assert_eq!(resp.op, SchemeOp::Ask);
        assert_eq!(resp.seq, 77);
        assert_eq!(resp.payload, b"answer:status-check");

        // Wrong HMAC key must fail closed.
        assert!(matches!(
            bridge.handle_authenticated_wire(&raw_req, b"wrong-key"),
            Err(BridgeErr::Wire(WireErr::BadMac))
        ));
    }

    #[test]
    fn test_red_stop_halts_bridge_and_resets() {
        let key = b"session-hmac-key";
        let bridge = HostBridge::new(MockHost::new());
        let raw_req = encode_frame(
            &WireFrame {
                op: SchemeOp::Status,
                seq: 1,
                payload: b"".to_vec(),
            },
            key,
        )
        .unwrap();

        let t0 = std::time::Instant::now();
        bridge.trigger_red_stop();
        assert!(t0.elapsed().as_micros() < 10_000);
        assert!(bridge.is_stopped());
        assert_eq!(
            bridge.handle_authenticated_wire(&raw_req, key),
            Err(BridgeErr::RedStopEngaged)
        );
        assert_eq!(
            bridge.dispatch(&Frame::new(Op::Status, "").unwrap()),
            Err(BridgeErr::RedStopEngaged)
        );

        bridge.reset_red_stop();
        assert!(!bridge.is_stopped());
        assert!(bridge.handle_authenticated_wire(&raw_req, key).is_ok());
    }
}
