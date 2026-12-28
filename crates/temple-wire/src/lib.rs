#![forbid(unsafe_code)]

use std::fmt;

pub const MAGIC: [u8; 4] = *b"TPW1";
pub const MAX_FRAME_BYTES: usize = 1_048_576;

const HEADER_LEN: usize = 4 + 1 + 8 + 4;
const CRC_LEN: usize = 4;
const MAC_LEN: usize = 16;
const MIN_FRAME_LEN: usize = HEADER_LEN + CRC_LEN + MAC_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SchemeOp {
    Status = 1,
    Ask = 2,
    Revolver = 3,
    Forge = 4,
}

impl SchemeOp {
    fn from_u8(value: u8) -> Result<Self, WireErr> {
        match value {
            1 => Ok(Self::Status),
            2 => Ok(Self::Ask),
            3 => Ok(Self::Revolver),
            4 => Ok(Self::Forge),
            other => Err(WireErr::UnsupportedOp(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    pub op: SchemeOp,
    pub seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireErr {
    BadMagic,
    UnsupportedOp(u8),
    FrameTooLarge(usize),
    Truncated,
    BadCrc,
    BadMac,
}

impl fmt::Display for WireErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "bad magic"),
            Self::UnsupportedOp(op) => write!(f, "unsupported op: {op}"),
            Self::FrameTooLarge(len) => write!(f, "frame too large: {len} bytes"),
            Self::Truncated => write!(f, "truncated frame"),
            Self::BadCrc => write!(f, "bad CRC32"),
            Self::BadMac => write!(f, "bad MAC"),
        }
    }
}

impl std::error::Error for WireErr {}

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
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

/// Computes RFC 2104 HMAC-SHA256 using pure standard-library Rust (no external crates).
pub fn hmac_sha256(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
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

fn mac_tag(key: &[u8], bytes: &[u8]) -> [u8; MAC_LEN] {
    let digest = hmac_sha256(key, bytes);
    let mut tag = [0u8; MAC_LEN];
    tag.copy_from_slice(&digest[..MAC_LEN]);
    tag
}

fn mac_equals(expected: &[u8; MAC_LEN], actual: &[u8]) -> bool {
    if actual.len() != MAC_LEN {
        return false;
    }
    let mut difference = 0u8;
    for (&left, &right) in expected.iter().zip(actual) {
        difference |= left ^ right;
    }
    difference == 0
}

pub fn encode_frame(frame: &WireFrame, key: &[u8]) -> Result<Vec<u8>, WireErr> {
    let payload_len = frame.payload.len();
    if payload_len > MAX_FRAME_BYTES {
        return Err(WireErr::FrameTooLarge(payload_len));
    }

    let total_len = MIN_FRAME_LEN + payload_len;
    let mut bytes = Vec::with_capacity(total_len);
    bytes.extend_from_slice(&MAGIC);
    bytes.push(frame.op as u8);
    bytes.extend_from_slice(&frame.seq.to_le_bytes());
    bytes.extend_from_slice(&(payload_len as u32).to_le_bytes());
    bytes.extend_from_slice(&frame.payload);

    let crc = crc32(&bytes[HEADER_LEN..HEADER_LEN + payload_len]);
    bytes.extend_from_slice(&crc.to_le_bytes());

    let authenticated_len = HEADER_LEN + payload_len + CRC_LEN;
    let tag = mac_tag(key, &bytes[..authenticated_len]);
    bytes.extend_from_slice(&tag);
    Ok(bytes)
}

pub fn decode_frame(bytes: &[u8], key: &[u8]) -> Result<WireFrame, WireErr> {
    if bytes.len() < MIN_FRAME_LEN {
        return Err(WireErr::Truncated);
    }
    if bytes[..4] != MAGIC {
        return Err(WireErr::BadMagic);
    }

    let op = SchemeOp::from_u8(bytes[4])?;
    let seq_arr: [u8; 8] = bytes[5..13].try_into().map_err(|_| WireErr::Truncated)?;
    let seq = u64::from_le_bytes(seq_arr);
    let len_arr: [u8; 4] = bytes[13..17].try_into().map_err(|_| WireErr::Truncated)?;
    let payload_len = u32::from_le_bytes(len_arr) as usize;
    if payload_len > MAX_FRAME_BYTES {
        return Err(WireErr::FrameTooLarge(payload_len));
    }

    let expected_len = MIN_FRAME_LEN + payload_len;
    if bytes.len() < expected_len {
        return Err(WireErr::Truncated);
    }
    if bytes.len() != expected_len {
        return Err(WireErr::Truncated);
    }

    let crc_offset = HEADER_LEN + payload_len;
    let crc_arr: [u8; 4] = bytes[crc_offset..crc_offset + CRC_LEN]
        .try_into()
        .map_err(|_| WireErr::Truncated)?;
    let expected_crc = u32::from_le_bytes(crc_arr);
    let actual_crc = crc32(&bytes[HEADER_LEN..crc_offset]);
    if actual_crc != expected_crc {
        return Err(WireErr::BadCrc);
    }

    let authenticated_len = crc_offset + CRC_LEN;
    let expected_mac: [u8; MAC_LEN] = bytes[authenticated_len..expected_len]
        .try_into()
        .map_err(|_| WireErr::Truncated)?;
    let actual_mac = mac_tag(key, &bytes[..authenticated_len]);
    if !mac_equals(&expected_mac, &actual_mac) {
        return Err(WireErr::BadMac);
    }

    Ok(WireFrame {
        op,
        seq,
        payload: bytes[HEADER_LEN..crc_offset].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"test-key";

    fn frame(op: SchemeOp, payload: &[u8]) -> WireFrame {
        WireFrame {
            op,
            seq: 0x0102_0304_0506_0708,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn roundtrip_status() {
        let original = frame(SchemeOp::Status, b"ready");
        let encoded = encode_frame(&original, KEY).unwrap();
        assert_eq!(decode_frame(&encoded, KEY).unwrap(), original);
    }

    #[test]
    fn roundtrip_ask() {
        let original = frame(SchemeOp::Ask, b"question");
        let encoded = encode_frame(&original, KEY).unwrap();
        assert_eq!(decode_frame(&encoded, KEY).unwrap(), original);
    }

    #[test]
    fn roundtrip_revolver() {
        let original = frame(SchemeOp::Revolver, b"state");
        let encoded = encode_frame(&original, KEY).unwrap();
        assert_eq!(decode_frame(&encoded, KEY).unwrap(), original);
    }

    #[test]
    fn roundtrip_forge() {
        let original = frame(SchemeOp::Forge, b"artifact");
        let encoded = encode_frame(&original, KEY).unwrap();
        assert_eq!(decode_frame(&encoded, KEY).unwrap(), original);
    }

    #[test]
    fn roundtrip_empty_payload() {
        let original = frame(SchemeOp::Status, b"");
        let encoded = encode_frame(&original, KEY).unwrap();
        assert_eq!(encoded.len(), MIN_FRAME_LEN);
        assert_eq!(decode_frame(&encoded, KEY).unwrap(), original);
    }

    #[test]
    fn max_size_boundary_roundtrip() {
        let original = frame(SchemeOp::Forge, &vec![0xA5; MAX_FRAME_BYTES]);
        let encoded = encode_frame(&original, KEY).unwrap();
        assert_eq!(encoded.len(), MIN_FRAME_LEN + MAX_FRAME_BYTES);
        assert_eq!(decode_frame(&encoded, KEY).unwrap(), original);
    }

    #[test]
    fn max_size_plus_one_rejected_on_encode() {
        let original = frame(SchemeOp::Forge, &vec![0; MAX_FRAME_BYTES + 1]);
        assert_eq!(
            encode_frame(&original, KEY),
            Err(WireErr::FrameTooLarge(MAX_FRAME_BYTES + 1))
        );
    }

    #[test]
    fn max_size_plus_one_rejected_on_decode() {
        let mut bytes = encode_frame(&frame(SchemeOp::Ask, b""), KEY).unwrap();
        bytes[13..17].copy_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
        assert_eq!(
            decode_frame(&bytes, KEY),
            Err(WireErr::FrameTooLarge(MAX_FRAME_BYTES + 1))
        );
    }

    #[test]
    fn bad_magic() {
        let mut bytes = encode_frame(&frame(SchemeOp::Status, b"x"), KEY).unwrap();
        bytes[0] = b'X';
        assert_eq!(decode_frame(&bytes, KEY), Err(WireErr::BadMagic));
    }

    #[test]
    fn unsupported_op() {
        let mut bytes = encode_frame(&frame(SchemeOp::Status, b"x"), KEY).unwrap();
        bytes[4] = 99;
        assert_eq!(decode_frame(&bytes, KEY), Err(WireErr::UnsupportedOp(99)));
    }

    #[test]
    fn truncated_header() {
        let bytes = encode_frame(&frame(SchemeOp::Status, b"x"), KEY).unwrap();
        assert_eq!(decode_frame(&bytes[..16], KEY), Err(WireErr::Truncated));
    }

    #[test]
    fn truncated_body() {
        let mut bytes = encode_frame(&frame(SchemeOp::Ask, b"payload"), KEY).unwrap();
        bytes.pop();
        assert_eq!(decode_frame(&bytes, KEY), Err(WireErr::Truncated));
    }

    #[test]
    fn corrupted_payload_fails_crc() {
        let mut bytes = encode_frame(&frame(SchemeOp::Revolver, b"payload"), KEY).unwrap();
        bytes[HEADER_LEN] ^= 0x01;
        assert_eq!(decode_frame(&bytes, KEY), Err(WireErr::BadCrc));
    }

    #[test]
    fn wrong_key_fails_mac() {
        let bytes = encode_frame(&frame(SchemeOp::Status, b"payload"), KEY).unwrap();
        assert_eq!(decode_frame(&bytes, b"wrong-key"), Err(WireErr::BadMac));
    }

    #[test]
    fn corrupted_seq_fails_mac() {
        let mut bytes = encode_frame(&frame(SchemeOp::Forge, b"payload"), KEY).unwrap();
        bytes[5] ^= 0x80;
        assert_eq!(decode_frame(&bytes, KEY), Err(WireErr::BadMac));
    }

    #[test]
    fn exact_wire_header_length() {
        let bytes = encode_frame(&frame(SchemeOp::Status, b""), KEY).unwrap();
        assert_eq!(&bytes[..4], &MAGIC);
        assert_eq!(bytes[4], SchemeOp::Status as u8);
        assert_eq!(&bytes[5..13], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&bytes[13..17], &0u32.to_le_bytes());
        assert_eq!(bytes.len(), HEADER_LEN + CRC_LEN + MAC_LEN);
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn hmac_sha256_rfc4231_tc2_vector() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let expected: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
            0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
            0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
            0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(mac, expected);
    }

    #[test]
    fn qemu_ovmf_serial_log_frames_authenticate_with_m1_hmac_sha256() {
        fn decode_hex(s: &str) -> Vec<u8> {
            let b = s.as_bytes();
            let mut out = Vec::with_capacity(b.len() / 2);
            for pair in b.chunks_exact(2) {
                let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
                let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
                out.push((hi << 4) | lo);
            }
            out
        }
        let log = include_str!("../../../dist/qemu-ovmf-serial.log");
        let key = b"aions-temple-redox-session-v01";
        let mut ops = Vec::new();
        for line in log.lines() {
            if let Some(hex) = line.strip_prefix("TPW1_HEX:") {
                let raw = decode_hex(hex.trim());
                let frame = decode_frame(&raw, key).expect("live QEMU TPW1 HMAC-SHA256 must verify");
                ops.push(frame.op);
            }
        }
        assert!(ops.len() >= 2, "expected >=2 authenticated TPW1 frames from QEMU OVMF");
        assert!(ops.contains(&SchemeOp::Status));
        assert!(ops.contains(&SchemeOp::Ask));
    }

    #[test]
    fn qemu_redox_v020_ring3_serial_frame_authenticates_with_m1_hmac_sha256() {
        fn decode_hex(s: &str) -> Vec<u8> {
            let b = s.as_bytes();
            let mut out = Vec::with_capacity(b.len() / 2);
            for pair in b.chunks_exact(2) {
                let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
                let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
                out.push((hi << 4) | lo);
            }
            out
        }
        let key_hex = include_str!("../../../dist/qemu-redox-v020-ephemeral-testkey.hex").trim();
        let key = decode_hex(key_hex);
        assert_eq!(key.len(), 32);

        let log = include_str!("../../../dist/qemu-redox-v020-serial.log");
        let mut saw_uefi = false;
        let mut saw_ring3 = false;
        for line in log.lines() {
            let clean = line.trim();
            if let Some(hex) = clean.strip_prefix("TPW1_HEX:") {
                let raw = decode_hex(hex.trim());
                let frame = decode_frame(&raw, &key).expect("v0.2.0 UEFI TPW1 HMAC-SHA256 must verify");
                assert_eq!(frame.op, SchemeOp::Status);
                saw_uefi = true;
            }
            if let Some(rest) = clean.strip_prefix("[TEMPLE-REDOX-RING3-TPW1] ") {
                let hex: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect();
                let raw = decode_hex(&hex);
                let frame = decode_frame(&raw, &key).expect("v0.2.0 Ring-3 Redox :pipi TPW1 HMAC-SHA256 must verify");
                assert_eq!(frame.op, SchemeOp::Status);
                let text = std::str::from_utf8(&frame.payload).expect("utf8 payload");
                assert!(text.contains("KERNEL=REDOX-0.9.0-RING0"));
                assert!(text.contains("SCHEME=pipi"));
                saw_ring3 = true;
            }
        }
        assert!(saw_uefi, "missing UEFI v0.2.0 TPW1_HEX frame");
        assert!(saw_ring3, "missing Ring-3 Redox :pipi TPW1 frame");
    }

    #[test]
    fn display_formatting() {
        assert_eq!(WireErr::BadMagic.to_string(), "bad magic");
        assert_eq!(WireErr::UnsupportedOp(7).to_string(), "unsupported op: 7");
        assert_eq!(
            WireErr::FrameTooLarge(42).to_string(),
            "frame too large: 42 bytes"
        );
        assert_eq!(WireErr::Truncated.to_string(), "truncated frame");
        assert_eq!(WireErr::BadCrc.to_string(), "bad CRC32");
        assert_eq!(WireErr::BadMac.to_string(), "bad MAC");
    }
}
