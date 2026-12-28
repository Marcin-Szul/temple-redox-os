#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Pure `#![no_std]` streaming cryptography, `TPW1` framing, and key validation
//! shared by the native Ring-3 Redox OS `0.9.0` binaries (`redox-pipid` and
//! `temple-shell`) and verified on the host against `temple-wire` (`M1`).

pub mod wire_crypto {
    pub const MAX_FRAME_BYTES: usize = 1_048_576;
    pub const TPW1_MAGIC: [u8; 4] = *b"TPW1";
    pub const HEADER_LEN: usize = 4 + 1 + 8 + 4;
    pub const CRC_LEN: usize = 4;
    pub const MAC_LEN: usize = 16;
    pub const MIN_FRAME_LEN: usize = HEADER_LEN + CRC_LEN + MAC_LEN;

    pub const OP_STATUS: u8 = 1;
    pub const OP_ASK: u8 = 2;
    pub const OP_REVOLVER: u8 = 3;
    pub const OP_FORGE: u8 = 4;

    pub const MIN_SESSION_KEY_BYTES: usize = 32;
    pub const MIN_DISTINCT_KEY_BYTES: usize = 8;

    const SHA256_K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];

    /// Streaming zero-heap FIPS 180-4 SHA-256 over arbitrary input lengths.
    #[derive(Clone, Copy)]
    pub struct Sha256 {
        state: [u32; 8],
        block: [u8; 64],
        block_len: usize,
        total_bytes: u64,
    }

    impl Default for Sha256 {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Sha256 {
        pub const fn new() -> Self {
            Self {
                state: [
                    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
                    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
                ],
                block: [0u8; 64],
                block_len: 0,
                total_bytes: 0,
            }
        }

        fn compress(state: &mut [u32; 8], chunk: &[u8; 64]) {
            let mut w = [0u32; 64];
            let mut i = 0usize;
            while i < 16 {
                let p = 4 * i;
                w[i] = u32::from_be_bytes([chunk[p], chunk[p + 1], chunk[p + 2], chunk[p + 3]]);
                i += 1;
            }
            while i < 64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
                i += 1;
            }
            let mut a = state[0];
            let mut b = state[1];
            let mut c = state[2];
            let mut d = state[3];
            let mut e = state[4];
            let mut f = state[5];
            let mut g = state[6];
            let mut hh = state[7];
            i = 0;
            while i < 64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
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
                i += 1;
            }
            state[0] = state[0].wrapping_add(a);
            state[1] = state[1].wrapping_add(b);
            state[2] = state[2].wrapping_add(c);
            state[3] = state[3].wrapping_add(d);
            state[4] = state[4].wrapping_add(e);
            state[5] = state[5].wrapping_add(f);
            state[6] = state[6].wrapping_add(g);
            state[7] = state[7].wrapping_add(hh);
        }

        pub fn update(&mut self, mut data: &[u8]) {
            self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
            if self.block_len > 0 {
                let need = 64 - self.block_len;
                let take = if data.len() < need { data.len() } else { need };
                self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
                self.block_len += take;
                data = &data[take..];
                if self.block_len == 64 {
                    let full = self.block;
                    Self::compress(&mut self.state, &full);
                    self.block_len = 0;
                }
            }
            while data.len() >= 64 {
                let mut chunk = [0u8; 64];
                chunk.copy_from_slice(&data[..64]);
                Self::compress(&mut self.state, &chunk);
                data = &data[64..];
            }
            if !data.is_empty() {
                self.block[..data.len()].copy_from_slice(data);
                self.block_len = data.len();
            }
        }

        pub fn finalize(mut self) -> [u8; 32] {
            let bit_len = self.total_bytes.wrapping_mul(8);
            self.block[self.block_len] = 0x80;
            self.block_len += 1;
            if self.block_len > 56 {
                let mut i = self.block_len;
                while i < 64 {
                    self.block[i] = 0;
                    i += 1;
                }
                let full = self.block;
                Self::compress(&mut self.state, &full);
                self.block_len = 0;
            }
            let mut i = self.block_len;
            while i < 56 {
                self.block[i] = 0;
                i += 1;
            }
            self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
            let full = self.block;
            Self::compress(&mut self.state, &full);

            let mut out = [0u8; 32];
            i = 0;
            while i < 8 {
                out[4 * i..4 * i + 4].copy_from_slice(&self.state[i].to_be_bytes());
                i += 1;
            }
            out
        }
    }

    pub fn sha256(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize()
    }

    /// Streaming zero-heap RFC 2104 HMAC-SHA256 over arbitrary input lengths.
    #[derive(Clone, Copy)]
    pub struct HmacSha256 {
        inner: Sha256,
        opad: [u8; 64],
    }

    impl HmacSha256 {
        pub fn new(key: &[u8]) -> Self {
            let mut key_block = [0u8; 64];
            if key.len() > 64 {
                let kh = sha256(key);
                key_block[..32].copy_from_slice(&kh);
            } else {
                key_block[..key.len()].copy_from_slice(key);
            }
            let mut ipad = [0u8; 64];
            let mut opad = [0u8; 64];
            let mut i = 0usize;
            while i < 64 {
                ipad[i] = key_block[i] ^ 0x36;
                opad[i] = key_block[i] ^ 0x5c;
                i += 1;
            }
            let mut inner = Sha256::new();
            inner.update(&ipad);
            Self { inner, opad }
        }

        pub fn update(&mut self, data: &[u8]) {
            self.inner.update(data);
        }

        pub fn finalize(self) -> [u8; 32] {
            let inner_hash = self.inner.finalize();
            let mut outer = Sha256::new();
            outer.update(&self.opad);
            outer.update(&inner_hash);
            outer.finalize()
        }
    }

    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new(key);
        mac.update(data);
        mac.finalize()
    }

    pub fn hmac_tag16(key: &[u8], data: &[u8]) -> [u8; MAC_LEN] {
        let full = hmac_sha256(key, data);
        let mut tag = [0u8; MAC_LEN];
        tag.copy_from_slice(&full[..MAC_LEN]);
        tag
    }

    pub fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        let mut idx = 0usize;
        while idx < bytes.len() {
            crc ^= bytes[idx] as u32;
            let mut b = 0;
            while b < 8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                b += 1;
            }
            idx += 1;
        }
        !crc
    }

    pub fn is_valid_op(op: u8) -> bool {
        matches!(op, OP_STATUS | OP_ASK | OP_REVOLVER | OP_FORGE)
    }

    /// Encodes a `TPW1` frame with zero truncation and exact `temple-wire` parity:
    /// CRC32 over `payload`; HMAC-SHA256-128 over `header(17) || payload || crc32_le(4)`.
    pub fn encode_tpw1(
        op: u8,
        seq: u64,
        payload: &[u8],
        key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        if !is_valid_op(op) {
            return Err("UNSUPPORTED_OP");
        }
        if payload.len() > MAX_FRAME_BYTES {
            return Err("TOO_LARGE");
        }
        let total = MIN_FRAME_LEN + payload.len();
        if out.len() < total {
            return Err("BUFFER_TOO_SMALL");
        }
        let mut n = 0usize;
        out[n..n + 4].copy_from_slice(&TPW1_MAGIC);
        n += 4;
        out[n] = op;
        n += 1;
        out[n..n + 8].copy_from_slice(&seq.to_le_bytes());
        n += 8;
        out[n..n + 4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        n += 4;
        let payload_start = n;
        out[n..n + payload.len()].copy_from_slice(payload);
        n += payload.len();
        let crc = crc32(&out[payload_start..n]);
        out[n..n + 4].copy_from_slice(&crc.to_le_bytes());
        n += 4;
        let tag = hmac_tag16(key, &out[..n]);
        out[n..n + MAC_LEN].copy_from_slice(&tag);
        n += MAC_LEN;
        Ok(n)
    }

    /// Verifies a `TPW1` frame over its full length (up to `1 MiB` payload) with zero truncation.
    pub fn verify_tpw1<'a>(frame: &'a [u8], key: &[u8]) -> Result<(u8, u64, &'a [u8]), &'static str> {
        if frame.len() < MIN_FRAME_LEN {
            return Err("TRUNCATED");
        }
        if frame[0..4] != TPW1_MAGIC {
            return Err("BAD_MAGIC");
        }
        let op = frame[4];
        if !is_valid_op(op) {
            return Err("UNSUPPORTED_OP");
        }
        let seq = u64::from_le_bytes([
            frame[5], frame[6], frame[7], frame[8],
            frame[9], frame[10], frame[11], frame[12],
        ]);
        let plen = u32::from_le_bytes([frame[13], frame[14], frame[15], frame[16]]) as usize;
        if plen > MAX_FRAME_BYTES {
            return Err("TOO_LARGE");
        }
        let body_end = HEADER_LEN + plen;
        let auth_end = body_end + CRC_LEN;
        if frame.len() != auth_end + MAC_LEN {
            return Err("LEN_MISMATCH");
        }
        let expected_crc = crc32(&frame[HEADER_LEN..body_end]);
        let actual_crc = u32::from_le_bytes([
            frame[body_end], frame[body_end + 1], frame[body_end + 2], frame[body_end + 3],
        ]);
        if expected_crc != actual_crc {
            return Err("BAD_CRC");
        }
        let expected_tag = hmac_tag16(key, &frame[..auth_end]);
        let mut diff = 0u8;
        let mut i = 0usize;
        while i < MAC_LEN {
            diff |= expected_tag[i] ^ frame[auth_end + i];
            i += 1;
        }
        if diff != 0 {
            return Err("BAD_HMAC");
        }
        Ok((op, seq, &frame[HEADER_LEN..body_end]))
    }

    /// Validates a 32-byte per-boot session key (non-zero, >= 8 distinct byte values).
    pub fn validate_session_key_32(buf: &[u8]) -> Result<[u8; 32], &'static str> {
        if buf.len() < MIN_SESSION_KEY_BYTES {
            return Err("KEY_TOO_SHORT");
        }
        let mut key = [0u8; 32];
        let mut seen = [false; 256];
        let mut distinct = 0usize;
        let mut or_acc = 0u8;
        let mut i = 0usize;
        while i < 32 {
            let b = buf[i];
            key[i] = b;
            or_acc |= b;
            if !seen[b as usize] {
                seen[b as usize] = true;
                distinct += 1;
            }
            i += 1;
        }
        if or_acc == 0 {
            return Err("KEY_ALL_ZERO");
        }
        if distinct < MIN_DISTINCT_KEY_BYTES {
            return Err("KEY_LOW_ENTROPY");
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::wire_crypto::*;
    use temple_wire::{decode_frame, encode_frame, SchemeOp, WireFrame};

    fn test_key() -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(0x31);
        }
        k
    }

    fn map_op(op: u8) -> SchemeOp {
        match op {
            OP_STATUS => SchemeOp::Status,
            OP_ASK => SchemeOp::Ask,
            OP_REVOLVER => SchemeOp::Revolver,
            OP_FORGE => SchemeOp::Forge,
            _ => unreachable!(),
        }
    }

    #[test]
    fn sha256_nist_vectors_including_multiblock_and_1m_a() {
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            [
                0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
                0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
                0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
                0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
            ]
        );
        let one_million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256(&one_million_a),
            [
                0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92,
                0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7, 0x3e, 0x67,
                0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e,
                0x04, 0x6d, 0x39, 0xcc, 0xc7, 0x11, 0x2c, 0xd0,
            ]
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_tc2() {
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
                0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
                0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
                0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
            ]
        );
    }

    #[test]
    fn tpw1_exact_parity_with_temple_wire_across_boundaries_and_1mib() {
        let key = test_key();
        for &len in &[0usize, 363, 364, 385, 4096, MAX_FRAME_BYTES] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
            let mut u_buf = vec![0u8; MIN_FRAME_LEN + len];
            let n = encode_tpw1(OP_ASK, 42, &payload, &key, &mut u_buf).expect("encode_tpw1");
            assert_eq!(n, MIN_FRAME_LEN + len);

            let m1_bytes = encode_frame(
                &WireFrame {
                    op: map_op(OP_ASK),
                    seq: 42,
                    payload: payload.clone(),
                },
                &key,
            )
            .expect("temple_wire encode_frame");
            assert_eq!(u_buf, m1_bytes, "byte mismatch at payload len={len}");

            let (op, seq, pl) = verify_tpw1(&u_buf, &key).expect("verify_tpw1");
            assert_eq!((op, seq), (OP_ASK, 42));
            assert_eq!(pl, payload.as_slice());

            let decoded = decode_frame(&u_buf, &key).expect("temple_wire decode_frame");
            assert_eq!(decoded.payload, payload);
        }
    }

    #[test]
    fn tail_tamper_with_recomputed_crc_fails_hmac_at_364_385_and_1mib() {
        let key = test_key();
        for &len in &[364usize, 385, MAX_FRAME_BYTES] {
            let payload: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();
            let mut frame = vec![0u8; MIN_FRAME_LEN + len];
            let n = encode_tpw1(OP_ASK, 99, &payload, &key, &mut frame).expect("encode");
            assert_eq!(n, frame.len());

            // Flip final payload byte and recompute CRC32 so only HMAC catches the tamper
            let tail_idx = HEADER_LEN + len - 1;
            frame[tail_idx] ^= 0x01;
            let new_crc = crc32(&frame[HEADER_LEN..HEADER_LEN + len]);
            frame[HEADER_LEN + len..HEADER_LEN + len + CRC_LEN]
                .copy_from_slice(&new_crc.to_le_bytes());

            assert_eq!(
                verify_tpw1(&frame, &key),
                Err("BAD_HMAC"),
                "tail tamper was NOT rejected at payload len={len}"
            );
        }
    }

    #[test]
    fn oversize_and_small_buffer_rejected_and_key_entropy_checked() {
        let key = test_key();
        let too_big = vec![0x41u8; MAX_FRAME_BYTES + 1];
        let mut out = vec![0u8; MIN_FRAME_LEN + 16];
        assert_eq!(encode_tpw1(OP_ASK, 1, &too_big, &key, &mut out), Err("TOO_LARGE"));
        assert_eq!(encode_tpw1(OP_ASK, 1, b"hello", &key, &mut [0u8; 10]), Err("BUFFER_TOO_SMALL"));
        assert_eq!(encode_tpw1(9, 1, b"hello", &key, &mut out), Err("UNSUPPORTED_OP"));

        assert_eq!(validate_session_key_32(&[1u8; 16]), Err("KEY_TOO_SHORT"));
        assert_eq!(validate_session_key_32(&[0u8; 32]), Err("KEY_ALL_ZERO"));
        assert_eq!(validate_session_key_32(&[0xA5u8; 32]), Err("KEY_LOW_ENTROPY"));
        assert!(validate_session_key_32(&key).is_ok());
    }
}
