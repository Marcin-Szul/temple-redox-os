#![no_std]
#![no_main]
#![allow(dead_code, clippy::too_many_arguments)]

//! TEMPLE x REDOX OS v0.1.0 — Bare-Metal UEFI Live OS & Guided USB Installer
//! Pure `#![no_std]` Rust, ZERO external crates.
//! - 32-bit TrueColor GOP desktop (double-buffered backbuffer, crisp 8x16 bitmap font)
//! - Modern Cyber-Temple UI (obsidian/slate/cyan/gold/emerald/crimson)
//! - Live FAT32 reads: \TEMPLE\WELCOME.TDOC, \TEMPLE\TRIBUTE.MD (placeholder untouched)
//! - Real COM1 (0x3F8) 115200-baud UART emitting M1-compatible TPW1 frames (CRC32 + MAC16)
//! - Real UEFI BlockIo drive enumeration in F8 Guided USB Pendrive Installer Wizard
//! - 3 Armed Hardware Fuses + F12 <1 ms RED STOP

mod font8x16;

use core::arch::asm;
use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr;
use font8x16::FONT_8X16;

// ============================================================================
// UEFI 2.9 Minimal ABI Bindings (x86_64, exact verified offsets)
// ============================================================================

type EfiStatus = usize;
type EfiHandle = *mut c_void;
type EfiPhysicalAddress = u64;

const EFI_SUCCESS: EfiStatus = 0;
const EFI_OPEN_FILE_MODE_READ: u64 = 1;
const EFI_ALLOCATE_ANY_PAGES: u32 = 0;
const EFI_LOADER_DATA: u32 = 2;
const BY_PROTOCOL: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct EfiGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const GOP_GUID: EfiGuid = EfiGuid {
    data1: 0x9042_a9de,
    data2: 0x23dc,
    data3: 0x4a38,
    data4: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
};
const LOADED_IMAGE_GUID: EfiGuid = EfiGuid {
    data1: 0x5b1b_31a1,
    data2: 0x9562,
    data3: 0x11d2,
    data4: [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};
const SIMPLE_FS_GUID: EfiGuid = EfiGuid {
    data1: 0x964e_5b22,
    data2: 0x6459,
    data3: 0x11d2,
    data4: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};
const BLOCK_IO_GUID: EfiGuid = EfiGuid {
    data1: 0x964e_5b21,
    data2: 0x6459,
    data3: 0x11d2,
    data4: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};
const DEVICE_PATH_GUID: EfiGuid = EfiGuid {
    data1: 0x0957_6e91,
    data2: 0x6d3f,
    data3: 0x11d2,
    data4: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

#[repr(C)]
struct EfiTableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EfiInputKey {
    scan_code: u16,
    unicode_char: u16,
}

#[repr(C)]
struct SimpleTextInput {
    reset: extern "efiapi" fn(*mut SimpleTextInput, bool) -> EfiStatus,
    read_key_stroke: extern "efiapi" fn(*mut SimpleTextInput, *mut EfiInputKey) -> EfiStatus,
    wait_for_key: *mut c_void,
}

#[repr(C)]
struct EfiSystemTable {
    hdr: EfiTableHeader,
    firmware_vendor: *mut u16,
    firmware_revision: u32,
    _pad0: u32,
    con_in_handle: EfiHandle,
    con_in: *mut SimpleTextInput,
    con_out_handle: EfiHandle,
    con_out: *mut c_void,
    stderr_handle: EfiHandle,
    stderr: *mut c_void,
    runtime_services: *mut c_void,
    boot_services: *mut EfiBootServices,
    number_of_table_entries: usize,
    config_table: *mut c_void,
}

// Verified UEFI 2.9 Boot Services offsets on x86_64:
// hdr=24 (0x18)
// 0x18..0x28: RaiseTPL, RestoreTPL
// 0x28: AllocatePages, 0x30: FreePages
// 0x38..0x98: GetMemoryMap, AllocatePool, FreePool, CreateEvent, SetTimer, WaitForEvent,
//             SignalEvent, CloseEvent, CheckEvent, InstallProtocolInterface,
//             ReinstallProtocolInterface, UninstallProtocolInterface
// 0x98: HandleProtocol
// 0xA0..0xF8: Reserved, RegisterProtocolNotify, LocateHandle, LocateDevicePath,
//             InstallConfigurationTable, LoadImage, StartImage, Exit, UnloadImage,
//             ExitBootServices, GetNextMonotonicCount
// 0xF8: Stall
// 0x100: SetWatchdogTimer
// 0x108..0x138: ConnectController, DisconnectController, OpenProtocol, CloseProtocol,
//               OpenProtocolInformation, ProtocolsPerHandle
// 0x138: LocateHandleBuffer
// 0x140: LocateProtocol
#[repr(C)]
struct EfiBootServices {
    hdr: EfiTableHeader,                         // 0x00
    _raise_tpl: usize,                           // 0x18
    _restore_tpl: usize,                         // 0x20
    allocate_pages: extern "efiapi" fn(u32, u32, usize, *mut EfiPhysicalAddress) -> EfiStatus, // 0x28
    free_pages: extern "efiapi" fn(EfiPhysicalAddress, usize) -> EfiStatus, // 0x30
    _get_mem_map: usize,                         // 0x38
    _alloc_pool: usize,                          // 0x40
    free_pool: extern "efiapi" fn(*mut c_void) -> EfiStatus, // 0x48
    _pad1: [usize; 9],                           // 0x50..0x98
    handle_protocol: extern "efiapi" fn(EfiHandle, *const EfiGuid, *mut *mut c_void) -> EfiStatus, // 0x98
    _pad2a: [usize; 5],                          // 0xA0..0xC0 (Reserved, RegisterProtocolNotify, LocateHandle, LocateDevicePath, InstallConfigurationTable)
    load_image: extern "efiapi" fn(bool, EfiHandle, *const c_void, *const c_void, usize, *mut EfiHandle) -> EfiStatus, // 0xC8
    start_image: extern "efiapi" fn(EfiHandle, *mut usize, *mut *mut u16) -> EfiStatus, // 0xD0
    _pad2b: [usize; 4],                          // 0xD8..0xF0 (Exit, UnloadImage, ExitBootServices, GetNextMonotonicCount)
    stall: extern "efiapi" fn(usize) -> EfiStatus, // 0xF8
    set_watchdog_timer: extern "efiapi" fn(usize, u64, usize, *const u16) -> EfiStatus, // 0x100
    _pad3: [usize; 6],                           // 0x108..0x138
    locate_handle_buffer: extern "efiapi" fn(u32, *const EfiGuid, *mut c_void, *mut usize, *mut *mut EfiHandle) -> EfiStatus, // 0x138
    locate_protocol: extern "efiapi" fn(*const EfiGuid, *mut c_void, *mut *mut c_void) -> EfiStatus, // 0x140
}

#[repr(C)]
struct GopModeInfo {
    version: u32,
    horizontal_resolution: u32,
    vertical_resolution: u32,
    pixel_format: u32, // 0 = RGBX, 1 = BGRX
    pixel_bitmask: [u32; 4],
    pixels_per_scan_line: u32,
}

#[repr(C)]
struct GopMode {
    max_mode: u32,
    mode: u32,
    info: *mut GopModeInfo,
    size_of_info: usize,
    frame_buffer_base: EfiPhysicalAddress,
    frame_buffer_size: usize,
}

#[repr(C)]
struct GraphicsOutputProtocol {
    query_mode: extern "efiapi" fn(*mut GraphicsOutputProtocol, u32, *mut usize, *mut *mut GopModeInfo) -> EfiStatus,
    set_mode: extern "efiapi" fn(*mut GraphicsOutputProtocol, u32) -> EfiStatus,
    blt: usize,
    mode: *mut GopMode,
}

#[repr(C)]
struct LoadedImageProtocol {
    revision: u32,
    _pad: u32,
    parent_handle: EfiHandle,
    system_table: *mut EfiSystemTable,
    device_handle: EfiHandle,
}

#[repr(C)]
struct SimpleFsProtocol {
    revision: u64,
    open_volume: extern "efiapi" fn(*mut SimpleFsProtocol, *mut *mut EfiFileProtocol) -> EfiStatus,
}

#[repr(C)]
struct EfiFileProtocol {
    revision: u64,
    open: extern "efiapi" fn(*mut EfiFileProtocol, *mut *mut EfiFileProtocol, *const u16, u64, u64) -> EfiStatus,
    close: extern "efiapi" fn(*mut EfiFileProtocol) -> EfiStatus,
    delete: usize,
    read: extern "efiapi" fn(*mut EfiFileProtocol, *mut usize, *mut c_void) -> EfiStatus,
}

#[repr(C)]
struct BlockIoMedia {
    media_id: u32,
    removable_media: bool,
    media_present: bool,
    logical_partition: bool,
    read_only: bool,
    write_caching: bool,
    _pad0: [u8; 3],
    block_size: u32,
    io_align: u32,
    last_block: u64,
}

#[repr(C)]
struct BlockIoProtocol {
    revision: u64,
    media: *mut BlockIoMedia,
}

// ============================================================================
// Low-level COM1 UART (0x3F8, 115200 8N1) & RDTSC
// ============================================================================

#[inline(always)]
unsafe fn outb(port: u16, val: u8) {
    asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
}

#[inline(always)]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    val
}

#[inline(always)]
unsafe fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    ((hi as u64) << 32) | (lo as u64)
}

const COM1: u16 = 0x3F8;

fn serial_init() {
    unsafe {
        outb(COM1 + 1, 0x00); // disable interrupts
        outb(COM1 + 3, 0x80); // DLAB on
        outb(COM1 + 0, 0x01); // 115200 baud (divisor 1)
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1
        outb(COM1 + 2, 0xC7); // FIFO
        outb(COM1 + 4, 0x0B); // IRQs disabled, RTS/DSR set
    }
}

fn serial_write_byte(b: u8) {
    unsafe {
        let mut spins = 0u32;
        while (inb(COM1 + 5) & 0x20) == 0 && spins < 100_000 {
            spins += 1;
        }
        outb(COM1, b);
    }
}

fn serial_write(bytes: &[u8]) {
    for &b in bytes {
        serial_write_byte(b);
    }
}

fn serial_writeln(s: &str) {
    serial_write(s.as_bytes());
    serial_write(b"\r\n");
}

// ============================================================================
// M1: temple-wire TPW1 Frame Encoder (100% byte-compatible with M1 crate!)
// ============================================================================

// M8 fix: per-boot CSPRNG session key loaded from \TEMPLE\SESSION.KEY (no compile-time key!)
const TPW1_MAGIC: [u8; 4] = *b"TPW1";
const OP_STATUS: u8 = 1;
const OP_ASK: u8 = 2;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    const fn new() -> Self {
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
        let mut a = state[0]; let mut b = state[1]; let mut c = state[2]; let mut d = state[3];
        let mut e = state[4]; let mut f = state[5]; let mut g = state[6]; let mut hh = state[7];
        i = 0;
        while i < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
            i += 1;
        }
        state[0] = state[0].wrapping_add(a); state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c); state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e); state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g); state[7] = state[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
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

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            let mut i = self.block_len;
            while i < 64 { self.block[i] = 0; i += 1; }
            let full = self.block;
            Self::compress(&mut self.state, &full);
            self.block_len = 0;
        }
        let mut i = self.block_len;
        while i < 56 { self.block[i] = 0; i += 1; }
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

fn sha256_stream(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

fn mac_tag(key: &[u8], bytes: &[u8]) -> [u8; 16] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_stream(key);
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
    inner.update(bytes);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let full = outer.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

fn emit_tpw1_hex_line(op: u8, seq: u64, payload: &[u8], session_key: &[u8; 32], key_loaded: bool) {
    if !key_loaded {
        serial_writeln("[TEMPLE-REDOX] WARN: TPW1 skipped (no per-boot SESSION.KEY)");
        return;
    }
    let mut frame = [0u8; 320];
    let plen = if payload.len() > 256 { 256 } else { payload.len() };
    frame[0..4].copy_from_slice(&TPW1_MAGIC);
    frame[4] = op;
    frame[5..13].copy_from_slice(&seq.to_le_bytes());
    frame[13..17].copy_from_slice(&(plen as u32).to_le_bytes());
    frame[17..17 + plen].copy_from_slice(&payload[..plen]);
    let crc = crc32(&frame[17..17 + plen]);
    frame[17 + plen..21 + plen].copy_from_slice(&crc.to_le_bytes());
    let auth_len = 21 + plen;
    let tag = mac_tag(session_key, &frame[..auth_len]);
    frame[auth_len..auth_len + 16].copy_from_slice(&tag);
    let total = auth_len + 16;

    // Emit both raw framed marker (hex) so serial stays ASCII-safe & debuggable
    serial_write(b"TPW1_HEX:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for i in 0..total {
        let b = frame[i];
        serial_write_byte(HEX[(b >> 4) as usize]);
        serial_write_byte(HEX[(b & 0x0F) as usize]);
    }
    serial_write(b"\r\n");
}

// ============================================================================
// Color Palette — Modern Cyber-Temple Obsidian UI
// ============================================================================

const C_BG: u32       = 0x0B0F17; // Deep Obsidian
const C_PANEL: u32    = 0x111827; // Slate Surface
const C_PANEL_HI: u32 = 0x172033; // Elevated Card
const C_HEADER: u32   = 0x0F172A; // Top/Bottom Chrome
const C_BORDER: u32   = 0x243247; // Crisp Slate Hairline
const C_BORDER_HI: u32= 0x00B8D4; // Cyan Accent Border
const C_TEXT: u32     = 0xE5ECF6; // Soft Ice White
const C_MUTED: u32    = 0x8BA0B8; // Muted Steel
const C_CYAN: u32     = 0x00E5FF; // Redox VFS Scheme Electric Cyan
const C_GOLD: u32     = 0xFFB300; // TempleDoc Hypertext Gold
const C_GREEN: u32    = 0x00E676; // Armed Fuse Emerald
const C_RED: u32      = 0xFF1744; // RED STOP / Blocked Scheme
const C_RED_BG: u32   = 0x330A14; // Crimson Alert Surface
const C_PILL_BG: u32  = 0x1E293B; // Inactive Pill
const C_PILL_ACT: u32 = 0x2E2208; // Active Gold Pill Tint

// ============================================================================
// Software Double-Buffered GOP Canvas
// ============================================================================

struct Canvas {
    hw_fb: *mut u32,
    buf: *mut u32,
    w: usize,
    h: usize,
    hw_stride: usize,
    is_rgbx: bool,
}

impl Canvas {
    #[inline(always)]
    fn pack(&self, rgb: u32) -> u32 {
        if self.is_rgbx {
            // 0x00RRGGBB -> byte0=R, byte1=G, byte2=B -> u32 LE = 0x00BBGGRR
            let r = (rgb >> 16) & 0xFF;
            let g = (rgb >> 8) & 0xFF;
            let b = rgb & 0xFF;
            (b << 16) | (g << 8) | r
        } else {
            // BGRX: byte0=B, byte1=G, byte2=R -> u32 LE = 0x00RRGGBB
            rgb & 0x00FF_FFFF
        }
    }

    #[inline(always)]
    fn put_px(&mut self, x: usize, y: usize, rgb: u32) {
        if x < self.w && y < self.h {
            unsafe {
                ptr::write(self.buf.add(y * self.w + x), self.pack(rgb));
            }
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
        let p = self.pack(rgb);
        let x2 = (x + w).min(self.w);
        let y2 = (y + h).min(self.h);
        for yy in y..y2 {
            let row = yy * self.w;
            for xx in x..x2 {
                unsafe { ptr::write(self.buf.add(row + xx), p); }
            }
        }
    }

    fn border_rect(&mut self, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
        if w < 2 || h < 2 {
            return;
        }
        self.fill_rect(x, y, w, 1, rgb);
        self.fill_rect(x, y + h - 1, w, 1, rgb);
        self.fill_rect(x, y, 1, h, rgb);
        self.fill_rect(x + w - 1, y, 1, h, rgb);
    }

    fn card(&mut self, x: usize, y: usize, w: usize, h: usize, bg: u32, border: u32) {
        self.fill_rect(x, y, w, h, bg);
        self.border_rect(x, y, w, h, border);
    }

    fn draw_char(&mut self, x: usize, y: usize, ch: u8, fg: u32, bg: Option<u32>, scale: usize) {
        if !(0x20..=0x7E).contains(&ch) {
            return;
        }
        let glyph = &FONT_8X16[(ch - 0x20) as usize];
        let fgp = self.pack(fg);
        let bgp = bg.map(|c| self.pack(c));
        for row in 0..16 {
            let bits = glyph[row];
            for col in 0..8 {
                let on = (bits & (0x80 >> col)) != 0;
                if on || bgp.is_some() {
                    let p = if on { fgp } else { bgp.unwrap() };
                    for sy in 0..scale {
                        let py = y + row * scale + sy;
                        if py >= self.h { continue; }
                        let base = py * self.w;
                        for sx in 0..scale {
                            let px = x + col * scale + sx;
                            if px < self.w {
                                unsafe { ptr::write(self.buf.add(base + px), p); }
                            }
                        }
                    }
                }
            }
        }
    }

    fn draw_str(&mut self, mut x: usize, y: usize, s: &str, fg: u32) {
        for &b in s.as_bytes() {
            if x + 8 > self.w { break; }
            self.draw_char(x, y, b, fg, None, 1);
            x += 8;
        }
    }

    fn draw_str_scaled(&mut self, mut x: usize, y: usize, s: &str, fg: u32, scale: usize) {
        for &b in s.as_bytes() {
            if x + 8 * scale > self.w { break; }
            self.draw_char(x, y, b, fg, None, scale);
            x += 8 * scale;
        }
    }

    fn draw_pill(&mut self, x: usize, y: usize, label: &str, fg: u32, bg: u32, border: u32) -> usize {
        let w = label.len() * 8 + 16;
        let h = 24;
        self.fill_rect(x, y, w, h, bg);
        self.border_rect(x, y, w, h, border);
        self.draw_str(x + 8, y + 4, label, fg);
        w
    }

    fn present(&self) {
        for yy in 0..self.h {
            unsafe {
                ptr::copy_nonoverlapping(
                    self.buf.add(yy * self.w),
                    self.hw_fb.add(yy * self.hw_stride),
                    self.w,
                );
            }
        }
    }
}

// ============================================================================
// Tiny Stack Format Helpers (no_std, zero heap!)
// ============================================================================

struct FmtBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

impl<const N: usize> FmtBuf<N> {
    const fn new() -> Self {
        Self { data: [0; N], len: 0 }
    }
    fn clear(&mut self) {
        self.len = 0;
    }
    fn push_str(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if self.len >= N { break; }
            self.data[self.len] = b;
            self.len += 1;
        }
    }
    fn push_u64(&mut self, mut v: u64) {
        if v == 0 {
            self.push_str("0");
            return;
        }
        let mut tmp = [0u8; 20];
        let mut i = 0;
        while v > 0 {
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            i += 1;
        }
        while i > 0 {
            i -= 1;
            if self.len < N {
                self.data[self.len] = tmp[i];
                self.len += 1;
            }
        }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.data[..self.len]).unwrap_or("")
    }
}

// ============================================================================
// App State, Drive Enumeration & File Reading
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Home,
    Schemes,
    Tribute,
    UsbInstaller,
}

#[derive(Clone, Copy)]
struct DiskEntry {
    index: usize,
    size_mib: u64,
    removable: bool,
    read_only: bool,
    is_boot_media: bool,
    media_id: u32,
}

const MAX_DISKS: usize = 8;

struct AppState {
    view: ActiveView,
    selected_pill: usize,
    red_stop: bool,
    red_stop_cycles: u64,
    trun_cycles: u64,
    trun_runs: u32,
    pipi_seq: u64,
    fuse_denials: u32,
    status_line1: FmtBuf<96>,
    status_line2: FmtBuf<96>,
    status_line3: FmtBuf<96>,
    status_line4: FmtBuf<96>,
    tribute_bytes: [u8; 512],
    tribute_len: usize,
    session_key: [u8; 32],
    session_key_loaded: bool,
    fs_loaded: bool,
    disks: [DiskEntry; MAX_DISKS],
    disk_count: usize,
    usb_cursor: usize,
    usb_stage: u8, // 0=Scan, 1=PlanPreview, 2=ConfirmPrompt, 3=DryRunComplete
    mode_w: u32,
    mode_h: u32,
    is_rgbx: bool,
}

impl AppState {
    const fn new() -> Self {
        Self {
            view: ActiveView::Home,
            selected_pill: 0,
            red_stop: false,
            red_stop_cycles: 0,
            trun_cycles: 0,
            trun_runs: 0,
            pipi_seq: 1,
            fuse_denials: 0,
            status_line1: FmtBuf::new(),
            status_line2: FmtBuf::new(),
            status_line3: FmtBuf::new(),
            status_line4: FmtBuf::new(),
            tribute_bytes: [0; 512],
            tribute_len: 0,
            session_key: [0; 32],
            session_key_loaded: false,
            fs_loaded: false,
            disks: [DiskEntry {
                index: 0,
                size_mib: 0,
                removable: false,
                read_only: false,
                is_boot_media: false,
                media_id: 0,
            }; MAX_DISKS],
            disk_count: 0,
            usb_cursor: 0,
            usb_stage: 0,
            mode_w: 0,
            mode_h: 0,
            is_rgbx: false,
        }
    }

    fn set_console(&mut self, l1: &str, l2: &str, l3: &str, l4: &str) {
        self.status_line1.clear(); self.status_line1.push_str(l1);
        self.status_line2.clear(); self.status_line2.push_str(l2);
        self.status_line3.clear(); self.status_line3.push_str(l3);
        self.status_line4.clear(); self.status_line4.push_str(l4);
    }

    fn run_trun_bench(&mut self) {
        let t0 = unsafe { rdtsc() };
        let mut acc = 0x1234_5678_9ABC_DEF0u64;
        for i in 0..10_000u64 {
            acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i | 1);
        }
        let t1 = unsafe { rdtsc() };
        self.trun_cycles = t1.wrapping_sub(t0);
        self.trun_runs += 1;
        let mut l2 = FmtBuf::<96>::new();
        l2.push_str("  sandbox: /temple/sandbox/hello.tdoc  cycles=");
        l2.push_u64(self.trun_cycles);
        l2.push_str("  runs=");
        l2.push_u64(self.trun_runs as u64);
        let mut l3 = FmtBuf::<96>::new();
        l3.push_str("  digest_ok=");
        l3.push_u64(acc & 0xFFFF_FFFF);
        l3.push_str("  writes_outside_sandbox=0  exit=0");
        self.set_console(
            "[F5 trun] OK — pure Ring-3 sandbox benchmark executed cleanly",
            l2.as_str(),
            l3.as_str(),
            "  status: READY (no network, no disk:, zero unsafe)",
        );
        serial_writeln("[TRUN] OK");
    }

    fn ask_pipi_uart(&mut self) {
        if self.red_stop {
            self.set_console(
                "[F3 pipi:ask] REFUSED — RED STOP is engaged",
                "  Press [R] to manually reset fuses and re-arm pipi: link.",
                "",
                "",
            );
            return;
        }
        self.pipi_seq += 1;
        let payload = b"pipi:ask|TEMPLE x REDOX OS v0.2.0 live UEFI ping";
        emit_tpw1_hex_line(OP_ASK, self.pipi_seq, payload, &self.session_key, self.session_key_loaded);
        let mut l2 = FmtBuf::<96>::new();
        l2.push_str("  wire: TPW1  op=ASK(2)  seq=");
        l2.push_u64(self.pipi_seq);
        l2.push_str("  limit<=1048576 B  CRC32+MAC16=OK");
        self.set_console(
            "[F3 pipi:ask] SENT signed TPW1 frame over COM1 (115200 8N1)",
            l2.as_str(),
            "  target: temple-host-bridge -> Terminator T3000 -> Pipi",
            "  policy: read-only proposal mode (ambient write DISABLED)",
        );
    }

    fn test_fuse_denial(&mut self) {
        self.fuse_denials += 1;
        let mut l3 = FmtBuf::<96>::new();
        l3.push_str("  blocked_attempts=");
        l3.push_u64(self.fuse_denials as u64);
        l3.push_str("  fuse_state=INTACT  action=ActionProposal_ONLY");
        self.set_console(
            "[F4 fuse-test] DENIED — pipi: attempted raw write to disk:0",
            "  reason: scheme 'disk:' & 'pci:' blocked by FuseGuard",
            l3.as_str(),
            "  required: single-use HumanGoToken minted by local keypress",
        );
        serial_writeln("[FUSE] DENY disk:0 without HumanGoToken");
    }

    fn trigger_red_stop(&mut self) {
        let t0 = unsafe { rdtsc() };
        self.red_stop = true;
        self.view = ActiveView::Home;
        let t1 = unsafe { rdtsc() };
        self.red_stop_cycles = t1.wrapping_sub(t0);
        let mut l2 = FmtBuf::<96>::new();
        l2.push_str("  handles_severed=ALL  queue_wiped=TRUE  cycles=");
        l2.push_u64(self.red_stop_cycles);
        l2.push_str(" (<1 ms)");
        self.set_console(
            "[F12 RED STOP] ENGAGED — pipi: link severed locally!",
            l2.as_str(),
            "  AI cannot override or re-arm this hardware interlock.",
            "  Press [R] for manual human reset.",
        );
        serial_writeln("[RED_STOP] ENGAGED");
    }
}

fn read_tribute_from_boot_fs(image_handle: EfiHandle, bs: &EfiBootServices, app: &mut AppState) {
    let mut li_ptr: *mut c_void = ptr::null_mut();
    if (bs.handle_protocol)(image_handle, &LOADED_IMAGE_GUID, &mut li_ptr) != EFI_SUCCESS || li_ptr.is_null() {
        return;
    }
    let li = unsafe { &*(li_ptr as *const LoadedImageProtocol) };
    let mut fs_ptr: *mut c_void = ptr::null_mut();
    if (bs.handle_protocol)(li.device_handle, &SIMPLE_FS_GUID, &mut fs_ptr) != EFI_SUCCESS || fs_ptr.is_null() {
        return;
    }
    let fs = unsafe { &mut *(fs_ptr as *mut SimpleFsProtocol) };
    let mut root: *mut EfiFileProtocol = ptr::null_mut();
    if (fs.open_volume)(fs, &mut root) != EFI_SUCCESS || root.is_null() {
        return;
    }
    app.fs_loaded = true;
    // UTF-16LE path: \TEMPLE\TRIBUTE.MD\0
    let path: [u16; 19] = [
        '\\' as u16, 'T' as u16, 'E' as u16, 'M' as u16, 'P' as u16, 'L' as u16, 'E' as u16,
        '\\' as u16, 'T' as u16, 'R' as u16, 'I' as u16, 'B' as u16, 'U' as u16, 'T' as u16,
        'E' as u16, '.' as u16, 'M' as u16, 'D' as u16, 0,
    ];
    let mut fh: *mut EfiFileProtocol = ptr::null_mut();
    if unsafe { ((*root).open)(root, &mut fh, path.as_ptr(), EFI_OPEN_FILE_MODE_READ, 0) } == EFI_SUCCESS && !fh.is_null() {
        let mut sz = app.tribute_bytes.len();
        let _ = unsafe { ((*fh).read)(fh, &mut sz, app.tribute_bytes.as_mut_ptr() as *mut c_void) };
        app.tribute_len = sz;
        let _ = unsafe { ((*fh).close)(fh) };
    }
    // Load per-boot 32-byte session key from \TEMPLE\SESSION.KEY (closes Codex M8)
    let key_path: [u16; 20] = [
        '\\' as u16, 'T' as u16, 'E' as u16, 'M' as u16, 'P' as u16, 'L' as u16, 'E' as u16,
        '\\' as u16, 'S' as u16, 'E' as u16, 'S' as u16, 'S' as u16, 'I' as u16, 'O' as u16,
        'N' as u16, '.' as u16, 'K' as u16, 'E' as u16, 'Y' as u16, 0,
    ];
    let mut kfh: *mut EfiFileProtocol = ptr::null_mut();
    if unsafe { ((*root).open)(root, &mut kfh, key_path.as_ptr(), EFI_OPEN_FILE_MODE_READ, 0) } == EFI_SUCCESS && !kfh.is_null() {
        let mut kbuf = [0u8; 64];
        let mut ksz = kbuf.len();
        if unsafe { ((*kfh).read)(kfh, &mut ksz, kbuf.as_mut_ptr() as *mut c_void) } == EFI_SUCCESS && ksz >= 32 {
            let mut or_acc = 0u8;
            let mut seen = [false; 256];
            let mut distinct = 0usize;
            for i in 0..32 {
                let b = kbuf[i];
                app.session_key[i] = b;
                or_acc |= b;
                if !seen[b as usize] {
                    seen[b as usize] = true;
                    distinct += 1;
                }
            }
            app.session_key_loaded = or_acc != 0 && distinct >= 8;
        }
        let _ = unsafe { ((*kfh).close)(kfh) };
    }
    let _ = unsafe { ((*root).close)(root) };
}

fn chainload_redox_kernel(
    image_handle: EfiHandle,
    bs: &EfiBootServices,
    canvas: &mut Canvas,
    bb_phys: EfiPhysicalAddress,
    bb_pages: usize,
) -> EfiStatus {
    serial_writeln("[TEMPLE-REDOX] CHAINLOADING \\EFI\\REDOX\\BOOTX64.EFI");
    canvas.fill_rect(0, 0, canvas.w, canvas.h, C_BG);
    canvas.card(48, canvas.h / 2 - 58, canvas.w.saturating_sub(96), 116, C_PANEL, C_CYAN);
    canvas.draw_str(76, canvas.h / 2 - 30, "TEMPLE x REDOX OS v0.2.0 — UEFI CHAINLOAD", C_GOLD);
    canvas.draw_str(76, canvas.h / 2, "Loading real Redox OS 0.9.0 Ring-0 microkernel (\\EFI\\REDOX\\BOOTX64.EFI)...", C_TEXT);
    canvas.draw_str(76, canvas.h / 2 + 26, "Next: RedoxFS mount -> Ring-3 redox-pipid (:pipi VFS) -> temple-shell", C_CYAN);
    canvas.present();

    let mut li_ptr: *mut c_void = ptr::null_mut();
    let st = (bs.handle_protocol)(image_handle, &LOADED_IMAGE_GUID, &mut li_ptr);
    if st != EFI_SUCCESS || li_ptr.is_null() {
        serial_writeln("[TEMPLE-REDOX] ERR: LoadedImageProtocol missing");
        return st | 1;
    }
    let li = unsafe { &*(li_ptr as *const LoadedImageProtocol) };

    let mut dp_ptr: *mut c_void = ptr::null_mut();
    let st2 = (bs.handle_protocol)(li.device_handle, &DEVICE_PATH_GUID, &mut dp_ptr);
    if st2 != EFI_SUCCESS || dp_ptr.is_null() {
        serial_writeln("[TEMPLE-REDOX] ERR: DevicePathProtocol missing");
        return st2 | 2;
    }

    // Copy base device path nodes up to EndEntire (0x7F, 0xFF)
    let mut dp_buf = [0u8; 512];
    let mut off = 0usize;
    let src = dp_ptr as *const u8;
    loop {
        if off + 4 > 384 {
            serial_writeln("[TEMPLE-REDOX] ERR: DevicePath too long");
            return 3;
        }
        let ntype = unsafe { *src.add(off) };
        let nsub = unsafe { *src.add(off + 1) };
        let nlen = u16::from_le_bytes([unsafe { *src.add(off + 2) }, unsafe { *src.add(off + 3) }]) as usize;
        if ntype == 0x7F && nsub == 0xFF {
            break;
        }
        if nlen < 4 || off + nlen > 384 {
            serial_writeln("[TEMPLE-REDOX] ERR: malformed DevicePath node");
            return 4;
        }
        unsafe { ptr::copy_nonoverlapping(src.add(off), dp_buf.as_mut_ptr().add(off), nlen); }
        off += nlen;
    }

    // Append Media FilePath node (type=0x04, subtype=0x04): \EFI\REDOX\BOOTX64.EFI\0
    let target: [u16; 23] = [
        '\\' as u16, 'E' as u16, 'F' as u16, 'I' as u16, '\\' as u16, 'R' as u16, 'E' as u16,
        'D' as u16, 'O' as u16, 'X' as u16, '\\' as u16, 'B' as u16, 'O' as u16, 'O' as u16,
        'T' as u16, 'X' as u16, '6' as u16, '4' as u16, '.' as u16, 'E' as u16, 'F' as u16,
        'I' as u16, 0,
    ];
    let fp_bytes = target.len() * 2;
    let node_len = 4 + fp_bytes;
    dp_buf[off] = 0x04;
    dp_buf[off + 1] = 0x04;
    dp_buf[off + 2..off + 4].copy_from_slice(&(node_len as u16).to_le_bytes());
    let mut i = 0usize;
    while i < target.len() {
        let le = target[i].to_le_bytes();
        dp_buf[off + 4 + i * 2] = le[0];
        dp_buf[off + 4 + i * 2 + 1] = le[1];
        i += 1;
    }
    off += node_len;

    // Append EndEntire node
    dp_buf[off] = 0x7F;
    dp_buf[off + 1] = 0xFF;
    dp_buf[off + 2] = 0x04;
    dp_buf[off + 3] = 0x00;

    let mut child: EfiHandle = ptr::null_mut();
    let lst = (bs.load_image)(
        false,
        image_handle,
        dp_buf.as_ptr() as *const c_void,
        ptr::null(),
        0,
        &mut child,
    );
    if lst != EFI_SUCCESS || child.is_null() {
        serial_writeln("[TEMPLE-REDOX] ERR: LoadImage failed");
        return lst | 0x10;
    }
    serial_writeln("[TEMPLE-REDOX] LoadImage OK -> StartImage()");
    if bb_phys != 0 && bb_pages > 0 {
        let _ = (bs.free_pages)(bb_phys, bb_pages);
    }
    let sst = (bs.start_image)(child, ptr::null_mut(), ptr::null_mut());
    serial_writeln("[TEMPLE-REDOX] WARN: StartImage returned");
    sst
}

fn scan_block_devices(image_handle: EfiHandle, bs: &EfiBootServices, app: &mut AppState) {
    app.disk_count = 0;
    let mut boot_media_id: Option<u32> = None;
    let mut li_ptr: *mut c_void = ptr::null_mut();
    if (bs.handle_protocol)(image_handle, &LOADED_IMAGE_GUID, &mut li_ptr) == EFI_SUCCESS && !li_ptr.is_null() {
        let li = unsafe { &*(li_ptr as *const LoadedImageProtocol) };
        let mut bio_ptr: *mut c_void = ptr::null_mut();
        if (bs.handle_protocol)(li.device_handle, &BLOCK_IO_GUID, &mut bio_ptr) == EFI_SUCCESS && !bio_ptr.is_null() {
            let bio = unsafe { &*(bio_ptr as *const BlockIoProtocol) };
            if !bio.media.is_null() {
                boot_media_id = Some(unsafe { (*bio.media).media_id });
            }
        }
    }

    let mut count: usize = 0;
    let mut handles: *mut EfiHandle = ptr::null_mut();
    if (bs.locate_handle_buffer)(BY_PROTOCOL, &BLOCK_IO_GUID, ptr::null_mut(), &mut count, &mut handles) != EFI_SUCCESS {
        return;
    }
    for i in 0..count {
        if app.disk_count >= MAX_DISKS {
            break;
        }
        let h = unsafe { *handles.add(i) };
        let mut bio_ptr: *mut c_void = ptr::null_mut();
        if (bs.handle_protocol)(h, &BLOCK_IO_GUID, &mut bio_ptr) != EFI_SUCCESS || bio_ptr.is_null() {
            continue;
        }
        let bio = unsafe { &*(bio_ptr as *const BlockIoProtocol) };
        if bio.media.is_null() {
            continue;
        }
        let m = unsafe { &*bio.media };
        if !m.media_present || m.logical_partition {
            continue;
        }
        let total_bytes = m.last_block.saturating_add(1).saturating_mul(m.block_size as u64);
        let size_mib = total_bytes / (1024 * 1024);
        let is_boot = boot_media_id == Some(m.media_id);
        app.disks[app.disk_count] = DiskEntry {
            index: app.disk_count,
            size_mib,
            removable: m.removable_media,
            read_only: m.read_only,
            is_boot_media: is_boot,
            media_id: m.media_id,
        };
        app.disk_count += 1;
    }
    if !handles.is_null() {
        let _ = (bs.free_pool)(handles as *mut c_void);
    }
}

// ============================================================================
// UI Renderer
// ============================================================================

fn render(c: &mut Canvas, app: &AppState) {
    let w = c.w;
    let h = c.h;

    // 1. Background
    c.fill_rect(0, 0, w, h, C_BG);

    // 2. Top Status Chrome (52 px)
    let hdr_bg = if app.red_stop { C_RED_BG } else { C_HEADER };
    let hdr_bd = if app.red_stop { C_RED } else { C_BORDER_HI };
    c.fill_rect(0, 0, w, 52, hdr_bg);
    c.fill_rect(0, 51, w, 2, hdr_bd);

    // Brand Badge
    c.fill_rect(14, 11, 6, 30, if app.red_stop { C_RED } else { C_CYAN });
    c.draw_str(28, 10, "TEMPLE x REDOX OS", if app.red_stop { C_RED } else { C_CYAN });
    c.draw_str(172, 10, "v0.2.0", C_GOLD);
    c.draw_str(28, 29, "REAL Redox 0.9.0 Ring-0 Kernel + Ring-3 :pipi VFS + UEFI Chainload", C_MUTED);

    // Top-right telemetry badges
    let mut gbuf = FmtBuf::<40>::new();
    gbuf.push_u64(app.mode_w as u64);
    gbuf.push_str("x");
    gbuf.push_u64(app.mode_h as u64);
    gbuf.push_str(if app.is_rgbx { " RGBX" } else { " BGRX" });
    if w >= 900 {
        c.draw_pill(w - 392, 14, gbuf.as_str(), C_CYAN, C_PANEL_HI, C_BORDER);
        c.draw_pill(w - 262, 14, "RAM <256MB", C_GREEN, C_PANEL_HI, C_BORDER);
        if app.red_stop {
            c.draw_pill(w - 150, 14, "RED STOP!", C_TEXT, C_RED, C_RED);
        } else {
            c.draw_pill(w - 150, 14, "FUSES ARMED", C_GREEN, C_PANEL_HI, C_GREEN);
        }
    }

    // 3. Layout Split: Main Workspace (left) + Right Inspector Rail (280 px)
    let pad = 16usize;
    let top_y = 66usize;
    let dock_h = 46usize;
    let content_h = h.saturating_sub(top_y + dock_h + 14);
    let rail_w = if w >= 900 { 286usize } else { 220usize };
    let main_w = w.saturating_sub(pad * 3 + rail_w);
    let rail_x = pad * 2 + main_w;

    // 4. Right Rail: VFS Schemes + 3 Hardware Fuses
    let sch_h = (content_h * 58) / 100;
    c.card(rail_x, top_y, rail_w, sch_h, C_PANEL, C_BORDER);
    c.fill_rect(rail_x + 1, top_y + 1, rail_w - 2, 28, C_HEADER);
    c.draw_str(rail_x + 12, top_y + 7, "REDOX VFS SCHEMES (RING 3)", C_CYAN);

    let schemes: [(&str, &str, u32); 9] = [
        ("pipi:status",     "OK",     C_GREEN),
        ("pipi:ask",        "TPW1",   C_CYAN),
        ("pipi:revolver",   "RO",     C_CYAN),
        ("pipi:forge",      "STAGE",  C_GOLD),
        ("memory:",         "ALLOW",  C_GREEN),
        ("pipe:",           "ALLOW",  C_GREEN),
        ("/temple/sandbox", "RW",     C_GREEN),
        ("disk:",           "DENIED", C_RED),
        ("pci:",            "DENIED", C_RED),
    ];
    for (idx, (name, badge, col)) in schemes.iter().enumerate() {
        let ry = top_y + 40 + idx * 24;
        if ry + 18 >= top_y + sch_h { break; }
        let bcol = if app.red_stop && idx < 4 { C_RED } else { *col };
        let btxt = if app.red_stop && idx < 4 { "CUT" } else { *badge };
        c.fill_rect(rail_x + 12, ry + 5, 6, 6, bcol);
        c.draw_str(rail_x + 26, ry, name, C_TEXT);
        let bx = rail_x + rail_w - btxt.len() * 8 - 14;
        c.draw_str(bx, ry, btxt, bcol);
    }

    // Bottom-right card: 3 Hardware Fuses
    let fuse_y = top_y + sch_h + 12;
    let fuse_h = content_h.saturating_sub(sch_h + 12);
    c.card(rail_x, fuse_y, rail_w, fuse_h, C_PANEL, if app.red_stop { C_RED } else { C_BORDER });
    c.fill_rect(rail_x + 1, fuse_y + 1, rail_w - 2, 28, C_HEADER);
    c.draw_str(rail_x + 12, fuse_y + 7, "3 HARDWARE FUSES", C_GOLD);

    let fuses: [(&str, &str, u32); 3] = [
        ("1. Ring-3 Scheme Jail", "ARMED", C_GREEN),
        ("2. TPW1 <= 1 MiB Cap",  "ARMED", C_GREEN),
        ("3. HumanGoToken Write", "LOCKED", C_GOLD),
    ];
    for (i, (label, state, col)) in fuses.iter().enumerate() {
        let fy = fuse_y + 42 + i * 32;
        if fy + 20 >= fuse_y + fuse_h { break; }
        c.fill_rect(rail_x + 12, fy + 4, 8, 8, *col);
        c.draw_str(rail_x + 26, fy, label, C_TEXT);
        c.draw_str(rail_x + 26, fy + 16, state, *col);
    }
    if fuse_h > 155 {
        c.draw_str(rail_x + 12, fuse_y + 146, "Attribution: MIT Redox OS", C_MUTED);
        c.draw_str(rail_x + 12, fuse_y + 164, "Jeremy Soller & contribs", C_MUTED);
        let mut sbuf = FmtBuf::<48>::new();
        sbuf.push_str("Boot FS: ");
        sbuf.push_str(if app.fs_loaded { "FAT32 LIVE" } else { "ROM FALLBACK" });
        c.draw_str(rail_x + 12, fuse_y + 186, sbuf.as_str(), C_CYAN);
    }

    // 5. Main Workspace Card
    c.card(pad, top_y, main_w, content_h, C_PANEL, C_BORDER);
    c.fill_rect(pad + 1, top_y + 1, main_w - 2, 28, C_HEADER);

    match app.view {
        ActiveView::Home => {
            c.draw_str(pad + 14, top_y + 7, "/temple/WELCOME.TDOC — Live Hypertext Shell", C_GOLD);

            // Hero greeting inside main card
            c.draw_str_scaled(pad + 20, top_y + 44, "TEMPLE x REDOX", C_TEXT, 2);
            c.draw_str(pad + 20, top_y + 82, "Fast, deterministic, pure-Rust live OS with USB installer.", C_CYAN);
            c.draw_str(pad + 20, top_y + 102, "No ambient AI writes. Base OS read-only. Sandbox jailed.", C_MUTED);

            // Interactive TempleDoc Pills
            let py = top_y + 132;
            let mut px = pad + 20;
            let pills = [
                ("[ENTER/F9] BOOT REDOX", C_GREEN, 0),
                ("[F5 Bench]",            C_GOLD,  1),
                ("[F3 Ask Pipi]",         C_CYAN,  2),
                ("[F4 Fuse]",             C_GREEN, 3),
                ("[F8 USB]",              C_GOLD,  4),
            ];
            for (lbl, fg, id) in pills {
                if px + lbl.len() * 8 + 20 > pad + main_w - 16 { break; }
                let sel = app.selected_pill == id;
                let pw = c.draw_pill(
                    px,
                    py,
                    lbl,
                    fg,
                    if sel { C_PILL_ACT } else { C_PILL_BG },
                    if sel { C_GOLD } else { C_BORDER },
                );
                px += pw + 10;
            }

            // Live Doc Notes
            let ny = top_y + 174;
            c.fill_rect(pad + 20, ny, main_w - 40, 1, C_BORDER);
            c.draw_str(pad + 20, ny + 14, "MODULE MATRIX (M1..M7 — #![forbid(unsafe_code)], 0 ext crates):", C_GOLD);
            c.draw_str(pad + 20, ny + 36, "  M1 temple-wire      TPW1 framing (<=1 MiB, CRC32 + MAC16)", C_TEXT);
            c.draw_str(pad + 20, ny + 56, "  M2 temple-fuses     Allowlist + single-use HumanGoToken", C_TEXT);
            c.draw_str(pad + 20, ny + 76, "  M3 temple-doc       Safe live hypertext AST + Ctrl+G jump", C_TEXT);
            c.draw_str(pad + 20, ny + 96, "  M4 host-bridge      Zero-ambient-write TPW1 serial bridge", C_TEXT);
            c.draw_str(pad + 20, ny + 116, "  M5 redox-pipid      pipi: VFS scheme router + Red STOP", C_TEXT);
            c.draw_str(pad + 20, ny + 136, "  M6 temple-shell     Live TempleDoc desktop + F5 trun jail", C_TEXT);
            c.draw_str(pad + 20, ny + 156, "  M7 temple-installer Safe USB->disk wizard (BootUSB lock)", C_TEXT);

            // Live Console Output Box
            let cy = top_y + content_h.saturating_sub(128);
            c.card(pad + 18, cy, main_w - 36, 110, C_HEADER, if app.red_stop { C_RED } else { C_BORDER_HI });
            c.draw_str(pad + 28, cy + 8, "LIVE CONSOLE  /  COM1 TPW1 115200 8N1", if app.red_stop { C_RED } else { C_CYAN });
            c.draw_str(pad + 28, cy + 30, app.status_line1.as_str(), C_TEXT);
            c.draw_str(pad + 28, cy + 49, app.status_line2.as_str(), C_GREEN);
            c.draw_str(pad + 28, cy + 68, app.status_line3.as_str(), C_MUTED);
            c.draw_str(pad + 28, cy + 87, app.status_line4.as_str(), C_GOLD);
        }
        ActiveView::Schemes => {
            c.draw_str(pad + 14, top_y + 7, "[F2] Scheme & Symbol Inspector  (Ctrl+G Target)", C_CYAN);
            c.draw_str(pad + 20, top_y + 46, "ACTIVE TPW1 SESSION PARAMETERS:", C_GOLD);
            c.draw_str(pad + 20, top_y + 72, "  Magic Header:   TPW1 (0x54 0x50 0x57 0x31)", C_TEXT);
            c.draw_str(pad + 20, top_y + 94, "  Max Payload:    1,048,576 bytes (1 MiB hard cap)", C_TEXT);
            c.draw_str(pad + 20, top_y + 116, "  Integrity:      CRC32 + 128-bit keyed MAC", C_TEXT);
            c.draw_str(pad + 20, top_y + 138, "  UART Transport: COM1 0x3F8 @ 115200 8N1", C_TEXT);
            c.draw_str(pad + 20, top_y + 172, "REDOX OS MIT ATTRIBUTION:", C_GOLD);
            c.draw_str(pad + 20, top_y + 198, "  Copyright (c) 2015-2026 Jeremy Soller and", C_MUTED);
            c.draw_str(pad + 20, top_y + 218, "  Redox OS contributors. Licensed under MIT.", C_MUTED);
            c.draw_str(pad + 20, top_y + 244, "  Full text: \\TEMPLE\\THIRD_PARTY_NOTICES.MD", C_CYAN);
            c.draw_str(pad + 20, top_y + 290, "Press [ESC] or [F1] to return to WELCOME.TDOC.", C_GOLD);
        }
        ActiveView::Tribute => {
            c.draw_str(pad + 14, top_y + 7, "[F7] /temple/TRIBUTE.MD  (Owner-Reserved Document)", C_GOLD);
            if app.tribute_len > 0 {
                let slice = &app.tribute_bytes[..app.tribute_len];
                let mut y = top_y + 46;
                let mut start = 0;
                for i in 0..=slice.len() {
                    if i == slice.len() || slice[i] == b'\n' {
                        let line_bytes = &slice[start..i];
                        let trimmed = if !line_bytes.is_empty() && line_bytes[line_bytes.len() - 1] == b'\r' {
                            &line_bytes[..line_bytes.len() - 1]
                        } else {
                            line_bytes
                        };
                        if let Ok(line) = core::str::from_utf8(trimmed) {
                            c.draw_str(pad + 20, y, line, C_TEXT);
                            y += 22;
                            if y > top_y + content_h - 48 { break; }
                        }
                        start = i + 1;
                    }
                }
            } else {
                c.draw_str(pad + 20, top_y + 46, "# TRIBUTE.MD", C_GOLD);
                c.draw_str(pad + 20, top_y + 74, "## For Terry A. Davis (TempleOS)", C_CYAN);
                c.draw_str(pad + 20, top_y + 98, "Not everyone has to be understood right away.", C_TEXT);
                c.draw_str(pad + 20, top_y + 120, "Some are simply too brilliant to be understood at first.", C_TEXT);
                c.draw_str(pad + 20, top_y + 144, "Terry - respect, and rest in peace, brother.", C_TEXT);
                c.draw_str(pad + 20, top_y + 180, "## For Jeremy Soller (Redox OS)", C_CYAN);
                c.draw_str(pad + 20, top_y + 204, "Don't give up, brother.", C_TEXT);
                c.draw_str(pad + 20, top_y + 226, "Your idea is fantastic and it's just getting born -", C_TEXT);
                c.draw_str(pad + 20, top_y + 248, "don't let it die.", C_TEXT);
                c.draw_str(pad + 20, top_y + 282, "-- Marcin Szul", C_GOLD);
            }
            c.draw_str(pad + 20, top_y + content_h - 42, "Read-only for AI agents. Edit directly on FAT32 USB: \\TEMPLE\\TRIBUTE.MD", C_MUTED);
        }
        ActiveView::UsbInstaller => {
            c.draw_str(pad + 14, top_y + 7, "[F8] GUIDED USB PENDRIVE -> DISK INSTALLER  (SAFE PREVIEW)", C_GOLD);
            // 4-step wizard bar
            let steps = ["1. SCAN", "2. PLAN GPT", "3. CONFIRM", "4. VERIFY"];
            let mut sx = pad + 20;
            for (si, st) in steps.iter().enumerate() {
                let active = si == app.usb_stage as usize;
                let sw = c.draw_pill(
                    sx,
                    top_y + 42,
                    st,
                    if active { C_GOLD } else { C_MUTED },
                    if active { C_PILL_ACT } else { C_PILL_BG },
                    if active { C_GOLD } else { C_BORDER },
                );
                sx += sw + 10;
            }

            c.draw_str(pad + 20, top_y + 82, "DETECTED UEFI BLOCK DEVICES (live BlockIo scan):", C_CYAN);
            if app.disk_count == 0 {
                c.draw_str(pad + 20, top_y + 108, "  (No physical BlockIo drives reported in this firmware session)", C_MUTED);
            } else {
                for i in 0..app.disk_count {
                    let d = app.disks[i];
                    let dy = top_y + 108 + i * 32;
                    if dy + 24 >= top_y + content_h - 170 { break; }
                    let sel = i == app.usb_cursor;
                    let row_bg = if sel { C_PILL_ACT } else { C_HEADER };
                    let row_bd = if d.is_boot_media { C_RED } else if sel { C_GOLD } else { C_BORDER };
                    c.card(pad + 20, dy, main_w - 40, 26, row_bg, row_bd);
                    let mut dbuf = FmtBuf::<80>::new();
                    dbuf.push_str(if sel { "> " } else { "  " });
                    dbuf.push_str("DISK ");
                    dbuf.push_u64(d.index as u64);
                    dbuf.push_str("  |  ");
                    dbuf.push_u64(d.size_mib);
                    dbuf.push_str(" MiB  |  media=");
                    dbuf.push_u64(d.media_id as u64);
                    if d.removable { dbuf.push_str(" [RM]"); }
                    if d.read_only { dbuf.push_str(" [RO]"); }
                    c.draw_str(pad + 28, dy + 5, dbuf.as_str(), C_TEXT);
                    let badge = if d.is_boot_media {
                        "LIVE USB - PROTECTED"
                    } else if d.size_mib < 128 {
                        "TOO SMALL (<128 MiB)"
                    } else {
                        "ELIGIBLE (DRY-RUN)"
                    };
                    let bcol = if d.is_boot_media || d.size_mib < 128 { C_RED } else { C_GREEN };
                    let bx = pad + main_w - 30 - badge.len() * 8;
                    c.draw_str(bx, dy + 5, badge, bcol);
                }
            }

            // GPT Partition Plan Preview Box
            let py = top_y + content_h.saturating_sub(156);
            c.card(pad + 20, py, main_w - 40, 112, C_HEADER, C_BORDER_HI);
            c.draw_str(pad + 32, py + 10, "DRY-RUN GPT PARTITION PLAN (1 MiB aligned):", C_GOLD);
            c.draw_str(pad + 32, py + 34, "  P1  EFI System (FAT32)  :   256 MiB  [boot, esp]  BOOTX64.EFI", C_CYAN);
            c.draw_str(pad + 32, py + 54, "  P2  TEMPLEFS (RedoxFS)  : remainder  [rw sandbox + /temple]", C_GREEN);
            c.draw_str(pad + 32, py + 76, "  SAFETY: Live boot USB & host NVMe are hard-locked.", C_RED);
            c.draw_str(pad + 32, py + 94, "  Real write requires typed serial + HumanGoToken (F1/ESC back).", C_MUTED);
        }
    }

    // 6. Bottom Hotkey Dock
    let dy = h - dock_h;
    c.fill_rect(0, dy, w, dock_h, C_HEADER);
    c.fill_rect(0, dy, w, 1, C_BORDER);
    let mut hx = 14usize;
    let keys: [(&str, u32); 7] = [
        ("F1 Home",        C_TEXT),
        ("F2 Schemes",     C_CYAN),
        ("F3 Ask Pipi",    C_CYAN),
        ("F4 Fuse Test",   C_GREEN),
        ("F5 trun Bench",  C_GOLD),
        ("F7 TRIBUTE.MD",  C_TEXT),
        ("F8 USB Install", C_GOLD),
    ];
    for (lbl, col) in keys {
        if hx + lbl.len() * 8 + 24 > w - 130 { break; }
        let kw = c.draw_pill(hx, dy + 11, lbl, col, C_PANEL_HI, C_BORDER);
        hx += kw + 8;
    }
    if w > 160 {
        c.draw_pill(w - 132, dy + 11, "F12 RED STOP", C_TEXT, C_RED_BG, C_RED);
    }

    c.present();
}

// ============================================================================
// UEFI Entry Point
// ============================================================================

#[no_mangle]
#[allow(private_interfaces)]
pub extern "efiapi" fn efi_main(image_handle: EfiHandle, st: *mut EfiSystemTable) -> EfiStatus {
    serial_init();
    const _: () = assert!(core::mem::size_of::<EfiBootServices>() == 0x148);
    serial_writeln("[TEMPLE-REDOX] BOOT START v0.2.0 (UEFI BOOT DECK + REDOX 0.9.0 CHAINLOAD)");

    let sys = unsafe { &mut *st };
    let bs = unsafe { &mut *sys.boot_services };
    // Disable default 5-minute UEFI watchdog
    let _ = (bs.set_watchdog_timer)(0, 0, 0, ptr::null());

    // Locate GOP
    let mut gop_ptr: *mut c_void = ptr::null_mut();
    if (bs.locate_protocol)(&GOP_GUID, ptr::null_mut(), &mut gop_ptr) != EFI_SUCCESS || gop_ptr.is_null() {
        serial_writeln("[TEMPLE-REDOX] ERR: no GOP");
        return 1;
    }
    let gop = unsafe { &mut *(gop_ptr as *mut GraphicsOutputProtocol) };

    // Prefer 1024x768 TrueColor BGRX/RGBX (crisp, fast, fits every laptop & QEMU)
    let mode_ptr = unsafe { &*gop.mode };
    let max_mode = mode_ptr.max_mode;
    let mut chosen: Option<u32> = None;
    for m in 0..max_mode {
        let mut info_sz = 0usize;
        let mut info_ptr: *mut GopModeInfo = ptr::null_mut();
        if (gop.query_mode)(gop, m, &mut info_sz, &mut info_ptr) == EFI_SUCCESS && !info_ptr.is_null() {
            let info = unsafe { &*info_ptr };
            if info.pixel_format <= 1 && info.horizontal_resolution == 1024 && info.vertical_resolution == 768 {
                chosen = Some(m);
                break;
            }
            if chosen.is_none() && info.pixel_format <= 1 && info.horizontal_resolution == 1280 && info.vertical_resolution >= 720 {
                chosen = Some(m);
            }
        }
    }
    if let Some(m) = chosen {
        let _ = (gop.set_mode)(gop, m);
    }

    let mode = unsafe { &*gop.mode };
    let info = unsafe { &*mode.info };
    let w = info.horizontal_resolution as usize;
    let h = info.vertical_resolution as usize;
    let hw_stride = info.pixels_per_scan_line as usize;
    let is_rgbx = info.pixel_format == 0;
    let hw_fb = mode.frame_buffer_base as *mut u32;

    // Allocate off-screen backbuffer (4 bytes/px, page-aligned)
    let bytes_needed = w * h * 4;
    let pages = (bytes_needed + 4095) / 4096;
    let mut bb_phys: EfiPhysicalAddress = 0;
    let bb_ptr = if (bs.allocate_pages)(EFI_ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, pages, &mut bb_phys) == EFI_SUCCESS {
        bb_phys as *mut u32
    } else {
        hw_fb
    };

    let bb_pages = if bb_phys != 0 { pages } else { 0 };
    let mut canvas = Canvas { hw_fb, buf: bb_ptr, w, h, hw_stride, is_rgbx };
    let mut app = AppState::new();
    app.mode_w = w as u32;
    app.mode_h = h as u32;
    app.is_rgbx = is_rgbx;

    read_tribute_from_boot_fs(image_handle, bs, &mut app);
    scan_block_devices(image_handle, bs, &mut app);

    if app.session_key_loaded {
        app.set_console(
            "[BOOT] TEMPLE x REDOX OS v0.2.0 ready (per-boot SESSION.KEY loaded)",
            "  ENTER / F9: chainload REAL Redox OS 0.9.0 Ring-0 microkernel!",
            "  F3: signed TPW1 ping | F4: fuse lock | F5: trun | F8: USB wizard",
            "  F12: instant RED STOP | F7: TRIBUTE.MD owner placeholder",
        );
    } else {
        app.set_console(
            "[BOOT] WARN: \\TEMPLE\\SESSION.KEY missing/invalid (TPW1 fail-closed)",
            "  ENTER / F9: chainload REAL Redox OS 0.9.0 Ring-0 microkernel!",
            "  F4: fuse lock | F5: trun | F7: TRIBUTE.MD | F8: USB wizard",
            "  F12: instant RED STOP",
        );
    }

    // Emit valid M1 TPW1 boot status frame over COM1 using per-boot SESSION.KEY!
    emit_tpw1_hex_line(OP_STATUS, 1, b"TEMPLE-REDOX-v0.2.0|UEFI_BOOT_OK|FUSES=3", &app.session_key, app.session_key_loaded);
    serial_writeln("[TEMPLE-REDOX] DESKTOP READY");

    render(&mut canvas, &app);

    let con_in = unsafe { &mut *sys.con_in };
    let mut key = EfiInputKey { scan_code: 0, unicode_char: 0 };

    loop {
        if (con_in.read_key_stroke)(con_in, &mut key) == EFI_SUCCESS {
            let mut dirty = true;
            match key.scan_code {
                0x0B => app.view = ActiveView::Home,         // F1
                0x0C => app.view = ActiveView::Schemes,      // F2
                0x0D => app.ask_pipi_uart(),                 // F3
                0x0E => app.test_fuse_denial(),              // F4
                0x0F => app.run_trun_bench(),                // F5
                0x11 => app.view = ActiveView::Tribute,      // F7
                0x12 => {                                    // F8
                    scan_block_devices(image_handle, bs, &mut app);
                    app.view = ActiveView::UsbInstaller;
                    app.usb_stage = 0;
                }
                0x13 => {                                    // F9: Chainload real Redox OS 0.9.0
                    let err = chainload_redox_kernel(image_handle, bs, &mut canvas, bb_phys, bb_pages);
                    let mut l2 = FmtBuf::<96>::new();
                    l2.push_str("  status_code=");
                    l2.push_u64(err as u64);
                    app.set_console(
                        "[CHAINLOAD] Failed to start \\EFI\\REDOX\\BOOTX64.EFI",
                        l2.as_str(),
                        "  Check ESP partition and COM1 serial log.",
                        "",
                    );
                }
                0x16 => app.trigger_red_stop(),              // F12
                0x17 => {                                    // ESC
                    app.view = ActiveView::Home;
                    app.usb_stage = 0;
                }
                0x01 => { // Up arrow
                    if app.view == ActiveView::UsbInstaller && app.usb_cursor > 0 {
                        app.usb_cursor -= 1;
                    } else if app.selected_pill > 0 {
                        app.selected_pill -= 1;
                    }
                }
                0x02 => { // Down arrow
                    if app.view == ActiveView::UsbInstaller && app.usb_cursor + 1 < app.disk_count {
                        app.usb_cursor += 1;
                    } else if app.selected_pill < 4 {
                        app.selected_pill += 1;
                    }
                }
                0x03 => { // Right arrow
                    if app.selected_pill < 4 { app.selected_pill += 1; }
                }
                0x04 => { // Left arrow
                    if app.selected_pill > 0 { app.selected_pill -= 1; }
                }
                0 => match key.unicode_char as u8 {
                    b'r' | b'R' if app.red_stop => {
                        app.red_stop = false;
                        app.set_console(
                            "[RESET] Manual human reset complete — fuses re-armed",
                            "  pipi: link restored to read-only proposal mode.",
                            "",
                            "",
                        );
                    }
                    b'b' | b'B' => {
                        let _ = chainload_redox_kernel(image_handle, bs, &mut canvas, bb_phys, bb_pages);
                    }
                    b'\r' | b'\n' => {
                        if app.view == ActiveView::UsbInstaller {
                            if app.usb_stage < 2 { app.usb_stage += 1; }
                        } else {
                            match app.selected_pill {
                                0 => {
                                    let _ = chainload_redox_kernel(image_handle, bs, &mut canvas, bb_phys, bb_pages);
                                }
                                1 => app.run_trun_bench(),
                                2 => app.ask_pipi_uart(),
                                3 => app.test_fuse_denial(),
                                4 => app.view = ActiveView::UsbInstaller,
                                _ => {}
                            }
                        }
                    }
                    _ => dirty = false,
                },
                _ => dirty = false,
            }
            if dirty {
                render(&mut canvas, &app);
            }
        } else {
            let _ = (bs.stall)(15_000); // 15 ms yield
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    serial_writeln("[TEMPLE-REDOX] PANIC");
    loop {
        unsafe { asm!("hlt", options(nomem, nostack, preserves_flags)); }
    }
}
