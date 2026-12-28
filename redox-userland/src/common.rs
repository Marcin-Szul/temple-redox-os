#![allow(dead_code)]

#[cfg(feature = "redox-bare")]
use core::arch::asm;

#[allow(unused_imports)]
pub use temple_redox_userland::wire_crypto::{
    crc32, encode_tpw1, hmac_sha256, hmac_tag16, sha256, validate_session_key_32, verify_tpw1,
    MAX_FRAME_BYTES, OP_ASK, OP_FORGE, OP_REVOLVER, OP_STATUS, TPW1_MAGIC,
};

// ============================================================================
// Redox OS 0.9.0 x86_64 Syscall ABI (exact match to redox_syscall 0.5.3)
// ============================================================================

pub const SYS_CLASS_PATH: usize = 0x1000_0000;
pub const SYS_CLASS_FILE: usize = 0x2000_0000;
pub const SYS_ARG_SLICE: usize = 0x0100_0000;
pub const SYS_ARG_MSLICE: usize = 0x0200_0000;
pub const SYS_RET_FILE: usize = 0x0010_0000;

pub const SYS_OPEN: usize = SYS_CLASS_PATH | SYS_RET_FILE | 5;
pub const SYS_CLOSE: usize = SYS_CLASS_FILE | 6;
pub const SYS_READ: usize = SYS_CLASS_FILE | SYS_ARG_MSLICE | 3;
pub const SYS_WRITE: usize = SYS_CLASS_FILE | SYS_ARG_SLICE | 4;
pub const SYS_FSTAT: usize = SYS_CLASS_FILE | SYS_ARG_MSLICE | 28;
pub const SYS_FPATH: usize = SYS_CLASS_FILE | SYS_ARG_MSLICE | 928;
pub const SYS_EXIT: usize = 1;
pub const SYS_YIELD: usize = 158;
pub const SYS_NANOSLEEP: usize = 162;

pub const O_RDONLY: usize = 0x0001_0000;
pub const O_WRONLY: usize = 0x0002_0000;
pub const O_RDWR: usize = 0x0003_0000;
pub const O_CLOEXEC: usize = 0x0100_0000;
pub const O_CREAT: usize = 0x0200_0000;
pub const O_FSYNC: usize = 0x0008_0000;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const EACCES: i32 = 13;
pub const EINVAL: i32 = 22;
pub const EFBIG: i32 = 27;
pub const ENOSYS: i32 = 38;

#[cfg(feature = "redox-bare")]
#[no_mangle]
pub unsafe extern "C" fn memcpy(
    dst: *mut core::ffi::c_void,
    src: *const core::ffi::c_void,
    n: usize,
) -> *mut core::ffi::c_void {
    let d = dst as *mut u8;
    let s = src as *const u8;
    let mut i = 0usize;
    while i < n {
        *d.add(i) = *s.add(i);
        i += 1;
    }
    dst
}

#[cfg(feature = "redox-bare")]
#[no_mangle]
pub unsafe extern "C" fn memmove(
    dst: *mut core::ffi::c_void,
    src: *const core::ffi::c_void,
    n: usize,
) -> *mut core::ffi::c_void {
    let d = dst as *mut u8;
    let s = src as *const u8;
    if (d as usize) < (s as usize) {
        let mut i = 0usize;
        while i < n {
            *d.add(i) = *s.add(i);
            i += 1;
        }
    } else if (d as usize) > (s as usize) {
        let mut i = n;
        while i > 0 {
            i -= 1;
            *d.add(i) = *s.add(i);
        }
    }
    dst
}

#[cfg(feature = "redox-bare")]
#[no_mangle]
pub unsafe extern "C" fn memset(
    dst: *mut core::ffi::c_void,
    val: i32,
    n: usize,
) -> *mut core::ffi::c_void {
    let d = dst as *mut u8;
    let byte = val as u8;
    let mut i = 0usize;
    while i < n {
        *d.add(i) = byte;
        i += 1;
    }
    dst
}

#[cfg(feature = "redox-bare")]
#[no_mangle]
pub unsafe extern "C" fn memcmp(
    a: *const core::ffi::c_void,
    b: *const core::ffi::c_void,
    n: usize,
) -> i32 {
    let x_ptr = a as *const u8;
    let y_ptr = b as *const u8;
    let mut i = 0usize;
    while i < n {
        let x = *x_ptr.add(i);
        let y = *y_ptr.add(i);
        if x != y {
            return (x as i32) - (y as i32);
        }
        i += 1;
    }
    0
}

#[cfg(feature = "redox-bare")]
#[no_mangle]
pub unsafe extern "C" fn bcmp(
    a: *const core::ffi::c_void,
    b: *const core::ffi::c_void,
    n: usize,
) -> i32 {
    memcmp(a, b, n)
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Packet {
    pub id: u64,
    pub pid: usize,
    pub uid: u32,
    pub gid: u32,
    pub a: usize,
    pub b: usize,
    pub c: usize,
    pub d: usize,
}

impl Packet {
    pub const fn zeroed() -> Self {
        Self { id: 0, pid: 0, uid: 0, gid: 0, a: 0, b: 0, c: 0, d: 0 }
    }
    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(self as *const Self as *const u8, core::mem::size_of::<Self>())
        }
    }
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        unsafe {
            core::slice::from_raw_parts_mut(self as *mut Self as *mut u8, core::mem::size_of::<Self>())
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TimeSpec {
    pub tv_sec: i64,
    pub tv_nsec: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RedoxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u16,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_size: u64,
    pub st_blksize: u32,
    pub st_blocks: u64,
    pub st_mtime: u64,
    pub st_mtime_nsec: u32,
    pub st_atime: u64,
    pub st_atime_nsec: u32,
    pub st_ctime: u64,
    pub st_ctime_nsec: u32,
}

#[cfg(feature = "redox-bare")]
#[inline(always)]
pub unsafe fn syscall1(mut a: usize, b: usize) -> usize {
    asm!(
        "syscall",
        inout("rax") a,
        in("rdi") b,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    a
}

#[cfg(feature = "redox-bare")]
#[inline(always)]
pub unsafe fn syscall2(mut a: usize, b: usize, c: usize) -> usize {
    asm!(
        "syscall",
        inout("rax") a,
        in("rdi") b,
        in("rsi") c,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    a
}

#[cfg(feature = "redox-bare")]
#[inline(always)]
pub unsafe fn syscall3(mut a: usize, b: usize, c: usize, d: usize) -> usize {
    asm!(
        "syscall",
        inout("rax") a,
        in("rdi") b,
        in("rsi") c,
        in("rdx") d,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    a
}

pub fn demux(val: usize) -> Result<usize, i32> {
    let signed = val as isize;
    if signed < 0 && signed >= -4095 {
        Err((-signed) as i32)
    } else {
        Ok(val)
    }
}

pub fn mux(res: Result<usize, i32>) -> usize {
    match res {
        Ok(v) => v,
        Err(e) => (-e) as isize as usize,
    }
}

#[cfg(feature = "redox-bare")]
pub fn sys_open(path: &str, flags: usize) -> Result<usize, i32> {
    demux(unsafe { syscall3(SYS_OPEN, path.as_ptr() as usize, path.len(), flags) })
}

#[cfg(feature = "redox-bare")]
pub fn sys_close(fd: usize) -> Result<usize, i32> {
    demux(unsafe { syscall1(SYS_CLOSE, fd) })
}

#[cfg(feature = "redox-bare")]
pub fn sys_read(fd: usize, buf: &mut [u8]) -> Result<usize, i32> {
    demux(unsafe { syscall3(SYS_READ, fd, buf.as_mut_ptr() as usize, buf.len()) })
}

#[cfg(feature = "redox-bare")]
pub fn sys_write(fd: usize, buf: &[u8]) -> Result<usize, i32> {
    demux(unsafe { syscall3(SYS_WRITE, fd, buf.as_ptr() as usize, buf.len()) })
}

#[cfg(feature = "redox-bare")]
pub fn sys_exit(code: usize) -> ! {
    unsafe {
        let _ = syscall1(SYS_EXIT, code);
    }
    loop {
        unsafe {
            asm!("pause", options(nomem, nostack));
        }
    }
}

#[cfg(feature = "redox-bare")]
pub fn sys_sleep_ms(ms: u64) {
    let req = TimeSpec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i32,
    };
    let mut rem = TimeSpec { tv_sec: 0, tv_nsec: 0 };
    let _ = unsafe { syscall2(SYS_NANOSLEEP, &req as *const _ as usize, &mut rem as *mut _ as usize) };
}

#[cfg(feature = "redox-bare")]
pub fn open_first(paths: &[&str], flags: usize) -> Result<(usize, usize), i32> {
    let mut last = ENOENT;
    for (idx, p) in paths.iter().enumerate() {
        match sys_open(p, flags) {
            Ok(fd) => return Ok((fd, idx)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(feature = "redox-bare")]
pub fn write_all(fd: usize, mut data: &[u8]) {
    while !data.is_empty() {
        match sys_write(fd, data) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let step = if n > data.len() { data.len() } else { n };
                data = &data[step..];
            }
        }
    }
}

#[cfg(feature = "redox-bare")]
pub fn read_file_bytes(paths: &[&str], out: &mut [u8]) -> Result<usize, i32> {
    let (fd, _) = open_first(paths, O_RDONLY)?;
    let mut off = 0usize;
    while off < out.len() {
        match sys_read(fd, &mut out[off..]) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(e) => {
                let _ = sys_close(fd);
                return Err(e);
            }
        }
    }
    let _ = sys_close(fd);
    Ok(off)
}

#[cfg(feature = "redox-bare")]
pub fn debug_log(msg: &[u8]) {
    if let Ok((fd, _)) = open_first(&["debug:", "/scheme/debug/no-preserve"], O_WRONLY) {
        write_all(fd, msg);
        let _ = sys_close(fd);
    }
}

#[cfg(feature = "redox-bare")]
pub fn debug_writeln(s: &str) {
    if let Ok((fd, _)) = open_first(&["debug:", "/scheme/debug/no-preserve"], O_WRONLY) {
        write_all(fd, s.as_bytes());
        write_all(fd, b"\r\n");
        let _ = sys_close(fd);
    }
}

#[cfg(feature = "redox-bare")]
pub fn load_session_key() -> Result<[u8; 32], i32> {
    let mut buf = [0u8; 64];
    let n = read_file_bytes(&["file:/temple/session.key", "/temple/session.key"], &mut buf)?;
    validate_session_key_32(&buf[..n]).map_err(|_| EINVAL)
}

pub fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

pub fn write_hex(dst: &mut [u8], src: &[u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut p = 0usize;
    let mut i = 0usize;
    while i < src.len() && p + 2 <= dst.len() {
        dst[p] = HEX[(src[i] >> 4) as usize];
        dst[p + 1] = HEX[(src[i] & 0x0f) as usize];
        p += 2;
        i += 1;
    }
    p
}
