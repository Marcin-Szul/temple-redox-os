#![cfg_attr(feature = "redox-bare", no_std)]
#![cfg_attr(feature = "redox-bare", no_main)]
#![allow(dead_code)]

#[cfg(feature = "redox-bare")]
#[path = "../common.rs"]
mod common;

#[cfg(feature = "redox-bare")]
mod bare {
    use core::arch::asm;
    use core::panic::PanicInfo;
    use core::ptr;
    use super::common::*;

    const MAX_HANDLES: usize = 32;
    const EP_STATUS: u8 = 1;
    const EP_ASK: u8 = 2;
    const EP_REVOLVER: u8 = 3;
    const EP_FORGE: u8 = 4;
    const EP_STOP: u8 = 5;

    #[derive(Clone, Copy)]
    struct HandleSlot {
        active: bool,
        endpoint: u8,
        offset: usize,
        reply_len: usize,
        reply_buf: [u8; 1024],
    }

    impl HandleSlot {
        const fn empty() -> Self {
            Self {
                active: false,
                endpoint: 0,
                offset: 0,
                reply_len: 0,
                reply_buf: [0u8; 1024],
            }
        }
    }

    static mut HANDLES: [HandleSlot; MAX_HANDLES] = [HandleSlot::empty(); MAX_HANDLES];
    static mut SESSION_KEY: [u8; 32] = [0u8; 32];
    static mut SEQ: u64 = 1;
    static mut RED_STOP: bool = false;

    fn next_seq() -> u64 {
        unsafe {
            let s = SEQ;
            SEQ = SEQ.wrapping_add(1);
            s
        }
    }

    fn alloc_handle(endpoint: u8) -> Result<usize, i32> {
        let key: &[u8; 32] = unsafe { &*(&raw const SESSION_KEY) };
        unsafe {
            let mut i = 1usize;
            while i < MAX_HANDLES {
                if !HANDLES[i].active {
                    let mut slot = HandleSlot::empty();
                    slot.active = true;
                    slot.endpoint = endpoint;
                    if endpoint == EP_STATUS {
                        let msg = if RED_STOP {
                            b"TEMPLE-REDOX-v0.2.0|KERNEL=REDOX-0.9.0-RING0|SCHEME=pipi|FUSES=3|STOP=1"
                                as &[u8]
                        } else {
                            b"TEMPLE-REDOX-v0.2.0|KERNEL=REDOX-0.9.0-RING0|SCHEME=pipi|FUSES=3|STOP=0"
                                as &[u8]
                        };
                        slot.reply_len = encode_tpw1(OP_STATUS, next_seq(), msg, key, &mut slot.reply_buf)
                            .map_err(|_| EIO)?;
                    } else if endpoint == EP_REVOLVER {
                        let msg = b"REVOLVER=READ_ONLY|LIVE_VFS=pipi|NO_AMBIENT_WRITES=1";
                        slot.reply_len = encode_tpw1(OP_REVOLVER, next_seq(), msg, key, &mut slot.reply_buf)
                            .map_err(|_| EIO)?;
                    }
                    HANDLES[i] = slot;
                    return Ok(i);
                }
                i += 1;
            }
        }
        Err(EIO)
    }

    fn parse_endpoint(path: &[u8]) -> Result<u8, i32> {
        let mut s = path;
        while !s.is_empty() && s[0] == b'/' {
            s = &s[1..];
        }
        if s == b"status" || s.is_empty() {
            Ok(EP_STATUS)
        } else if s == b"ask" {
            Ok(EP_ASK)
        } else if s == b"revolver" {
            Ok(EP_REVOLVER)
        } else if s == b"forge" {
            Ok(EP_FORGE)
        } else if s == b"stop" {
            Ok(EP_STOP)
        } else {
            Err(ENOENT)
        }
    }

    fn endpoint_path(ep: u8) -> &'static [u8] {
        match ep {
            EP_STATUS => b"pipi:status",
            EP_ASK => b"pipi:ask",
            EP_REVOLVER => b"pipi:revolver",
            EP_FORGE => b"pipi:forge",
            EP_STOP => b"pipi:stop",
            _ => b"pipi:",
        }
    }

    fn handle_packet(pkt: &Packet) -> usize {
        let key: &[u8; 32] = unsafe { &*(&raw const SESSION_KEY) };
        let res: Result<usize, i32> = match pkt.a {
            SYS_OPEN => {
                let path_slice = if pkt.c == 0 {
                    b"" as &[u8]
                } else {
                    unsafe { core::slice::from_raw_parts(pkt.b as *const u8, pkt.c) }
                };
                match parse_endpoint(path_slice) {
                    Ok(ep) => {
                        if unsafe { RED_STOP } && ep != EP_STATUS && ep != EP_STOP {
                            Err(EPERM)
                        } else {
                            alloc_handle(ep)
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            SYS_READ => {
                let h = pkt.b;
                if h >= MAX_HANDLES || unsafe { !HANDLES[h].active } {
                    Err(EBADF)
                } else {
                    let slot = unsafe { &mut HANDLES[h] };
                    if unsafe { RED_STOP } && slot.endpoint != EP_STATUS {
                        Err(EPERM)
                    } else {
                        let rem = slot.reply_len.saturating_sub(slot.offset);
                        let to_copy = if pkt.d < rem { pkt.d } else { rem };
                        if to_copy > 0 {
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    slot.reply_buf.as_ptr().add(slot.offset),
                                    pkt.c as *mut u8,
                                    to_copy,
                                );
                            }
                            slot.offset += to_copy;
                        }
                        Ok(to_copy)
                    }
                }
            }
            SYS_WRITE => {
                let h = pkt.b;
                if h >= MAX_HANDLES || unsafe { !HANDLES[h].active } {
                    Err(EBADF)
                } else if pkt.d > MAX_FRAME_BYTES {
                    Err(EFBIG)
                } else {
                    let slot = unsafe { &mut HANDLES[h] };
                    let data = if pkt.d == 0 {
                        b"" as &[u8]
                    } else {
                        unsafe { core::slice::from_raw_parts(pkt.c as *const u8, pkt.d) }
                    };
                    match slot.endpoint {
                        EP_STOP => {
                            unsafe { RED_STOP = true; }
                            debug_writeln("[PIPI-RING3] RED_STOP_LATCHED (<1ms)");
                            Ok(pkt.d)
                        }
                        EP_FORGE => Err(EPERM),
                        EP_ASK => {
                            if unsafe { RED_STOP } {
                                Err(EPERM)
                            } else if contains_bytes(data, b"disk:") || contains_bytes(data, b"pci:") {
                                Err(EACCES)
                            } else if data.len() >= 512 && data.starts_with(b"LARGE_HMAC_PROBE:") {
                                // Exercise streaming HMAC-SHA256 well past old 363B/384B truncation limit
                                let mut big_reply = [b'H'; 480];
                                let pfx = b"PIPI_LARGE_ACK|STREAMING_HMAC=SHA256|";
                                big_reply[..pfx.len()].copy_from_slice(pfx);
                                big_reply[475..480].copy_from_slice(b"|TAIL");
                                match encode_tpw1(
                                    OP_ASK,
                                    next_seq(),
                                    &big_reply,
                                    key,
                                    &mut slot.reply_buf,
                                ) {
                                    Ok(n) => {
                                        slot.reply_len = n;
                                        slot.offset = 0;
                                        Ok(pkt.d)
                                    }
                                    Err(_) => Err(EIO),
                                }
                            } else {
                                let reply = b"PIPI_ACK|RING3_VFS_LIVE|FUSE_JAIL=ARMED|HMAC=SHA256";
                                match encode_tpw1(
                                    OP_ASK,
                                    next_seq(),
                                    reply,
                                    key,
                                    &mut slot.reply_buf,
                                ) {
                                    Ok(n) => {
                                        slot.reply_len = n;
                                        slot.offset = 0;
                                        Ok(pkt.d)
                                    }
                                    Err(_) => Err(EIO),
                                }
                            }
                        }
                        _ => Err(EACCES),
                    }
                }
            }
            SYS_FSTAT => {
                let h = pkt.b;
                if h >= MAX_HANDLES || unsafe { !HANDLES[h].active } {
                    Err(EBADF)
                } else if pkt.d < core::mem::size_of::<RedoxStat>() {
                    Err(EINVAL)
                } else {
                    let slot = unsafe { &HANDLES[h] };
                    let st = RedoxStat {
                        st_dev: 0,
                        st_ino: h as u64,
                        st_mode: 0o020_600,
                        st_nlink: 1,
                        st_uid: 0,
                        st_gid: 0,
                        st_size: slot.reply_len as u64,
                        st_blksize: 4096,
                        st_blocks: 1,
                        st_mtime: 0, st_mtime_nsec: 0,
                        st_atime: 0, st_atime_nsec: 0,
                        st_ctime: 0, st_ctime_nsec: 0,
                    };
                    unsafe {
                        ptr::copy_nonoverlapping(
                            &st as *const _ as *const u8,
                            pkt.c as *mut u8,
                            core::mem::size_of::<RedoxStat>(),
                        );
                    }
                    Ok(0)
                }
            }
            SYS_FPATH => {
                let h = pkt.b;
                if h >= MAX_HANDLES || unsafe { !HANDLES[h].active } {
                    Err(EBADF)
                } else {
                    let p = endpoint_path(unsafe { HANDLES[h].endpoint });
                    let n = if pkt.d < p.len() { pkt.d } else { p.len() };
                    if n > 0 {
                        unsafe { ptr::copy_nonoverlapping(p.as_ptr(), pkt.c as *mut u8, n); }
                    }
                    Ok(n)
                }
            }
            SYS_CLOSE => {
                let h = pkt.b;
                if h >= MAX_HANDLES || unsafe { !HANDLES[h].active } {
                    Err(EBADF)
                } else {
                    unsafe { HANDLES[h].active = false; }
                    Ok(0)
                }
            }
            _ => Err(ENOSYS),
        };
        mux(res)
    }

    fn log_errno(prefix: &str, err: i32) {
        let mut buf = [0u8; 72];
        let pb = prefix.as_bytes();
        let mut n = 0usize;
        while n < pb.len() && n < 56 { buf[n] = pb[n]; n += 1; }
        let neg = if err < 0 { -err } else { err } as u32;
        if neg >= 100 { buf[n] = b'0' + ((neg / 100) % 10) as u8; n += 1; }
        if neg >= 10 { buf[n] = b'0' + ((neg / 10) % 10) as u8; n += 1; }
        buf[n] = b'0' + (neg % 10) as u8; n += 1;
        buf[n] = b'\r'; n += 1;
        buf[n] = b'\n'; n += 1;
        debug_log(&buf[..n]);
    }

    #[no_mangle]
    #[link_section = ".text._start"]
    pub extern "C" fn _start() -> ! {
        unsafe {
            asm!(
                "and rsp, -16",
                "call {main}",
                main = sym pipid_main,
                options(noreturn),
            );
        }
    }

    extern "C" fn pipid_main() -> ! {
        debug_writeln("[PIPI-RING3] redox-pipid v0.2.0 starting");
        let key = match load_session_key() {
            Ok(k) => k,
            Err(e) => {
                log_errno("[PIPI-RING3] FAIL_CLOSED session.key err=", e);
                sys_exit(1);
            }
        };
        unsafe { SESSION_KEY = key; }

        let scheme_fd = match sys_open(":pipi", O_CLOEXEC | O_CREAT | O_RDWR) {
            Ok(fd) => fd,
            Err(v1_err) => {
                log_errno("[PIPI-RING3] OPEN :pipi FAILED err=", v1_err);
                sys_exit(2);
            }
        };
        debug_writeln("[PIPI-RING3] SCHEME_REGISTERED :pipi (V1 Packet 56B ABI, streaming HMAC-SHA256)");
        loop {
            let mut pkt = Packet::zeroed();
            match sys_read(scheme_fd, pkt.as_bytes_mut()) {
                Ok(n) if n >= core::mem::size_of::<Packet>() => {
                    let mut resp = Packet::zeroed();
                    resp.id = pkt.id;
                    resp.a = handle_packet(&pkt);
                    let _ = sys_write(scheme_fd, resp.as_bytes());
                }
                Ok(0) => sys_sleep_ms(5),
                Ok(n) => {
                    log_errno("[PIPI-RING3] V1_SHORT_PKT bytes=", n as i32);
                    sys_sleep_ms(20);
                }
                Err(e) => {
                    log_errno("[PIPI-RING3] V1_READ_PKT err=", e);
                    sys_sleep_ms(50);
                }
            }
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        debug_writeln("[PIPI-RING3] PANIC");
        sys_exit(99);
    }
}

#[cfg(not(feature = "redox-bare"))]
fn main() {
    println!("redox-pipid host stub: build static Redox ELF64 via scripts/build-redox-userland-elf64.sh");
}
