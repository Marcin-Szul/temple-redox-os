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
    use super::common::*;

    struct DualWriter {
        dbg_fd: Option<usize>,
        tty_fd: Option<usize>,
    }

    impl DualWriter {
        fn open() -> Self {
            let dbg_fd = open_first(&["debug:", "/scheme/debug/no-preserve"], O_WRONLY).ok().map(|x| x.0);
            let tty_fd = open_first(&["/scheme/fbcon/2", "fbcon:2", "/scheme/display/1"], O_WRONLY)
                .ok()
                .map(|x| x.0)
                .or(Some(1));
            Self { dbg_fd, tty_fd }
        }
        fn write_bytes(&self, b: &[u8]) {
            if let Some(fd) = self.dbg_fd { write_all(fd, b); }
            if let Some(fd) = self.tty_fd { write_all(fd, b); }
        }
        fn writeln(&self, s: &str) {
            self.write_bytes(s.as_bytes());
            self.write_bytes(b"\r\n");
        }
        fn write_debug_only(&self, s: &str) {
            if let Some(fd) = self.dbg_fd {
                write_all(fd, s.as_bytes());
                write_all(fd, b"\r\n");
            }
        }
    }

    fn trim_crlf(s: &[u8]) -> &[u8] {
        let mut end = s.len();
        while end > 0 && (s[end - 1] == b'\n' || s[end - 1] == b'\r' || s[end - 1] == 0) {
            end -= 1;
        }
        &s[..end]
    }

    fn write_errno(out: &DualWriter, label: &str, res: Result<usize, i32>) {
        out.write_bytes(label.as_bytes());
        match res {
            Ok(n) => {
                out.write_bytes(b"OK(");
                let mut d = [0u8; 4];
                let v = (n as u32) % 1000;
                d[0] = b'0' + ((v / 100) % 10) as u8;
                d[1] = b'0' + ((v / 10) % 10) as u8;
                d[2] = b'0' + (v % 10) as u8;
                out.write_bytes(&d[..3]);
                out.writeln(")");
            }
            Err(e) => {
                out.write_bytes(b"DENIED_ERRNO=");
                let v = if e < 0 { -e } else { e } as u32;
                let mut d = [0u8; 2];
                d[0] = b'0' + ((v / 10) % 10) as u8;
                d[1] = b'0' + (v % 10) as u8;
                out.write_bytes(&d);
                out.writeln("");
            }
        }
    }

    #[no_mangle]
    #[link_section = ".text._start"]
    pub extern "C" fn _start() -> ! {
        unsafe {
            asm!(
                "and rsp, -16",
                "call {main}",
                main = sym shell_main,
                options(noreturn),
            );
        }
    }

    extern "C" fn shell_main() -> ! {
        let out = DualWriter::open();
        if let Some(fd) = out.tty_fd {
            write_all(fd, b"\x1b[2J\x1b[H\x1b[1;36m");
        }
        out.writeln("========================================================================");
        out.writeln("  AIONS TEMPLE x REDOX OS v0.2.0  |  REAL REDOX 0.9.0 RING-0 KERNEL     ");
        out.writeln("  Native Ring-3 Rust (no_std, static ET_EXEC) | MIT Jeremy Soller       ");
        out.writeln("========================================================================");
        if let Some(fd) = out.tty_fd { write_all(fd, b"\x1b[0m"); }

        let mut uname_buf = [0u8; 256];
        match read_file_bytes(&["sys:uname", "/scheme/sys/uname"], &mut uname_buf) {
            Ok(n) => {
                let mut clean = [0u8; 128];
                let mut cn = 0usize;
                let mut last_sp = false;
                for &b in trim_crlf(&uname_buf[..n]) {
                    if b == b'\n' || b == b'\r' || b == 0 {
                        if !last_sp && cn < clean.len() { clean[cn] = b' '; cn += 1; last_sp = true; }
                    } else if cn < clean.len() {
                        clean[cn] = b; cn += 1; last_sp = false;
                    }
                }
                out.write_bytes(b"[TEMPLE-REDOX-RING3] KERNEL_UNAME: ");
                out.write_bytes(&clean[..cn]);
                out.writeln("");
            }
            Err(e) => {
                write_errno(&out, "[TEMPLE-REDOX-RING3] KERNEL_UNAME: ", Err(e));
            }
        }

        let key = match load_session_key() {
            Ok(k) => {
                let mut khex = [0u8; 16];
                let _ = write_hex(&mut khex, &k[..8]);
                out.write_bytes(b"[TEMPLE-REDOX-RING3] SESSION_KEY: LOADED_32B (fp=");
                out.write_bytes(&khex);
                out.writeln("...)");
                k
            }
            Err(e) => {
                write_errno(&out, "[TEMPLE-REDOX-RING3] SESSION_KEY: ", Err(e));
                sys_exit(1);
            }
        };

        let mut trib = [0u8; 256];
        match read_file_bytes(&["file:/temple/TRIBUTE.MD", "/temple/TRIBUTE.MD"], &mut trib) {
            Ok(n) => {
                out.writeln("[TEMPLE-REDOX-RING3] TRIBUTE_MD: OWNER_PLACEHOLDER_INTACT");
                out.write_bytes(b"  > ");
                out.write_bytes(trim_crlf(&trib[..n]));
                out.writeln("");
            }
            Err(_) => {
                out.writeln("[TEMPLE-REDOX-RING3] TRIBUTE_MD: NOT_FOUND");
            }
        }

        let mut status_fd: Option<usize> = None;
        let mut tries = 0u32;
        while tries < 80 {
            if let Ok((fd, _)) = open_first(&["pipi:status", "/scheme/pipi/status"], O_RDONLY) {
                status_fd = Some(fd);
                break;
            }
            sys_sleep_ms(50);
            tries += 1;
        }

        if let Some(fd) = status_fd {
            let mut frame = [0u8; 256];
            match sys_read(fd, &mut frame) {
                Ok(n) => {
                    let _ = sys_close(fd);
                    let mut hex = [0u8; 512];
                    let hn = write_hex(&mut hex, &frame[..n]);
                    out.write_bytes(b"[TEMPLE-REDOX-RING3-TPW1] ");
                    out.write_bytes(&hex[..hn]);
                    out.writeln("");
                    match verify_tpw1(&frame[..n], &key) {
                        Ok((op, seq, payload)) => {
                            out.writeln("[TEMPLE-REDOX-RING3] VFS_PIPI_STATUS: HMAC_SHA256_OK");
                            out.write_bytes(b"  > OP=");
                            out.write_bytes(&[b'0' + op]);
                            out.write_bytes(b" SEQ=");
                            out.write_bytes(&[b'0' + ((seq % 10) as u8)]);
                            out.write_bytes(b" PAYLOAD=");
                            out.write_bytes(payload);
                            out.writeln("");
                        }
                        Err(why) => {
                            out.write_bytes(b"[TEMPLE-REDOX-RING3] VFS_PIPI_STATUS: VERIFY_FAIL ");
                            out.writeln(why);
                        }
                    }
                }
                Err(e) => {
                    let _ = sys_close(fd);
                    write_errno(&out, "[TEMPLE-REDOX-RING3] VFS_PIPI_STATUS_READ: ", Err(e));
                }
            }
        } else {
            out.writeln("[TEMPLE-REDOX-RING3] VFS_PIPI_STATUS: TIMEOUT_WAITING_FOR_SCHEME");
        }

        if let Ok((fd, _)) = open_first(&["pipi:ask", "/scheme/pipi/ask"], O_RDWR) {
            let jail_res = sys_write(fd, b"read disk:0");
            write_errno(&out, "[TEMPLE-REDOX-RING3] FUSE1_DISK_DENY: ", jail_res);
            let ok_res = sys_write(fd, b"hello pipi over real redox vfs");
            write_errno(&out, "[TEMPLE-REDOX-RING3] FUSE_ASK_ALLOW: ", ok_res);
            if ok_res.is_ok() {
                let mut reply = [0u8; 256];
                if let Ok(rn) = sys_read(fd, &mut reply) {
                    match verify_tpw1(&reply[..rn], &key) {
                        Ok((_, _, pl)) => {
                            out.write_bytes(b"  > ASK_REPLY_HMAC_OK: ");
                            out.write_bytes(pl);
                            out.writeln("");
                        }
                        Err(why) => {
                            out.write_bytes(b"  > ASK_REPLY_FAIL: ");
                            out.writeln(why);
                        }
                    }
                }
            }
            // Live >384B streaming HMAC-SHA256 verification over real Redox kernel VFS
            let mut probe = [b'Q'; 512];
            let pfx = b"LARGE_HMAC_PROBE:";
            probe[..pfx.len()].copy_from_slice(pfx);
            if sys_write(fd, &probe).is_ok() {
                let mut big_reply = [0u8; 1024];
                if let Ok(rn) = sys_read(fd, &mut big_reply) {
                    match verify_tpw1(&big_reply[..rn], &key) {
                        Ok((_, _, pl)) if pl.len() == 480 && pl.ends_with(b"|TAIL") => {
                            out.writeln("[TEMPLE-REDOX-RING3] FUSE_LARGE_512B_HMAC: OK");
                        }
                        Ok(_) => {
                            out.writeln("[TEMPLE-REDOX-RING3] FUSE_LARGE_512B_HMAC: BAD_LEN");
                        }
                        Err(why) => {
                            out.write_bytes(b"[TEMPLE-REDOX-RING3] FUSE_LARGE_512B_HMAC: FAIL ");
                            out.writeln(why);
                        }
                    }
                }
            }
            let _ = sys_close(fd);
        }

        if let Ok((fd, _)) = open_first(&["pipi:forge", "/scheme/pipi/forge"], O_WRONLY) {
            let forge_res = sys_write(fd, b"ambient write attempt");
            write_errno(&out, "[TEMPLE-REDOX-RING3] FUSE3_FORGE_DENY: ", forge_res);
            let _ = sys_close(fd);
        }

        out.writeln("------------------------------------------------------------------------");
        out.writeln("[TEMPLE-REDOX-RING3-READY]");
        out.write_debug_only("[TEMPLE-REDOX-RING3-EXIT-OK]");
        sys_exit(0);
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        debug_writeln("[TEMPLE-REDOX-RING3] PANIC");
        sys_exit(99);
    }
}

#[cfg(not(feature = "redox-bare"))]
fn main() {
    println!("temple-shell host stub: build static Redox ELF64 via scripts/build-redox-userland-elf64.sh");
}
