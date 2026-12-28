# `temple-redox-os`

[![CI](https://github.com/Marcin-Szul/temple-redox-os/actions/workflows/ci.yml/badge.svg)](https://github.com/Marcin-Szul/temple-redox-os/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

**A pure-Rust, MIT-licensed tribute combining the simplicity of Terry A. Davis's `DolDoc` workflow with the unmodified upstream [Redox OS 0.9.0](https://gitlab.redox-os.org/redox-os/redox) Ring-0 microkernel (by Jeremy Soller & contributors).**

> **For Terry A. Davis (TempleOS):** *"Not everyone has to be understood right away. Some are simply too brilliant to be understood at first. Terry — respect, and rest in peace, brother."*
>
> **For Jeremy Soller (Redox OS):** *"Don't give up, brother. Your idea is fantastic and it's just getting born — don't let it die."*
>
> — **Marcin Szul** ([`TRIBUTE.MD`](./TRIBUTE.MD))

---

## Screenshots (Live KVM/OVMF Boot on Redox OS 0.9.0)

| UEFI Boot Deck (`v0.2.0`, 26 KB `#![no_std]`) | Live Real Redox OS 0.9.0 Ring-0 + Ring-3 `:pipi` VFS |
| :---: | :---: |
| ![UEFI Boot Deck](dist/temple-redox-v020-uefi-bootdeck.png) | ![Real Redox 0.9.0 Ring-0 running](dist/temple-redox-v020-real-kernel-running.png) |

---

## What It Demonstrates

1. **Unmodified MIT Redox OS 0.9.0 Ring-0 Microkernel + `RedoxFS` v6**
   - Booted via UEFI `LoadImage`/`StartImage` chainload from our standalone `#![no_std]` UEFI Boot Deck (`\EFI\BOOT\BOOTX64.EFI` -> `\EFI\REDOX\BOOTX64.EFI`).
   - Boots in **~11 seconds** under KVM (`3s` UEFI Deck + `2s` Redox Bootloader 1.0.0 + `6s` Ring-0 kernel, DHCP, `RedoxFS`, and Ring-3 userland).
2. **Native `#![no_std]` Static `ET_EXEC` Ring-3 Redox Binaries (zero libc, zero dynamic loader, zero external crates)**
   - **`redox-pipid` (`25 KB`):** registers the `:pipi` VFS scheme on Redox `0.9.0`'s 56-byte V1 `Packet` ABI using streaming zero-heap FIPS 180-4 `SHA-256` + RFC 2104 `HMAC-SHA256-128` (`TPW1` frames up to `1 MiB`).
   - **`temple-shell` (`25 KB`):** queries live `sys:uname` (`Redox 0.4.1 x86_64`), verifies `/temple/TRIBUTE.MD`, authenticates `pipi:status`, `pipi:ask`, and a **512-byte streaming HMAC probe** (`FUSE_LARGE_512B_HMAC: OK`) over the live Redox VFS, and confirms hardware fuse denials (`disk:`/`pci:` -> `EACCES`, unapproved `forge` -> `EPERM`).
3. **Zero-Dependency Workspace (`154/154` Tests, `#![forbid(unsafe_code)]` on all host crates)**
   - `crates/temple-wire`: `TPW1` framing (`<= 1 MiB`), CRC32, streaming/full `HMAC-SHA256-128`.
   - `crates/temple-fuses`: scheme allowlist, single-use `HumanGoToken`, fail-closed write-ahead `fsync` replay journal.
   - `crates/temple-doc`: safe `DolDoc`-inspired live hypertext AST, `Ctrl+G` jump, inert `[RUN]` pills.
   - `crates/temple-host-bridge`: zero-ambient-write serial bridge + `<10 ms` `Red STOP`.
   - `crates/redox-pipid`: host `pipi:` packet router + hardened CSPRNG `SessionKey` provisioning (`docs/SESSION_KEY_PROVISIONING.md`).
   - `crates/temple-shell`: live hypertext shell & sandbox runner.
   - `crates/temple-installer`: safe dry-run GPT USB installer with boot-media lock.
   - `redox-userland`: shared `#![no_std]` streaming crypto library + bare-metal Redox Ring-3 binaries.
   - `boot/temple-redox-uefi`: standalone `#![no_std]` `#![no_main]` `1024x768` GOP Boot Deck & chainloader.

## Security Note
No compile-time signing key exists in the UEFI Boot Deck or Ring-3 binaries. See [`docs/SESSION_KEY_PROVISIONING.md`](./docs/SESSION_KEY_PROVISIONING.md). The committed `dist/qemu-redox-v020-ephemeral-testkey.hex` is strictly an ephemeral CI/QEMU fixture key corresponding to `dist/qemu-redox-v020-serial.log`.

## Build & Verify
```bash
cargo test --workspace --offline --locked
cargo build --manifest-path boot/temple-redox-uefi/Cargo.toml --release --target x86_64-unknown-uefi
bash scripts/build-redox-userland-elf64.sh
```

## License & Attribution
- Original code: **MIT License** (`LICENSE`).
- Upstream microkernel & bootloader: **Redox OS** — Copyright (c) 2015–2026 Jeremy Soller & contributors (**MIT License**).
- `DolDoc` live-hypertext workflow inspiration: **Terry A. Davis (1969–2018)**, **TempleOS** (Public Domain).
