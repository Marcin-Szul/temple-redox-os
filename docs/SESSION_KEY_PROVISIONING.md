# `SESSION.KEY` CSPRNG Provisioning & Trust Boundary (M8)

## Origin & Generation
- Production and VM disk images MUST be provisioned with a **fresh 32-byte key** drawn from the host OS kernel CSPRNG (`/dev/urandom`).
- Host library helper: `redox_pipid::SessionKey::provision_to_file(path)` (`crates/redox-pipid/src/lib.rs`, `#![forbid(unsafe_code)]`) reads 32 bytes from `/dev/urandom`, rejects `< 32` bytes / all-zero / `< 8` distinct byte values, writes to a sibling temporary file with mode `0o400`, calls `sync_all`, atomically renames onto `path`, and fsyncs the parent directory.
- During image assembly, the exact same freshly generated 32-byte key is installed at:
  1. **ESP (FAT32):** `\TEMPLE\SESSION.KEY` (read by `boot/temple-redox-uefi` before UEFI `LoadImage`/`StartImage` chainload).
  2. **RedoxFS (`P3`):** `/temple/session.key` with mode `0o400` (read by Ring-3 `redox-pipid` and `temple-shell`).

## Fail-Closed Validation
- **No compile-time key:** Neither `boot/temple-redox-uefi` nor `redox-userland` embeds a default signing key.
- **Strict host loader (`SessionKey::from_file_strict`):** Fails closed if missing, shorter than 32 bytes, all-zero, fewer than 8 distinct byte values in the first 32 bytes (`LowEntropy`), or if Unix group/other permission bits are non-zero (`mode & 0o077 != 0` -> `InsecurePermissions`).
- **UEFI & Ring-3 loader (`validate_session_key_32`):** Fails closed on missing, `< 32` bytes, all-zero, or `< 8` distinct byte values. UEFI skips emitting `TPW1` when the key is missing/invalid; `redox-pipid` exits immediately without registering `:pipi`.

## Scope & Test Fixture Separation
- `dist/qemu-redox-v020-ephemeral-testkey.hex` is **strictly an ephemeral CI/QEMU fixture key** from the captured virtual machine verification boot (`dist/qemu-redox-v020-serial.log`). It enables offline cryptographic verification in `temple_wire::tests::qemu_redox_v020_ring3_serial_frame_authenticates_with_m1_hmac_sha256` and is **never** reused across physical USB flashes or production images.
- Note on entropy checks: `distinct_bytes >= 8` guards against accidental constant/trivial placeholders (e.g. `[0xA5; 32]`); cryptographic unpredictability relies on the OS kernel CSPRNG (`/dev/urandom`) used by `SessionKey::provision_to_file` and the image builder.
