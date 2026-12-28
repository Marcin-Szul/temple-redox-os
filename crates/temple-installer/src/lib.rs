#![forbid(unsafe_code)]

//! `temple-installer` (M7)
//!
//! Pure-`std` Guided USB Pendrive -> Target Disk Installer state machine.
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]`, zero external dependencies (only `temple-fuses`).
//! - Performs NO ambient filesystem or raw block device writes.
//! - Unconditionally refuses boot USB disks, mounted host disks, zero-size or
//!   undersized (`< 128 MiB`) devices, and invalid/traversal device paths.
//! - Refuses `HostNvme` targets unless both an explicit override flag AND a
//!   valid single-use `HumanGoToken` bound to the plan SHA-256 are supplied.
//! - Requires a double confirmation gate (exact typed target serial + valid
//!   single-use `HumanGoToken`) before transitioning to `ReadyToWrite`.
//! - Uses checked integer arithmetic exclusively for all GPT partition math.

use std::fmt;
use temple_fuses::{FuseErr, FuseGuard, HumanGoToken};

/// Standard logical block size in bytes.
pub const SECTOR_SIZE: u64 = 512;

/// 1 MiB alignment unit in bytes.
pub const ONE_MIB: u64 = 1024 * 1024;

/// Hard minimum acceptable target disk size (`128 MiB`).
pub const MIN_DEVICE_BYTES: u64 = 128 * ONE_MIB;

/// Fixed size of Partition 1 (`ESP`, `FAT32`, bootable): `256 MiB`.
pub const ESP_SIZE_BYTES: u64 = 256 * ONE_MIB;

/// Reserved space at the start of the disk for protective MBR + primary GPT (`1 MiB`).
pub const GPT_PRIMARY_RESERVE_BYTES: u64 = ONE_MIB;

/// Reserved space at the end of the disk for backup GPT table + header (`1 MiB`).
pub const GPT_BACKUP_RESERVE_BYTES: u64 = ONE_MIB;

/// High-level classification of a discovered block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    BootUsb,
    HostNvme,
    RemovableSecondary,
    BlankVirtualDisk,
}

impl fmt::Display for DeviceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BootUsb => write!(f, "BootUsb"),
            Self::HostNvme => write!(f, "HostNvme"),
            Self::RemovableSecondary => write!(f, "RemovableSecondary"),
            Self::BlankVirtualDisk => write!(f, "BlankVirtualDisk"),
        }
    }
}

/// Metadata describing a candidate block device during installer scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDeviceInfo {
    pub path: String,
    pub serial: String,
    pub size_bytes: u64,
    pub is_boot_usb: bool,
    pub is_mounted_host: bool,
    pub is_removable: bool,
    pub kind: DeviceKind,
}

impl BlockDeviceInfo {
    /// Constructs a [`BlockDeviceInfo`] whose [`DeviceKind`] is derived via [`classify_device`].
    pub fn classified(
        path: impl Into<String>,
        serial: impl Into<String>,
        size_bytes: u64,
        is_boot_usb: bool,
        is_mounted_host: bool,
        is_removable: bool,
    ) -> Self {
        let path = path.into();
        let kind = classify_device(&path, is_boot_usb, is_removable);
        Self {
            path,
            serial: serial.into(),
            size_bytes,
            is_boot_usb,
            is_mounted_host,
            is_removable,
            kind,
        }
    }
}

/// Classifies a block device fail-closed:
/// - Boot USB devices always map to [`DeviceKind::BootUsb`].
/// - NVMe devices (`/dev/nvme*`) map to [`DeviceKind::HostNvme`].
/// - Virtual disks (`/dev/vd*`, `/dev/xvd*`, `/dev/loop*`) map to [`DeviceKind::BlankVirtualDisk`]
///   when not removable and not the boot USB.
/// - Other removable devices map to [`DeviceKind::RemovableSecondary`].
/// - Unrecognized non-removable devices fail closed as [`DeviceKind::HostNvme`].
pub fn classify_device(path: &str, is_boot_usb: bool, is_removable: bool) -> DeviceKind {
    if is_boot_usb {
        return DeviceKind::BootUsb;
    }
    let name = path.strip_prefix("/dev/").unwrap_or(path);
    if name.starts_with("nvme") {
        return DeviceKind::HostNvme;
    }
    if is_removable {
        return DeviceKind::RemovableSecondary;
    }
    if name.starts_with("vd") || name.starts_with("xvd") || name.starts_with("loop") {
        return DeviceKind::BlankVirtualDisk;
    }
    DeviceKind::HostNvme
}

/// Filesystem type assigned to a GPT partition entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemType {
    Fat32,
    TempleFs,
}

impl fmt::Display for FilesystemType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fat32 => write!(f, "FAT32"),
            Self::TempleFs => write!(f, "TEMPLEFS"),
        }
    }
}

/// Single partition entry inside a [`PartitionPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionEntry {
    pub index: u8,
    pub label: String,
    pub filesystem: FilesystemType,
    pub start_bytes: u64,
    pub size_bytes: u64,
    pub start_lba: u64,
    pub sector_count: u64,
    pub bootable: bool,
}

impl PartitionEntry {
    /// Checked exclusive ending byte offset (`start_bytes + size_bytes`).
    pub fn end_bytes(&self) -> Result<u64, InstallerErr> {
        self.start_bytes
            .checked_add(self.size_bytes)
            .ok_or(InstallerErr::ArithmeticOverflow)
    }

    /// Checked inclusive ending LBA (`start_lba + sector_count - 1`).
    pub fn end_lba_inclusive(&self) -> Result<u64, InstallerErr> {
        self.start_lba
            .checked_add(self.sector_count)
            .and_then(|v| v.checked_sub(1))
            .ok_or(InstallerErr::ArithmeticOverflow)
    }
}

/// Wizard stages for the Guided USB Pendrive -> Target Disk Installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStage {
    Scan,
    PlanPreview,
    AwaitConfirm,
    ReadyToWrite,
    Complete,
    Aborted,
}

impl fmt::Display for InstallStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scan => write!(f, "Scan"),
            Self::PlanPreview => write!(f, "PlanPreview"),
            Self::AwaitConfirm => write!(f, "AwaitConfirm"),
            Self::ReadyToWrite => write!(f, "ReadyToWrite"),
            Self::Complete => write!(f, "Complete"),
            Self::Aborted => write!(f, "Aborted"),
        }
    }
}

/// Errors returned by device validation, partition planning, and wizard transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallerErr {
    DeviceNotFound(String),
    InvalidDevicePath(String),
    InvalidSerial(String),
    BootUsbProtected(String),
    MountedHostProtected(String),
    HostNvmeProtected(String),
    DeviceTooSmall {
        path: String,
        size_bytes: u64,
        min_bytes: u64,
    },
    InsufficientSpace {
        path: String,
        available_bytes: u64,
        required_bytes: u64,
    },
    InvalidAlignment(u64),
    ArithmeticOverflow,
    InvalidStage {
        expected: &'static str,
        actual: InstallStage,
    },
    SerialMismatch {
        expected: String,
        got: String,
    },
    MissingHumanGoToken,
    Fuse(FuseErr),
}

impl fmt::Display for InstallerErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceNotFound(p) => write!(f, "target device not found: {p}"),
            Self::InvalidDevicePath(p) => write!(f, "invalid or unsafe device path: {p}"),
            Self::InvalidSerial(p) => write!(f, "device has missing or invalid serial: {p}"),
            Self::BootUsbProtected(p) => write!(f, "write-lock: refusing boot USB device {p}"),
            Self::MountedHostProtected(p) => {
                write!(f, "write-lock: refusing mounted host device {p}")
            }
            Self::HostNvmeProtected(p) => {
                write!(
                    f,
                    "write-lock: refusing HostNvme device {p} without explicit override and token"
                )
            }
            Self::DeviceTooSmall {
                path,
                size_bytes,
                min_bytes,
            } => write!(
                f,
                "write-lock: device {path} size {size_bytes} bytes is below minimum {min_bytes} bytes"
            ),
            Self::InsufficientSpace {
                path,
                available_bytes,
                required_bytes,
            } => write!(
                f,
                "insufficient space on {path} for GPT layout: available {available_bytes} bytes, need at least {required_bytes} bytes"
            ),
            Self::InvalidAlignment(align) => {
                write!(
                    f,
                    "invalid GPT alignment {align} bytes (must be a positive multiple of {SECTOR_SIZE})"
                )
            }
            Self::ArithmeticOverflow => write!(f, "checked integer arithmetic overflow"),
            Self::InvalidStage { expected, actual } => {
                write!(f, "invalid wizard stage: expected {expected}, got {actual}")
            }
            Self::SerialMismatch { expected, got } => {
                write!(
                    f,
                    "confirmation serial mismatch: expected '{expected}', got '{got}'"
                )
            }
            Self::MissingHumanGoToken => {
                write!(f, "missing HumanGoToken required for ReadyToWrite gate")
            }
            Self::Fuse(err) => write!(f, "fuse verification failed: {err}"),
        }
    }
}

impl std::error::Error for InstallerErr {}

impl From<FuseErr> for InstallerErr {
    fn from(value: FuseErr) -> Self {
        Self::Fuse(value)
    }
}

/// Validates that `path` is a canonical whole-disk `/dev/...` block device name
/// with zero traversal segments, separators, or special characters.
pub fn validate_device_path(path: &str) -> Result<(), InstallerErr> {
    if path.is_empty()
        || path.contains('\0')
        || path.contains('\\')
        || path.contains("..")
        || path.contains("//")
        || path.ends_with('/')
        || path.chars().any(|c| c.is_whitespace())
    {
        return Err(InstallerErr::InvalidDevicePath(path.to_string()));
    }

    let Some(name) = path.strip_prefix("/dev/") else {
        return Err(InstallerErr::InvalidDevicePath(path.to_string()));
    };
    if name.is_empty() || name.contains('/') {
        return Err(InstallerErr::InvalidDevicePath(path.to_string()));
    }

    if is_block_device_name(name) {
        Ok(())
    } else {
        Err(InstallerErr::InvalidDevicePath(path.to_string()))
    }
}

fn is_block_device_name(name: &str) -> bool {
    if let Some(rest) = name
        .strip_prefix("xvd")
        .or_else(|| name.strip_prefix("sd"))
        .or_else(|| name.strip_prefix("vd"))
        .or_else(|| name.strip_prefix("hd"))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase());
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        let Some((ctrl, ns)) = rest.split_once('n') else {
            return false;
        };
        return !ctrl.is_empty()
            && !ns.is_empty()
            && ctrl.bytes().all(|b| b.is_ascii_digit())
            && ns.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = name
        .strip_prefix("loop")
        .or_else(|| name.strip_prefix("mmcblk"))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Applies all hard installer write-locks to a candidate target device.
pub fn validate_target_write_locks(
    device: &BlockDeviceInfo,
    allow_host_nvme_override: bool,
) -> Result<(), InstallerErr> {
    validate_device_path(&device.path)?;

    if device.is_boot_usb || device.kind == DeviceKind::BootUsb {
        return Err(InstallerErr::BootUsbProtected(device.path.clone()));
    }
    if device.is_mounted_host {
        return Err(InstallerErr::MountedHostProtected(device.path.clone()));
    }
    if device.serial.is_empty() || device.serial.trim() != device.serial {
        return Err(InstallerErr::InvalidSerial(device.path.clone()));
    }
    if device.kind == DeviceKind::HostNvme && !allow_host_nvme_override {
        return Err(InstallerErr::HostNvmeProtected(device.path.clone()));
    }
    if device.size_bytes == 0 || device.size_bytes < MIN_DEVICE_BYTES {
        return Err(InstallerErr::DeviceTooSmall {
            path: device.path.clone(),
            size_bytes: device.size_bytes,
            min_bytes: MIN_DEVICE_BYTES,
        });
    }
    Ok(())
}

/// Verified GPT partition layout generated for a validated target disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionPlan {
    pub target_path: String,
    pub target_serial: String,
    pub disk_size_bytes: u64,
    pub alignment_bytes: u64,
    pub sector_size: u64,
    pub gpt_primary_reserve_bytes: u64,
    pub gpt_backup_reserve_bytes: u64,
    pub partitions: [PartitionEntry; 2],
}

impl PartitionPlan {
    /// Builds the standard two-partition GPT layout:
    /// - Partition 1: `ESP` (`FAT32`, `256 MiB`, bootable)
    /// - Partition 2: `TEMPLEFS` (remaining space clamped down to `1 MiB` alignment)
    pub fn build(device: &BlockDeviceInfo) -> Result<Self, InstallerErr> {
        Self::build_with_layout(
            device,
            ONE_MIB,
            GPT_PRIMARY_RESERVE_BYTES,
            ESP_SIZE_BYTES,
            GPT_BACKUP_RESERVE_BYTES,
        )
    }

    /// Builds a two-partition GPT layout with explicit layout parameters using
    /// checked integer arithmetic only.
    pub fn build_with_layout(
        device: &BlockDeviceInfo,
        alignment_bytes: u64,
        primary_reserve_bytes: u64,
        esp_size_bytes: u64,
        backup_reserve_bytes: u64,
    ) -> Result<Self, InstallerErr> {
        if alignment_bytes < SECTOR_SIZE || alignment_bytes % SECTOR_SIZE != 0 {
            return Err(InstallerErr::InvalidAlignment(alignment_bytes));
        }
        if esp_size_bytes == 0 || esp_size_bytes % alignment_bytes != 0 {
            return Err(InstallerErr::InvalidAlignment(esp_size_bytes));
        }
        if primary_reserve_bytes == 0 || backup_reserve_bytes == 0 {
            return Err(InstallerErr::InvalidAlignment(0));
        }

        let esp_start = align_up_checked(primary_reserve_bytes, alignment_bytes)?;
        let esp_end = esp_start
            .checked_add(esp_size_bytes)
            .ok_or(InstallerErr::ArithmeticOverflow)?;
        let min_templefs_size = alignment_bytes;
        let min_required_disk = esp_end
            .checked_add(min_templefs_size)
            .and_then(|v| v.checked_add(backup_reserve_bytes))
            .ok_or(InstallerErr::ArithmeticOverflow)?;

        let usable_raw_end = device.size_bytes.checked_sub(backup_reserve_bytes).ok_or(
            InstallerErr::InsufficientSpace {
                path: device.path.clone(),
                available_bytes: device.size_bytes,
                required_bytes: min_required_disk,
            },
        )?;
        let usable_end = align_down_checked(usable_raw_end, alignment_bytes)?;

        let templefs_start = esp_end;
        let templefs_size = usable_end.checked_sub(templefs_start).ok_or(
            InstallerErr::InsufficientSpace {
                path: device.path.clone(),
                available_bytes: device.size_bytes,
                required_bytes: min_required_disk,
            },
        )?;
        if templefs_size < min_templefs_size {
            return Err(InstallerErr::InsufficientSpace {
                path: device.path.clone(),
                available_bytes: device.size_bytes,
                required_bytes: min_required_disk,
            });
        }

        let esp_start_lba = esp_start
            .checked_div(SECTOR_SIZE)
            .ok_or(InstallerErr::ArithmeticOverflow)?;
        let esp_sectors = esp_size_bytes
            .checked_div(SECTOR_SIZE)
            .ok_or(InstallerErr::ArithmeticOverflow)?;
        let templefs_start_lba = templefs_start
            .checked_div(SECTOR_SIZE)
            .ok_or(InstallerErr::ArithmeticOverflow)?;
        let templefs_sectors = templefs_size
            .checked_div(SECTOR_SIZE)
            .ok_or(InstallerErr::ArithmeticOverflow)?;

        Ok(Self {
            target_path: device.path.clone(),
            target_serial: device.serial.clone(),
            disk_size_bytes: device.size_bytes,
            alignment_bytes,
            sector_size: SECTOR_SIZE,
            gpt_primary_reserve_bytes: esp_start,
            gpt_backup_reserve_bytes: backup_reserve_bytes,
            partitions: [
                PartitionEntry {
                    index: 1,
                    label: "ESP".to_string(),
                    filesystem: FilesystemType::Fat32,
                    start_bytes: esp_start,
                    size_bytes: esp_size_bytes,
                    start_lba: esp_start_lba,
                    sector_count: esp_sectors,
                    bootable: true,
                },
                PartitionEntry {
                    index: 2,
                    label: "TEMPLEFS".to_string(),
                    filesystem: FilesystemType::TempleFs,
                    start_bytes: templefs_start,
                    size_bytes: templefs_size,
                    start_lba: templefs_start_lba,
                    sector_count: templefs_sectors,
                    bootable: false,
                },
            ],
        })
    }

    /// Returns Partition 1 (`ESP`).
    pub fn esp(&self) -> &PartitionEntry {
        &self.partitions[0]
    }

    /// Returns Partition 2 (`TEMPLEFS`).
    pub fn templefs(&self) -> &PartitionEntry {
        &self.partitions[1]
    }

    /// Computes a deterministic domain-separated SHA-256 digest binding the
    /// target device identity and full GPT partition layout for `HumanGoToken`.
    pub fn sha256(&self) -> [u8; 32] {
        let mut data = Vec::with_capacity(256);
        data.extend_from_slice(b"TEMPLE-INSTALLER-GPT-V1\0");
        push_len_prefixed(&mut data, self.target_path.as_bytes());
        push_len_prefixed(&mut data, self.target_serial.as_bytes());
        data.extend_from_slice(&self.disk_size_bytes.to_le_bytes());
        data.extend_from_slice(&self.alignment_bytes.to_le_bytes());
        data.extend_from_slice(&self.sector_size.to_le_bytes());
        data.extend_from_slice(&self.gpt_primary_reserve_bytes.to_le_bytes());
        data.extend_from_slice(&self.gpt_backup_reserve_bytes.to_le_bytes());
        for p in &self.partitions {
            data.push(p.index);
            push_len_prefixed(&mut data, p.label.as_bytes());
            data.push(match p.filesystem {
                FilesystemType::Fat32 => 1,
                FilesystemType::TempleFs => 2,
            });
            data.extend_from_slice(&p.start_bytes.to_le_bytes());
            data.extend_from_slice(&p.size_bytes.to_le_bytes());
            data.extend_from_slice(&p.start_lba.to_le_bytes());
            data.extend_from_slice(&p.sector_count.to_le_bytes());
            data.push(u8::from(p.bootable));
        }
        sha256_bytes(&data)
    }

    /// Returns the lowercase hexadecimal encoding of [`PartitionPlan::sha256`].
    pub fn sha256_hex(&self) -> String {
        to_hex_lower(&self.sha256())
    }

    /// Renders a human-readable dry-run preview of this GPT plan.
    pub fn render_dry_run(&self, host_nvme_override: bool) -> String {
        let disk_mib = self.disk_size_bytes / ONE_MIB;
        let align_mib = self.alignment_bytes / ONE_MIB;
        let mut out = String::new();
        out.push_str("=== TEMPLE INSTALLER DRY-RUN PREVIEW (NO WRITES PERFORMED) ===\n");
        out.push_str(&format!(
            "Target: {} (serial: {})\n",
            self.target_path, self.target_serial
        ));
        out.push_str(&format!(
            "Disk Size: {} bytes ({} MiB) | Sector: {} B | Alignment: {} MiB\n",
            self.disk_size_bytes, disk_mib, self.sector_size, align_mib
        ));
        if host_nvme_override {
            out.push_str("WARNING: HostNvme explicit override ACTIVE — HumanGoToken STILL REQUIRED\n");
        }
        out.push_str("Layout: GPT\n");
        for p in &self.partitions {
            let start_mib = p.start_bytes / ONE_MIB;
            let size_mib = p.size_bytes / ONE_MIB;
            let flags = if p.bootable { "bootable" } else { "none" };
            out.push_str(&format!(
                "  p{}: label={} fs={} start={} MiB (LBA {}) size={} MiB ({} sectors, {} B) flags={}\n",
                p.index,
                p.label,
                p.filesystem,
                start_mib,
                p.start_lba,
                size_mib,
                p.sector_count,
                p.size_bytes,
                flags
            ));
        }
        out.push_str(&format!("Plan SHA-256: {}\n", self.sha256_hex()));
        out.push_str(
            "Gate: ReadyToWrite requires BOTH exact target serial AND single-use HumanGoToken\n",
        );
        out
    }
}

/// Guided USB Pendrive -> Target Disk Installer state machine:
/// `Scan -> PlanPreview -> AwaitConfirm -> ReadyToWrite -> Complete` (or `Aborted`).
#[derive(Debug, Clone)]
pub struct InstallerWizard {
    stage: InstallStage,
    devices: Vec<BlockDeviceInfo>,
    selected: Option<BlockDeviceInfo>,
    allow_host_nvme_override: bool,
    plan: Option<PartitionPlan>,
    plan_hash: Option<[u8; 32]>,
    typed_serial: Option<String>,
    token_verified: bool,
    abort_reason: Option<String>,
}

impl Default for InstallerWizard {
    fn default() -> Self {
        Self::new()
    }
}

impl InstallerWizard {
    /// Creates a new wizard in [`InstallStage::Scan`].
    pub fn new() -> Self {
        Self {
            stage: InstallStage::Scan,
            devices: Vec::new(),
            selected: None,
            allow_host_nvme_override: false,
            plan: None,
            plan_hash: None,
            typed_serial: None,
            token_verified: false,
            abort_reason: None,
        }
    }

    pub fn stage(&self) -> InstallStage {
        self.stage
    }

    pub fn devices(&self) -> &[BlockDeviceInfo] {
        &self.devices
    }

    pub fn selected_device(&self) -> Option<&BlockDeviceInfo> {
        self.selected.as_ref()
    }

    pub fn plan(&self) -> Option<&PartitionPlan> {
        self.plan.as_ref()
    }

    pub fn plan_hash(&self) -> Option<[u8; 32]> {
        self.plan_hash
    }

    pub fn is_token_verified(&self) -> bool {
        self.token_verified
    }

    pub fn is_host_nvme_override(&self) -> bool {
        self.allow_host_nvme_override
    }

    pub fn abort_reason(&self) -> Option<&str> {
        self.abort_reason.as_deref()
    }

    /// Stage 1 (`Scan`): loads discovered block devices into the wizard.
    pub fn scan(&mut self, devices: Vec<BlockDeviceInfo>) -> Result<&[BlockDeviceInfo], InstallerErr> {
        if self.stage != InstallStage::Scan {
            return Err(InstallerErr::InvalidStage {
                expected: "Scan",
                actual: self.stage,
            });
        }
        self.devices = devices;
        Ok(&self.devices)
    }

    /// Stage 1 -> Stage 2 (`Scan -> PlanPreview`):
    /// validates target write-locks, builds the GPT [`PartitionPlan`], and binds its hash.
    pub fn select_and_preview(
        &mut self,
        path: &str,
        allow_host_nvme_override: bool,
    ) -> Result<&PartitionPlan, InstallerErr> {
        if self.stage != InstallStage::Scan {
            return Err(InstallerErr::InvalidStage {
                expected: "Scan",
                actual: self.stage,
            });
        }
        validate_device_path(path)?;

        let device = self
            .devices
            .iter()
            .find(|d| d.path == path)
            .cloned()
            .ok_or_else(|| InstallerErr::DeviceNotFound(path.to_string()))?;

        validate_target_write_locks(&device, allow_host_nvme_override)?;
        let plan = PartitionPlan::build(&device)?;
        let plan_hash = plan.sha256();

        self.selected = Some(device);
        self.allow_host_nvme_override = allow_host_nvme_override;
        self.plan = Some(plan);
        self.plan_hash = Some(plan_hash);
        self.typed_serial = None;
        self.token_verified = false;
        self.stage = InstallStage::PlanPreview;

        Ok(self.plan.as_ref().expect("plan set above"))
    }

    /// Renders the dry-run preview text while a plan is active.
    pub fn render_dry_run(&self) -> Result<String, InstallerErr> {
        match self.stage {
            InstallStage::PlanPreview | InstallStage::AwaitConfirm | InstallStage::ReadyToWrite => {
                let plan = self.plan.as_ref().ok_or(InstallerErr::InvalidStage {
                    expected: "PlanPreview|AwaitConfirm|ReadyToWrite",
                    actual: self.stage,
                })?;
                Ok(plan.render_dry_run(self.allow_host_nvme_override))
            }
            other => Err(InstallerErr::InvalidStage {
                expected: "PlanPreview|AwaitConfirm|ReadyToWrite",
                actual: other,
            }),
        }
    }

    /// Stage 2 -> Stage 3 (`PlanPreview -> AwaitConfirm`).
    pub fn request_confirmation(&mut self) -> Result<(), InstallerErr> {
        if self.stage != InstallStage::PlanPreview {
            return Err(InstallerErr::InvalidStage {
                expected: "PlanPreview",
                actual: self.stage,
            });
        }
        if self.plan.is_none() || self.plan_hash.is_none() {
            return Err(InstallerErr::InvalidStage {
                expected: "PlanPreview",
                actual: self.stage,
            });
        }
        self.stage = InstallStage::AwaitConfirm;
        Ok(())
    }

    /// Stage 3 -> Stage 4 (`AwaitConfirm -> ReadyToWrite`):
    /// Double confirmation gate requiring BOTH:
    /// 1. Exact typed target `serial` match (checked first so typos do not burn the token nonce).
    /// 2. Valid single-use [`HumanGoToken`] bound to the plan SHA-256 via [`FuseGuard`].
    pub fn confirm_and_unlock(
        &mut self,
        fuse_guard: &mut FuseGuard,
        typed_serial: &str,
        token: Option<&HumanGoToken>,
        now_ms: u64,
    ) -> Result<(), InstallerErr> {
        if self.stage != InstallStage::AwaitConfirm {
            return Err(InstallerErr::InvalidStage {
                expected: "AwaitConfirm",
                actual: self.stage,
            });
        }
        let target = self.selected.as_ref().ok_or(InstallerErr::InvalidStage {
            expected: "AwaitConfirm",
            actual: self.stage,
        })?;
        let plan_hash = self.plan_hash.ok_or(InstallerErr::InvalidStage {
            expected: "AwaitConfirm",
            actual: self.stage,
        })?;

        validate_target_write_locks(target, self.allow_host_nvme_override)?;

        if typed_serial != target.serial {
            return Err(InstallerErr::SerialMismatch {
                expected: target.serial.clone(),
                got: typed_serial.to_string(),
            });
        }

        let tok = token.ok_or(InstallerErr::MissingHumanGoToken)?;
        fuse_guard.verify_and_consume(tok, plan_hash, now_ms)?;

        self.typed_serial = Some(typed_serial.to_string());
        self.token_verified = true;
        self.stage = InstallStage::ReadyToWrite;
        Ok(())
    }

    /// Stage 4 -> Complete (`ReadyToWrite -> Complete`).
    pub fn mark_complete(&mut self) -> Result<(), InstallerErr> {
        if self.stage != InstallStage::ReadyToWrite {
            return Err(InstallerErr::InvalidStage {
                expected: "ReadyToWrite",
                actual: self.stage,
            });
        }
        let serial_ok = self.selected.as_ref().map(|d| d.serial.as_str())
            == self.typed_serial.as_deref()
            && self.typed_serial.is_some();
        if !self.token_verified || !serial_ok {
            return Err(InstallerErr::MissingHumanGoToken);
        }
        self.stage = InstallStage::Complete;
        Ok(())
    }

    /// Aborts any non-terminal stage, rolling back selection, plan, hash,
    /// NVMe override flag, and confirmation state.
    pub fn abort(&mut self, reason: impl Into<String>) -> Result<InstallStage, InstallerErr> {
        match self.stage {
            InstallStage::Scan
            | InstallStage::PlanPreview
            | InstallStage::AwaitConfirm
            | InstallStage::ReadyToWrite => {
                let prev = self.stage;
                self.selected = None;
                self.allow_host_nvme_override = false;
                self.plan = None;
                self.plan_hash = None;
                self.typed_serial = None;
                self.token_verified = false;
                self.abort_reason = Some(reason.into());
                self.stage = InstallStage::Aborted;
                Ok(prev)
            }
            terminal => Err(InstallerErr::InvalidStage {
                expected: "Scan|PlanPreview|AwaitConfirm|ReadyToWrite",
                actual: terminal,
            }),
        }
    }

    /// Resets an aborted wizard back to [`InstallStage::Scan`].
    pub fn reset_after_abort(&mut self) -> Result<(), InstallerErr> {
        if self.stage != InstallStage::Aborted {
            return Err(InstallerErr::InvalidStage {
                expected: "Aborted",
                actual: self.stage,
            });
        }
        self.devices.clear();
        self.abort_reason = None;
        self.stage = InstallStage::Scan;
        Ok(())
    }
}

fn align_up_checked(value: u64, align: u64) -> Result<u64, InstallerErr> {
    if align == 0 {
        return Err(InstallerErr::InvalidAlignment(0));
    }
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        align
            .checked_sub(rem)
            .and_then(|pad| value.checked_add(pad))
            .ok_or(InstallerErr::ArithmeticOverflow)
    }
}

fn align_down_checked(value: u64, align: u64) -> Result<u64, InstallerErr> {
    if align == 0 {
        return Err(InstallerErr::InvalidAlignment(0));
    }
    (value / align)
        .checked_mul(align)
        .ok_or(InstallerErr::ArithmeticOverflow)
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u64;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Pure-`std` FIPS 180-4 SHA-256 implementation (zero external dependencies).
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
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

    const GIB: u64 = 1024 * ONE_MIB;

    fn guard() -> FuseGuard {
        FuseGuard::new(b"installer-test-secret".to_vec())
    }

    fn boot_usb() -> BlockDeviceInfo {
        BlockDeviceInfo::classified("/dev/sda", "USB-BOOT-0001", 16 * GIB, true, true, true)
    }

    fn mounted_host() -> BlockDeviceInfo {
        BlockDeviceInfo {
            path: "/dev/sdb".to_string(),
            serial: "HOST-MNT-0002".to_string(),
            size_bytes: 500 * GIB,
            is_boot_usb: false,
            is_mounted_host: true,
            is_removable: false,
            kind: DeviceKind::BlankVirtualDisk,
        }
    }

    fn host_nvme() -> BlockDeviceInfo {
        BlockDeviceInfo::classified("/dev/nvme0n1", "NVME-HOST-0003", 1024 * GIB, false, false, false)
    }

    fn removable_target() -> BlockDeviceInfo {
        BlockDeviceInfo::classified("/dev/sdc", "USB-TGT-1234", 8 * GIB, false, false, true)
    }

    fn virtual_disk() -> BlockDeviceInfo {
        BlockDeviceInfo::classified("/dev/vdb", "VDB-BLANK-9999", 8 * GIB, false, false, false)
    }

    #[test]
    fn classifies_boot_usb() {
        let d = boot_usb();
        assert_eq!(d.kind, DeviceKind::BootUsb);
        assert_eq!(
            classify_device("/dev/nvme0n1", true, true),
            DeviceKind::BootUsb
        );
    }

    #[test]
    fn classifies_host_nvme() {
        let d = host_nvme();
        assert_eq!(d.kind, DeviceKind::HostNvme);
        // Unknown non-removable fails closed as HostNvme
        assert_eq!(classify_device("/dev/sdz", false, false), DeviceKind::HostNvme);
    }

    #[test]
    fn classifies_removable_secondary() {
        let d = removable_target();
        assert_eq!(d.kind, DeviceKind::RemovableSecondary);
    }

    #[test]
    fn classifies_blank_virtual_disk() {
        let d = virtual_disk();
        assert_eq!(d.kind, DeviceKind::BlankVirtualDisk);
        assert_eq!(
            classify_device("/dev/loop0", false, false),
            DeviceKind::BlankVirtualDisk
        );
    }

    #[test]
    fn refuses_boot_usb_even_with_override() {
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![boot_usb()]).unwrap();
        assert_eq!(
            wiz.select_and_preview("/dev/sda", true),
            Err(InstallerErr::BootUsbProtected("/dev/sda".to_string()))
        );
        assert_eq!(wiz.stage(), InstallStage::Scan);
    }

    #[test]
    fn refuses_mounted_host_even_with_override() {
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![mounted_host()]).unwrap();
        assert_eq!(
            wiz.select_and_preview("/dev/sdb", true),
            Err(InstallerErr::MountedHostProtected("/dev/sdb".to_string()))
        );
        assert_eq!(wiz.stage(), InstallStage::Scan);
    }

    #[test]
    fn refuses_host_nvme_without_override() {
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![host_nvme()]).unwrap();
        assert_eq!(
            wiz.select_and_preview("/dev/nvme0n1", false),
            Err(InstallerErr::HostNvmeProtected("/dev/nvme0n1".to_string()))
        );
        assert_eq!(wiz.stage(), InstallStage::Scan);
    }

    #[test]
    fn host_nvme_override_still_requires_token_and_serial() {
        let mut g = guard();
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![host_nvme()]).unwrap();
        let plan_hash = wiz.select_and_preview("/dev/nvme0n1", true).unwrap().sha256();
        let preview = wiz.render_dry_run().unwrap();
        assert!(preview.contains("HostNvme explicit override ACTIVE"));

        wiz.request_confirmation().unwrap();
        assert_eq!(
            wiz.confirm_and_unlock(&mut g, "NVME-HOST-0003", None, 100),
            Err(InstallerErr::MissingHumanGoToken)
        );
        let tok = g.mint_human_go(42, plan_hash, 500);
        wiz.confirm_and_unlock(&mut g, "NVME-HOST-0003", Some(&tok), 100)
            .unwrap();
        assert_eq!(wiz.stage(), InstallStage::ReadyToWrite);
    }

    #[test]
    fn refuses_zero_size_and_undersized_devices() {
        let zero = BlockDeviceInfo::classified("/dev/vdb", "ZERO-1", 0, false, false, false);
        assert_eq!(
            validate_target_write_locks(&zero, false),
            Err(InstallerErr::DeviceTooSmall {
                path: "/dev/vdb".to_string(),
                size_bytes: 0,
                min_bytes: MIN_DEVICE_BYTES,
            })
        );

        let tiny = BlockDeviceInfo::classified(
            "/dev/vdb",
            "TINY-1",
            MIN_DEVICE_BYTES - 1,
            false,
            false,
            false,
        );
        assert_eq!(
            validate_target_write_locks(&tiny, false),
            Err(InstallerErr::DeviceTooSmall {
                path: "/dev/vdb".to_string(),
                size_bytes: MIN_DEVICE_BYTES - 1,
                min_bytes: MIN_DEVICE_BYTES,
            })
        );
    }

    #[test]
    fn refuses_path_traversal_and_non_device_names() {
        let bad_paths = [
            "",
            "/etc/passwd",
            "/dev/",
            "/dev/../etc/passwd",
            "/dev/disk/../../etc/shadow",
            "/dev/null",
            "/dev/zero",
            "/dev/tty0",
            "/dev/sda/sub",
            "/dev//sda",
            "/dev/sda ",
            "disk:/dev/sda",
            "sda",
            "/dev/sda\0",
        ];
        for p in bad_paths {
            assert_eq!(
                validate_device_path(p),
                Err(InstallerErr::InvalidDevicePath(p.to_string())),
                "expected rejection for path: {p:?}"
            );
        }
    }

    #[test]
    fn gpt_partition_math_standard_disk() {
        let dev = virtual_disk();
        let plan = PartitionPlan::build(&dev).unwrap();

        let esp = plan.esp();
        assert_eq!(esp.index, 1);
        assert_eq!(esp.label, "ESP");
        assert_eq!(esp.filesystem, FilesystemType::Fat32);
        assert!(esp.bootable);
        assert_eq!(esp.start_bytes, ONE_MIB);
        assert_eq!(esp.size_bytes, 256 * ONE_MIB);
        assert_eq!(esp.start_lba, 2048);
        assert_eq!(esp.sector_count, (256 * ONE_MIB) / SECTOR_SIZE);
        assert_eq!(esp.end_bytes().unwrap(), 257 * ONE_MIB);

        let tfs = plan.templefs();
        assert_eq!(tfs.index, 2);
        assert_eq!(tfs.label, "TEMPLEFS");
        assert_eq!(tfs.filesystem, FilesystemType::TempleFs);
        assert!(!tfs.bootable);
        assert_eq!(tfs.start_bytes, 257 * ONE_MIB);
        assert_eq!(tfs.start_bytes % ONE_MIB, 0);
        assert_eq!(tfs.size_bytes % ONE_MIB, 0);
        assert_eq!(tfs.end_bytes().unwrap(), 8 * GIB - ONE_MIB);
        assert_eq!(tfs.end_lba_inclusive().unwrap(), tfs.start_lba + tfs.sector_count - 1);
    }

    #[test]
    fn gpt_partition_math_unaligned_size_clamps_down_to_1mib() {
        let dev = BlockDeviceInfo::classified(
            "/dev/vdb",
            "UNALIGN-1",
            512 * ONE_MIB + 12_345,
            false,
            false,
            false,
        );
        let plan = PartitionPlan::build(&dev).unwrap();
        let tfs = plan.templefs();
        assert_eq!(tfs.size_bytes % ONE_MIB, 0);
        assert_eq!(tfs.start_bytes, 257 * ONE_MIB);
        assert_eq!(tfs.end_bytes().unwrap(), 511 * ONE_MIB);
        assert!(dev.size_bytes - tfs.end_bytes().unwrap() >= GPT_BACKUP_RESERVE_BYTES);
    }

    #[test]
    fn gpt_partition_math_rejects_disk_too_small_for_esp_plus_templefs() {
        let dev = BlockDeviceInfo::classified(
            "/dev/vdb",
            "MEDIUM-1",
            200 * ONE_MIB,
            false,
            false,
            false,
        );
        assert!(validate_target_write_locks(&dev, false).is_ok());
        assert!(matches!(
            PartitionPlan::build(&dev),
            Err(InstallerErr::InsufficientSpace { .. })
        ));
    }

    #[test]
    fn gpt_partition_math_overflow_checks() {
        let dev = BlockDeviceInfo::classified("/dev/vdb", "OVF-1", u64::MAX, false, false, false);
        assert_eq!(
            PartitionPlan::build_with_layout(&dev, ONE_MIB, u64::MAX, ESP_SIZE_BYTES, ONE_MIB),
            Err(InstallerErr::ArithmeticOverflow)
        );
        assert_eq!(
            PartitionPlan::build_with_layout(&dev, ONE_MIB, ONE_MIB, u64::MAX - ONE_MIB + 1, ONE_MIB),
            Err(InstallerErr::ArithmeticOverflow)
        );
        assert_eq!(
            PartitionPlan::build_with_layout(&dev, 0, ONE_MIB, ESP_SIZE_BYTES, ONE_MIB),
            Err(InstallerErr::InvalidAlignment(0))
        );
        assert_eq!(
            PartitionPlan::build_with_layout(&dev, 513, ONE_MIB, ESP_SIZE_BYTES, ONE_MIB),
            Err(InstallerErr::InvalidAlignment(513))
        );
        // u64::MAX disk size with normal layout parameters must succeed without overflow
        let ok_plan = PartitionPlan::build(&dev).unwrap();
        assert_eq!(ok_plan.templefs().size_bytes % ONE_MIB, 0);
        assert!(ok_plan.templefs().end_bytes().is_ok());
    }

    #[test]
    fn dry_run_preview_formatting() {
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![virtual_disk()]).unwrap();
        let hash_hex = wiz
            .select_and_preview("/dev/vdb", false)
            .unwrap()
            .sha256_hex();

        let text = wiz.render_dry_run().unwrap();
        assert!(text.contains("DRY-RUN PREVIEW (NO WRITES PERFORMED)"));
        assert!(text.contains("/dev/vdb"));
        assert!(text.contains("VDB-BLANK-9999"));
        assert!(text.contains("label=ESP fs=FAT32"));
        assert!(text.contains("flags=bootable"));
        assert!(text.contains("label=TEMPLEFS fs=TEMPLEFS"));
        assert!(text.contains(&hash_hex));
        assert!(text.contains("exact target serial AND single-use HumanGoToken"));
    }

    #[test]
    fn wrong_serial_refused_without_burning_token() {
        let mut g = guard();
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![virtual_disk()]).unwrap();
        let plan_hash = wiz.select_and_preview("/dev/vdb", false).unwrap().sha256();
        wiz.request_confirmation().unwrap();

        let tok = g.mint_human_go(7, plan_hash, 1_000);
        assert_eq!(
            wiz.confirm_and_unlock(&mut g, "WRONG-SERIAL", Some(&tok), 100),
            Err(InstallerErr::SerialMismatch {
                expected: "VDB-BLANK-9999".to_string(),
                got: "WRONG-SERIAL".to_string(),
            })
        );
        assert_eq!(wiz.stage(), InstallStage::AwaitConfirm);

        // Nonce was not burned, so exact serial + same token now succeeds
        wiz.confirm_and_unlock(&mut g, "VDB-BLANK-9999", Some(&tok), 100)
            .unwrap();
        assert_eq!(wiz.stage(), InstallStage::ReadyToWrite);
    }

    #[test]
    fn missing_human_go_token_refused() {
        let mut g = guard();
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![virtual_disk()]).unwrap();
        wiz.select_and_preview("/dev/vdb", false).unwrap();
        wiz.request_confirmation().unwrap();

        assert_eq!(
            wiz.confirm_and_unlock(&mut g, "VDB-BLANK-9999", None, 100),
            Err(InstallerErr::MissingHumanGoToken)
        );
        assert_eq!(wiz.stage(), InstallStage::AwaitConfirm);
    }

    #[test]
    fn replayed_human_go_token_refused() {
        let mut g = guard();
        let mut wiz1 = InstallerWizard::new();
        wiz1.scan(vec![virtual_disk()]).unwrap();
        let plan_hash = wiz1.select_and_preview("/dev/vdb", false).unwrap().sha256();
        wiz1.request_confirmation().unwrap();

        let tok = g.mint_human_go(99, plan_hash, 1_000);
        wiz1.confirm_and_unlock(&mut g, "VDB-BLANK-9999", Some(&tok), 100)
            .unwrap();

        let mut wiz2 = InstallerWizard::new();
        wiz2.scan(vec![virtual_disk()]).unwrap();
        wiz2.select_and_preview("/dev/vdb", false).unwrap();
        wiz2.request_confirmation().unwrap();
        assert_eq!(
            wiz2.confirm_and_unlock(&mut g, "VDB-BLANK-9999", Some(&tok), 100),
            Err(InstallerErr::Fuse(FuseErr::TokenReplayed))
        );
        assert_eq!(wiz2.stage(), InstallStage::AwaitConfirm);
    }

    #[test]
    fn wrong_plan_hash_and_expired_token_refused() {
        let mut g = guard();
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![virtual_disk()]).unwrap();
        let plan_hash = wiz.select_and_preview("/dev/vdb", false).unwrap().sha256();
        wiz.request_confirmation().unwrap();

        let wrong_hash_tok = g.mint_human_go(10, [0xAA; 32], 1_000);
        assert_eq!(
            wiz.confirm_and_unlock(&mut g, "VDB-BLANK-9999", Some(&wrong_hash_tok), 100),
            Err(InstallerErr::Fuse(FuseErr::ActionMismatch))
        );

        let expired_tok = g.mint_human_go(11, plan_hash, 99);
        assert_eq!(
            wiz.confirm_and_unlock(&mut g, "VDB-BLANK-9999", Some(&expired_tok), 100),
            Err(InstallerErr::Fuse(FuseErr::TokenExpired))
        );
        assert_eq!(wiz.stage(), InstallStage::AwaitConfirm);
    }

    #[test]
    fn valid_double_gate_transitions_full_wizard() {
        let mut g = guard();
        let mut wiz = InstallerWizard::new();
        assert_eq!(wiz.stage(), InstallStage::Scan);

        wiz.scan(vec![boot_usb(), host_nvme(), removable_target()])
            .unwrap();
        let plan_hash = wiz.select_and_preview("/dev/sdc", false).unwrap().sha256();
        assert_eq!(wiz.stage(), InstallStage::PlanPreview);

        wiz.request_confirmation().unwrap();
        assert_eq!(wiz.stage(), InstallStage::AwaitConfirm);

        let tok = g.mint_human_go(55, plan_hash, 500);
        wiz.confirm_and_unlock(&mut g, "USB-TGT-1234", Some(&tok), 500)
            .unwrap();
        assert_eq!(wiz.stage(), InstallStage::ReadyToWrite);
        assert!(wiz.is_token_verified());

        wiz.mark_complete().unwrap();
        assert_eq!(wiz.stage(), InstallStage::Complete);
    }

    #[test]
    fn abort_rolls_back_state_and_blocks_completion() {
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![host_nvme()]).unwrap();
        wiz.select_and_preview("/dev/nvme0n1", true).unwrap();
        wiz.request_confirmation().unwrap();

        let prev = wiz.abort("operator cancelled").unwrap();
        assert_eq!(prev, InstallStage::AwaitConfirm);
        assert_eq!(wiz.stage(), InstallStage::Aborted);
        assert!(wiz.selected_device().is_none());
        assert!(wiz.plan().is_none());
        assert!(wiz.plan_hash().is_none());
        assert!(!wiz.is_host_nvme_override());
        assert!(!wiz.is_token_verified());
        assert_eq!(wiz.abort_reason(), Some("operator cancelled"));

        assert!(matches!(
            wiz.mark_complete(),
            Err(InstallerErr::InvalidStage { .. })
        ));
        assert!(matches!(
            wiz.abort("again"),
            Err(InstallerErr::InvalidStage { .. })
        ));

        wiz.reset_after_abort().unwrap();
        assert_eq!(wiz.stage(), InstallStage::Scan);
        assert!(wiz.devices().is_empty());
        assert!(wiz.abort_reason().is_none());
    }

    #[test]
    fn cannot_abort_after_complete() {
        let mut g = guard();
        let mut wiz = InstallerWizard::new();
        wiz.scan(vec![virtual_disk()]).unwrap();
        let hash = wiz.select_and_preview("/dev/vdb", false).unwrap().sha256();
        wiz.request_confirmation().unwrap();
        let tok = g.mint_human_go(77, hash, 100);
        wiz.confirm_and_unlock(&mut g, "VDB-BLANK-9999", Some(&tok), 50)
            .unwrap();
        wiz.mark_complete().unwrap();
        assert!(matches!(
            wiz.abort("too late"),
            Err(InstallerErr::InvalidStage { .. })
        ));
    }

    #[test]
    fn sha256_matches_nist_abc_vector() {
        assert_eq!(
            to_hex_lower(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn plan_hash_changes_when_serial_or_size_changes() {
        let a = virtual_disk();
        let mut b = virtual_disk();
        b.serial = "VDB-OTHER-0000".to_string();
        let mut c = virtual_disk();
        c.size_bytes = 16 * GIB;

        let ha = PartitionPlan::build(&a).unwrap().sha256();
        let hb = PartitionPlan::build(&b).unwrap().sha256();
        let hc = PartitionPlan::build(&c).unwrap().sha256();
        assert_ne!(ha, hb);
        assert_ne!(ha, hc);
        assert_ne!(hb, hc);
    }

    #[test]
    fn invalid_stage_transitions_rejected() {
        let mut g = guard();
        let mut wiz = InstallerWizard::new();
        assert!(matches!(
            wiz.request_confirmation(),
            Err(InstallerErr::InvalidStage { .. })
        ));
        assert!(matches!(
            wiz.confirm_and_unlock(&mut g, "X", None, 0),
            Err(InstallerErr::InvalidStage { .. })
        ));
        assert!(matches!(
            wiz.mark_complete(),
            Err(InstallerErr::InvalidStage { .. })
        ));
        assert!(matches!(
            wiz.render_dry_run(),
            Err(InstallerErr::InvalidStage { .. })
        ));
    }
}
