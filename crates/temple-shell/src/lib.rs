#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::time::Instant;

use temple_doc::{build_symbol_index, lookup_symbol, parse_doc, render_plain, DocErr, DocNode};
use temple_fuses::{FuseErr, SchemeAllowlist};
use temple_wire::{decode_frame, encode_frame, SchemeOp, WireErr, WireFrame};

pub const WELCOME_PATH: &str = "/temple/WELCOME.TDOC";
pub const TRIBUTE_PATH: &str = "/temple/TRIBUTE.MD";
pub const SANDBOX_ROOT: &str = "/temple/sandbox/";
pub const RAM_BUDGET_MB: u32 = 256;
pub const RED_STOP_BUDGET_MS: u64 = 10;

pub const WELCOME_TDOC: &str = "\
# TEMPLE SHELL — Live Document Environment

Welcome to the pure-std TempleDoc command shell.
All runnable actions are confined to /temple/sandbox/.

Quick Links:
- [RUN] [RUN:sandbox-check|/temple/sandbox/check.trun]
- [SOURCE] [SRC:shell_entry|/temple/sandbox/crates/temple-shell/src/lib.rs:1]
- [SOURCE] [SRC:welcome_doc|/temple/WELCOME.TDOC:1]
- [ASK PIPI] [ASK:pipi-status|Report temple-shell status, RAM budget, and fuse LEDs]

| Key | Action | Scope |
| --- | --- | --- |
| F5 | trun sandbox runner | /temple/sandbox/ |
| Ctrl+G | symbol jump | symbol index |
| Ctrl+Alt+Backspace | Red STOP safe halt | < 10 ms |
";

pub const TRIBUTE_MD_PLACEHOLDER: &str =
    "# TRIBUTE.MD\n\n## For Terry A. Davis (TempleOS)\n\nNot everyone has to be understood right away.\nSome are simply too brilliant to be understood at first.\n\nTerry - respect, and rest in peace, brother.\n\n## For Jeremy Soller (Redox OS)\n\nDon't give up, brother.\nYour idea is fantastic and it's just getting born - don't let it die.\n\n-- Marcin Szul\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipiLinkState {
    Disconnected,
    Ready,
    Pending,
    Halted,
}

impl PipiLinkState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "OFF",
            Self::Ready => "READY",
            Self::Pending => "PENDING",
            Self::Halted => "HALTED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseLeds {
    pub sandbox_ok: bool,
    pub disk_locked: bool,
    pub pci_locked: bool,
    pub red_stop: bool,
}

impl Default for FuseLeds {
    fn default() -> Self {
        Self {
            sandbox_ok: true,
            disk_locked: true,
            pci_locked: true,
            red_stop: false,
        }
    }
}

impl FuseLeds {
    pub fn format_compact(self) -> String {
        let sb = if self.sandbox_ok { "ON" } else { "OFF" };
        let dsk = if self.disk_locked { "LK" } else { "UN" };
        let pci = if self.pci_locked { "LK" } else { "UN" };
        let stop = if self.red_stop { "ON" } else { "OFF" };
        format!("SB:{sb} DSK:{dsk} PCI:{pci} STOP:{stop}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBarTelemetry {
    pub ram_used_mb: u32,
    pub ram_budget_mb: u32,
    pub fuse_leds: FuseLeds,
    pub pipi_link: PipiLinkState,
    pub last_trun_elapsed_us: Option<u64>,
}

impl Default for StatusBarTelemetry {
    fn default() -> Self {
        Self {
            ram_used_mb: 16,
            ram_budget_mb: RAM_BUDGET_MB,
            fuse_leds: FuseLeds::default(),
            pipi_link: PipiLinkState::Ready,
            last_trun_elapsed_us: None,
        }
    }
}

impl StatusBarTelemetry {
    pub fn within_ram_budget(&self) -> bool {
        self.ram_used_mb < self.ram_budget_mb
    }

    pub fn format_bar(&self, halted: bool) -> String {
        let ram_state = if self.within_ram_budget() {
            "OK"
        } else {
            "OVER"
        };
        let trun = match self.last_trun_elapsed_us {
            Some(us) => format!("{us}us"),
            None => "--".to_string(),
        };
        let mode = if halted { "HALTED" } else { "LIVE" };
        format!(
            "MODE:{mode} | RAM:{}/{}MB({ram_state}) | FUSE[{}] | pipi:{} | trun:{trun}",
            self.ram_used_mb,
            self.ram_budget_mb,
            self.fuse_leds.format_compact(),
            self.pipi_link.label(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyEvent {
    F5(Option<String>),
    CtrlG(String),
    AskPipi(String),
    CtrlAltBackspace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellAction {
    TrunExecuted {
        target: String,
        elapsed_us: u64,
        output: String,
    },
    SymbolJump {
        label: String,
        path: String,
        line: usize,
    },
    SymbolNotFound {
        label: String,
    },
    AskPipiFrame {
        prompt: String,
        seq: u64,
        frame_bytes: Vec<u8>,
    },
    RedStop {
        elapsed_us: u64,
        cancelled_pending: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellErr {
    Doc(DocErr),
    Fuse(FuseErr),
    Wire(WireErr),
    DocumentNotFound(String),
    TributeProtected,
    SandboxViolation(String),
    NoRunnableTarget,
    EmptyPrompt,
    Halted,
    OwnerRequired,
}

impl fmt::Display for ShellErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Doc(err) => write!(f, "doc error: {err}"),
            Self::Fuse(err) => write!(f, "fuse error: {err}"),
            Self::Wire(err) => write!(f, "wire error: {err}"),
            Self::DocumentNotFound(path) => write!(f, "document not found: {path}"),
            Self::TributeProtected => {
                write!(f, "refused: /temple/TRIBUTE.MD requires explicit owner flag")
            }
            Self::SandboxViolation(path) => write!(f, "sandbox violation: {path}"),
            Self::NoRunnableTarget => write!(f, "no [RUN] target available in active document"),
            Self::EmptyPrompt => write!(f, "ASK PIPI prompt cannot be empty"),
            Self::Halted => write!(f, "shell is halted in Red STOP safe mode"),
            Self::OwnerRequired => write!(f, "action requires explicit owner authorization"),
        }
    }
}

impl std::error::Error for ShellErr {}

impl From<DocErr> for ShellErr {
    fn from(value: DocErr) -> Self {
        Self::Doc(value)
    }
}

impl From<FuseErr> for ShellErr {
    fn from(value: FuseErr) -> Self {
        Self::Fuse(value)
    }
}

impl From<WireErr> for ShellErr {
    fn from(value: WireErr) -> Self {
        Self::Wire(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingAction {
    seq: u64,
    kind: &'static str,
}

pub struct TempleShell {
    active_path: String,
    nodes: Vec<DocNode>,
    symbol_index: Vec<(String, String, usize)>,
    telemetry: StatusBarTelemetry,
    allowlist: SchemeAllowlist,
    documents: BTreeMap<String, String>,
    wire_key: Vec<u8>,
    next_seq: u64,
    halted: bool,
    pending_actions: Vec<PendingAction>,
    last_output: String,
    last_jump: Option<(String, usize)>,
    last_ask_frame: Option<Vec<u8>>,
}

impl TempleShell {
    pub fn new(wire_key: Vec<u8>) -> Result<Self, ShellErr> {
        let mut documents = BTreeMap::new();
        documents.insert(WELCOME_PATH.to_string(), WELCOME_TDOC.to_string());
        documents.insert(TRIBUTE_PATH.to_string(), TRIBUTE_MD_PLACEHOLDER.to_string());

        let nodes = parse_doc(WELCOME_TDOC)?;
        let symbol_index = build_symbol_index(&nodes);

        Ok(Self {
            active_path: WELCOME_PATH.to_string(),
            nodes,
            symbol_index,
            telemetry: StatusBarTelemetry::default(),
            allowlist: SchemeAllowlist::default_sandbox(),
            documents,
            wire_key,
            next_seq: 1,
            halted: false,
            pending_actions: Vec::new(),
            last_output: "Ready.".to_string(),
            last_jump: None,
            last_ask_frame: None,
        })
    }

    pub fn active_path(&self) -> &str {
        &self.active_path
    }

    pub fn nodes(&self) -> &[DocNode] {
        &self.nodes
    }

    pub fn symbol_index(&self) -> &[(String, String, usize)] {
        &self.symbol_index
    }

    pub fn telemetry(&self) -> &StatusBarTelemetry {
        &self.telemetry
    }

    pub fn set_ram_used_mb(&mut self, ram_used_mb: u32) {
        self.telemetry.ram_used_mb = ram_used_mb;
    }

    pub fn set_pipi_link_state(&mut self, state: PipiLinkState) {
        if self.halted {
            self.telemetry.pipi_link = PipiLinkState::Halted;
        } else {
            self.telemetry.pipi_link = state;
        }
    }

    pub fn is_halted(&self) -> bool {
        self.halted
    }

    pub fn pending_count(&self) -> usize {
        self.pending_actions.len()
    }

    pub fn last_output(&self) -> &str {
        &self.last_output
    }

    pub fn last_jump(&self) -> Option<(&str, usize)> {
        self.last_jump.as_ref().map(|(p, l)| (p.as_str(), *l))
    }

    pub fn last_ask_frame(&self) -> Option<&[u8]> {
        self.last_ask_frame.as_deref()
    }

    pub fn status_bar(&self) -> String {
        self.telemetry.format_bar(self.halted)
    }

    pub fn read_document(&self, path: &str) -> Result<&str, ShellErr> {
        let normalized = normalize_path(path)?;
        self.documents
            .get(&normalized)
            .map(String::as_str)
            .ok_or_else(|| ShellErr::DocumentNotFound(path.to_string()))
    }

    pub fn open_document(&mut self, path: &str) -> Result<(), ShellErr> {
        let normalized = normalize_path(path)?;
        let content = self
            .documents
            .get(&normalized)
            .ok_or_else(|| ShellErr::DocumentNotFound(path.to_string()))?
            .clone();
        let nodes = parse_doc(&content)?;
        let symbol_index = build_symbol_index(&nodes);
        self.active_path = normalized;
        self.nodes = nodes;
        self.symbol_index = symbol_index;
        self.last_output = format!("Opened {}", self.active_path);
        Ok(())
    }

    pub fn write_document(
        &mut self,
        path: &str,
        content: &str,
        owner_authorized: bool,
    ) -> Result<(), ShellErr> {
        let normalized = normalize_path(path)?;

        if is_tribute_path(&normalized) {
            if !owner_authorized {
                return Err(ShellErr::TributeProtected);
            }
            self.documents
                .insert(TRIBUTE_PATH.to_string(), content.to_string());
            if self.active_path == TRIBUTE_PATH {
                let nodes = parse_doc(content)?;
                self.symbol_index = build_symbol_index(&nodes);
                self.nodes = nodes;
            }
            self.last_output = format!("Owner updated {TRIBUTE_PATH}");
            return Ok(());
        }

        self.validate_sandbox_path(&normalized)?;
        self.documents
            .insert(normalized.clone(), content.to_string());
        if self.active_path == normalized {
            let nodes = parse_doc(content)?;
            self.symbol_index = build_symbol_index(&nodes);
            self.nodes = nodes;
        }
        self.last_output = format!("Wrote {normalized}");
        Ok(())
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Result<ShellAction, ShellErr> {
        match key {
            KeyEvent::CtrlAltBackspace => Ok(self.trigger_red_stop()),
            KeyEvent::F5(target) => {
                if self.halted {
                    return Err(ShellErr::Halted);
                }
                self.run_sandbox_target(target.as_deref())
            }
            KeyEvent::CtrlG(label) => {
                if self.halted {
                    return Err(ShellErr::Halted);
                }
                Ok(self.jump_to_symbol(&label))
            }
            KeyEvent::AskPipi(prompt) => {
                if self.halted {
                    return Err(ShellErr::Halted);
                }
                self.build_ask_pipi_frame(&prompt)
            }
        }
    }

    pub fn resume(&mut self, owner_authorized: bool) -> Result<(), ShellErr> {
        if !owner_authorized {
            return Err(ShellErr::OwnerRequired);
        }
        self.halted = false;
        self.telemetry.fuse_leds.red_stop = false;
        self.telemetry.pipi_link = PipiLinkState::Ready;
        self.last_output = "Resumed from Red STOP safe mode.".to_string();
        Ok(())
    }

    pub fn decode_pipi_frame(&self, bytes: &[u8]) -> Result<WireFrame, ShellErr> {
        Ok(decode_frame(bytes, &self.wire_key)?)
    }

    pub fn render_frame(&self, width: usize, height: usize) -> String {
        if width == 0 || height == 0 {
            return String::new();
        }
        if width == 1 {
            return (0..height)
                .map(|_| "│")
                .collect::<Vec<_>>()
                .join("\n");
        }
        if height == 1 {
            return horizontal_border('┌', '─', '┐', width);
        }
        if height == 2 {
            return [
                horizontal_border('┌', '─', '┐', width),
                horizontal_border('└', '─', '┘', width),
            ]
            .join("\n");
        }

        let inner = width - 2;
        let mut lines = Vec::with_capacity(height);
        lines.push(horizontal_border('┌', '─', '┐', width));

        let status_line = boxed_line(&self.status_bar(), inner);

        if height == 3 {
            lines.push(status_line);
            lines.push(horizontal_border('└', '─', '┘', width));
            return lines.join("\n");
        }

        if height == 4 {
            let body_plain = render_plain(&self.nodes);
            let first = sanitize_line(body_plain.lines().next().unwrap_or(""));
            lines.push(boxed_line(&first, inner));
            lines.push(status_line);
            lines.push(horizontal_border('└', '─', '┘', width));
            return lines.join("\n");
        }

        let title = format!(
            "TEMPLE SHELL [{}] {}",
            if self.halted { "HALTED" } else { "LIVE" },
            self.active_path
        );
        lines.push(boxed_line(&title, inner));
        lines.push(horizontal_border('├', '─', '┤', width));

        // Remaining inner rows between title divider and status divider:
        // total = height; used = top(1) + title(1) + div(1) + status_div(1) + status(1) + bottom(1) = 6
        let has_status_div = height >= 6;
        let body_rows = if has_status_div {
            height - 6
        } else {
            height - 5
        };

        let rendered_body = render_plain(&self.nodes);
        let mut content_lines: Vec<String> = rendered_body.lines().map(sanitize_line).collect();
        if !self.last_output.is_empty() && body_rows >= 2 {
            let reserve = body_rows - 1;
            content_lines.truncate(reserve);
            while content_lines.len() < reserve {
                content_lines.push(String::new());
            }
            content_lines.push(format!("> {}", sanitize_line(&self.last_output)));
        }

        for row in 0..body_rows {
            let text = content_lines.get(row).map(String::as_str).unwrap_or("");
            lines.push(boxed_line(text, inner));
        }

        if has_status_div {
            lines.push(horizontal_border('├', '─', '┤', width));
        }
        lines.push(status_line);
        lines.push(horizontal_border('└', '─', '┘', width));

        lines.join("\n")
    }

    fn validate_sandbox_path(&self, raw: &str) -> Result<(), ShellErr> {
        if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
            return Err(ShellErr::SandboxViolation(raw.to_string()));
        }
        if raw.split('/').any(|seg| seg == "..") {
            return Err(ShellErr::SandboxViolation(raw.to_string()));
        }
        if !raw.starts_with(SANDBOX_ROOT) {
            return Err(ShellErr::SandboxViolation(raw.to_string()));
        }
        self.allowlist
            .check_scheme_access(raw)
            .map_err(ShellErr::Fuse)?;
        Ok(())
    }

    fn first_run_target(&self) -> Option<String> {
        self.nodes.iter().find_map(|node| match node {
            DocNode::LinkRun { cmd, .. } => Some(cmd.clone()),
            _ => None,
        })
    }

    fn run_sandbox_target(&mut self, explicit: Option<&str>) -> Result<ShellAction, ShellErr> {
        let start = Instant::now();
        let target = match explicit {
            Some(t) => t.to_string(),
            None => self.first_run_target().ok_or(ShellErr::NoRunnableTarget)?,
        };

        self.validate_sandbox_path(&target)?;

        let output = format!("trun OK: {target}");
        let elapsed_us = start.elapsed().as_micros() as u64;
        self.telemetry.last_trun_elapsed_us = Some(elapsed_us);
        self.last_output = format!("{output} ({elapsed_us}us)");

        Ok(ShellAction::TrunExecuted {
            target,
            elapsed_us,
            output,
        })
    }

    fn jump_to_symbol(&mut self, label: &str) -> ShellAction {
        match lookup_symbol(&self.symbol_index, label) {
            Some((path, line)) => {
                let path = path.to_string();
                self.last_jump = Some((path.clone(), line));
                self.last_output = format!("Jump {label} -> {path}:{line}");
                ShellAction::SymbolJump {
                    label: label.to_string(),
                    path,
                    line,
                }
            }
            None => {
                self.last_output = format!("Symbol not found: {label}");
                ShellAction::SymbolNotFound {
                    label: label.to_string(),
                }
            }
        }
    }

    fn build_ask_pipi_frame(&mut self, prompt: &str) -> Result<ShellAction, ShellErr> {
        let trimmed = prompt.trim();
        if trimmed.is_empty() {
            return Err(ShellErr::EmptyPrompt);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);

        let frame = WireFrame {
            op: SchemeOp::Ask,
            seq,
            payload: trimmed.as_bytes().to_vec(),
        };
        let frame_bytes = encode_frame(&frame, &self.wire_key)?;

        self.pending_actions.push(PendingAction {
            seq,
            kind: "ask_pipi",
        });
        self.telemetry.pipi_link = PipiLinkState::Pending;
        self.last_ask_frame = Some(frame_bytes.clone());
        self.last_output = format!("ASK PIPI queued (seq={seq}, {}B TPW1)", frame_bytes.len());

        Ok(ShellAction::AskPipiFrame {
            prompt: trimmed.to_string(),
            seq,
            frame_bytes,
        })
    }

    fn trigger_red_stop(&mut self) -> ShellAction {
        let start = Instant::now();
        self.halted = true;
        let cancelled_pending = self.pending_actions.len();
        self.pending_actions.clear();
        self.telemetry.fuse_leds.red_stop = true;
        self.telemetry.pipi_link = PipiLinkState::Halted;
        self.last_output =
            format!("RED STOP engaged: halted safe mode (cancelled {cancelled_pending} pending)");
        let elapsed_us = start.elapsed().as_micros() as u64;
        ShellAction::RedStop {
            elapsed_us,
            cancelled_pending,
        }
    }
}

fn normalize_path(path: &str) -> Result<String, ShellErr> {
    if path.is_empty() || path.contains('\0') || path.contains('\\') {
        return Err(ShellErr::SandboxViolation(path.to_string()));
    }
    if !path.starts_with('/') {
        return Err(ShellErr::SandboxViolation(path.to_string()));
    }

    let mut segments = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ShellErr::SandboxViolation(path.to_string()));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok("/".to_string());
    }

    let mut out = String::new();
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    if path.ends_with('/') {
        out.push('/');
    }
    Ok(out)
}

fn is_tribute_path(normalized: &str) -> bool {
    normalized.eq_ignore_ascii_case(TRIBUTE_PATH)
}

fn sanitize_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\t' {
            out.push_str("  ");
        } else if c.is_control() {
            continue;
        } else {
            out.push(c);
        }
    }
    out
}

fn horizontal_border(left: char, fill: char, right: char, width: usize) -> String {
    let mut s = String::with_capacity(width * 3);
    s.push(left);
    for _ in 0..width.saturating_sub(2) {
        s.push(fill);
    }
    s.push(right);
    s
}

fn boxed_line(content: &str, inner_width: usize) -> String {
    let mut out = String::with_capacity(inner_width + 8);
    out.push('│');
    let mut count = 0usize;
    for ch in content.chars() {
        if count >= inner_width {
            break;
        }
        out.push(ch);
        count += 1;
    }
    while count < inner_width {
        out.push(' ');
        count += 1;
    }
    out.push('│');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell() -> TempleShell {
        TempleShell::new(b"test-shell-wire-key".to_vec()).expect("init shell")
    }

    #[test]
    fn welcome_doc_loads_and_contains_required_links() {
        let s = shell();
        assert_eq!(s.active_path(), WELCOME_PATH);
        assert!(WELCOME_TDOC.contains("[RUN]"));
        assert!(WELCOME_TDOC.contains("[SOURCE]"));
        assert!(WELCOME_TDOC.contains("[ASK PIPI]"));

        assert!(s.nodes().iter().any(|n| matches!(n, DocNode::LinkRun { .. })));
        assert!(s
            .nodes()
            .iter()
            .any(|n| matches!(n, DocNode::LinkSource { .. })));
        assert!(s
            .nodes()
            .iter()
            .any(|n| matches!(n, DocNode::LinkAskAi { .. })));
        assert!(s.nodes().iter().any(|n| matches!(n, DocNode::Table { .. })));
        assert!(!s.symbol_index().is_empty());
    }

    #[test]
    fn tribute_placeholder_is_exact_and_readable() {
        assert_eq!(
            TRIBUTE_MD_PLACEHOLDER,
            "# TRIBUTE.MD\n\n## For Terry A. Davis (TempleOS)\n\nNot everyone has to be understood right away.\nSome are simply too brilliant to be understood at first.\n\nTerry - respect, and rest in peace, brother.\n\n## For Jeremy Soller (Redox OS)\n\nDon't give up, brother.\nYour idea is fantastic and it's just getting born - don't let it die.\n\n-- Marcin Szul\n"
        );
        let mut s = shell();
        assert_eq!(s.read_document(TRIBUTE_PATH).unwrap(), TRIBUTE_MD_PLACEHOLDER);
        s.open_document(TRIBUTE_PATH).unwrap();
        assert_eq!(s.active_path(), TRIBUTE_PATH);
        assert_eq!(render_plain(s.nodes()), TRIBUTE_MD_PLACEHOLDER);
    }

    #[test]
    fn tribute_write_refused_for_agents() {
        let mut s = shell();
        let err = s
            .write_document(TRIBUTE_PATH, "agent prose not allowed", false)
            .unwrap_err();
        assert_eq!(err, ShellErr::TributeProtected);
        assert_eq!(s.read_document(TRIBUTE_PATH).unwrap(), TRIBUTE_MD_PLACEHOLDER);
    }

    #[test]
    fn tribute_write_refused_on_variants_and_traversal() {
        let mut s = shell();
        assert_eq!(
            s.write_document("/temple/tribute.md", "nope", false),
            Err(ShellErr::TributeProtected)
        );
        assert_eq!(
            s.write_document("/temple//TRIBUTE.MD", "nope", false),
            Err(ShellErr::TributeProtected)
        );
        assert_eq!(
            s.write_document("/temple/./TRIBUTE.MD", "nope", false),
            Err(ShellErr::TributeProtected)
        );
        assert!(matches!(
            s.write_document("/temple/sandbox/../TRIBUTE.MD", "nope", false),
            Err(ShellErr::SandboxViolation(_))
        ));
        assert_eq!(s.read_document(TRIBUTE_PATH).unwrap(), TRIBUTE_MD_PLACEHOLDER);
    }

    #[test]
    fn tribute_write_allowed_for_owner() {
        let mut s = shell();
        let owner_text = "# TRIBUTE.MD\n\nOwner personal note.\n";
        s.write_document(TRIBUTE_PATH, owner_text, true).unwrap();
        assert_eq!(s.read_document(TRIBUTE_PATH).unwrap(), owner_text);
    }

    #[test]
    fn sandbox_write_allowed_and_outside_write_refused() {
        let mut s = shell();
        s.write_document("/temple/sandbox/note.tdoc", "hello sandbox\n", false)
            .unwrap();
        assert_eq!(
            s.read_document("/temple/sandbox/note.tdoc").unwrap(),
            "hello sandbox\n"
        );
        assert!(matches!(
            s.write_document("/etc/passwd", "x", false),
            Err(ShellErr::SandboxViolation(_))
        ));
        assert!(matches!(
            s.write_document("disk:/dev/sda", "x", false),
            Err(ShellErr::SandboxViolation(_))
        ));
    }

    #[test]
    fn f5_sandbox_run_executes_and_records_elapsed_us() {
        let mut s = shell();
        assert_eq!(s.telemetry().last_trun_elapsed_us, None);

        let action = s.handle_key(KeyEvent::F5(None)).unwrap();
        match action {
            ShellAction::TrunExecuted {
                target,
                elapsed_us,
                output,
            } => {
                assert_eq!(target, "/temple/sandbox/check.trun");
                assert!(output.contains("trun OK"));
                assert_eq!(s.telemetry().last_trun_elapsed_us, Some(elapsed_us));
            }
            other => panic!("unexpected action: {other:?}"),
        }

        let explicit = s
            .handle_key(KeyEvent::F5(Some("/temple/sandbox/demo.trun".to_string())))
            .unwrap();
        assert!(matches!(
            explicit,
            ShellAction::TrunExecuted { target, .. } if target == "/temple/sandbox/demo.trun"
        ));
    }

    #[test]
    fn f5_rejects_path_traversal_escape() {
        let mut s = shell();
        for bad in [
            "/temple/sandbox/../etc/passwd",
            "/temple/sandbox/../../secret",
            "/temple/sandbox/dir/..",
            "../secret",
        ] {
            assert!(
                matches!(
                    s.handle_key(KeyEvent::F5(Some(bad.to_string()))),
                    Err(ShellErr::SandboxViolation(_))
                ),
                "expected sandbox violation for {bad}"
            );
        }
    }

    #[test]
    fn f5_rejects_etc_and_non_sandbox_targets() {
        let mut s = shell();
        for bad in [
            "/etc/passwd",
            "/etc/shadow",
            "disk:/dev/sda",
            "pci:0000:00:1f.0",
            "memory:scratch",
            "",
            "/temple/sandbox\\..\\etc\\passwd",
            "/temple/sandbox/bad\0name",
        ] {
            assert!(
                s.handle_key(KeyEvent::F5(Some(bad.to_string()))).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn ctrl_g_symbol_jump_hit_and_case_insensitive() {
        let mut s = shell();
        let action = s.handle_key(KeyEvent::CtrlG("shell_entry".to_string())).unwrap();
        assert_eq!(
            action,
            ShellAction::SymbolJump {
                label: "shell_entry".to_string(),
                path: "/temple/sandbox/crates/temple-shell/src/lib.rs".to_string(),
                line: 1,
            }
        );
        assert_eq!(
            s.last_jump(),
            Some(("/temple/sandbox/crates/temple-shell/src/lib.rs", 1))
        );

        let ci = s.handle_key(KeyEvent::CtrlG("SHELL_ENTRY".to_string())).unwrap();
        assert!(matches!(ci, ShellAction::SymbolJump { line: 1, .. }));
    }

    #[test]
    fn ctrl_g_symbol_jump_miss() {
        let mut s = shell();
        let action = s
            .handle_key(KeyEvent::CtrlG("nonexistent_symbol".to_string()))
            .unwrap();
        assert_eq!(
            action,
            ShellAction::SymbolNotFound {
                label: "nonexistent_symbol".to_string(),
            }
        );
    }

    #[test]
    fn ask_pipi_tpw1_roundtrip() {
        let mut s = shell();
        let prompt = "Summarize active document and fuse state";
        let action = s.handle_key(KeyEvent::AskPipi(prompt.to_string())).unwrap();

        match action {
            ShellAction::AskPipiFrame {
                prompt: p,
                seq,
                frame_bytes,
            } => {
                assert_eq!(p, prompt);
                assert_eq!(seq, 1);
                assert_eq!(&frame_bytes[..4], b"TPW1");
                assert_eq!(s.last_ask_frame(), Some(frame_bytes.as_slice()));
                assert_eq!(s.pending_count(), 1);
                assert_eq!(s.telemetry().pipi_link, PipiLinkState::Pending);

                let decoded = s.decode_pipi_frame(&frame_bytes).unwrap();
                assert_eq!(decoded.op, SchemeOp::Ask);
                assert_eq!(decoded.seq, 1);
                assert_eq!(decoded.payload, prompt.as_bytes());

                assert_eq!(
                    decode_frame(&frame_bytes, b"wrong-key"),
                    Err(WireErr::BadMac)
                );
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn ask_pipi_rejects_empty_prompt() {
        let mut s = shell();
        assert_eq!(
            s.handle_key(KeyEvent::AskPipi("   ".to_string())),
            Err(ShellErr::EmptyPrompt)
        );
        assert_eq!(s.pending_count(), 0);
    }

    #[test]
    fn red_stop_halts_under_10ms_and_cancels_pending() {
        let mut s = shell();
        s.handle_key(KeyEvent::AskPipi("first".to_string())).unwrap();
        s.handle_key(KeyEvent::AskPipi("second".to_string())).unwrap();
        assert_eq!(s.pending_count(), 2);

        let start = Instant::now();
        let action = s.handle_key(KeyEvent::CtrlAltBackspace).unwrap();
        let wall_ms = start.elapsed().as_millis() as u64;

        assert!(wall_ms < RED_STOP_BUDGET_MS, "wall_ms={wall_ms}");
        match action {
            ShellAction::RedStop {
                elapsed_us,
                cancelled_pending,
            } => {
                assert!(elapsed_us < RED_STOP_BUDGET_MS * 1000);
                assert_eq!(cancelled_pending, 2);
            }
            other => panic!("unexpected action: {other:?}"),
        }

        assert!(s.is_halted());
        assert_eq!(s.pending_count(), 0);
        assert!(s.telemetry().fuse_leds.red_stop);
        assert_eq!(s.telemetry().pipi_link, PipiLinkState::Halted);

        assert_eq!(s.handle_key(KeyEvent::F5(None)), Err(ShellErr::Halted));
        assert_eq!(
            s.handle_key(KeyEvent::CtrlG("shell_entry".to_string())),
            Err(ShellErr::Halted)
        );
        assert_eq!(
            s.handle_key(KeyEvent::AskPipi("after halt".to_string())),
            Err(ShellErr::Halted)
        );
    }

    #[test]
    fn red_stop_is_idempotent_and_owner_can_resume() {
        let mut s = shell();
        s.handle_key(KeyEvent::CtrlAltBackspace).unwrap();
        let second = s.handle_key(KeyEvent::CtrlAltBackspace).unwrap();
        assert!(matches!(
            second,
            ShellAction::RedStop {
                cancelled_pending: 0,
                ..
            }
        ));
        assert_eq!(s.resume(false), Err(ShellErr::OwnerRequired));
        assert!(s.is_halted());

        s.resume(true).unwrap();
        assert!(!s.is_halted());
        assert!(!s.telemetry().fuse_leds.red_stop);
        assert_eq!(s.telemetry().pipi_link, PipiLinkState::Ready);
    }

    #[test]
    fn status_bar_formats_all_telemetry_fields() {
        let mut s = shell();
        let before = s.status_bar();
        assert!(before.contains("MODE:LIVE"));
        assert!(before.contains("RAM:16/256MB(OK)"));
        assert!(before.contains("FUSE[SB:ON DSK:LK PCI:LK STOP:OFF]"));
        assert!(before.contains("pipi:READY"));
        assert!(before.contains("trun:--"));

        s.handle_key(KeyEvent::F5(None)).unwrap();
        let after = s.status_bar();
        assert!(after.contains("trun:"));
        assert!(after.contains("us"));

        s.handle_key(KeyEvent::CtrlAltBackspace).unwrap();
        let halted = s.status_bar();
        assert!(halted.contains("MODE:HALTED"));
        assert!(halted.contains("STOP:ON"));
        assert!(halted.contains("pipi:HALTED"));
    }

    #[test]
    fn ram_budget_check_is_strictly_under_256() {
        let mut s = shell();
        s.set_ram_used_mb(255);
        assert!(s.telemetry().within_ram_budget());
        assert!(s.status_bar().contains("RAM:255/256MB(OK)"));

        s.set_ram_used_mb(256);
        assert!(!s.telemetry().within_ram_budget());
        assert!(s.status_bar().contains("RAM:256/256MB(OVER)"));
    }

    #[test]
    fn render_frame_normal_bounds_exact_dimensions() {
        let s = shell();
        let frame = s.render_frame(80, 24);
        let lines: Vec<&str> = frame.lines().collect();
        assert_eq!(lines.len(), 24);
        for line in &lines {
            assert_eq!(line.chars().count(), 80, "line had wrong width: {line}");
        }
        assert!(lines[0].starts_with('┌') && lines[0].ends_with('┐'));
        assert!(lines[23].starts_with('└') && lines[23].ends_with('┘'));
        assert!(frame.contains("TEMPLE SHELL [LIVE] /temple/WELCOME.TDOC"));
        assert!(frame.contains("pipi:READY"));
    }

    #[test]
    fn render_frame_tiny_and_zero_bounds() {
        let s = shell();
        assert_eq!(s.render_frame(0, 0), "");
        assert_eq!(s.render_frame(0, 5), "");
        assert_eq!(s.render_frame(5, 0), "");

        for (w, h) in [(1, 1), (1, 3), (2, 1), (2, 2), (10, 3), (16, 4), (20, 5)] {
            let frame = s.render_frame(w, h);
            let lines: Vec<&str> = frame.lines().collect();
            assert_eq!(lines.len(), h, "height mismatch for ({w}, {h})");
            for line in lines {
                assert_eq!(
                    line.chars().count(),
                    w,
                    "width mismatch for ({w}, {h}): {line}"
                );
            }
        }
    }
}
