//! `nilixctl block` / `apply` / `profile` — Declarative Userspace Runtime Engine (P3).
//!
//! Reads the same `distro/{substrates,blocks,overlays,presets}` registry installed at
//! `/usr/share/nilix/registry` (or overridden via `--registry`) as the P2 offline image
//! builders, resolves `/etc/nilix/system.toml`, converges packages, managed overlay files,
//! services, `/etc/nilix/kernel.toml`, and ESP boot `cmdline_append`, and maintains
//! rollbackable profile history under `/var/lib/nilix/profiles/pNNNN/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use nilix_ipc::protocol::{send_control_request, ControlRequest, DEFAULT_SOCKET_PATH};

use crate::kernel::{self, json_escape, write_file_synced, JsonParser, JsonVal};
use crate::sha256::{sha256_file, to_hex, Sha256};

const DEFAULT_REGISTRY_DIR: &str = "/usr/share/nilix/registry";
const DEFAULT_SYSTEM_CONFIG: &str = "/etc/nilix/system.toml";
const DEFAULT_PROFILES_DIR: &str = "/var/lib/nilix/profiles";
const DEFAULT_GEN_STATE_DIR: &str = "/var/lib/nilix/generations";
const DEFAULT_KERNEL_ABI_LEVEL: u64 = 14;
const MAX_CMDLINE_BYTES: usize = 256;
const TYPICAL_BASE_CMDLINE_RESERVE: usize = 160;
const DEFAULT_GC_KEEP: usize = 10;

const VALID_CATEGORIES: &[&str] = &[
    "core", "display", "desktop", "dev", "app", "service", "toolkit",
];
const VALID_LIBCS: &[&str] = &["glibc", "musl"];
const VALID_PKG_MANAGERS: &[&str] = &["deb", "apk", "none"];
const VALID_STRATEGIES: &[&str] = &["overwrite", "if-unmodified", "create-only"];
const VALID_KERNEL_CHANNELS: &[&str] = &["stable", "rolling", "nightly", "pinned"];
const VALID_USERSPACE_CHANNELS: &[&str] = &["verified", "bleeding"];
const VALID_CONFIRM_MODES: &[&str] = &["auto", "manual"];
const MANDATORY_CORE_BLOCKS: &[&str] = &["core.base", "core.nilix-suite"];

// ============================================================================
// Minimal strict TOML parser (tables, quoted dotted keys, [[array]], inline tables)
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
enum TomlVal {
    Str(String),
    Int(i64),
    Bool(bool),
    Arr(Vec<TomlVal>),
    Table(BTreeMap<String, TomlVal>),
}

impl TomlVal {
    fn as_table(&self) -> Option<&BTreeMap<String, TomlVal>> {
        match self {
            TomlVal::Table(t) => Some(t),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[TomlVal]> {
        match self {
            TomlVal::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            TomlVal::Str(s) => Some(s),
            _ => None,
        }
    }
}

struct TomlLexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> TomlLexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let b = self.src.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r')) {
            self.advance();
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.advance();
            }
            if self.peek() == Some(b'#') {
                while let Some(b) = self.advance() {
                    if b == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn skip_to_eol(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        if self.peek() == Some(b'#') {
            while let Some(b) = self.advance() {
                if b == b'\n' {
                    return Ok(());
                }
            }
            return Ok(());
        }
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.advance();
                Ok(())
            }
            Some(ch) => Err(format!(
                "line {}: unexpected trailing character '{}'",
                self.line, ch as char
            )),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, String> {
        let start_line = self.line;
        if self.advance() != Some(b'"') {
            return Err(format!("line {}: expected '\"'", start_line));
        }
        let mut out: Vec<u8> = Vec::new();
        while let Some(b) = self.advance() {
            match b {
                b'"' => {
                    return String::from_utf8(out).map_err(|_| {
                        format!("line {}: invalid UTF-8 in basic string", start_line)
                    });
                }
                b'\n' => return Err(format!("line {}: unterminated string", start_line)),
                b'\\' => {
                    let esc = self
                        .advance()
                        .ok_or_else(|| format!("line {}: unterminated escape", start_line))?;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        other => {
                            return Err(format!(
                                "line {}: unsupported escape '\\{}'",
                                self.line, other as char
                            ));
                        }
                    }
                }
                other => out.push(other),
            }
        }
        Err(format!("line {}: unterminated string", start_line))
    }

    fn parse_literal_string(&mut self) -> Result<String, String> {
        let start_line = self.line;
        if self.advance() != Some(b'\'') {
            return Err(format!("line {}: expected '''", start_line));
        }
        let mut out: Vec<u8> = Vec::new();
        while let Some(b) = self.advance() {
            match b {
                b'\'' => {
                    return String::from_utf8(out).map_err(|_| {
                        format!("line {}: invalid UTF-8 in literal string", start_line)
                    });
                }
                b'\n' => return Err(format!("line {}: unterminated literal string", start_line)),
                other => out.push(other),
            }
        }
        Err(format!("line {}: unterminated literal string", start_line))
    }

    fn parse_key_segment(&mut self) -> Result<String, String> {
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(format!("line {}: expected TOML key", self.line));
                }
                String::from_utf8(self.src[start..self.pos].to_vec())
                    .map_err(|_| format!("line {}: invalid UTF-8 key", self.line))
            }
            None => Err(format!(
                "line {}: unexpected EOF while parsing key",
                self.line
            )),
        }
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>, String> {
        let mut parts = vec![self.parse_key_segment()?];
        loop {
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                self.advance();
                parts.push(self.parse_key_segment()?);
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_value(&mut self, depth: usize) -> Result<TomlVal, String> {
        if depth > 32 {
            return Err(format!("line {}: TOML nesting depth exceeded", self.line));
        }
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') => self.parse_basic_string().map(TomlVal::Str),
            Some(b'\'') => self.parse_literal_string().map(TomlVal::Str),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_inline_table(depth + 1),
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'_') {
                        self.advance();
                    } else {
                        break;
                    }
                }
                let raw = std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| format!("line {}: invalid UTF-8 value", self.line))?;
                match raw {
                    "true" => Ok(TomlVal::Bool(true)),
                    "false" => Ok(TomlVal::Bool(false)),
                    _ => {
                        let cleaned = raw.replace('_', "");
                        cleaned.parse::<i64>().map(TomlVal::Int).map_err(|_| {
                            format!("line {}: invalid TOML value {:?}", self.line, raw)
                        })
                    }
                }
            }
            None => Err(format!("line {}: unexpected EOF parsing value", self.line)),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<TomlVal, String> {
        self.advance(); // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.advance();
                return Ok(TomlVal::Arr(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.advance();
                }
                Some(b']') => {
                    self.advance();
                    return Ok(TomlVal::Arr(items));
                }
                _ => {
                    return Err(format!("line {}: expected ',' or ']' in array", self.line));
                }
            }
        }
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<TomlVal, String> {
        self.advance(); // '{'
        let mut tbl = BTreeMap::new();
        self.skip_inline_ws();
        if self.peek() == Some(b'}') {
            self.advance();
            return Ok(TomlVal::Table(tbl));
        }
        loop {
            self.skip_inline_ws();
            let key = self.parse_dotted_key()?;
            self.skip_inline_ws();
            if self.advance() != Some(b'=') {
                return Err(format!("line {}: expected '=' in inline table", self.line));
            }
            let val = self.parse_value(depth)?;
            insert_dotted(&mut tbl, &key, val, self.line)?;
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    self.advance();
                }
                Some(b'}') => {
                    self.advance();
                    return Ok(TomlVal::Table(tbl));
                }
                _ => {
                    return Err(format!(
                        "line {}: expected ',' or '}}' in inline table",
                        self.line
                    ));
                }
            }
        }
    }
}

fn insert_dotted(
    table: &mut BTreeMap<String, TomlVal>,
    keys: &[String],
    val: TomlVal,
    line: usize,
) -> Result<(), String> {
    if keys.is_empty() {
        return Err(format!("line {}: empty key", line));
    }
    if keys.len() == 1 {
        if table.contains_key(&keys[0]) {
            return Err(format!("line {}: duplicate TOML key {:?}", line, keys[0]));
        }
        table.insert(keys[0].clone(), val);
        return Ok(());
    }
    let entry = table
        .entry(keys[0].clone())
        .or_insert_with(|| TomlVal::Table(BTreeMap::new()));
    match entry {
        TomlVal::Table(sub) => insert_dotted(sub, &keys[1..], val, line),
        _ => Err(format!(
            "line {}: key {:?} conflicts with non-table value",
            line, keys[0]
        )),
    }
}

fn ensure_table_mut<'a>(
    root: &'a mut BTreeMap<String, TomlVal>,
    path: &[String],
    line: usize,
) -> Result<&'a mut BTreeMap<String, TomlVal>, String> {
    let mut cur = root;
    for seg in path {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| TomlVal::Table(BTreeMap::new()));
        cur = match entry {
            TomlVal::Table(t) => t,
            TomlVal::Arr(arr) => match arr.last_mut() {
                Some(TomlVal::Table(t)) => t,
                _ => {
                    return Err(format!("line {}: segment {:?} is not a table", line, seg));
                }
            },
            _ => {
                return Err(format!(
                    "line {}: segment {:?} conflicts with scalar value",
                    line, seg
                ));
            }
        };
    }
    Ok(cur)
}

fn push_array_table<'a>(
    root: &'a mut BTreeMap<String, TomlVal>,
    path: &[String],
    line: usize,
) -> Result<&'a mut BTreeMap<String, TomlVal>, String> {
    if path.is_empty() {
        return Err(format!("line {}: empty [[array]] header", line));
    }
    let parent = ensure_table_mut(root, &path[..path.len() - 1], line)?;
    let last = &path[path.len() - 1];
    let entry = parent
        .entry(last.clone())
        .or_insert_with(|| TomlVal::Arr(Vec::new()));
    match entry {
        TomlVal::Arr(arr) => {
            arr.push(TomlVal::Table(BTreeMap::new()));
            match arr.last_mut() {
                Some(TomlVal::Table(t)) => Ok(t),
                _ => unreachable!(),
            }
        }
        _ => Err(format!(
            "line {}: [[{}]] conflicts with non-array entry",
            line, last
        )),
    }
}

fn parse_toml(input: &str) -> Result<BTreeMap<String, TomlVal>, String> {
    let mut lex = TomlLexer::new(input);
    let mut root: BTreeMap<String, TomlVal> = BTreeMap::new();
    let mut current_path: Vec<String> = Vec::new();
    let mut current_is_array = false;

    loop {
        lex.skip_ws_and_comments();
        let Some(b) = lex.peek() else {
            break;
        };
        if b == b'[' {
            let line = lex.line;
            lex.advance();
            if lex.peek() == Some(b'[') {
                lex.advance();
                let header = lex.parse_dotted_key()?;
                lex.skip_inline_ws();
                if lex.advance() != Some(b']') || lex.advance() != Some(b']') {
                    return Err(format!("line {}: expected ']]'", line));
                }
                lex.skip_to_eol()?;
                let _ = push_array_table(&mut root, &header, line)?;
                current_path = header;
                current_is_array = true;
            } else {
                let header = lex.parse_dotted_key()?;
                lex.skip_inline_ws();
                if lex.advance() != Some(b']') {
                    return Err(format!("line {}: expected ']'", line));
                }
                lex.skip_to_eol()?;
                let _ = ensure_table_mut(&mut root, &header, line)?;
                current_path = header;
                current_is_array = false;
            }
        } else {
            let line = lex.line;
            let key = lex.parse_dotted_key()?;
            lex.skip_inline_ws();
            if lex.advance() != Some(b'=') {
                return Err(format!("line {}: expected '=' after key", line));
            }
            let val = lex.parse_value(0)?;
            lex.skip_to_eol()?;
            let target = if current_path.is_empty() {
                &mut root
            } else if current_is_array {
                let parent =
                    ensure_table_mut(&mut root, &current_path[..current_path.len() - 1], line)?;
                match parent.get_mut(&current_path[current_path.len() - 1]) {
                    Some(TomlVal::Arr(arr)) => match arr.last_mut() {
                        Some(TomlVal::Table(t)) => t,
                        _ => return Err(format!("line {}: invalid array table state", line)),
                    },
                    _ => return Err(format!("line {}: missing array table", line)),
                }
            } else {
                ensure_table_mut(&mut root, &current_path, line)?
            };
            insert_dotted(target, &key, val, line)?;
        }
    }
    Ok(root)
}

// ============================================================================
// Validation helpers & Data Model
// ============================================================================

fn is_valid_id(s: &str, max_len: usize) -> bool {
    if s.is_empty() || s.len() > max_len {
        return false;
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_block_id(s: &str) -> bool {
    if !s.contains('.') {
        return false;
    }
    s.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    })
}

fn is_valid_pkg_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || bytes[0] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
}

fn is_valid_profile_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('p') else {
        return false;
    };
    rest.len() >= 4 && rest.bytes().all(|b| b.is_ascii_digit())
}

fn parse_octal_mode(mode: &str, ctx: &Path) -> Result<u32, String> {
    let trimmed = mode.strip_prefix('0').unwrap_or(mode);
    if trimmed.len() != 3 || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(format!("{}: invalid octal mode {:?}", ctx.display(), mode));
    }
    u32::from_str_radix(trimmed, 8)
        .map_err(|_| format!("{}: invalid octal mode {:?}", ctx.display(), mode))
}

fn normalize_target_path(target: &str, ctx: &Path) -> Result<String, String> {
    if !target.starts_with('/')
        || target.contains('\0')
        || target.contains('\\')
        || target.bytes().any(|b| b < 0x20)
    {
        return Err(format!(
            "{}: invalid managed file target {:?}",
            ctx.display(),
            target
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in target.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(format!(
                "{}: target path contains traversal component {:?}",
                ctx.display(),
                target
            ));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(format!("{}: target path cannot be root '/'", ctx.display()));
    }
    Ok(format!("/{}", parts.join("/")))
}

fn resolve_overlay_source(
    registry_dir: &Path,
    source: &str,
    ctx: &Path,
) -> Result<PathBuf, String> {
    if !source.starts_with("overlays/") || source.contains('\\') || source.contains('\0') {
        return Err(format!(
            "{}: overlay source must start with 'overlays/', got {:?}",
            ctx.display(),
            source
        ));
    }
    for seg in source.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "{}: invalid overlay source component {:?}",
                ctx.display(),
                source
            ));
        }
    }
    let overlays_root = fs::canonicalize(registry_dir.join("overlays")).map_err(|e| {
        format!(
            "missing overlays/ directory in {}: {}",
            registry_dir.display(),
            e
        )
    })?;
    let candidate = fs::canonicalize(registry_dir.join(source))
        .map_err(|e| format!("{}: overlay {:?} not found: {}", ctx.display(), source, e))?;
    if !candidate.starts_with(&overlays_root) {
        return Err(format!(
            "{}: overlay {:?} escapes overlays/",
            ctx.display(),
            source
        ));
    }
    if !candidate.is_file() {
        return Err(format!(
            "{}: overlay {:?} is not a regular file",
            ctx.display(),
            source
        ));
    }
    Ok(candidate)
}

fn require_schema_v1(doc: &BTreeMap<String, TomlVal>, ctx: &Path) -> Result<(), String> {
    match doc.get("schema_version") {
        Some(TomlVal::Int(1)) => Ok(()),
        other => Err(format!(
            "{}: schema_version must be integer 1, got {:?}",
            ctx.display(),
            other
        )),
    }
}

fn require_str(tbl: &BTreeMap<String, TomlVal>, key: &str, ctx: &Path) -> Result<String, String> {
    match tbl.get(key) {
        Some(TomlVal::Str(s)) if !s.trim().is_empty() => Ok(s.clone()),
        _ => Err(format!(
            "{}: {:?} must be a non-empty string",
            ctx.display(),
            key
        )),
    }
}

fn require_str_list(
    tbl: &BTreeMap<String, TomlVal>,
    key: &str,
    ctx: &Path,
    default_empty: bool,
) -> Result<Vec<String>, String> {
    let Some(val) = tbl.get(key) else {
        if default_empty {
            return Ok(Vec::new());
        }
        return Err(format!(
            "{}: missing required list {:?}",
            ctx.display(),
            key
        ));
    };
    let Some(arr) = val.as_arr() else {
        return Err(format!("{}: {:?} must be an array", ctx.display(), key));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        match item {
            TomlVal::Str(s) if !s.trim().is_empty() => out.push(s.clone()),
            _ => {
                return Err(format!(
                    "{}: {:?} must contain only non-empty strings",
                    ctx.display(),
                    key
                ));
            }
        }
    }
    Ok(out)
}

fn require_optional_table<'a>(
    doc: &'a BTreeMap<String, TomlVal>,
    key: &str,
    ctx: &Path,
) -> Result<&'a BTreeMap<String, TomlVal>, String> {
    static EMPTY: BTreeMap<String, TomlVal> = BTreeMap::new();
    match doc.get(key) {
        None => Ok(&EMPTY),
        Some(TomlVal::Table(t)) => Ok(t),
        Some(_) => Err(format!("{}: [{}] must be a TOML table", ctx.display(), key)),
    }
}

#[derive(Clone, Debug)]
struct SubstrateSpec {
    id: String,
    pkg_manager: String,
    arch: String,
    suite: String,
    verified_snapshot: String,
    index_sha256: Option<String>,
    exclude_packages: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ManagedFileSpec {
    source: String,
    source_abs: PathBuf,
    target: String,
    mode: String,
    mode_bits: u32,
    strategy: String,
    owner_block: String,
    sha256: String,
    substrates: Vec<String>,
    when_blocks: Vec<String>,
    unless_blocks: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct BlockPackagesSpec {
    install: Vec<String>,
    pin: BTreeMap<String, String>,
    exclude: Vec<String>,
}

#[derive(Clone, Debug)]
struct BlockSpec {
    id: String,
    category: String,
    summary: String,
    substrates: Vec<String>,
    min_kernel_abi: u64,
    requires: Vec<String>,
    recommends: Vec<String>,
    conflicts: Vec<String>,
    packages: BTreeMap<String, BlockPackagesSpec>,
    files: Vec<ManagedFileSpec>,
    services_enable: Vec<String>,
    cmdline_append: Vec<String>,
    estimated_mb: u64,
}

#[derive(Clone, Debug)]
struct ResolvedProfile {
    name: String,
    display_name: String,
    substrate: SubstrateSpec,
    kernel_channel: String,
    keep_generations: Option<u8>,
    auto_rollback: bool,
    boot_tries: u8,
    confirm_mode: String,
    gui_confirm_grace_secs: Option<u64>,
    userspace_channel: String,
    recommends: bool,
    resolved_blocks: Vec<String>,
    disabled_blocks: Vec<String>,
    packages: Vec<String>,
    package_requesters: BTreeMap<String, Vec<String>>,
    package_pins: BTreeMap<String, String>,
    profile_pins: BTreeMap<String, String>,
    extra_install: Vec<String>,
    profile_exclude: Vec<String>,
    managed_files: Vec<ManagedFileSpec>,
    enabled_services: Vec<String>,
    cmdline_append: Vec<String>,
    system_section: BTreeMap<String, TomlVal>,
}

struct Registry {
    root: PathBuf,
    substrates: BTreeMap<String, SubstrateSpec>,
    blocks: BTreeMap<String, BlockSpec>,
}

impl Registry {
    pub(crate) fn load(registry_dir: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(registry_dir).map_err(|e| {
            format!(
                "failed to open registry directory {}: {}",
                registry_dir.display(),
                e
            )
        })?;
        let mut reg = Self {
            root,
            substrates: BTreeMap::new(),
            blocks: BTreeMap::new(),
        };
        reg.load_substrates()?;
        reg.load_blocks()?;
        Ok(reg)
    }

    fn load_substrates(&mut self) -> Result<(), String> {
        let sub_dir = self.root.join("substrates");
        let mut paths = list_toml_files(&sub_dir)?;
        paths.sort();
        for path in paths {
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {}", path.display(), e))?;
            let doc = parse_toml(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
            require_schema_v1(&doc, &path)?;
            let sub = require_optional_table(&doc, "substrate", &path)?;
            let up = require_optional_table(&doc, "upstream", &path)?;
            let pol = require_optional_table(&doc, "policy", &path)?;

            let sid = require_str(sub, "id", &path)?;
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if !is_valid_id(&sid, 32) || sid != stem {
                return Err(format!(
                    "{}: substrate id {:?} invalid or mismatches filename {:?}",
                    path.display(),
                    sid,
                    stem
                ));
            }
            let libc = require_str(sub, "libc", &path)?;
            if !VALID_LIBCS.contains(&libc.as_str()) {
                return Err(format!("{}: unsupported libc {:?}", path.display(), libc));
            }
            let pkg_manager = require_str(sub, "pkg_manager", &path)?;
            if !VALID_PKG_MANAGERS.contains(&pkg_manager.as_str()) {
                return Err(format!(
                    "{}: unsupported pkg_manager {:?}",
                    path.display(),
                    pkg_manager
                ));
            }
            let index_sha256 = match up.get("index_sha256") {
                None => None,
                Some(TomlVal::Str(s))
                    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    Some(s.to_ascii_lowercase())
                }
                _ => {
                    return Err(format!(
                        "{}: upstream.index_sha256 must be 64-hex string",
                        path.display()
                    ));
                }
            };
            let exclude_packages: BTreeSet<String> =
                require_str_list(pol, "exclude_packages", &path, true)?
                    .into_iter()
                    .collect();

            let _display_name = require_str(sub, "display_name", &path)?;
            self.substrates.insert(
                sid.clone(),
                SubstrateSpec {
                    id: sid,
                    pkg_manager,
                    arch: require_str(sub, "arch", &path)?,
                    suite: require_str(up, "suite", &path)?,
                    verified_snapshot: require_str(up, "verified_snapshot", &path)?,
                    index_sha256,
                    exclude_packages,
                },
            );
        }
        if self.substrates.is_empty() {
            return Err(format!("no substrates found in {}", sub_dir.display()));
        }
        Ok(())
    }

    fn load_blocks(&mut self) -> Result<(), String> {
        let blk_dir = self.root.join("blocks");
        let mut paths = list_toml_files(&blk_dir)?;
        paths.sort();

        for path in paths {
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {}", path.display(), e))?;
            let doc = parse_toml(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
            require_schema_v1(&doc, &path)?;
            let blk = require_optional_table(&doc, "block", &path)?;
            let compat = require_optional_table(&doc, "compatibility", &path)?;

            let bid = require_str(blk, "id", &path)?;
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if !is_valid_block_id(&bid) || bid != stem {
                return Err(format!(
                    "{}: block id {:?} invalid or mismatches filename {:?}",
                    path.display(),
                    bid,
                    stem
                ));
            }
            let category = require_str(blk, "category", &path)?;
            if !VALID_CATEGORIES.contains(&category.as_str()) {
                return Err(format!(
                    "{}: invalid category {:?}",
                    path.display(),
                    category
                ));
            }
            let summary = require_str(blk, "summary", &path)?;
            let substrates = require_str_list(compat, "substrates", &path, false)?;
            for s in &substrates {
                if !self.substrates.contains_key(s) {
                    return Err(format!(
                        "{}: unknown substrate {:?} in compatibility.substrates",
                        path.display(),
                        s
                    ));
                }
            }
            let min_kernel_abi = match compat.get("min_kernel_abi") {
                None => 1,
                Some(TomlVal::Int(n)) if *n >= 1 => *n as u64,
                _ => {
                    return Err(format!(
                        "{}: min_kernel_abi must be positive integer",
                        path.display()
                    ));
                }
            };
            let requires = require_str_list(compat, "requires", &path, true)?;
            let recommends = require_str_list(compat, "recommends", &path, true)?;
            let conflicts = require_str_list(compat, "conflicts", &path, true)?;

            let pkgs_tbl = require_optional_table(&doc, "packages", &path)?;
            let mut packages = BTreeMap::new();
            for (sub_key, sub_val) in pkgs_tbl {
                if !self.substrates.contains_key(sub_key) {
                    return Err(format!(
                        "{}: [packages.{}] references unknown substrate",
                        path.display(),
                        sub_key
                    ));
                }
                let Some(sub_map) = sub_val.as_table() else {
                    return Err(format!(
                        "{}: [packages.{}] must be a table",
                        path.display(),
                        sub_key
                    ));
                };
                let install = require_str_list(sub_map, "install", &path, true)?;
                let exclude = require_str_list(sub_map, "exclude", &path, true)?;
                let pin_tbl = require_optional_table(sub_map, "pin", &path)?;
                let mut pin = BTreeMap::new();
                for (pk, pv) in pin_tbl {
                    let Some(ver) = pv.as_str() else {
                        return Err(format!(
                            "{}: [packages.{}.pin] must map package -> version string",
                            path.display(),
                            sub_key
                        ));
                    };
                    pin.insert(pk.clone(), ver.to_string());
                }
                packages.insert(
                    sub_key.clone(),
                    BlockPackagesSpec {
                        install,
                        pin,
                        exclude,
                    },
                );
            }

            let mut managed_files = Vec::new();
            let mut seen_by_sub: BTreeMap<String, BTreeMap<String, Vec<ManagedFileSpec>>> =
                BTreeMap::new();
            if let Some(files_val) = doc.get("files") {
                let Some(entries) = files_val.as_arr() else {
                    return Err(format!("{}: [[files]] must be an array", path.display()));
                };
                for entry_val in entries {
                    let Some(entry) = entry_val.as_table() else {
                        return Err(format!(
                            "{}: each [[files]] entry must be a table",
                            path.display()
                        ));
                    };
                    let source = require_str(entry, "source", &path)?;
                    let source_abs = resolve_overlay_source(&self.root, &source, &path)?;
                    let target =
                        normalize_target_path(&require_str(entry, "target", &path)?, &path)?;
                    let file_subs = if entry.contains_key("substrates") {
                        let list = require_str_list(entry, "substrates", &path, false)?;
                        if list.is_empty() {
                            return Err(format!(
                                "{}: [[files]].substrates must not be empty",
                                path.display()
                            ));
                        }
                        for fs_id in &list {
                            if !substrates.contains(fs_id) {
                                return Err(format!(
                                    "{}: [[files]].substrates {:?} not in compatibility.substrates",
                                    path.display(),
                                    fs_id
                                ));
                            }
                        }
                        list
                    } else {
                        Vec::new()
                    };
                    let when_blocks = require_str_list(entry, "when_blocks", &path, true)?;
                    let unless_blocks = require_str_list(entry, "unless_blocks", &path, true)?;
                    if when_blocks.iter().any(|w| unless_blocks.contains(w)) {
                        return Err(format!(
                            "{}: [[files]] for {:?} has overlapping when_blocks/unless_blocks",
                            path.display(),
                            target
                        ));
                    }
                    let mode_raw = require_str(entry, "mode", &path)?;
                    let mode_bits = parse_octal_mode(&mode_raw, &path)?;
                    let mode = format!("{:04o}", mode_bits);
                    let strategy = match entry.get("strategy") {
                        None => "if-unmodified".to_string(),
                        Some(TomlVal::Str(s)) if VALID_STRATEGIES.contains(&s.as_str()) => {
                            s.clone()
                        }
                        _ => {
                            return Err(format!("{}: invalid [[files]].strategy", path.display()));
                        }
                    };
                    let sha256 = sha256_file_hex(&source_abs)?;
                    let mf = ManagedFileSpec {
                        source,
                        source_abs,
                        target: target.clone(),
                        mode,
                        mode_bits,
                        strategy,
                        owner_block: bid.clone(),
                        sha256,
                        substrates: file_subs.clone(),
                        when_blocks,
                        unless_blocks,
                    };
                    let effective_subs = if file_subs.is_empty() {
                        &substrates
                    } else {
                        &file_subs
                    };
                    for fs_id in effective_subs {
                        let prior = seen_by_sub
                            .entry(fs_id.clone())
                            .or_default()
                            .entry(target.clone())
                            .or_default();
                        for prev in prior.iter() {
                            let disjoint = prev
                                .when_blocks
                                .iter()
                                .any(|b| mf.unless_blocks.contains(b))
                                || prev
                                    .unless_blocks
                                    .iter()
                                    .any(|b| mf.when_blocks.contains(b));
                            if !disjoint {
                                return Err(format!(
                                    "{}: duplicate [[files]] target {:?} for substrate {:?}",
                                    path.display(),
                                    target,
                                    fs_id
                                ));
                            }
                        }
                        prior.push(mf.clone());
                    }
                    managed_files.push(mf);
                }
            }

            let svc_tbl = require_optional_table(&doc, "services", &path)?;
            let services_enable = require_str_list(svc_tbl, "enable", &path, true)?;
            let boot_tbl = require_optional_table(&doc, "boot", &path)?;
            let cmdline_append = require_str_list(boot_tbl, "cmdline_append", &path, true)?;
            for tok in &cmdline_append {
                if tok
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || !(0x20..=0x7e).contains(&b))
                {
                    return Err(format!(
                        "{}: invalid boot.cmdline_append token {:?}",
                        path.display(),
                        tok
                    ));
                }
            }
            let sizing_tbl = require_optional_table(&doc, "sizing", &path)?;
            let estimated_mb = match sizing_tbl.get("estimated_mb") {
                None => 0,
                Some(TomlVal::Int(n)) if *n >= 0 => *n as u64,
                _ => {
                    return Err(format!(
                        "{}: sizing.estimated_mb must be non-negative int",
                        path.display()
                    ));
                }
            };

            self.blocks.insert(
                bid.clone(),
                BlockSpec {
                    id: bid,
                    category,
                    summary,
                    substrates,
                    min_kernel_abi,
                    requires,
                    recommends,
                    conflicts,
                    packages,
                    files: managed_files,
                    services_enable,
                    cmdline_append,
                    estimated_mb,
                },
            );
        }

        // Cross-reference validation and acyclic `requires` check.
        for (bid, blk) in &self.blocks {
            for dep in blk
                .requires
                .iter()
                .chain(blk.recommends.iter())
                .chain(blk.conflicts.iter())
            {
                if !self.blocks.contains_key(dep) {
                    return Err(format!(
                        "block {:?} references unknown block {:?}",
                        bid, dep
                    ));
                }
                if dep == bid {
                    return Err(format!("block {:?} cannot reference itself", bid));
                }
            }
            for mf in &blk.files {
                for cond in mf.when_blocks.iter().chain(mf.unless_blocks.iter()) {
                    if !self.blocks.contains_key(cond) {
                        return Err(format!(
                            "block {:?} file {:?} references unknown block {:?}",
                            bid, mf.target, cond
                        ));
                    }
                }
            }
        }

        let mut visit_state: BTreeMap<String, u8> = BTreeMap::new();
        for bid in self.blocks.keys() {
            let mut stack = vec![bid.clone()];
            self.check_requires_acyclic(bid, &mut visit_state, &mut stack)?;
        }
        Ok(())
    }

    fn check_requires_acyclic(
        &self,
        node: &str,
        state: &mut BTreeMap<String, u8>,
        stack: &mut Vec<String>,
    ) -> Result<(), String> {
        match state.get(node).copied().unwrap_or(0) {
            2 => return Ok(()),
            1 => {
                return Err(format!(
                    "cyclic block requires dependency detected: {}",
                    stack.join(" -> ")
                ));
            }
            _ => {}
        }
        state.insert(node.to_string(), 1);
        if let Some(blk) = self.blocks.get(node) {
            for req in &blk.requires {
                stack.push(req.clone());
                self.check_requires_acyclic(req, state, stack)?;
                stack.pop();
            }
        }
        state.insert(node.to_string(), 2);
        Ok(())
    }

    fn load_doc_with_extends(
        &self,
        doc: BTreeMap<String, TomlVal>,
        ctx: &Path,
        seen: &mut BTreeSet<PathBuf>,
    ) -> Result<BTreeMap<String, TomlVal>, String> {
        require_schema_v1(&doc, ctx)?;
        let meta = require_optional_table(&doc, "meta", ctx)?;
        let Some(ext_val) = meta.get("extends") else {
            return Ok(doc);
        };
        let Some(extends) = ext_val.as_str() else {
            return Err(format!("{}: meta.extends must be a string", ctx.display()));
        };
        if extends.is_empty() || extends.starts_with('/') || extends.contains('\\') {
            return Err(format!(
                "{}: invalid meta.extends path {:?}",
                ctx.display(),
                extends
            ));
        }
        let parent_path = fs::canonicalize(self.root.join(extends)).map_err(|e| {
            format!(
                "{}: meta.extends target {:?} not found: {}",
                ctx.display(),
                extends,
                e
            )
        })?;
        if !parent_path.starts_with(&self.root) {
            return Err(format!(
                "{}: meta.extends {:?} escapes registry directory",
                ctx.display(),
                extends
            ));
        }
        if !seen.insert(parent_path.clone()) {
            return Err(format!(
                "{}: cyclic meta.extends detected at {}",
                ctx.display(),
                parent_path.display()
            ));
        }
        let parent_text = fs::read_to_string(&parent_path)
            .map_err(|e| format!("failed reading {}: {}", parent_path.display(), e))?;
        let parent_raw =
            parse_toml(&parent_text).map_err(|e| format!("{}: {}", parent_path.display(), e))?;
        let parent = self.load_doc_with_extends(parent_raw, &parent_path, seen)?;

        let mut merged: BTreeMap<String, TomlVal> = BTreeMap::new();
        merged.insert("schema_version".to_string(), TomlVal::Int(1));

        for section in &["meta", "kernel", "userspace", "image", "system"] {
            let p_sec = require_optional_table(&parent, section, &parent_path)?;
            let c_sec = require_optional_table(&doc, section, ctx)?;
            let mut m_sec = deep_merge_tables(p_sec, c_sec);
            if *section == "meta" {
                m_sec.remove("extends");
            }
            if !m_sec.is_empty() {
                merged.insert((*section).to_string(), TomlVal::Table(m_sec));
            }
        }

        let p_blk = require_optional_table(&parent, "blocks", &parent_path)?;
        let c_blk = require_optional_table(&doc, "blocks", ctx)?;
        let p_enable = require_str_list(p_blk, "enable", &parent_path, true)?;
        let c_enable = require_str_list(c_blk, "enable", ctx, true)?;
        let p_disable = require_str_list(p_blk, "disable", &parent_path, true)?;
        let c_disable = require_str_list(c_blk, "disable", ctx, true)?;

        let c_enable_set: BTreeSet<String> = c_enable.iter().cloned().collect();
        let c_disable_set: BTreeSet<String> = c_disable.iter().cloned().collect();
        let mut enable_merged = Vec::new();
        for b in p_enable.into_iter().chain(c_enable) {
            if !enable_merged.contains(&b) {
                enable_merged.push(b);
            }
        }
        let mut disable_merged = Vec::new();
        for b in p_disable {
            if (!c_enable_set.contains(&b) || c_disable_set.contains(&b))
                && !disable_merged.contains(&b)
            {
                disable_merged.push(b);
            }
        }
        for b in c_disable {
            if !disable_merged.contains(&b) {
                disable_merged.push(b);
            }
        }
        let mut blk_out = BTreeMap::new();
        blk_out.insert(
            "enable".to_string(),
            TomlVal::Arr(enable_merged.into_iter().map(TomlVal::Str).collect()),
        );
        blk_out.insert(
            "disable".to_string(),
            TomlVal::Arr(disable_merged.into_iter().map(TomlVal::Str).collect()),
        );
        merged.insert("blocks".to_string(), TomlVal::Table(blk_out));

        let p_pkg = require_optional_table(&parent, "packages", &parent_path)?;
        let c_pkg = require_optional_table(&doc, "packages", ctx)?;
        let mut extra_merged = Vec::new();
        for p in require_str_list(p_pkg, "extra_install", &parent_path, true)?
            .into_iter()
            .chain(require_str_list(c_pkg, "extra_install", ctx, true)?)
        {
            if !extra_merged.contains(&p) {
                extra_merged.push(p);
            }
        }
        let mut excl_merged = Vec::new();
        for p in require_str_list(p_pkg, "exclude", &parent_path, true)?
            .into_iter()
            .chain(require_str_list(c_pkg, "exclude", ctx, true)?)
        {
            if !excl_merged.contains(&p) {
                excl_merged.push(p);
            }
        }
        let p_pin = require_optional_table(p_pkg, "pin", &parent_path)?;
        let c_pin = require_optional_table(c_pkg, "pin", ctx)?;
        let pin_merged = deep_merge_tables(p_pin, c_pin);
        if !extra_merged.is_empty() || !excl_merged.is_empty() || !pin_merged.is_empty() {
            let mut pkg_out = BTreeMap::new();
            pkg_out.insert(
                "extra_install".to_string(),
                TomlVal::Arr(extra_merged.into_iter().map(TomlVal::Str).collect()),
            );
            pkg_out.insert(
                "exclude".to_string(),
                TomlVal::Arr(excl_merged.into_iter().map(TomlVal::Str).collect()),
            );
            if !pin_merged.is_empty() {
                pkg_out.insert("pin".to_string(), TomlVal::Table(pin_merged));
            }
            merged.insert("packages".to_string(), TomlVal::Table(pkg_out));
        }

        Ok(merged)
    }

    fn resolve_config_file(
        &self,
        config_path: &Path,
        kernel_abi_level: u64,
    ) -> Result<ResolvedProfile, String> {
        let text = fs::read_to_string(config_path)
            .map_err(|e| format!("failed reading {}: {}", config_path.display(), e))?;
        let raw_doc = parse_toml(&text).map_err(|e| format!("{}: {}", config_path.display(), e))?;
        self.resolve_doc(raw_doc, config_path, kernel_abi_level)
    }

    fn resolve_doc(
        &self,
        raw_doc: BTreeMap<String, TomlVal>,
        ctx: &Path,
        kernel_abi_level: u64,
    ) -> Result<ResolvedProfile, String> {
        self.resolve_doc_inner(raw_doc, ctx, kernel_abi_level, kernel_abi_level)
    }

    fn resolve_doc_inner(
        &self,
        raw_doc: BTreeMap<String, TomlVal>,
        ctx: &Path,
        explicit_abi_level: u64,
        recommends_abi_level: u64,
    ) -> Result<ResolvedProfile, String> {
        let mut seen = BTreeSet::new();
        if let Ok(canon) = fs::canonicalize(ctx) {
            seen.insert(canon);
        }
        let doc = self.load_doc_with_extends(raw_doc, ctx, &mut seen)?;

        let meta = require_optional_table(&doc, "meta", ctx)?;
        let kernel_tbl = require_optional_table(&doc, "kernel", ctx)?;
        let us_tbl = require_optional_table(&doc, "userspace", ctx)?;
        let blk_tbl = require_optional_table(&doc, "blocks", ctx)?;
        let pkg_tbl = require_optional_table(&doc, "packages", ctx)?;
        let sys_tbl = require_optional_table(&doc, "system", ctx)?;

        let name = require_str(meta, "name", ctx)?;
        if !is_valid_id(&name, 64) {
            return Err(format!("{}: invalid meta.name {:?}", ctx.display(), name));
        }
        let display_name = match meta.get("display_name") {
            None => name.clone(),
            Some(TomlVal::Str(s)) if !s.trim().is_empty() => s.clone(),
            _ => {
                return Err(format!(
                    "{}: meta.display_name must be a non-empty string",
                    ctx.display()
                ));
            }
        };

        let kernel_channel = match kernel_tbl.get("channel") {
            None => "rolling".to_string(),
            Some(TomlVal::Str(s)) if VALID_KERNEL_CHANNELS.contains(&s.as_str()) => s.clone(),
            _ => {
                return Err(format!("{}: invalid kernel.channel", ctx.display()));
            }
        };
        let keep_generations = match kernel_tbl.get("keep_generations") {
            None => None,
            Some(TomlVal::Int(n)) if (1..=16).contains(n) => Some(*n as u8),
            _ => {
                return Err(format!(
                    "{}: kernel.keep_generations must be integer 1..=16",
                    ctx.display()
                ));
            }
        };
        let auto_rollback = match kernel_tbl.get("auto_rollback") {
            None => true,
            Some(TomlVal::Bool(b)) => *b,
            _ => {
                return Err(format!(
                    "{}: kernel.auto_rollback must be bool",
                    ctx.display()
                ));
            }
        };
        let boot_tries = match kernel_tbl.get("boot_tries") {
            None => 3,
            Some(TomlVal::Int(n)) if (1..=9).contains(n) => *n as u8,
            _ => {
                return Err(format!(
                    "{}: kernel.boot_tries must be integer 1..=9",
                    ctx.display()
                ));
            }
        };
        let confirm_mode = match kernel_tbl.get("confirm_mode") {
            None => "auto".to_string(),
            Some(TomlVal::Str(s)) if VALID_CONFIRM_MODES.contains(&s.as_str()) => s.clone(),
            _ => {
                return Err(format!("{}: invalid kernel.confirm_mode", ctx.display()));
            }
        };
        let gui_confirm_grace_secs = match kernel_tbl.get("gui_confirm_grace_secs") {
            None => None,
            Some(TomlVal::Int(n)) if (0..=60).contains(n) => Some(*n as u64),
            _ => {
                return Err(format!(
                    "{}: kernel.gui_confirm_grace_secs must be integer 0..=60",
                    ctx.display()
                ));
            }
        };

        let sub_id = require_str(us_tbl, "substrate", ctx)?;
        let substrate = self.substrates.get(&sub_id).cloned().ok_or_else(|| {
            format!(
                "{}: unknown userspace.substrate {:?}",
                ctx.display(),
                sub_id
            )
        })?;
        let userspace_channel = match us_tbl.get("channel") {
            None => "verified".to_string(),
            Some(TomlVal::Str(s)) if VALID_USERSPACE_CHANNELS.contains(&s.as_str()) => s.clone(),
            _ => {
                return Err(format!("{}: invalid userspace.channel", ctx.display()));
            }
        };
        let recommends = match us_tbl.get("recommends") {
            None => false,
            Some(TomlVal::Bool(b)) => *b,
            _ => {
                return Err(format!(
                    "{}: userspace.recommends must be bool",
                    ctx.display()
                ));
            }
        };

        let enable_raw = require_str_list(blk_tbl, "enable", ctx, false)?;
        let disable_list = require_str_list(blk_tbl, "disable", ctx, true)?;
        let disable_set: BTreeSet<String> = disable_list.into_iter().collect();

        for bid in enable_raw.iter().chain(disable_set.iter()) {
            if !self.blocks.contains_key(bid) {
                return Err(format!("{}: unknown block {:?}", ctx.display(), bid));
            }
        }
        let roots: Vec<String> = enable_raw
            .into_iter()
            .filter(|b| !disable_set.contains(b))
            .collect();
        if roots.is_empty() {
            return Err(format!(
                "{}: no enabled blocks remain after applying disable list",
                ctx.display()
            ));
        }

        // 1. Expand required blocks strictly.
        let mut resolved_order: Vec<String> = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        for root in &roots {
            self.expand_required(
                root,
                false,
                &substrate.id,
                explicit_abi_level,
                &disable_set,
                &mut visited,
                &mut resolved_order,
                ctx,
            )?;
        }

        for bid in &resolved_order {
            let blk = &self.blocks[bid];
            for conf in &blk.conflicts {
                if visited.contains(conf) {
                    return Err(format!(
                        "{}: conflicting blocks enabled together: {:?} conflicts with {:?}",
                        ctx.display(),
                        bid,
                        conf
                    ));
                }
            }
        }

        // 2. Expand optional `recommends` if compatible and conflict-free.
        if recommends {
            let mut idx = 0;
            while idx < resolved_order.len() {
                let cur_id = resolved_order[idx].clone();
                idx += 1;
                let recs = self.blocks[&cur_id].recommends.clone();
                for rec in recs {
                    if visited.contains(&rec) {
                        continue;
                    }
                    let mut seen_local = BTreeSet::new();
                    let mut closure = Vec::new();
                    if !self.collect_rec_closure(
                        &rec,
                        &substrate.id,
                        recommends_abi_level,
                        &disable_set,
                        &visited,
                        &mut seen_local,
                        &mut closure,
                    ) {
                        continue;
                    }
                    let mut candidate_set = visited.clone();
                    for c in &closure {
                        candidate_set.insert(c.clone());
                    }
                    let mut conflict = false;
                    for c in &closure {
                        if self.blocks[c]
                            .conflicts
                            .iter()
                            .any(|cf| candidate_set.contains(cf))
                        {
                            conflict = true;
                            break;
                        }
                    }
                    if !conflict {
                        for existing in &visited {
                            if self.blocks[existing]
                                .conflicts
                                .iter()
                                .any(|cf| closure.contains(cf))
                            {
                                conflict = true;
                                break;
                            }
                        }
                    }
                    if conflict {
                        continue;
                    }
                    for c in closure {
                        if visited.insert(c.clone()) {
                            resolved_order.push(c);
                        }
                    }
                }
            }
        }

        // 3. Package resolution.
        let extra_install = require_str_list(pkg_tbl, "extra_install", ctx, true)?;
        let profile_exclude = require_str_list(pkg_tbl, "exclude", ctx, true)?;
        let mut excluded: BTreeSet<String> = substrate.exclude_packages.clone();
        for p in &profile_exclude {
            excluded.insert(p.clone());
        }
        for bid in &resolved_order {
            if let Some(bp) = self.blocks[bid].packages.get(&substrate.id) {
                for p in &bp.exclude {
                    excluded.insert(p.clone());
                }
            }
        }

        let mut pkg_order: Vec<String> = Vec::new();
        let mut pkg_req: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut pkg_pins: BTreeMap<String, String> = BTreeMap::new();

        let mut add_pkg = |pkg_name: &str, requester: &str| -> Result<(), String> {
            if !is_valid_pkg_name(pkg_name) {
                return Err(format!(
                    "{}: invalid package name {:?}",
                    ctx.display(),
                    pkg_name
                ));
            }
            if excluded.contains(pkg_name) {
                return Ok(());
            }
            if let Some(reqs) = pkg_req.get_mut(pkg_name) {
                if !reqs.iter().any(|r| r == requester) {
                    reqs.push(requester.to_string());
                }
            } else {
                pkg_order.push(pkg_name.to_string());
                pkg_req.insert(pkg_name.to_string(), vec![requester.to_string()]);
            }
            Ok(())
        };

        for bid in &resolved_order {
            if let Some(bp) = self.blocks[bid].packages.get(&substrate.id) {
                for p in &bp.install {
                    add_pkg(p, bid)?;
                }
                for (p, ver) in &bp.pin {
                    if !is_valid_pkg_name(p) {
                        return Err(format!(
                            "{}: invalid pinned package name {:?}",
                            ctx.display(),
                            p
                        ));
                    }
                    if let Some(prev) = pkg_pins.get(p) {
                        if prev != ver {
                            return Err(format!(
                                "{}: conflicting version pins for {:?}: {:?} vs {:?}",
                                ctx.display(),
                                p,
                                prev,
                                ver
                            ));
                        }
                    } else {
                        pkg_pins.insert(p.clone(), ver.clone());
                    }
                }
            }
        }
        for p in &extra_install {
            add_pkg(p, "system.extra")?;
        }
        let raw_profile_pins = require_optional_table(pkg_tbl, "pin", ctx)?;
        let mut profile_pins: BTreeMap<String, String> = BTreeMap::new();
        for (p, pv) in raw_profile_pins {
            if !is_valid_pkg_name(p) {
                return Err(format!(
                    "{}: invalid pinned package name {:?}",
                    ctx.display(),
                    p
                ));
            }
            let Some(ver) = pv.as_str() else {
                return Err(format!(
                    "{}: [packages.pin] must map package -> version string",
                    ctx.display()
                ));
            };
            if ver.is_empty() || ver.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!(
                    "{}: invalid pin version {:?} for package {:?}",
                    ctx.display(),
                    ver,
                    p
                ));
            }
            if let Some(prev) = pkg_pins.get(p) {
                if prev != ver {
                    return Err(format!(
                        "{}: conflicting version pins for {:?}: {:?} vs {:?}",
                        ctx.display(),
                        p,
                        prev,
                        ver
                    ));
                }
            } else {
                pkg_pins.insert(p.clone(), ver.to_string());
            }
            profile_pins.insert(p.clone(), ver.to_string());
        }

        // 4. Managed files (filtered by substrate + when_blocks/unless_blocks).
        let mut managed_files = Vec::new();
        let mut target_owners: BTreeMap<String, String> = BTreeMap::new();
        for bid in &resolved_order {
            for mf in &self.blocks[bid].files {
                if !mf.substrates.is_empty() && !mf.substrates.contains(&substrate.id) {
                    continue;
                }
                if !mf.when_blocks.is_empty() && !mf.when_blocks.iter().all(|b| visited.contains(b))
                {
                    continue;
                }
                if !mf.unless_blocks.is_empty()
                    && mf.unless_blocks.iter().any(|b| visited.contains(b))
                {
                    continue;
                }
                if let Some(prev_owner) = target_owners.get(&mf.target) {
                    return Err(format!(
                        "{}: conflicting managed file target {:?} claimed by both {:?} and {:?}",
                        ctx.display(),
                        mf.target,
                        prev_owner,
                        bid
                    ));
                }
                target_owners.insert(mf.target.clone(), bid.clone());
                managed_files.push(mf.clone());
            }
        }

        // 5. Services & boot cmdline tokens.
        let mut services = Vec::new();
        let mut cmdline_append = Vec::new();
        for bid in &resolved_order {
            let blk = &self.blocks[bid];
            for svc in &blk.services_enable {
                if !services.contains(svc) {
                    services.push(svc.clone());
                }
            }
            for tok in &blk.cmdline_append {
                if !cmdline_append.contains(tok) {
                    cmdline_append.push(tok.clone());
                }
            }
        }
        let appended_len = if cmdline_append.is_empty() {
            0
        } else {
            1 + cmdline_append.join(" ").len()
        };
        if TYPICAL_BASE_CMDLINE_RESERVE + appended_len > MAX_CMDLINE_BYTES {
            return Err(format!(
                "{}: combined boot.cmdline_append ({} bytes) exceeds 256-byte BootInfo budget",
                ctx.display(),
                appended_len
            ));
        }

        Ok(ResolvedProfile {
            name,
            display_name,
            substrate,
            kernel_channel,
            keep_generations,
            auto_rollback,
            boot_tries,
            confirm_mode,
            gui_confirm_grace_secs,
            userspace_channel,
            recommends,
            resolved_blocks: resolved_order,
            disabled_blocks: disable_set.into_iter().collect(),
            packages: pkg_order,
            package_requesters: pkg_req,
            package_pins: pkg_pins,
            profile_pins,
            extra_install,
            profile_exclude,
            managed_files,
            enabled_services: services,
            cmdline_append,
            system_section: sys_tbl.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_required(
        &self,
        bid: &str,
        via_require: bool,
        substrate_id: &str,
        kernel_abi_level: u64,
        disable_set: &BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<String>,
        ctx: &Path,
    ) -> Result<(), String> {
        if visited.contains(bid) {
            return Ok(());
        }
        if disable_set.contains(bid) {
            if via_require {
                return Err(format!(
                    "{}: block {:?} is disabled but required by another enabled block",
                    ctx.display(),
                    bid
                ));
            }
            return Ok(());
        }
        let blk = &self.blocks[bid];
        if !blk.substrates.iter().any(|s| s == substrate_id) {
            return Err(format!(
                "{}: block {:?} does not support substrate {:?}",
                ctx.display(),
                bid,
                substrate_id
            ));
        }
        if blk.min_kernel_abi > kernel_abi_level {
            return Err(format!(
                "{}: block {:?} requires min_kernel_abi={}, exceeding kernel_abi_level={}",
                ctx.display(),
                bid,
                blk.min_kernel_abi,
                kernel_abi_level
            ));
        }
        for req in &blk.requires {
            self.expand_required(
                req,
                true,
                substrate_id,
                kernel_abi_level,
                disable_set,
                visited,
                out,
                ctx,
            )?;
        }
        visited.insert(bid.to_string());
        out.push(bid.to_string());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_rec_closure(
        &self,
        bid: &str,
        substrate_id: &str,
        kernel_abi_level: u64,
        disable_set: &BTreeSet<String>,
        visited: &BTreeSet<String>,
        seen_local: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) -> bool {
        if visited.contains(bid) || seen_local.contains(bid) {
            return true;
        }
        if disable_set.contains(bid) {
            return false;
        }
        let Some(blk) = self.blocks.get(bid) else {
            return false;
        };
        if !blk.substrates.iter().any(|s| s == substrate_id)
            || blk.min_kernel_abi > kernel_abi_level
        {
            return false;
        }
        seen_local.insert(bid.to_string());
        for req in &blk.requires {
            if !self.collect_rec_closure(
                req,
                substrate_id,
                kernel_abi_level,
                disable_set,
                visited,
                seen_local,
                out,
            ) {
                return false;
            }
        }
        out.push(bid.to_string());
        true
    }
}

fn list_toml_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed reading {}: {}", dir.display(), e))?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("error listing {}: {}", dir.display(), e))?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("toml") && path.is_file() {
            out.push(path);
        }
    }
    Ok(out)
}

fn deep_merge_tables(
    base: &BTreeMap<String, TomlVal>,
    override_tbl: &BTreeMap<String, TomlVal>,
) -> BTreeMap<String, TomlVal> {
    let mut out = base.clone();
    for (k, v) in override_tbl {
        if let (Some(TomlVal::Table(b_sub)), TomlVal::Table(o_sub)) = (out.get(k), v) {
            let merged_sub = deep_merge_tables(b_sub, o_sub);
            out.insert(k.clone(), TomlVal::Table(merged_sub));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

// ============================================================================
// System TOML Rendering (round-trip safe)
// ============================================================================

fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key.to_string()
    } else {
        json_escape(key)
    }
}

fn format_toml_val(val: &TomlVal) -> String {
    match val {
        TomlVal::Str(s) => json_escape(s),
        TomlVal::Int(n) => n.to_string(),
        TomlVal::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        TomlVal::Arr(arr) => {
            let items: Vec<String> = arr.iter().map(format_toml_val).collect();
            format!("[{}]", items.join(", "))
        }
        TomlVal::Table(tbl) => {
            let items: Vec<String> = tbl
                .iter()
                .map(|(k, v)| format!("{} = {}", format_toml_key(k), format_toml_val(v)))
                .collect();
            format!("{{ {} }}", items.join(", "))
        }
    }
}

fn emit_toml_table(lines: &mut Vec<String>, header: &[String], tbl: &BTreeMap<String, TomlVal>) {
    let mut scalars = Vec::new();
    let mut subtables = Vec::new();
    for (k, v) in tbl {
        if let TomlVal::Table(sub) = v {
            subtables.push((k, sub));
        } else {
            scalars.push((k, v));
        }
    }
    if !scalars.is_empty() || subtables.is_empty() {
        let hdr: Vec<String> = header.iter().map(|h| format_toml_key(h)).collect();
        lines.push(String::new());
        lines.push(format!("[{}]", hdr.join(".")));
        for (k, v) in scalars {
            lines.push(format!("{} = {}", format_toml_key(k), format_toml_val(v)));
        }
    }
    for (k, sub) in subtables {
        let mut next = header.to_vec();
        next.push(k.clone());
        emit_toml_table(lines, &next, sub);
    }
}

fn render_system_toml(profile: &ResolvedProfile) -> String {
    let mut lines = vec![
        "# Nilix OS Declarative System Configuration (managed by nilixctl)".to_string(),
        "schema_version = 1".to_string(),
        String::new(),
        "[meta]".to_string(),
        format!("name = {}", json_escape(&profile.name)),
        format!("display_name = {}", json_escape(&profile.display_name)),
        String::new(),
        "[kernel]".to_string(),
        format!("channel = {}", json_escape(&profile.kernel_channel)),
    ];
    if let Some(kg) = profile.keep_generations {
        lines.push(format!("keep_generations = {}", kg));
    } else {
        lines.push(
            "# keep_generations is derived dynamically from the installed ESP capacity".to_string(),
        );
    }
    lines.push(format!(
        "auto_rollback = {}",
        if profile.auto_rollback {
            "true"
        } else {
            "false"
        }
    ));
    lines.push(format!("boot_tries = {}", profile.boot_tries));
    lines.push(format!(
        "confirm_mode = {}",
        json_escape(&profile.confirm_mode)
    ));
    if let Some(grace) = profile.gui_confirm_grace_secs {
        lines.push(format!("gui_confirm_grace_secs = {}", grace));
    }
    lines.push(String::new());
    lines.push("[userspace]".to_string());
    lines.push(format!(
        "substrate = {}",
        json_escape(&profile.substrate.id)
    ));
    lines.push(format!(
        "channel = {}",
        json_escape(&profile.userspace_channel)
    ));
    lines.push(format!(
        "recommends = {}",
        if profile.recommends { "true" } else { "false" }
    ));
    lines.push(String::new());
    lines.push("[blocks]".to_string());
    lines.push("enable = [".to_string());
    for bid in &profile.resolved_blocks {
        lines.push(format!("    {},", json_escape(bid)));
    }
    lines.push("]".to_string());
    if profile.disabled_blocks.is_empty() {
        lines.push("disable = []".to_string());
    } else {
        lines.push("disable = [".to_string());
        for bid in &profile.disabled_blocks {
            lines.push(format!("    {},", json_escape(bid)));
        }
        lines.push("]".to_string());
    }

    if !profile.extra_install.is_empty() || !profile.profile_exclude.is_empty() {
        lines.push(String::new());
        lines.push("[packages]".to_string());
        lines.push("extra_install = [".to_string());
        for p in &profile.extra_install {
            lines.push(format!("    {},", json_escape(p)));
        }
        lines.push("]".to_string());
        lines.push("exclude = [".to_string());
        for p in &profile.profile_exclude {
            lines.push(format!("    {},", json_escape(p)));
        }
        lines.push("]".to_string());
    }
    if !profile.profile_pins.is_empty() {
        lines.push(String::new());
        lines.push("[packages.pin]".to_string());
        for (pkg, ver) in &profile.profile_pins {
            lines.push(format!("{} = {}", format_toml_key(pkg), json_escape(ver)));
        }
    }

    if !profile.system_section.is_empty() {
        emit_toml_table(&mut lines, &["system".to_string()], &profile.system_section);
    }

    lines.join("\n") + "\n"
}

// ============================================================================
// Profile Lockfile (`system.lock.json`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct LockManagedFile {
    target: String,
    source: String,
    sha256: String,
    mode: String,
    strategy: String,
    owner_block: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LockPackage {
    name: String,
    version: String,
    arch: String,
    requested_by: Vec<String>,
    pinned_version: Option<String>,
}

#[derive(Clone, Debug)]
struct ProfileLock {
    profile_id: String,
    created_at: String,
    source_config_sha256: String,
    kernel_generation_id: String,
    kernel_channel: String,
    kernel_version: String,
    kernel_sha256: String,
    kernel_abi_level: u64,
    substrate: String,
    userspace_channel: String,
    snapshot: String,
    resolved_blocks: Vec<String>,
    packages: Vec<LockPackage>,
    managed_files: Vec<LockManagedFile>,
    enabled_services: Vec<String>,
    pending_packages_sync: bool,
    pending_boot_cmdline_sync: bool,
    applied_boot_cmdline_append: Option<Vec<String>>,
}

impl ProfileLock {
    fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed reading {}: {}", path.display(), e))?;
        let val = JsonParser::parse(&text)
            .map_err(|e| format!("invalid JSON in {}: {}", path.display(), e))?;
        let obj = val
            .as_obj()
            .ok_or_else(|| format!("{}: top-level must be JSON object", path.display()))?;
        let profile_id = obj
            .get("profile_id")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        if !is_valid_profile_id(&profile_id) {
            return Err(format!(
                "{}: invalid profile_id {:?}",
                path.display(),
                profile_id
            ));
        }
        let created_at = obj
            .get("created_at")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let source_config_sha256 = obj
            .get("source_config_sha256")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();

        let kobj = obj.get("kernel").and_then(JsonVal::as_obj);
        let kernel_generation_id = kobj
            .and_then(|m| m.get("generation_id"))
            .and_then(JsonVal::as_str)
            .unwrap_or("g0001")
            .to_string();
        let kernel_channel = kobj
            .and_then(|m| m.get("channel"))
            .and_then(JsonVal::as_str)
            .unwrap_or("rolling")
            .to_string();
        let kernel_version = kobj
            .and_then(|m| m.get("version"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let kernel_sha256 = kobj
            .and_then(|m| m.get("kernel_sha256"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let kernel_abi_level = kobj
            .and_then(|m| m.get("kernel_abi_level"))
            .and_then(JsonVal::as_u64)
            .unwrap_or(DEFAULT_KERNEL_ABI_LEVEL);

        let uobj = obj
            .get("userspace")
            .and_then(JsonVal::as_obj)
            .ok_or_else(|| format!("{}: missing 'userspace' object", path.display()))?;
        let substrate = uobj
            .get("substrate")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let userspace_channel = uobj
            .get("channel")
            .and_then(JsonVal::as_str)
            .unwrap_or("verified")
            .to_string();
        let snapshot = uobj
            .get("snapshot")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let resolved_blocks = json_str_array(uobj.get("resolved_blocks"));
        let enabled_services = json_str_array(uobj.get("enabled_services"));
        let pending_packages_sync = uobj
            .get("pending_packages_sync")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        let pending_boot_cmdline_sync = uobj
            .get("pending_boot_cmdline_sync")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        let applied_boot_cmdline_append = uobj
            .get("applied_boot_cmdline_append")
            .and_then(JsonVal::as_arr)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonVal::as_str)
                    .map(str::to_string)
                    .collect()
            });

        let mut packages = Vec::new();
        if let Some(arr) = uobj.get("packages").and_then(JsonVal::as_arr) {
            for item in arr {
                if let Some(pm) = item.as_obj() {
                    let name = pm
                        .get("name")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("")
                        .to_string();
                    if name.is_empty() {
                        continue;
                    }
                    packages.push(LockPackage {
                        name,
                        version: pm
                            .get("version")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("unpinned")
                            .to_string(),
                        arch: pm
                            .get("arch")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("amd64")
                            .to_string(),
                        requested_by: json_str_array(pm.get("requested_by")),
                        pinned_version: pm
                            .get("pinned_version")
                            .and_then(JsonVal::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                    });
                }
            }
        }

        let mut managed_files = Vec::new();
        if let Some(arr) = uobj.get("managed_files").and_then(JsonVal::as_arr) {
            for item in arr {
                if let Some(fm) = item.as_obj() {
                    let target = fm
                        .get("target")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("")
                        .to_string();
                    if target.is_empty() {
                        continue;
                    }
                    managed_files.push(LockManagedFile {
                        target,
                        source: fm
                            .get("source")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("")
                            .to_string(),
                        sha256: fm
                            .get("sha256")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("")
                            .to_string(),
                        mode: fm
                            .get("mode")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("0644")
                            .to_string(),
                        strategy: fm
                            .get("strategy")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("if-unmodified")
                            .to_string(),
                        owner_block: fm
                            .get("owner_block")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("")
                            .to_string(),
                    });
                }
            }
        }

        Ok(Self {
            profile_id,
            created_at,
            source_config_sha256,
            kernel_generation_id,
            kernel_channel,
            kernel_version,
            kernel_sha256,
            kernel_abi_level,
            substrate,
            userspace_channel,
            snapshot,
            resolved_blocks,
            packages,
            managed_files,
            enabled_services,
            pending_packages_sync,
            pending_boot_cmdline_sync,
            applied_boot_cmdline_append,
        })
    }

    fn to_json_pretty(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"schema_version\": 1,\n");
        out.push_str(&format!(
            "  \"profile_id\": {},\n",
            json_escape(&self.profile_id)
        ));
        out.push_str(&format!(
            "  \"created_at\": {},\n",
            json_escape(&self.created_at)
        ));
        out.push_str(&format!(
            "  \"source_config_sha256\": {},\n",
            json_escape(&self.source_config_sha256)
        ));
        out.push_str("  \"kernel\": {\n");
        out.push_str(&format!(
            "    \"generation_id\": {},\n",
            json_escape(&self.kernel_generation_id)
        ));
        out.push_str(&format!(
            "    \"channel\": {},\n",
            json_escape(&self.kernel_channel)
        ));
        out.push_str(&format!(
            "    \"version\": {},\n",
            json_escape(&self.kernel_version)
        ));
        out.push_str(&format!(
            "    \"kernel_sha256\": {},\n",
            json_escape(&self.kernel_sha256)
        ));
        out.push_str(&format!(
            "    \"kernel_abi_level\": {}\n",
            self.kernel_abi_level
        ));
        out.push_str("  },\n");
        out.push_str("  \"userspace\": {\n");
        out.push_str(&format!(
            "    \"substrate\": {},\n",
            json_escape(&self.substrate)
        ));
        out.push_str(&format!(
            "    \"channel\": {},\n",
            json_escape(&self.userspace_channel)
        ));
        out.push_str(&format!(
            "    \"snapshot\": {},\n",
            json_escape(&self.snapshot)
        ));

        out.push_str("    \"resolved_blocks\": [");
        for (i, b) in self.resolved_blocks.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_escape(b));
        }
        out.push_str("],\n");

        out.push_str("    \"packages\": [\n");
        for (i, p) in self.packages.iter().enumerate() {
            out.push_str("      {\n");
            out.push_str(&format!("        \"name\": {},\n", json_escape(&p.name)));
            out.push_str(&format!(
                "        \"version\": {},\n",
                json_escape(&p.version)
            ));
            out.push_str(&format!("        \"arch\": {},\n", json_escape(&p.arch)));
            out.push_str("        \"requested_by\": [");
            for (ri, r) in p.requested_by.iter().enumerate() {
                if ri > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_escape(r));
            }
            if let Some(ref pv) = p.pinned_version {
                out.push_str("],\n");
                out.push_str(&format!(
                    "        \"pinned_version\": {}\n",
                    json_escape(pv)
                ));
            } else {
                out.push_str("]\n");
            }
            if i + 1 < self.packages.len() {
                out.push_str("      },\n");
            } else {
                out.push_str("      }\n");
            }
        }
        out.push_str("    ],\n");

        out.push_str("    \"managed_files\": [\n");
        for (i, mf) in self.managed_files.iter().enumerate() {
            out.push_str("      {\n");
            out.push_str(&format!(
                "        \"target\": {},\n",
                json_escape(&mf.target)
            ));
            out.push_str(&format!(
                "        \"source\": {},\n",
                json_escape(&mf.source)
            ));
            out.push_str(&format!(
                "        \"sha256\": {},\n",
                json_escape(&mf.sha256)
            ));
            out.push_str(&format!("        \"mode\": {},\n", json_escape(&mf.mode)));
            out.push_str(&format!(
                "        \"strategy\": {},\n",
                json_escape(&mf.strategy)
            ));
            out.push_str(&format!(
                "        \"owner_block\": {}\n",
                json_escape(&mf.owner_block)
            ));
            if i + 1 < self.managed_files.len() {
                out.push_str("      },\n");
            } else {
                out.push_str("      }\n");
            }
        }
        out.push_str("    ],\n");

        out.push_str("    \"enabled_services\": [");
        for (i, s) in self.enabled_services.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_escape(s));
        }
        out.push(']');
        if self.pending_packages_sync {
            out.push_str(",\n    \"pending_packages_sync\": true");
        }
        if self.pending_boot_cmdline_sync {
            out.push_str(",\n    \"pending_boot_cmdline_sync\": true");
        }
        if let Some(ref toks) = self.applied_boot_cmdline_append {
            out.push_str(",\n    \"applied_boot_cmdline_append\": [");
            for (i, t) in toks.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_escape(t));
            }
            out.push(']');
        }
        out.push('\n');
        out.push_str("  }\n");
        out.push_str("}\n");
        out
    }

    /// Reconstruct a minimal declarative `system.toml` if a historical profile (e.g.
    /// P2-seeded `p0001`) did not save a copy of `system.toml` beside `system.lock.json`.
    fn reconstruct_system_toml(&self) -> String {
        let mut extra_install: Vec<String> = Vec::new();
        for p in &self.packages {
            if p.requested_by.iter().any(|r| r == "system.extra")
                && !extra_install.contains(&p.name)
            {
                extra_install.push(p.name.clone());
            }
        }
        let mut lines = vec![
            "# Reconstructed from system.lock.json during nilixctl profile rollback".to_string(),
            "schema_version = 1".to_string(),
            String::new(),
            "[meta]".to_string(),
            format!("name = {}", json_escape(&self.profile_id)),
            String::new(),
            "[kernel]".to_string(),
            format!("channel = {}", json_escape(&self.kernel_channel)),
            "auto_rollback = true".to_string(),
            "boot_tries = 3".to_string(),
            "confirm_mode = \"auto\"".to_string(),
            String::new(),
            "[userspace]".to_string(),
            format!("substrate = {}", json_escape(&self.substrate)),
            format!("channel = {}", json_escape(&self.userspace_channel)),
            "recommends = false".to_string(),
            String::new(),
            "[blocks]".to_string(),
            "enable = [".to_string(),
        ];
        for b in &self.resolved_blocks {
            lines.push(format!("    {},", json_escape(b)));
        }
        lines.push("]".to_string());
        lines.push("disable = []".to_string());
        if !extra_install.is_empty() {
            lines.push(String::new());
            lines.push("[packages]".to_string());
            lines.push("extra_install = [".to_string());
            for p in &extra_install {
                lines.push(format!("    {},", json_escape(p)));
            }
            lines.push("]".to_string());
            lines.push("exclude = []".to_string());
        }
        lines.join("\n") + "\n"
    }
}

fn json_str_array(val: Option<&JsonVal>) -> Vec<String> {
    let Some(arr) = val.and_then(JsonVal::as_arr) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(JsonVal::as_str)
        .map(str::to_string)
        .collect()
}

fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

fn format_unix_utc(secs: u64) -> String {
    // Civil date from Unix days (Howard Hinnant's algorithm).
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}

fn sha256_bytes_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    to_hex(&h.finalize())
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    sha256_file(path)
        .map(|d| to_hex(&d))
        .map_err(|e| format!("failed hashing {}: {}", path.display(), e))
}

// ============================================================================
// Confined Rootfs Path Resolution & Convergence Engine
// ============================================================================

#[derive(Clone, Debug)]
struct RuntimePaths {
    registry_dir: PathBuf,
    config_path: PathBuf,
    root_dir: PathBuf,
    profiles_dir: PathBuf,
    gen_state_dir: PathBuf,
    esp_dir: Option<PathBuf>,
    kernel_abi_level: Option<u64>,
    socket_path: PathBuf,
}

impl RuntimePaths {
    fn defaults() -> Self {
        Self {
            registry_dir: PathBuf::from(DEFAULT_REGISTRY_DIR),
            config_path: PathBuf::from(DEFAULT_SYSTEM_CONFIG),
            root_dir: PathBuf::from("/"),
            profiles_dir: PathBuf::from(DEFAULT_PROFILES_DIR),
            gen_state_dir: PathBuf::from(DEFAULT_GEN_STATE_DIR),
            esp_dir: None,
            kernel_abi_level: None,
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
        }
    }

    /// Resolve the active target kernel ABI level for block validation:
    /// explicit `--kernel-abi` override -> active generation in `generations/index.json`
    /// -> active profile lock -> default fallback (14).
    fn effective_kernel_abi_level(&self) -> u64 {
        if let Some(explicit) = self.kernel_abi_level {
            return explicit;
        }
        if let Some(info) = kernel::read_active_kernel_info(&self.gen_state_dir) {
            return info.kernel_abi_level;
        }
        if let Ok(Some(lock)) = read_active_lock(&self.profiles_dir) {
            return lock.kernel_abi_level;
        }
        DEFAULT_KERNEL_ABI_LEVEL
    }

    fn effective_esp_dir(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.esp_dir {
            return Some(p.clone());
        }
        if self.root_dir == Path::new("/") {
            for cand in &["/boot/efi", "/mnt/boot/efi"] {
                let p = Path::new(cand);
                if p.join("loader/nilix.cfg").is_file() || p.join("EFI").is_dir() {
                    return Some(p.to_path_buf());
                }
            }
            None
        } else {
            let p = self.root_dir.join("boot/efi");
            if p.join("loader/nilix.cfg").is_file() || p.join("EFI").is_dir() {
                Some(p)
            } else {
                None
            }
        }
    }
}

/// Resolve an absolute target path inside `root_dir`, ensuring no symlink component escapes `root_dir`.
fn confined_root_path(root_dir: &Path, target: &str) -> Result<PathBuf, String> {
    let rel = target.trim_start_matches('/');
    if rel.is_empty() {
        return Err("target path cannot be empty".to_string());
    }
    let root_canon = fs::canonicalize(root_dir)
        .map_err(|e| format!("failed resolving root {}: {}", root_dir.display(), e))?;
    let mut cur = root_canon.clone();
    let comps: Vec<&str> = Path::new(rel)
        .components()
        .map(|c| match c {
            Component::Normal(s) => s
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 target path {:?}", target)),
            _ => Err(format!("invalid component in target path {:?}", target)),
        })
        .collect::<Result<Vec<_>, _>>()?;

    for (idx, comp) in comps.iter().enumerate() {
        let next = cur.join(comp);
        let is_last = idx + 1 == comps.len();
        if is_last {
            // Final file must not be a symlink escaping root; parent is already verified inside root.
            if let Ok(meta) = fs::symlink_metadata(&next) {
                if meta.file_type().is_symlink() {
                    if let Ok(resolved) = fs::canonicalize(&next) {
                        if !resolved.starts_with(&root_canon) {
                            return Err(format!(
                                "target {} is a symlink escaping root {}",
                                target,
                                root_canon.display()
                            ));
                        }
                    }
                }
            }
            return Ok(next);
        }
        if next.exists() || fs::symlink_metadata(&next).is_ok() {
            let canon = fs::canonicalize(&next).map_err(|e| {
                format!(
                    "failed resolving intermediate path {}: {}",
                    next.display(),
                    e
                )
            })?;
            if !canon.starts_with(&root_canon) {
                return Err(format!(
                    "intermediate directory {} escapes root {}",
                    next.display(),
                    root_canon.display()
                ));
            }
            cur = canon;
        } else {
            cur = next;
        }
    }
    Ok(cur)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FileOpKind {
    Create,
    Update,
    Unchanged,
    SkipCreateOnly,
    SkipUserModified,
    Remove,
    SkipRemoveUserModified,
}

#[derive(Clone, Debug)]
struct FilePlanItem {
    target: String,
    kind: FileOpKind,
    spec: Option<ManagedFileSpec>,
    note: String,
}

#[derive(Clone, Debug)]
struct ApplyPlan {
    blocks_added: Vec<String>,
    blocks_removed: Vec<String>,
    packages_to_install: Vec<String>,
    packages_to_remove: Vec<String>,
    file_ops: Vec<FilePlanItem>,
    services_added: Vec<String>,
    services_removed: Vec<String>,
    prev_cmdline_append: Vec<String>,
    next_cmdline_append: Vec<String>,
    boot_cmdline_sync_needed: bool,
    prev_pending_boot_sync: bool,
}

fn read_active_profile_id(profiles_dir: &Path) -> Option<String> {
    let cur = profiles_dir.join("current");
    let target = fs::read_link(&cur).ok()?;
    let id = target
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)?;
    if is_valid_profile_id(&id) {
        Some(id)
    } else {
        None
    }
}

fn read_active_lock(profiles_dir: &Path) -> Result<Option<ProfileLock>, String> {
    let Some(id) = read_active_profile_id(profiles_dir) else {
        return Ok(None);
    };
    let lock_path = profiles_dir.join(&id).join("system.lock.json");
    if !lock_path.is_file() {
        return Ok(None);
    }
    ProfileLock::load(&lock_path).map(Some)
}

fn profile_seq(id: &str) -> u64 {
    id.strip_prefix('p')
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn is_profile_staging_tmp_dir(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".tmp-") else {
        return false;
    };
    let Some((pid_str, proc_id_str)) = rest.split_once('-') else {
        return false;
    };
    is_valid_profile_id(pid_str)
        && !proc_id_str.is_empty()
        && proc_id_str.bytes().all(|b| b.is_ascii_digit())
}

fn list_profile_ids(profiles_dir: &Path) -> Result<Vec<String>, String> {
    if !profiles_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for entry in fs::read_dir(profiles_dir)
        .map_err(|e| format!("failed reading {}: {}", profiles_dir.display(), e))?
    {
        let entry =
            entry.map_err(|e| format!("error listing {}: {}", profiles_dir.display(), e))?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if is_valid_profile_id(&name) && entry.path().join("system.lock.json").is_file() {
            ids.push(name);
        }
    }
    ids.sort_by_key(|id| id[1..].parse::<u64>().unwrap_or(0));
    Ok(ids)
}

fn next_profile_id(profiles_dir: &Path) -> Result<String, String> {
    let existing = list_profile_ids(profiles_dir)?;
    let max_seq = existing
        .iter()
        .filter_map(|id| id[1..].parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    Ok(format!("p{:04}", max_seq + 1))
}

fn is_direct_package_root(pkg: &LockPackage) -> bool {
    pkg.requested_by.is_empty() || pkg.requested_by.iter().any(|r| r != "dependency")
}

/// Inspect `{root_dir}/etc/apk/world` for packages carrying an explicit APK
/// version constraint (e.g. `python3=3.12.10-r0`, `foo~1.2`, `bar<2.0`).
fn apk_world_constrained_packages(root_dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let world_path = root_dir.join("etc/apk/world");
    let Ok(text) = fs::read_to_string(&world_path) else {
        return out;
    };
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(idx) = line.find(['=', '~', '<', '>']) {
            let pkg = line[..idx].trim();
            if !pkg.is_empty() {
                out.insert(pkg.to_string());
            }
        }
    }
    out
}

fn compute_apply_plan(
    reg: &Registry,
    paths: &RuntimePaths,
    prev_lock: Option<&ProfileLock>,
    target: &ResolvedProfile,
) -> Result<ApplyPlan, String> {
    let prev_blocks: BTreeSet<&str> = prev_lock
        .map(|l| l.resolved_blocks.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let next_blocks: BTreeSet<&str> = target.resolved_blocks.iter().map(String::as_str).collect();

    let blocks_added: Vec<String> = target
        .resolved_blocks
        .iter()
        .filter(|b| !prev_blocks.contains(b.as_str()))
        .cloned()
        .collect();
    let blocks_removed: Vec<String> = prev_lock
        .map(|l| {
            l.resolved_blocks
                .iter()
                .filter(|b| !next_blocks.contains(b.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    // Only treat top-level requested packages (not transitive dependency-only rows)
    // as declarative package roots so removing a block drops only packages no longer
    // requested by any remaining block or `extra_install`. Also schedule installs
    // when an existing package has a newly declared/changed version pin, or on APK
    // when removing a previously applied pin so `apk add -- <pkg>` clears the
    // version constraint persisted in `/etc/apk/world`.
    let prev_pkg_info: BTreeMap<&str, (&str, Option<&str>)> = prev_lock
        .map(|l| {
            l.packages
                .iter()
                .filter(|p| is_direct_package_root(p))
                .map(|p| {
                    (
                        p.name.as_str(),
                        (p.version.as_str(), p.pinned_version.as_deref()),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let apk_world_constrained = if target.substrate.pkg_manager == "apk" {
        apk_world_constrained_packages(&paths.root_dir)
    } else {
        BTreeSet::new()
    };
    let next_pkg_roots: BTreeSet<&str> = target.packages.iter().map(String::as_str).collect();

    let packages_to_install: Vec<String> = target
        .packages
        .iter()
        .filter(|p| match prev_pkg_info.get(p.as_str()) {
            None => true,
            Some(&(prev_ver, prev_pin)) => match target.package_pins.get(p.as_str()) {
                Some(req_ver) => prev_ver != req_ver.as_str() || prev_pin != Some(req_ver.as_str()),
                None => {
                    target.substrate.pkg_manager == "apk"
                        && (prev_pin.is_some() || apk_world_constrained.contains(p.as_str()))
                }
            },
        })
        .cloned()
        .collect();
    let packages_to_remove: Vec<String> = prev_pkg_info
        .keys()
        .filter(|p| !next_pkg_roots.contains(**p))
        .map(|p| (*p).to_string())
        .collect();

    let prev_files: BTreeMap<&str, &LockManagedFile> = prev_lock
        .map(|l| {
            l.managed_files
                .iter()
                .map(|f| (f.target.as_str(), f))
                .collect()
        })
        .unwrap_or_default();
    let next_files_set: BTreeSet<&str> = target
        .managed_files
        .iter()
        .map(|f| f.target.as_str())
        .collect();

    let mut file_ops = Vec::new();
    for mf in &target.managed_files {
        let dst = confined_root_path(&paths.root_dir, &mf.target)?;
        let exists = dst.exists() || fs::symlink_metadata(&dst).is_ok();
        let disk_sha = if dst.is_file() {
            Some(sha256_file_hex(&dst)?)
        } else {
            None
        };
        let disk_mode = if dst.is_file() {
            fs::metadata(&dst)
                .ok()
                .map(|m| m.permissions().mode() & 0o777)
        } else {
            None
        };
        let prev_mf = prev_files.get(mf.target.as_str()).copied();

        let (kind, note) = if !exists {
            (
                FileOpKind::Create,
                format!("from {} ({})", mf.owner_block, mf.mode),
            )
        } else if disk_sha.as_deref() == Some(mf.sha256.as_str()) && disk_mode == Some(mf.mode_bits)
        {
            (FileOpKind::Unchanged, "matches baseline".to_string())
        } else {
            match mf.strategy.as_str() {
                "create-only" => (
                    FileOpKind::SkipCreateOnly,
                    "existing file preserved (create-only)".to_string(),
                ),
                "overwrite" => {
                    let msg = if disk_sha.as_deref() == Some(mf.sha256.as_str()) {
                        format!(
                            "restore mode {} (was {:04o}) from {}",
                            mf.mode,
                            disk_mode.unwrap_or(0),
                            mf.owner_block
                        )
                    } else {
                        format!("overwrite from {}", mf.owner_block)
                    };
                    (FileOpKind::Update, msg)
                }
                _ => {
                    // `if-unmodified`: update only if both bytes and mode still match previous lock baseline.
                    if let (Some(pmf), Some(cur_sha)) = (prev_mf, disk_sha.as_deref()) {
                        let prev_mode = u32::from_str_radix(&pmf.mode, 8).ok();
                        if cur_sha == pmf.sha256 && disk_mode == prev_mode {
                            (
                                FileOpKind::Update,
                                format!("unmodified baseline updated by {}", mf.owner_block),
                            )
                        } else {
                            (
                                FileOpKind::SkipUserModified,
                                "user-modified file preserved (if-unmodified)".to_string(),
                            )
                        }
                    } else {
                        (
                            FileOpKind::SkipUserModified,
                            "pre-existing unmanaged file preserved (if-unmodified)".to_string(),
                        )
                    }
                }
            }
        };
        file_ops.push(FilePlanItem {
            target: mf.target.clone(),
            kind,
            spec: Some(mf.clone()),
            note,
        });
    }

    if let Some(prev) = prev_lock {
        for pmf in &prev.managed_files {
            if next_files_set.contains(pmf.target.as_str()) {
                continue;
            }
            let dst = confined_root_path(&paths.root_dir, &pmf.target)?;
            if !dst.exists() && fs::symlink_metadata(&dst).is_err() {
                continue;
            }
            let disk_sha = if dst.is_file() {
                Some(sha256_file_hex(&dst)?)
            } else {
                None
            };
            let disk_mode = if dst.is_file() {
                fs::metadata(&dst)
                    .ok()
                    .map(|m| m.permissions().mode() & 0o777)
            } else {
                None
            };
            let prev_mode = u32::from_str_radix(&pmf.mode, 8).ok();
            let (kind, note) = if pmf.strategy == "if-unmodified"
                && (disk_sha.as_deref() != Some(pmf.sha256.as_str()) || disk_mode != prev_mode)
            {
                (
                    FileOpKind::SkipRemoveUserModified,
                    "user-modified file kept after block removal".to_string(),
                )
            } else if pmf.strategy == "create-only" {
                (
                    FileOpKind::SkipRemoveUserModified,
                    "create-only file kept after block removal".to_string(),
                )
            } else {
                (
                    FileOpKind::Remove,
                    format!("removed (former owner {})", pmf.owner_block),
                )
            };
            file_ops.push(FilePlanItem {
                target: pmf.target.clone(),
                kind,
                spec: None,
                note,
            });
        }
    }

    let prev_svcs: BTreeSet<&str> = prev_lock
        .map(|l| l.enabled_services.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let next_svcs: BTreeSet<&str> = target.enabled_services.iter().map(String::as_str).collect();
    let services_added = target
        .enabled_services
        .iter()
        .filter(|s| !prev_svcs.contains(s.as_str()))
        .cloned()
        .collect();
    let services_removed = prev_lock
        .map(|l| {
            l.enabled_services
                .iter()
                .filter(|s| !next_svcs.contains(s.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    // Use persisted `applied_boot_cmdline_append` when available so deferred ESP
    // updates are retried on the next `apply`; fall back to deriving from previous
    // resolved blocks for P2-seeded locks.
    let prev_cmdline_append = match prev_lock.and_then(|l| l.applied_boot_cmdline_append.as_ref()) {
        Some(applied) => applied.clone(),
        None => {
            let mut derived = Vec::new();
            if let Some(prev) = prev_lock {
                for bid in &prev.resolved_blocks {
                    if let Some(blk) = reg.blocks.get(bid) {
                        for tok in &blk.cmdline_append {
                            if !derived.contains(tok) {
                                derived.push(tok.clone());
                            }
                        }
                    }
                }
            }
            derived
        }
    };
    let prev_pending_boot_sync = prev_lock
        .map(|l| l.pending_boot_cmdline_sync)
        .unwrap_or(false);
    let boot_cmdline_sync_needed =
        prev_pending_boot_sync || prev_cmdline_append != target.cmdline_append;

    Ok(ApplyPlan {
        blocks_added,
        blocks_removed,
        packages_to_install,
        packages_to_remove,
        file_ops,
        services_added,
        services_removed,
        prev_cmdline_append,
        next_cmdline_append: target.cmdline_append.clone(),
        boot_cmdline_sync_needed,
        prev_pending_boot_sync,
    })
}

fn print_apply_plan(plan: &ApplyPlan, target: &ResolvedProfile, dry_run: bool) {
    let header = if dry_run {
        "=== Nilix Declarative Apply Plan (dry-run) ==="
    } else {
        "=== Nilix Declarative Apply Plan ==="
    };
    println!("{}", header);
    println!(
        "Profile: {}  Substrate: {} ({})",
        target.name, target.substrate.id, target.substrate.pkg_manager
    );
    println!(
        "Blocks: +{} / -{} (total {})",
        plan.blocks_added.len(),
        plan.blocks_removed.len(),
        target.resolved_blocks.len()
    );
    if !plan.blocks_added.is_empty() {
        println!("  + blocks: {}", plan.blocks_added.join(", "));
    }
    if !plan.blocks_removed.is_empty() {
        println!("  - blocks: {}", plan.blocks_removed.join(", "));
    }
    println!(
        "Packages: +{} / -{} (total roots {})",
        plan.packages_to_install.len(),
        plan.packages_to_remove.len(),
        target.packages.len()
    );
    if !plan.packages_to_install.is_empty() {
        println!("  + pkgs: {}", plan.packages_to_install.join(" "));
    }
    if !plan.packages_to_remove.is_empty() {
        println!("  - pkgs: {}", plan.packages_to_remove.join(" "));
    }
    for fop in &plan.file_ops {
        let tag = match fop.kind {
            FileOpKind::Create => "+ create",
            FileOpKind::Update => "~ update",
            FileOpKind::Unchanged => "= keep  ",
            FileOpKind::SkipCreateOnly => "! skip  ",
            FileOpKind::SkipUserModified => "! skip  ",
            FileOpKind::Remove => "- remove",
            FileOpKind::SkipRemoveUserModified => "! keep  ",
        };
        println!("  file [{}] {} ({})", tag, fop.target, fop.note);
    }
    if !plan.services_added.is_empty() {
        println!("  + services: {}", plan.services_added.join(", "));
    }
    if !plan.services_removed.is_empty() {
        println!("  - services: {}", plan.services_removed.join(", "));
    }
    if plan.boot_cmdline_sync_needed {
        let suffix = if plan.prev_pending_boot_sync {
            " (reconciling pending ESP sync)"
        } else {
            ""
        };
        println!(
            "  cmdline_append{}: [{}] -> [{}]",
            suffix,
            plan.prev_cmdline_append.join(" "),
            plan.next_cmdline_append.join(" ")
        );
    }
}

fn run_package_manager(
    paths: &RuntimePaths,
    profile: &ResolvedProfile,
    plan: &ApplyPlan,
) -> Result<(), String> {
    if plan.packages_to_install.is_empty() && plan.packages_to_remove.is_empty() {
        return Ok(());
    }
    match profile.substrate.pkg_manager.as_str() {
        "deb" => {
            if !plan.packages_to_install.is_empty() {
                let lists_dir = confined_root_path(&paths.root_dir, "/var/lib/apt/lists")?;
                let has_apt_lists = fs::read_dir(&lists_dir)
                    .ok()
                    .map(|rd| {
                        rd.flatten().any(|e| {
                            e.file_name().to_str().is_some_and(|n| {
                                n.ends_with("_Packages")
                                    || n.ends_with("_Packages.xz")
                                    || n.ends_with("_Packages.gz")
                                    || n.ends_with("_Packages.lz4")
                                    || n.ends_with("_InRelease")
                                    || n.ends_with("_Release")
                            })
                        })
                    })
                    .unwrap_or(false);
                if !has_apt_lists {
                    let mut upd = Command::new("apt-get");
                    upd.env("DEBIAN_FRONTEND", "noninteractive");
                    if paths.root_dir != Path::new("/") {
                        upd.arg("-o")
                            .arg(format!("Dir={}", paths.root_dir.display()));
                    }
                    upd.arg("update");
                    let st = upd
                        .status()
                        .map_err(|e| format!("failed spawning apt-get update: {}", e))?;
                    if !st.success() {
                        return Err(format!("apt-get update failed with status {}", st));
                    }
                }
                let mut cmd = Command::new("apt-get");
                cmd.env("DEBIAN_FRONTEND", "noninteractive");
                if paths.root_dir != Path::new("/") {
                    cmd.arg("-o")
                        .arg(format!("Dir={}", paths.root_dir.display()));
                    cmd.arg("-o").arg(format!(
                        "Dpkg::Options::=--root={}",
                        paths.root_dir.display()
                    ));
                }
                cmd.args(["install", "-y", "--no-install-recommends"]);
                let has_pinned_install = plan
                    .packages_to_install
                    .iter()
                    .any(|p| profile.package_pins.contains_key(p));
                if has_pinned_install {
                    cmd.arg("--allow-downgrades");
                }
                cmd.arg("--");
                for p in &plan.packages_to_install {
                    if let Some(ver) = profile.package_pins.get(p) {
                        cmd.arg(format!("{}={}", p, ver));
                    } else {
                        cmd.arg(p);
                    }
                }
                let st = cmd
                    .status()
                    .map_err(|e| format!("failed spawning apt-get install: {}", e))?;
                if !st.success() {
                    return Err(format!("apt-get install failed with status {}", st));
                }
            }
            if !plan.packages_to_remove.is_empty() {
                // Protect dependencies of blocks that remain enabled by marking
                // all desired root packages manual, marking removed roots auto,
                // and letting `apt-get autoremove` prune only unused packages.
                if !profile.packages.is_empty() {
                    let mut mark_man = Command::new("apt-mark");
                    if paths.root_dir != Path::new("/") {
                        mark_man
                            .arg("-o")
                            .arg(format!("Dir={}", paths.root_dir.display()));
                    }
                    mark_man.args(["manual", "--"]);
                    for p in &profile.packages {
                        mark_man.arg(p);
                    }
                    let st = mark_man
                        .status()
                        .map_err(|e| format!("failed spawning apt-mark manual: {}", e))?;
                    if !st.success() {
                        return Err(format!("apt-mark manual failed with status {}", st));
                    }
                }
                let mut mark_auto = Command::new("apt-mark");
                if paths.root_dir != Path::new("/") {
                    mark_auto
                        .arg("-o")
                        .arg(format!("Dir={}", paths.root_dir.display()));
                }
                mark_auto.args(["auto", "--"]);
                for p in &plan.packages_to_remove {
                    mark_auto.arg(p);
                }
                let st = mark_auto
                    .status()
                    .map_err(|e| format!("failed spawning apt-mark auto: {}", e))?;
                if !st.success() {
                    return Err(format!("apt-mark auto failed with status {}", st));
                }
                let mut cmd = Command::new("apt-get");
                cmd.env("DEBIAN_FRONTEND", "noninteractive");
                if paths.root_dir != Path::new("/") {
                    cmd.arg("-o")
                        .arg(format!("Dir={}", paths.root_dir.display()));
                    cmd.arg("-o").arg(format!(
                        "Dpkg::Options::=--root={}",
                        paths.root_dir.display()
                    ));
                }
                cmd.args(["autoremove", "-y"]);
                let st = cmd
                    .status()
                    .map_err(|e| format!("failed spawning apt-get autoremove: {}", e))?;
                if !st.success() {
                    return Err(format!("apt-get autoremove failed with status {}", st));
                }
            }
        }
        "apk" => {
            if !plan.packages_to_install.is_empty() {
                let mut cmd = Command::new("apk");
                if paths.root_dir != Path::new("/") {
                    cmd.arg("--root").arg(&paths.root_dir);
                }
                cmd.args(["add", "--"]);
                for p in &plan.packages_to_install {
                    if let Some(ver) = profile.package_pins.get(p) {
                        cmd.arg(format!("{}={}", p, ver));
                    } else {
                        cmd.arg(p);
                    }
                }
                let st = cmd
                    .status()
                    .map_err(|e| format!("failed spawning apk add: {}", e))?;
                if !st.success() {
                    return Err(format!("apk add failed with status {}", st));
                }
            }
            if !plan.packages_to_remove.is_empty() {
                let mut cmd = Command::new("apk");
                if paths.root_dir != Path::new("/") {
                    cmd.arg("--root").arg(&paths.root_dir);
                }
                cmd.args(["del", "--"]);
                for p in &plan.packages_to_remove {
                    cmd.arg(p);
                }
                let st = cmd
                    .status()
                    .map_err(|e| format!("failed spawning apk del: {}", e))?;
                if !st.success() {
                    return Err(format!("apk del failed with status {}", st));
                }
            }
        }
        "none" => {
            return Err(format!(
                "substrate {:?} has no package manager (pkg_manager = \"none\"); cannot install/remove external packages",
                profile.substrate.id
            ));
        }
        other => return Err(format!("unsupported pkg_manager {:?}", other)),
    }
    Ok(())
}

fn sync_kernel_toml(paths: &RuntimePaths, profile: &ResolvedProfile) -> Result<(), String> {
    let ktoml_path = confined_root_path(&paths.root_dir, "/etc/nilix/kernel.toml")?;
    // Preserve existing explicit `keep_generations` and `gui_confirm_grace_secs`
    // when `system.toml` leaves them unset.
    let mut keep_gen = profile.keep_generations;
    let mut gui_grace = profile.gui_confirm_grace_secs;
    if (keep_gen.is_none() || gui_grace.is_none()) && ktoml_path.is_file() {
        if let Ok(existing) = fs::read_to_string(&ktoml_path) {
            if let Ok(parsed) = parse_toml(&existing) {
                if keep_gen.is_none() {
                    if let Some(TomlVal::Int(n)) = parsed.get("keep_generations") {
                        if (1..=16).contains(n) {
                            keep_gen = Some(*n as u8);
                        }
                    }
                }
                if gui_grace.is_none() {
                    if let Some(TomlVal::Int(n)) = parsed.get("gui_confirm_grace_secs") {
                        if (0..=60).contains(n) {
                            gui_grace = Some(*n as u64);
                        }
                    }
                }
            }
        }
    }
    if let Some(parent) = ktoml_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating {}: {}", parent.display(), e))?;
    }
    let keep_line = match keep_gen {
        Some(n) => format!("keep_generations = {}\n", n),
        None => "# keep_generations is derived dynamically from the installed ESP capacity\n"
            .to_string(),
    };
    let grace_line = match gui_grace {
        Some(secs) => format!("gui_confirm_grace_secs = {}\n", secs),
        None => String::new(),
    };
    let body = format!(
        "# Nilix OS Rolling Kernel Policy (synced from system.toml by nilixctl)\n\
         channel = {}\n\
         userspace_channel = {}\n\
         {}\
         auto_rollback = {}\n\
         boot_tries = {}\n\
         confirm_mode = {}\n\
         {}",
        json_escape(&profile.kernel_channel),
        json_escape(&profile.userspace_channel),
        keep_line,
        if profile.auto_rollback {
            "true"
        } else {
            "false"
        },
        profile.boot_tries,
        json_escape(&profile.confirm_mode),
        grace_line,
    );
    let tmp = ktoml_path.with_extension("toml.tmp");
    write_file_synced(&tmp, body.as_bytes())?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp, &ktoml_path)
        .map_err(|e| format!("failed updating {}: {}", ktoml_path.display(), e))
}

fn resolve_active_display_launcher(profile: &ResolvedProfile) -> Option<&'static str> {
    if profile.resolved_blocks.iter().any(|b| b == "desktop.gnome") {
        Some("/usr/bin/start-gnome-nilix")
    } else if profile.resolved_blocks.iter().any(|b| b == "desktop.kde") {
        Some("/usr/bin/start-kde-nilix")
    } else if profile
        .resolved_blocks
        .iter()
        .any(|b| b == "display.wayland")
    {
        Some("/usr/bin/start-weston-nilix")
    } else if profile.resolved_blocks.iter().any(|b| b == "display.x11") {
        Some("/usr/bin/startx-nilix")
    } else {
        None
    }
}

fn sync_display_launcher(paths: &RuntimePaths, profile: &ResolvedProfile) -> Result<(), String> {
    let launcher_path = confined_root_path(&paths.root_dir, "/etc/nilix/display-launcher")?;
    if let Some(parent) = launcher_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating {}: {}", parent.display(), e))?;
    }
    let body = match resolve_active_display_launcher(profile) {
        Some(path) => format!("{}\n", path),
        None => String::new(),
    };
    let tmp = launcher_path.with_file_name(".display-launcher.nilix.tmp");
    write_file_synced(&tmp, body.as_bytes())?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp, &launcher_path)
        .map_err(|e| format!("failed updating {}: {}", launcher_path.display(), e))
}

#[allow(clippy::too_many_arguments)]
fn build_profile_lock(
    profile: &ResolvedProfile,
    profile_id: &str,
    source_config_bytes: &[u8],
    paths: &RuntimePaths,
    prev_lock: Option<&ProfileLock>,
    plan: &ApplyPlan,
    no_pkg: bool,
    pending_boot_cmdline_sync: bool,
    applied_boot_cmdline_append: Vec<String>,
) -> ProfileLock {
    let active_k = kernel::read_active_kernel_info(&paths.gen_state_dir);
    let (k_gen, k_ver, k_sha, k_abi) = match active_k {
        Some(info) => (
            info.generation_id,
            info.version,
            info.kernel_sha256,
            info.kernel_abi_level,
        ),
        None => match prev_lock {
            Some(prev) => (
                prev.kernel_generation_id.clone(),
                prev.kernel_version.clone(),
                prev.kernel_sha256.clone(),
                prev.kernel_abi_level,
            ),
            None => (
                "g0001".to_string(),
                "0.0.0-local".to_string(),
                String::new(),
                paths.effective_kernel_abi_level(),
            ),
        },
    };

    let snapshot = if profile.substrate.index_sha256.is_some() {
        profile.substrate.verified_snapshot.clone()
    } else {
        format!(
            "unpinned:{}/{}",
            profile.substrate.suite, profile.substrate.arch
        )
    };

    // When `--no-pkg` skipped package manager execution, preserve the previously
    // applied package inventory so a subsequent ordinary `nilixctl apply` still
    // computes and executes the deferred installs/removals/pin updates.
    // On a package no-op (`packages_to_install` and `packages_to_remove` both
    // empty), preserve the existing resolved inventory (including transitive
    // dependency rows and real versions) rather than stripping them.
    let pkg_delta_empty = plan.packages_to_install.is_empty() && plan.packages_to_remove.is_empty();
    let (packages, pending_packages_sync) = if no_pkg {
        let prev_pkgs = prev_lock.map(|p| p.packages.clone()).unwrap_or_default();
        (prev_pkgs, !pkg_delta_empty)
    } else if pkg_delta_empty {
        if let Some(prev) = prev_lock {
            let preserved = prev
                .packages
                .iter()
                .map(|p| {
                    let mut cloned = p.clone();
                    if is_direct_package_root(p) {
                        if let Some(req) = profile.package_requesters.get(&p.name) {
                            cloned.requested_by = req.clone();
                        }
                        cloned.pinned_version = profile.package_pins.get(&p.name).cloned();
                    }
                    cloned
                })
                .collect();
            (preserved, false)
        } else {
            let applied: Vec<LockPackage> = profile
                .packages
                .iter()
                .map(|name| {
                    let pin = profile.package_pins.get(name).cloned();
                    LockPackage {
                        name: name.clone(),
                        version: pin.clone().unwrap_or_else(|| "unpinned".to_string()),
                        arch: profile.substrate.arch.clone(),
                        requested_by: profile
                            .package_requesters
                            .get(name)
                            .cloned()
                            .unwrap_or_default(),
                        pinned_version: pin,
                    }
                })
                .collect();
            (applied, false)
        }
    } else {
        let prev_by_name: BTreeMap<&str, &LockPackage> = prev_lock
            .map(|l| l.packages.iter().map(|p| (p.name.as_str(), p)).collect())
            .unwrap_or_default();
        let installed_set: BTreeSet<&str> = plan
            .packages_to_install
            .iter()
            .map(String::as_str)
            .collect();
        let applied: Vec<LockPackage> = profile
            .packages
            .iter()
            .map(|name| {
                let pin = profile.package_pins.get(name).cloned();
                let (version, arch) = if let Some(ref pver) = pin {
                    (pver.clone(), profile.substrate.arch.clone())
                } else if !installed_set.contains(name.as_str()) {
                    if let Some(prev_p) = prev_by_name.get(name.as_str()) {
                        (prev_p.version.clone(), prev_p.arch.clone())
                    } else {
                        ("unpinned".to_string(), profile.substrate.arch.clone())
                    }
                } else {
                    ("unpinned".to_string(), profile.substrate.arch.clone())
                };
                LockPackage {
                    name: name.clone(),
                    version,
                    arch,
                    requested_by: profile
                        .package_requesters
                        .get(name)
                        .cloned()
                        .unwrap_or_default(),
                    pinned_version: pin,
                }
            })
            .collect();
        (applied, false)
    };

    let managed_files = profile
        .managed_files
        .iter()
        .map(|mf| LockManagedFile {
            target: mf.target.clone(),
            source: mf.source.clone(),
            sha256: mf.sha256.clone(),
            mode: mf.mode.clone(),
            strategy: mf.strategy.clone(),
            owner_block: mf.owner_block.clone(),
        })
        .collect();

    ProfileLock {
        profile_id: profile_id.to_string(),
        created_at: utc_now_iso8601(),
        source_config_sha256: sha256_bytes_hex(source_config_bytes),
        kernel_generation_id: k_gen,
        kernel_channel: profile.kernel_channel.clone(),
        kernel_version: k_ver,
        kernel_sha256: k_sha,
        kernel_abi_level: k_abi,
        substrate: profile.substrate.id.clone(),
        userspace_channel: profile.userspace_channel.clone(),
        snapshot,
        resolved_blocks: profile.resolved_blocks.clone(),
        packages,
        managed_files,
        enabled_services: profile.enabled_services.clone(),
        pending_packages_sync,
        pending_boot_cmdline_sync,
        applied_boot_cmdline_append: Some(applied_boot_cmdline_append),
    }
}

fn atomic_flip_current_symlink(profiles_dir: &Path, new_id: &str) -> Result<(), String> {
    let tmp_link = profiles_dir.join(".current.tmp");
    let _ = fs::remove_file(&tmp_link);
    symlink(new_id, &tmp_link)
        .map_err(|e| format!("failed creating temp symlink {}: {}", tmp_link.display(), e))?;
    let cur_link = profiles_dir.join("current");
    fs::rename(&tmp_link, &cur_link).map_err(|e| {
        let _ = fs::remove_file(&tmp_link);
        format!(
            "failed updating {} -> {}: {}",
            cur_link.display(),
            new_id,
            e
        )
    })
}

fn execute_apply(
    reg: &Registry,
    paths: &RuntimePaths,
    target: &ResolvedProfile,
    source_config_text: &str,
    write_config_path: Option<&Path>,
    dry_run: bool,
    no_pkg: bool,
) -> Result<String, String> {
    let prev_lock = read_active_lock(&paths.profiles_dir)?;
    let plan = compute_apply_plan(reg, paths, prev_lock.as_ref(), target)?;
    print_apply_plan(&plan, target, dry_run);

    if dry_run {
        return Ok("dry-run".to_string());
    }

    // 0. Resolve the effective ESP ONCE and preflight state index + ESP writability
    //    BEFORE mutating packages, overlays, or config. Explicit `--esp` fails fast
    //    on read-only/invalid ESP; a managed Schema v2 ESP with an empty/missing
    //    generation index fails fast whenever boot sync is needed; implicitly
    //    discovered unmounted/read-only ESPs defer cleanly as `PendingNoEsp`.
    let esp_opt = paths.effective_esp_dir();
    let esp_explicit = paths.esp_dir.is_some();
    let check_proc_mounts = !esp_explicit && paths.root_dir == Path::new("/");
    kernel::preflight_boot_sync(
        &paths.gen_state_dir,
        esp_opt.as_deref(),
        esp_explicit,
        check_proc_mounts,
        plan.boot_cmdline_sync_needed,
    )?;

    // 1. Package convergence first (before mutating overlays, config, or profile pointer).
    if !no_pkg {
        run_package_manager(paths, target, &plan)?;
    }

    // 2. Apply managed overlay files (confined inside `paths.root_dir`).
    for fop in &plan.file_ops {
        match fop.kind {
            FileOpKind::Create | FileOpKind::Update => {
                let mf = fop
                    .spec
                    .as_ref()
                    .ok_or_else(|| format!("missing overlay spec for {}", fop.target))?;
                let dst = confined_root_path(&paths.root_dir, &mf.target)?;
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("failed creating {}: {}", parent.display(), e))?;
                }
                let data = fs::read(&mf.source_abs).map_err(|e| {
                    format!("failed reading overlay {}: {}", mf.source_abs.display(), e)
                })?;
                let file_name = dst
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("overlay");
                let tmp = dst.with_file_name(format!(".{}.nilix.tmp", file_name));
                write_file_synced(&tmp, &data)?;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(mf.mode_bits))
                    .map_err(|e| format!("failed chmod {} on {}: {}", mf.mode, tmp.display(), e))?;
                fs::rename(&tmp, &dst).map_err(|e| {
                    let _ = fs::remove_file(&tmp);
                    format!("failed installing {}: {}", dst.display(), e)
                })?;
            }
            FileOpKind::Remove => {
                let dst = confined_root_path(&paths.root_dir, &fop.target)?;
                if dst.is_file() || fs::symlink_metadata(&dst).is_ok() {
                    fs::remove_file(&dst)
                        .map_err(|e| format!("failed removing {}: {}", dst.display(), e))?;
                }
            }
            FileOpKind::Unchanged
            | FileOpKind::SkipCreateOnly
            | FileOpKind::SkipUserModified
            | FileOpKind::SkipRemoveUserModified => {}
        }
    }

    // 3. Sync `/etc/nilix/display-launcher`, `/etc/nilix/kernel.toml`,
    //    kernel generation index channels, and boot `cmdline_append`.
    sync_display_launcher(paths, target)?;
    sync_kernel_toml(paths, target)?;
    kernel::sync_kernel_channels(
        &paths.gen_state_dir,
        &target.kernel_channel,
        &target.userspace_channel,
    )?;
    let (pending_boot_sync, applied_cmdline) = if plan.boot_cmdline_sync_needed {
        match kernel::sync_boot_cmdline_append(
            &paths.gen_state_dir,
            esp_opt.as_deref(),
            esp_explicit,
            check_proc_mounts,
            &plan.prev_cmdline_append,
            &plan.next_cmdline_append,
            &target.kernel_channel,
            &target.userspace_channel,
            plan.prev_pending_boot_sync,
        )? {
            kernel::BootCmdlineSyncResult::Synced => (false, plan.next_cmdline_append.clone()),
            kernel::BootCmdlineSyncResult::PendingNoEsp => {
                eprintln!(
                    "nilixctl: warning: ESP not mounted or uninitialized; boot cmdline update deferred (mount ESP writable and re-run `nilixctl apply`)"
                );
                (true, plan.prev_cmdline_append.clone())
            }
        }
    } else {
        (false, plan.prev_cmdline_append.clone())
    };

    // 4. Best-effort `nilix-init` service notifications when operating on live `/` root.
    if paths.root_dir == Path::new("/") && paths.socket_path.exists() {
        for svc in &plan.services_removed {
            let _ = send_control_request(&paths.socket_path, &ControlRequest::Stop(svc.clone()));
        }
        for svc in &plan.services_added {
            let _ = send_control_request(&paths.socket_path, &ControlRequest::Start(svc.clone()));
        }
    }

    // 5. Commit updated `/etc/nilix/system.toml` (when called by `block add/rm` or `profile rollback`).
    if let Some(cfg_dst) = write_config_path {
        if let Some(parent) = cfg_dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {}", parent.display(), e))?;
        }
        let tmp = cfg_dst.with_extension("toml.tmp");
        write_file_synced(&tmp, source_config_text.as_bytes())?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
        fs::rename(&tmp, cfg_dst)
            .map_err(|e| format!("failed writing {}: {}", cfg_dst.display(), e))?;
    }

    // 6. Stage new profile directory (`system.lock.json` + `system.toml` snapshot)
    //    in a temporary sibling directory, atomically rename to `pNNNN`, then flip `current`.
    fs::create_dir_all(&paths.profiles_dir)
        .map_err(|e| format!("failed creating {}: {}", paths.profiles_dir.display(), e))?;
    // Under the profile writer lock, remove any unactivated snapshots strictly newer
    // than `current` (left behind by an interrupted publication after rename but before
    // flipping `current`) so a retry reuses that slot instead of promoting the failed
    // snapshot into rollback history.
    if let Some(active_id) = read_active_profile_id(&paths.profiles_dir) {
        let active_seq = profile_seq(&active_id);
        for orphan_id in list_profile_ids(&paths.profiles_dir)? {
            if profile_seq(&orphan_id) > active_seq {
                let orphan_dir = paths.profiles_dir.join(&orphan_id);
                fs::remove_dir_all(&orphan_dir).map_err(|e| {
                    format!(
                        "failed removing unactivated profile snapshot {}: {}",
                        orphan_dir.display(),
                        e
                    )
                })?;
            }
        }
    }
    let new_id = next_profile_id(&paths.profiles_dir)?;
    let prof_dir = paths.profiles_dir.join(&new_id);
    let tmp_dir = paths
        .profiles_dir
        .join(format!(".tmp-{}-{}", new_id, std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir(&tmp_dir).map_err(|e| {
        format!(
            "failed creating temp profile directory {}: {}",
            tmp_dir.display(),
            e
        )
    })?;

    let lock = build_profile_lock(
        target,
        &new_id,
        source_config_text.as_bytes(),
        paths,
        prev_lock.as_ref(),
        &plan,
        no_pkg,
        pending_boot_sync,
        applied_cmdline,
    );
    let stage_res = (|| -> Result<(), String> {
        write_file_synced(
            &tmp_dir.join("system.lock.json"),
            lock.to_json_pretty().as_bytes(),
        )?;
        write_file_synced(&tmp_dir.join("system.toml"), source_config_text.as_bytes())?;
        // Remove any incomplete orphan directory at `prof_dir` (missing `system.lock.json`)
        // left behind by an older crashed run before publishing the complete snapshot.
        if prof_dir.is_dir() && !prof_dir.join("system.lock.json").is_file() {
            fs::remove_dir_all(&prof_dir).map_err(|e| {
                format!(
                    "failed cleaning incomplete profile dir {}: {}",
                    prof_dir.display(),
                    e
                )
            })?;
        }
        fs::rename(&tmp_dir, &prof_dir).map_err(|e| {
            format!(
                "failed publishing profile {} -> {}: {}",
                tmp_dir.display(),
                prof_dir.display(),
                e
            )
        })
    })();
    if let Err(err) = stage_res {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(err);
    }
    if let Err(err) = atomic_flip_current_symlink(&paths.profiles_dir, &new_id) {
        let _ = fs::remove_dir_all(&prof_dir);
        return Err(err);
    }
    println!(
        "Applied declarative profile {} ({} blocks)",
        new_id,
        target.resolved_blocks.len()
    );
    Ok(new_id)
}

// ============================================================================
// Common CLI option parsing
// ============================================================================

struct ParsedCliFlags {
    paths: RuntimePaths,
    positional: Vec<String>,
    dry_run: bool,
    no_apply: bool,
    no_pkg: bool,
    keep_n: usize,
}

fn parse_common_flags(args: &[String]) -> Result<ParsedCliFlags, String> {
    let mut paths = RuntimePaths::defaults();
    let mut positional = Vec::new();
    let mut dry_run = false;
    let mut no_apply = false;
    let mut no_pkg = false;
    let mut keep_n = DEFAULT_GC_KEEP;
    let mut explicit_config = false;
    let mut explicit_profiles = false;
    let mut explicit_state = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--registry requires a path".to_string())?;
                paths.registry_dir = PathBuf::from(v);
            }
            "--config" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--config requires a path".to_string())?;
                paths.config_path = PathBuf::from(v);
                explicit_config = true;
            }
            "--root" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--root requires a path".to_string())?;
                paths.root_dir = PathBuf::from(v);
            }
            "--profiles-dir" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--profiles-dir requires a path".to_string())?;
                paths.profiles_dir = PathBuf::from(v);
                explicit_profiles = true;
            }
            "--state-dir" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--state-dir requires a path".to_string())?;
                paths.gen_state_dir = PathBuf::from(v);
                explicit_state = true;
            }
            "--esp" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--esp requires a path".to_string())?;
                paths.esp_dir = Some(PathBuf::from(v));
            }
            "--kernel-abi" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--kernel-abi requires an integer".to_string())?;
                paths.kernel_abi_level = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("invalid --kernel-abi {:?}", v))?,
                );
            }
            "--keep" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--keep requires a positive integer".to_string())?;
                keep_n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --keep {:?}", v))?;
                if keep_n < 1 {
                    return Err("--keep must be >= 1".to_string());
                }
            }
            "--dry-run" => dry_run = true,
            "--no-apply" => no_apply = true,
            "--no-pkg" => no_pkg = true,
            "--installed" => positional.push("--installed".to_string()),
            other if other.starts_with('-') => {
                return Err(format!("unknown option {:?}", other));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    // When `--root <dir>` is given without explicit config/profiles/state overrides,
    // automatically scope default system paths inside `--root`.
    if paths.root_dir != Path::new("/") {
        if !explicit_config {
            paths.config_path = paths.root_dir.join("etc/nilix/system.toml");
        }
        if !explicit_profiles {
            paths.profiles_dir = paths.root_dir.join("var/lib/nilix/profiles");
        }
        if !explicit_state {
            paths.gen_state_dir = paths.root_dir.join("var/lib/nilix/generations");
        }
    }

    Ok(ParsedCliFlags {
        paths,
        positional,
        dry_run,
        no_apply,
        no_pkg,
        keep_n,
    })
}

// ============================================================================
// CLI Entry Points: `block`, `apply`, `profile`
// ============================================================================

pub fn run_block_cli(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        print_block_usage();
        return 2;
    };
    if matches!(sub, "-h" | "--help") {
        print_block_usage();
        return 0;
    }
    let res = match sub {
        "list" => cmd_block_list(&args[1..]),
        "info" => cmd_block_info(&args[1..]),
        "add" => cmd_block_add(&args[1..]),
        "rm" | "remove" => cmd_block_rm(&args[1..]),
        other => Err(format!("unknown block subcommand {:?}", other)),
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("nilixctl block: {}", e);
            1
        }
    }
}

pub fn run_apply_cli(args: &[String]) -> i32 {
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        println!(
            "Usage: nilixctl apply [--dry-run] [--no-pkg] [--registry PATH] [--config PATH] [--root PATH] [--profiles-dir PATH] [--esp PATH] [--state-dir PATH]"
        );
        return 0;
    }
    match cmd_apply(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("nilixctl apply: {}", e);
            1
        }
    }
}

pub fn run_profile_cli(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        print_profile_usage();
        return 2;
    };
    if matches!(sub, "-h" | "--help") {
        print_profile_usage();
        return 0;
    }
    let res = match sub {
        "list" => cmd_profile_list(&args[1..]),
        "status" => cmd_profile_status(&args[1..]),
        "diff" => cmd_profile_diff(&args[1..]),
        "rollback" => cmd_profile_rollback(&args[1..]),
        "gc" => cmd_profile_gc(&args[1..]),
        other => Err(format!("unknown profile subcommand {:?}", other)),
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("nilixctl profile: {}", e);
            1
        }
    }
}

fn print_block_usage() {
    println!(
        "Usage: nilixctl block <subcommand> [options]\n\
         \n\
         Subcommands:\n\
           list [--installed]         List available (or active) declarative blocks\n\
           info <block-id>            Show block metadata, packages, and overlays\n\
           add <id...> [--dry-run] [--no-apply] [--no-pkg]\n\
                                      Enable block(s) in /etc/nilix/system.toml and converge\n\
           rm  <id...> [--dry-run] [--no-apply] [--no-pkg]\n\
                                      Disable/remove block(s) and converge\n\
         \n\
         Common options:\n\
           --registry PATH            Registry directory (default: /usr/share/nilix/registry)\n\
           --config PATH              System TOML path (default: /etc/nilix/system.toml)\n\
           --root PATH                Target root filesystem (default: /)\n\
           --profiles-dir PATH        Profiles directory (default: /var/lib/nilix/profiles)\n\
           --esp PATH                 ESP mount directory for boot cmdline sync\n\
           --state-dir PATH           Kernel generations state directory"
    );
}

fn print_profile_usage() {
    println!(
        "Usage: nilixctl profile <subcommand> [options]\n\
         \n\
         Subcommands:\n\
           list                       List recorded userspace profiles (p0001..pNNNN)\n\
           status                     Show active profile and managed file drift status\n\
           diff [pA] [pB]             Compare two profiles (default: previous vs current)\n\
           rollback [pNNNN] [--dry-run] [--no-pkg]\n\
                                      Converge back to a previous profile\n\
           gc [--keep N]              Prune old non-current profiles (default keep: 10)"
    );
}

fn cmd_block_list(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags {
        paths,
        positional: pos,
        ..
    } = parse_common_flags(args)?;
    let installed_only = pos.iter().any(|p| p == "--installed");
    let reg = Registry::load(&paths.registry_dir)?;
    let abi_level = paths.effective_kernel_abi_level();
    let active_lock = read_active_lock(&paths.profiles_dir)?;
    let desired = if paths.config_path.is_file() {
        reg.resolve_config_file(&paths.config_path, abi_level).ok()
    } else {
        None
    };

    let installed_set: BTreeSet<&str> = active_lock
        .as_ref()
        .map(|l| l.resolved_blocks.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let desired_set: BTreeSet<&str> = desired
        .as_ref()
        .map(|p| p.resolved_blocks.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let substrate_id: Option<&str> = active_lock
        .as_ref()
        .map(|l| l.substrate.as_str())
        .or_else(|| desired.as_ref().map(|p| p.substrate.id.as_str()));

    println!("{:<20} {:<10} {:<12} SUMMARY", "BLOCK", "CATEGORY", "STATE");
    for blk in reg.blocks.values() {
        let is_installed = installed_set.contains(blk.id.as_str());
        let is_desired = desired_set.contains(blk.id.as_str());
        if installed_only && !is_installed {
            continue;
        }
        let state = if is_installed {
            if desired.is_some() && !is_desired {
                "pending-rm"
            } else {
                "installed"
            }
        } else if is_desired {
            if active_lock.is_some() {
                "pending-add"
            } else {
                "enabled"
            }
        } else if desired
            .as_ref()
            .is_some_and(|p| p.disabled_blocks.contains(&blk.id))
        {
            "disabled"
        } else if substrate_id.is_some_and(|sub| !blk.substrates.iter().any(|s| s == sub)) {
            "n/a"
        } else {
            "available"
        };
        println!(
            "{:<20} {:<10} {:<12} {}",
            blk.id, blk.category, state, blk.summary
        );
    }
    Ok(())
}

fn cmd_block_info(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags {
        paths,
        positional: pos,
        ..
    } = parse_common_flags(args)?;
    let bid = pos
        .first()
        .ok_or_else(|| "block info requires <block-id>".to_string())?;
    let reg = Registry::load(&paths.registry_dir)?;
    let blk = reg
        .blocks
        .get(bid)
        .ok_or_else(|| format!("unknown block {:?}", bid))?;
    println!("Block:       {}", blk.id);
    println!("Category:    {}", blk.category);
    println!("Summary:     {}", blk.summary);
    println!("Substrates:  {}", blk.substrates.join(", "));
    println!("Min ABI:     {}", blk.min_kernel_abi);
    println!("Est. Size:   {} MiB", blk.estimated_mb);
    if !blk.requires.is_empty() {
        println!("Requires:    {}", blk.requires.join(", "));
    }
    if !blk.recommends.is_empty() {
        println!("Recommends:  {}", blk.recommends.join(", "));
    }
    if !blk.conflicts.is_empty() {
        println!("Conflicts:   {}", blk.conflicts.join(", "));
    }
    if !blk.cmdline_append.is_empty() {
        println!("Cmdline:     {}", blk.cmdline_append.join(" "));
    }
    if !blk.services_enable.is_empty() {
        println!("Services:    {}", blk.services_enable.join(", "));
    }
    for (sub, bp) in &blk.packages {
        println!(
            "Packages [{}] ({}): {}",
            sub,
            bp.install.len(),
            bp.install.join(" ")
        );
    }
    if !blk.files.is_empty() {
        println!("Managed files:");
        for mf in &blk.files {
            println!(
                "  {} (mode={}, strategy={}, source={})",
                mf.target, mf.mode, mf.strategy, mf.source
            );
        }
    }
    Ok(())
}

fn mutate_blocks_and_resolve(
    reg: &Registry,
    paths: &RuntimePaths,
    add_ids: &[String],
    rm_ids: &[String],
) -> Result<(ResolvedProfile, String), String> {
    let text = fs::read_to_string(&paths.config_path)
        .map_err(|e| format!("failed reading {}: {}", paths.config_path.display(), e))?;
    let raw_doc =
        parse_toml(&text).map_err(|e| format!("{}: {}", paths.config_path.display(), e))?;
    // Expand `extends` first so all inherited `[meta]`, `[kernel]`, `[userspace]`,
    // `[packages]`, and `[system]` settings are preserved when mutating `[blocks]`.
    let mut seen = BTreeSet::new();
    if let Ok(canon) = fs::canonicalize(&paths.config_path) {
        seen.insert(canon);
    }
    let abi_level = paths.effective_kernel_abi_level();
    let mut merged_doc = reg.load_doc_with_extends(raw_doc, &paths.config_path, &mut seen)?;
    // Only bypass the explicit block ABI ceiling during `block rm` recovery so
    // users can remove blocks exceeding a lower rolled-back kernel ABI; always
    // evaluate optional `recommends` against the actual target `abi_level` so
    // incompatible recommendations (e.g. ABI 99) are never promoted into `enable`.
    let explicit_inspect_abi = if rm_ids.is_empty() {
        abi_level
    } else {
        u64::MAX
    };
    let current_prof = reg.resolve_doc_inner(
        merged_doc.clone(),
        &paths.config_path,
        explicit_inspect_abi,
        abi_level,
    )?;

    for bid in add_ids.iter().chain(rm_ids.iter()) {
        if !reg.blocks.contains_key(bid) {
            return Err(format!("unknown block {:?}", bid));
        }
    }
    for bid in rm_ids {
        if MANDATORY_CORE_BLOCKS.contains(&bid.as_str()) {
            return Err(format!("refusing to remove mandatory core block {:?}", bid));
        }
    }

    let mut enable: Vec<String> = current_prof.resolved_blocks.clone();
    let mut disable: Vec<String> = current_prof.disabled_blocks.clone();

    for bid in add_ids {
        disable.retain(|d| d != bid);
        if !enable.contains(bid) {
            enable.push(bid.clone());
        }
    }
    // Remove all requested IDs first so multi-block removals (e.g. `dev.gcc dev.rust`)
    // are validated against the final remaining set rather than order-dependently.
    let rm_set: BTreeSet<&str> = rm_ids.iter().map(String::as_str).collect();
    enable.retain(|e| !rm_set.contains(e.as_str()));
    for bid in rm_ids {
        let mut dependents = Vec::new();
        for other in &enable {
            if let Some(blk) = reg.blocks.get(other) {
                if blk.requires.contains(bid) {
                    dependents.push(other.clone());
                }
            }
        }
        if !dependents.is_empty() {
            return Err(format!(
                "cannot remove block {:?}: still required by [{}]",
                bid,
                dependents.join(", ")
            ));
        }
        let pulled_by_recommends = current_prof.recommends
            && enable.iter().any(|other| {
                reg.blocks
                    .get(other)
                    .map(|b| b.recommends.contains(bid))
                    .unwrap_or(false)
            });
        if pulled_by_recommends && !disable.contains(bid) {
            disable.push(bid.clone());
        }
    }

    let mut blk_tbl = BTreeMap::new();
    blk_tbl.insert(
        "enable".to_string(),
        TomlVal::Arr(enable.into_iter().map(TomlVal::Str).collect()),
    );
    blk_tbl.insert(
        "disable".to_string(),
        TomlVal::Arr(disable.into_iter().map(TomlVal::Str).collect()),
    );
    merged_doc.insert("blocks".to_string(), TomlVal::Table(blk_tbl));

    let next_prof = reg.resolve_doc(merged_doc, &paths.config_path, abi_level)?;
    let rendered = render_system_toml(&next_prof);
    Ok((next_prof, rendered))
}

fn acquire_profiles_lock(profiles_dir: &Path) -> Result<kernel::DirLockGuard, String> {
    kernel::acquire_dir_lock(profiles_dir, ".nilix-profiles.lock")
}

fn cmd_block_add(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags {
        paths,
        positional: pos,
        dry_run,
        no_apply,
        no_pkg,
        ..
    } = parse_common_flags(args)?;
    if pos.is_empty() {
        return Err("block add requires at least one <block-id>".to_string());
    }
    let _profiles_lock = if !dry_run {
        Some(acquire_profiles_lock(&paths.profiles_dir)?)
    } else {
        None
    };
    let reg = Registry::load(&paths.registry_dir)?;
    let (next_prof, rendered) = mutate_blocks_and_resolve(&reg, &paths, &pos, &[])?;

    if no_apply {
        if dry_run {
            println!(
                "Dry-run: would enable [{}] in {}",
                pos.join(", "),
                paths.config_path.display()
            );
            return Ok(());
        }
        let tmp = paths.config_path.with_extension("toml.tmp");
        write_file_synced(&tmp, rendered.as_bytes())?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
        fs::rename(&tmp, &paths.config_path)
            .map_err(|e| format!("failed updating {}: {}", paths.config_path.display(), e))?;
        println!(
            "Updated {} (enabled: {}; run `nilixctl apply` to converge)",
            paths.config_path.display(),
            pos.join(", ")
        );
        return Ok(());
    }

    let _ = execute_apply(
        &reg,
        &paths,
        &next_prof,
        &rendered,
        Some(&paths.config_path),
        dry_run,
        no_pkg,
    )?;
    Ok(())
}

fn cmd_block_rm(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags {
        paths,
        positional: pos,
        dry_run,
        no_apply,
        no_pkg,
        ..
    } = parse_common_flags(args)?;
    if pos.is_empty() {
        return Err("block rm requires at least one <block-id>".to_string());
    }
    let _profiles_lock = if !dry_run {
        Some(acquire_profiles_lock(&paths.profiles_dir)?)
    } else {
        None
    };
    let reg = Registry::load(&paths.registry_dir)?;
    let (next_prof, rendered) = mutate_blocks_and_resolve(&reg, &paths, &[], &pos)?;

    if no_apply {
        if dry_run {
            println!(
                "Dry-run: would remove [{}] from {}",
                pos.join(", "),
                paths.config_path.display()
            );
            return Ok(());
        }
        let tmp = paths.config_path.with_extension("toml.tmp");
        write_file_synced(&tmp, rendered.as_bytes())?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
        fs::rename(&tmp, &paths.config_path)
            .map_err(|e| format!("failed updating {}: {}", paths.config_path.display(), e))?;
        println!(
            "Updated {} (removed: {}; run `nilixctl apply` to converge)",
            paths.config_path.display(),
            pos.join(", ")
        );
        return Ok(());
    }

    let _ = execute_apply(
        &reg,
        &paths,
        &next_prof,
        &rendered,
        Some(&paths.config_path),
        dry_run,
        no_pkg,
    )?;
    Ok(())
}

fn cmd_apply(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags {
        paths,
        positional: pos,
        dry_run,
        no_pkg,
        ..
    } = parse_common_flags(args)?;
    if !pos.is_empty() {
        return Err(format!("unexpected positional arguments: {:?}", pos));
    }
    let _profiles_lock = if !dry_run {
        Some(acquire_profiles_lock(&paths.profiles_dir)?)
    } else {
        None
    };
    let reg = Registry::load(&paths.registry_dir)?;
    let raw_text = fs::read_to_string(&paths.config_path)
        .map_err(|e| format!("failed reading {}: {}", paths.config_path.display(), e))?;
    let target = reg.resolve_config_file(&paths.config_path, paths.effective_kernel_abi_level())?;
    let _ = execute_apply(&reg, &paths, &target, &raw_text, None, dry_run, no_pkg)?;
    Ok(())
}

fn cmd_profile_list(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags { paths, .. } = parse_common_flags(args)?;
    let active = read_active_profile_id(&paths.profiles_dir);
    let ids = list_profile_ids(&paths.profiles_dir)?;
    if ids.is_empty() {
        println!("No profiles found in {}", paths.profiles_dir.display());
        return Ok(());
    }
    println!(
        "{:<8} {:<22} {:<20} {:<7} KERNEL",
        "PROFILE", "CREATED", "SUBSTRATE", "BLOCKS"
    );
    for id in ids {
        let lock = ProfileLock::load(&paths.profiles_dir.join(&id).join("system.lock.json"))?;
        let mark = if active.as_deref() == Some(id.as_str()) {
            "*"
        } else {
            " "
        };
        println!(
            "{}{:<7} {:<22} {:<20} {:<7} {} ({})",
            mark,
            lock.profile_id,
            lock.created_at,
            lock.substrate,
            lock.resolved_blocks.len(),
            lock.kernel_generation_id,
            lock.kernel_version
        );
    }
    Ok(())
}

fn cmd_profile_status(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags { paths, .. } = parse_common_flags(args)?;
    let Some(lock) = read_active_lock(&paths.profiles_dir)? else {
        return Err(format!(
            "no active profile in {}",
            paths.profiles_dir.display()
        ));
    };
    println!("Active Profile: {}", lock.profile_id);
    println!("Created At:     {}", lock.created_at);
    println!(
        "Substrate:      {} ({})",
        lock.substrate, lock.userspace_channel
    );
    println!("Snapshot:       {}", lock.snapshot);
    println!(
        "Kernel:         {} ({}, abi={})",
        lock.kernel_generation_id, lock.kernel_version, lock.kernel_abi_level
    );
    println!(
        "Blocks ({}):     {}",
        lock.resolved_blocks.len(),
        lock.resolved_blocks.join(", ")
    );
    println!("Services:       {}", lock.enabled_services.join(", "));

    let mut clean = 0usize;
    let mut modified = 0usize;
    let mut missing = 0usize;
    for mf in &lock.managed_files {
        let dst = confined_root_path(&paths.root_dir, &mf.target)?;
        if !dst.is_file() {
            missing += 1;
            println!("  drift [missing]  {}", mf.target);
        } else {
            let cur = sha256_file_hex(&dst)?;
            let cur_mode = fs::metadata(&dst)
                .ok()
                .map(|m| m.permissions().mode() & 0o777);
            let want_mode = u32::from_str_radix(&mf.mode, 8).ok();
            if cur == mf.sha256 && cur_mode == want_mode {
                clean += 1;
            } else if cur != mf.sha256 {
                modified += 1;
                println!("  drift [modified] {}", mf.target);
            } else {
                modified += 1;
                println!(
                    "  drift [mode {:04o} != {}] {}",
                    cur_mode.unwrap_or(0),
                    mf.mode,
                    mf.target
                );
            }
        }
    }
    println!(
        "Managed files:  {} total ({} clean, {} modified, {} missing)",
        lock.managed_files.len(),
        clean,
        modified,
        missing
    );
    if lock.pending_packages_sync {
        println!("Package sync:   PENDING (--no-pkg deferred; run 'nilixctl apply')");
    }
    if lock.pending_boot_cmdline_sync {
        println!("Boot cmdline:   PENDING (mount ESP writable and run 'nilixctl apply')");
    }
    Ok(())
}

fn cmd_profile_diff(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags {
        paths,
        positional: pos,
        ..
    } = parse_common_flags(args)?;
    let ids = list_profile_ids(&paths.profiles_dir)?;
    let (id_a, id_b) = match pos.len() {
        0 => {
            let cur = read_active_profile_id(&paths.profiles_dir)
                .ok_or_else(|| "no active profile to diff".to_string())?;
            let cur_seq = profile_seq(&cur);
            let prev = ids
                .iter()
                .rev()
                .find(|id| profile_seq(id) < cur_seq)
                .ok_or_else(|| "need at least 2 profiles to diff".to_string())?
                .clone();
            (prev, cur)
        }
        1 => {
            let cur = read_active_profile_id(&paths.profiles_dir)
                .ok_or_else(|| "no active profile to diff".to_string())?;
            (pos[0].clone(), cur)
        }
        2 => (pos[0].clone(), pos[1].clone()),
        _ => return Err("profile diff accepts at most 2 profile IDs".to_string()),
    };
    if !is_valid_profile_id(&id_a) || !is_valid_profile_id(&id_b) {
        return Err(format!("invalid profile ID(s): {:?}, {:?}", id_a, id_b));
    }
    let lock_a = ProfileLock::load(&paths.profiles_dir.join(&id_a).join("system.lock.json"))?;
    let lock_b = ProfileLock::load(&paths.profiles_dir.join(&id_b).join("system.lock.json"))?;

    print!("{}", format_profile_diff(&lock_a, &lock_b));
    Ok(())
}

fn format_profile_diff(lock_a: &ProfileLock, lock_b: &ProfileLock) -> String {
    let mut out = format!(
        "=== Profile Diff: {} -> {} ===\n",
        lock_a.profile_id, lock_b.profile_id
    );
    if lock_a.kernel_channel != lock_b.kernel_channel {
        out.push_str(&format!(
            "  ~ kernel.channel    {} -> {}\n",
            lock_a.kernel_channel, lock_b.kernel_channel
        ));
    }
    if lock_a.userspace_channel != lock_b.userspace_channel {
        out.push_str(&format!(
            "  ~ userspace.channel {} -> {}\n",
            lock_a.userspace_channel, lock_b.userspace_channel
        ));
    }

    let ba: BTreeSet<&str> = lock_a.resolved_blocks.iter().map(String::as_str).collect();
    let bb: BTreeSet<&str> = lock_b.resolved_blocks.iter().map(String::as_str).collect();
    for b in bb.difference(&ba) {
        out.push_str(&format!("  + block {}\n", b));
    }
    for b in ba.difference(&bb) {
        out.push_str(&format!("  - block {}\n", b));
    }

    let pa: BTreeMap<&str, &str> = lock_a
        .packages
        .iter()
        .filter(|p| is_direct_package_root(p))
        .map(|p| (p.name.as_str(), p.version.as_str()))
        .collect();
    let pb: BTreeMap<&str, &str> = lock_b
        .packages
        .iter()
        .filter(|p| is_direct_package_root(p))
        .map(|p| (p.name.as_str(), p.version.as_str()))
        .collect();
    for (p, new_ver) in &pb {
        match pa.get(p) {
            None => out.push_str(&format!("  + pkg   {}\n", p)),
            Some(old_ver) if old_ver != new_ver => {
                out.push_str(&format!("  ~ pkg   {} {} -> {}\n", p, old_ver, new_ver));
            }
            _ => {}
        }
    }
    for p in pa.keys() {
        if !pb.contains_key(p) {
            out.push_str(&format!("  - pkg   {}\n", p));
        }
    }

    let fa: BTreeMap<&str, &str> = lock_a
        .managed_files
        .iter()
        .map(|f| (f.target.as_str(), f.sha256.as_str()))
        .collect();
    let fb: BTreeMap<&str, &str> = lock_b
        .managed_files
        .iter()
        .map(|f| (f.target.as_str(), f.sha256.as_str()))
        .collect();
    for (t, sha) in &fb {
        match fa.get(t) {
            None => out.push_str(&format!("  + file  {}\n", t)),
            Some(old) if old != sha => out.push_str(&format!("  ~ file  {}\n", t)),
            _ => {}
        }
    }
    for t in fa.keys() {
        if !fb.contains_key(t) {
            out.push_str(&format!("  - file  {}\n", t));
        }
    }
    out
}

fn cmd_profile_rollback(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags {
        paths,
        positional: pos,
        dry_run,
        no_pkg,
        ..
    } = parse_common_flags(args)?;
    let _profiles_lock = if !dry_run {
        Some(acquire_profiles_lock(&paths.profiles_dir)?)
    } else {
        None
    };
    let active = read_active_profile_id(&paths.profiles_dir);
    let ids = list_profile_ids(&paths.profiles_dir)?;
    let target_id = match pos.first() {
        Some(id) => {
            if !is_valid_profile_id(id) {
                return Err(format!("invalid profile ID {:?}", id));
            }
            id.clone()
        }
        None => {
            let cur = active
                .as_deref()
                .ok_or_else(|| "no active profile to roll back from".to_string())?;
            let cur_seq = profile_seq(cur);
            ids.iter()
                .rev()
                .find(|id| profile_seq(id) < cur_seq)
                .ok_or_else(|| "no previous profile available for rollback".to_string())?
                .clone()
        }
    };

    let target_dir = paths.profiles_dir.join(&target_id);
    let lock_path = target_dir.join("system.lock.json");
    if !lock_path.is_file() {
        return Err(format!("profile {:?} not found", target_id));
    }
    let target_lock = ProfileLock::load(&lock_path)?;
    let saved_toml_path = target_dir.join("system.toml");
    let toml_text = if saved_toml_path.is_file() {
        fs::read_to_string(&saved_toml_path)
            .map_err(|e| format!("failed reading {}: {}", saved_toml_path.display(), e))?
    } else {
        target_lock.reconstruct_system_toml()
    };

    let reg = Registry::load(&paths.registry_dir)?;
    let raw_doc = parse_toml(&toml_text).map_err(|e| format!("{}: {}", target_id, e))?;
    let target_prof = reg.resolve_doc(
        raw_doc,
        &saved_toml_path,
        paths.effective_kernel_abi_level(),
    )?;

    println!("Rolling back to profile {}...", target_id);
    let _ = execute_apply(
        &reg,
        &paths,
        &target_prof,
        &toml_text,
        Some(&paths.config_path),
        dry_run,
        no_pkg,
    )?;
    Ok(())
}

fn cmd_profile_gc(args: &[String]) -> Result<(), String> {
    let ParsedCliFlags {
        paths,
        dry_run,
        keep_n,
        ..
    } = parse_common_flags(args)?;
    let _profiles_lock = if !dry_run {
        Some(acquire_profiles_lock(&paths.profiles_dir)?)
    } else {
        None
    };
    let mut stale_tmp_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(&paths.profiles_dir) {
        for entry in rd.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(is_profile_staging_tmp_dir)
                && entry.path().is_dir()
            {
                stale_tmp_dirs.push(entry.path());
            }
        }
    }
    stale_tmp_dirs.sort();
    for tmp_path in &stale_tmp_dirs {
        let name = tmp_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(".tmp");
        if dry_run {
            println!("Dry-run: would remove stale staging directory {}", name);
        } else {
            fs::remove_dir_all(tmp_path)
                .map_err(|e| format!("failed removing {}: {}", tmp_path.display(), e))?;
            println!("Removed stale staging directory {}", name);
        }
    }

    let active = read_active_profile_id(&paths.profiles_dir);
    let ids = list_profile_ids(&paths.profiles_dir)?;
    // Exclude unactivated snapshots strictly newer than `current` (e.g. from an
    // interrupted publication) from the retention window so they never displace
    // valid rollback history.
    let active_seq = active.as_deref().map(profile_seq);
    let activated_ids: Vec<&String> = match active_seq {
        Some(cur_seq) => ids.iter().filter(|id| profile_seq(id) <= cur_seq).collect(),
        None => ids.iter().collect(),
    };
    let mut keep_set: BTreeSet<String> = activated_ids
        .iter()
        .rev()
        .take(keep_n)
        .map(|id| (*id).clone())
        .collect();
    if let Some(ref cur) = active {
        keep_set.insert(cur.clone());
    }
    let to_prune: Vec<&String> = ids.iter().filter(|id| !keep_set.contains(*id)).collect();
    if to_prune.is_empty() {
        println!(
            "Profile GC: {} profile(s) present (keep={}), nothing to prune",
            ids.len(),
            keep_n
        );
        return Ok(());
    }
    let mut removed = 0usize;
    for id in to_prune {
        let dir = paths.profiles_dir.join(id);
        if dry_run {
            println!("Dry-run: would prune profile {}", id);
        } else {
            fs::remove_dir_all(&dir)
                .map_err(|e| format!("failed removing {}: {}", dir.display(), e))?;
            println!("Pruned profile {}", id);
        }
        removed += 1;
    }
    println!(
        "Profile GC complete: {} pruned, {} retained",
        removed,
        ids.len() - removed
    );
    Ok(())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nilix-distro-test-{}-{}-{}",
            prefix,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(path: &Path, content: &str) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn build_test_registry(base: &Path) -> PathBuf {
        let reg = base.join("registry");
        write_file(
            &reg.join("substrates/glibc-debian-trixie.toml"),
            r#"schema_version = 1
[substrate]
id = "glibc-debian-trixie"
display_name = "GNU/glibc 2.41"
libc = "glibc"
pkg_manager = "deb"
arch = "amd64"
[upstream]
mirror = "https://deb.debian.org/debian"
suite = "trixie"
components = ["main"]
verified_snapshot = "2026-12-01T00:00:00Z"
index_path = "dists/trixie/main/binary-amd64/Packages.xz"
[policy]
exclude_packages = ["systemd"]
trim_globs = ["usr/share/doc"]
"#,
        );
        write_file(
            &reg.join("substrates/musl-alpine-3.22.toml"),
            r#"schema_version = 1
[substrate]
id = "musl-alpine-3.22"
display_name = "musl Alpine 3.22"
libc = "musl"
pkg_manager = "apk"
arch = "x86_64"
[upstream]
mirror = "https://dl-cdn.alpinelinux.org/alpine"
suite = "v3.22"
components = ["main", "community"]
verified_snapshot = "2026-12-01T00:00:00Z"
index_path = "v3.22/main/x86_64/APKINDEX.tar.gz"
[policy]
exclude_packages = []
trim_globs = ["usr/share/doc"]
"#,
        );
        write_file(
            &reg.join("overlays/display.wayland/weston.ini"),
            "[core]\nbackend=drm-backend.so\n[launcher]\npath=/usr/bin/firefox-nilix\n",
        );
        write_file(
            &reg.join("overlays/display.wayland/weston-min.ini"),
            "[core]\nbackend=drm-backend.so\n[launcher]\npath=/usr/bin/foot\n",
        );
        write_file(
            &reg.join("overlays/desktop.apps/firefox-nilix"),
            "#!/bin/sh\nexec /usr/bin/firefox-esr \"$@\"\n",
        );
        write_file(&reg.join("overlays/core.base/hostname"), "nilix-default\n");

        write_file(
            &reg.join("blocks/core.base.toml"),
            r#"schema_version = 1
[block]
id = "core.base"
category = "core"
summary = "Base POSIX"
[compatibility]
substrates = ["glibc-debian-trixie", "musl-alpine-3.22"]
min_kernel_abi = 1
[packages.glibc-debian-trixie]
install = ["bash", "coreutils"]
[packages."musl-alpine-3.22"]
install = ["musl", "busybox"]
[[files]]
source = "overlays/core.base/hostname"
target = "/etc/hostname"
mode = "0644"
strategy = "create-only"
"#,
        );
        write_file(
            &reg.join("blocks/core.nilix-suite.toml"),
            r#"schema_version = 1
[block]
id = "core.nilix-suite"
category = "core"
summary = "Nilix native suite"
[compatibility]
substrates = ["glibc-debian-trixie", "musl-alpine-3.22"]
min_kernel_abi = 14
requires = ["core.base"]
[services]
enable = ["network", "firewall"]
"#,
        );
        write_file(
            &reg.join("blocks/display.wayland.toml"),
            r#"schema_version = 1
[block]
id = "display.wayland"
category = "display"
summary = "Wayland Weston"
[compatibility]
substrates = ["glibc-debian-trixie", "musl-alpine-3.22"]
min_kernel_abi = 13
requires = ["core.base", "core.nilix-suite"]
[packages.glibc-debian-trixie]
install = ["weston", "foot", "seatd"]
[packages."musl-alpine-3.22"]
install = ["weston", "foot", "seatd"]
[[files]]
source = "overlays/display.wayland/weston.ini"
target = "/etc/xdg/weston/weston.ini"
mode = "0644"
strategy = "if-unmodified"
substrates = ["glibc-debian-trixie"]
when_blocks = ["desktop.apps"]
[[files]]
source = "overlays/display.wayland/weston-min.ini"
target = "/etc/xdg/weston/weston.ini"
mode = "0644"
strategy = "if-unmodified"
substrates = ["glibc-debian-trixie"]
unless_blocks = ["desktop.apps"]
[boot]
cmdline_append = ["nilix.gui=1"]
"#,
        );
        write_file(
            &reg.join("blocks/desktop.apps.toml"),
            r#"schema_version = 1
[block]
id = "desktop.apps"
category = "app"
summary = "Desktop GUI Apps"
[compatibility]
substrates = ["glibc-debian-trixie"]
min_kernel_abi = 14
requires = ["core.base", "core.nilix-suite"]
[packages.glibc-debian-trixie]
install = ["firefox-esr", "pcmanfm"]
[[files]]
source = "overlays/desktop.apps/firefox-nilix"
target = "/usr/bin/firefox-nilix"
mode = "0755"
strategy = "overwrite"
"#,
        );
        write_file(
            &reg.join("blocks/desktop.gnome.toml"),
            r#"schema_version = 1
[block]
id = "desktop.gnome"
category = "desktop"
summary = "GNOME 48"
[compatibility]
substrates = ["glibc-debian-trixie"]
min_kernel_abi = 14
requires = ["core.base", "core.nilix-suite"]
conflicts = ["desktop.kde"]
"#,
        );
        write_file(
            &reg.join("blocks/desktop.kde.toml"),
            r#"schema_version = 1
[block]
id = "desktop.kde"
category = "desktop"
summary = "KDE 6"
[compatibility]
substrates = ["glibc-debian-trixie"]
min_kernel_abi = 14
requires = ["core.base", "core.nilix-suite"]
conflicts = ["desktop.gnome"]
"#,
        );
        reg
    }

    fn seed_base_rootfs(root: &Path) {
        write_file(&root.join("etc/hostname"), "my-custom-box\n");
        write_file(
            &root.join("etc/nilix/system.toml"),
            r#"schema_version = 1
[meta]
name = "glibc-base"
display_name = "Nilix Base"
[kernel]
channel = "rolling"
keep_generations = 5
auto_rollback = true
boot_tries = 3
confirm_mode = "auto"
[userspace]
substrate = "glibc-debian-trixie"
channel = "verified"
recommends = false
[blocks]
enable = ["core.base", "core.nilix-suite"]
disable = []
"#,
        );
        write_file(
            &root.join("var/lib/nilix/generations/index.json"),
            r#"{
  "schema_version": 1,
  "channel": "rolling",
  "userspace_channel": "verified",
  "last_sequence": 1,
  "next_gen_seq": 2,
  "root_partuuid": "11111111-2222-3333-4444-555555555555",
  "base_cmdline": "console=ttyS0 selftest=0 init=/mnt/sbin/nilix-init",
  "timeout_secs": 3,
  "generations": [
    {
      "id": "g0001",
      "seq": 1,
      "version": "1.5.0-test",
      "channel": "rolling",
      "role": "known-good",
      "kernel_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "initramfs_sha256": null,
      "bootinfo_version": 4,
      "kernel_abi_level": 14,
      "tries": 0,
      "pinned": false,
      "published_at": "2026-12-17T00:00:00Z",
      "core_files": {}
    }
  ]
}
"#,
        );
        write_file(
            &root.join("boot/efi/loader/nilix.cfg"),
            "schema 2\ntimeout 3\ndefault g0001\nknown_good g0001\n",
        );
        fs::create_dir_all(root.join("boot/efi/EFI/BOOT")).unwrap();
    }

    #[test]
    fn test_block_add_apply_drift_and_profile_rollback() {
        let base = temp_dir("e2e");
        let reg_dir = build_test_registry(&base);
        let root = base.join("rootfs");
        seed_base_rootfs(&root);

        let common = vec![
            "--registry".to_string(),
            reg_dir.to_string_lossy().to_string(),
            "--root".to_string(),
            root.to_string_lossy().to_string(),
            "--no-pkg".to_string(),
        ];

        // 1. Initial apply creates p0001 and preserves create-only `/etc/hostname`.
        assert_eq!(run_apply_cli(&common), 0);
        assert_eq!(
            fs::read_to_string(root.join("etc/hostname")).unwrap(),
            "my-custom-box\n"
        );
        assert_eq!(
            read_active_profile_id(&root.join("var/lib/nilix/profiles")).as_deref(),
            Some("p0001")
        );

        // 2. `block add display.wayland` adds minimal weston.ini & appends `nilix.gui=1` to ESP nilix.cfg.
        let mut add_wl = vec!["add".to_string(), "display.wayland".to_string()];
        add_wl.extend(common.clone());
        assert_eq!(run_block_cli(&add_wl), 0);
        assert_eq!(
            read_active_profile_id(&root.join("var/lib/nilix/profiles")).as_deref(),
            Some("p0002")
        );
        let weston = fs::read_to_string(root.join("etc/xdg/weston/weston.ini")).unwrap();
        assert!(weston.contains("/usr/bin/foot"));
        assert!(!weston.contains("/usr/bin/firefox-nilix"));
        let boot_cfg = fs::read_to_string(root.join("boot/efi/loader/nilix.cfg")).unwrap();
        assert!(boot_cfg.contains("nilix.gui=1"));

        // 3. `block add desktop.apps` upgrades unmodified weston.ini to polished variant + installs 0755 wrapper.
        let mut add_apps = vec!["add".to_string(), "desktop.apps".to_string()];
        add_apps.extend(common.clone());
        assert_eq!(run_block_cli(&add_apps), 0);
        assert_eq!(
            read_active_profile_id(&root.join("var/lib/nilix/profiles")).as_deref(),
            Some("p0003")
        );
        let weston2 = fs::read_to_string(root.join("etc/xdg/weston/weston.ini")).unwrap();
        assert!(weston2.contains("/usr/bin/firefox-nilix"));
        let ff_mode = fs::metadata(root.join("usr/bin/firefox-nilix"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ff_mode, 0o755);

        // 4. User edits weston.ini -> `block rm desktop.apps` preserves user-modified weston.ini (if-unmodified)
        //    while removing overwrite-managed `/usr/bin/firefox-nilix`.
        fs::write(
            root.join("etc/xdg/weston/weston.ini"),
            "[core]\n# user-custom\n",
        )
        .unwrap();
        let mut rm_apps = vec!["rm".to_string(), "desktop.apps".to_string()];
        rm_apps.extend(common.clone());
        assert_eq!(run_block_cli(&rm_apps), 0);
        assert_eq!(
            fs::read_to_string(root.join("etc/xdg/weston/weston.ini")).unwrap(),
            "[core]\n# user-custom\n"
        );
        assert!(!root.join("usr/bin/firefox-nilix").exists());

        // 5. `profile rollback p0001` removes `nilix.gui=1` from ESP nilix.cfg and restores glibc-base system.toml.
        let mut rb = vec!["rollback".to_string(), "p0001".to_string()];
        rb.extend(common.clone());
        assert_eq!(run_profile_cli(&rb), 0);
        let boot_cfg_after = fs::read_to_string(root.join("boot/efi/loader/nilix.cfg")).unwrap();
        assert!(!boot_cfg_after.contains("nilix.gui=1"));
        let sys_toml_after = fs::read_to_string(root.join("etc/nilix/system.toml")).unwrap();
        assert!(!sys_toml_after.contains("display.wayland"));

        // 6. `profile gc --keep 2` prunes oldest non-current profiles.
        let mut gc = vec!["gc".to_string(), "--keep".to_string(), "2".to_string()];
        gc.extend(common.clone());
        assert_eq!(run_profile_cli(&gc), 0);
        let remaining = list_profile_ids(&root.join("var/lib/nilix/profiles")).unwrap();
        assert_eq!(remaining.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_rejects_conflicts_mandatory_removal_and_dry_run_no_mutation() {
        let base = temp_dir("neg");
        let reg_dir = build_test_registry(&base);
        let root = base.join("rootfs");
        seed_base_rootfs(&root);

        let common = vec![
            "--registry".to_string(),
            reg_dir.to_string_lossy().to_string(),
            "--root".to_string(),
            root.to_string_lossy().to_string(),
            "--no-pkg".to_string(),
        ];

        // Adding conflicting GNOME + KDE fails and leaves system.toml untouched.
        let orig_toml = fs::read_to_string(root.join("etc/nilix/system.toml")).unwrap();
        let mut add_conflict = vec![
            "add".to_string(),
            "desktop.gnome".to_string(),
            "desktop.kde".to_string(),
        ];
        add_conflict.extend(common.clone());
        assert_ne!(run_block_cli(&add_conflict), 0);
        assert_eq!(
            fs::read_to_string(root.join("etc/nilix/system.toml")).unwrap(),
            orig_toml
        );

        // Removing mandatory core.base fails.
        let mut rm_core = vec!["rm".to_string(), "core.base".to_string()];
        rm_core.extend(common.clone());
        assert_ne!(run_block_cli(&rm_core), 0);

        // `--dry-run` does not mutate system.toml or create profiles.
        let mut dry_add = vec![
            "add".to_string(),
            "display.wayland".to_string(),
            "--dry-run".to_string(),
        ];
        dry_add.extend(common.clone());
        assert_eq!(run_block_cli(&dry_add), 0);
        assert_eq!(
            fs::read_to_string(root.join("etc/nilix/system.toml")).unwrap(),
            orig_toml
        );
        assert!(list_profile_ids(&root.join("var/lib/nilix/profiles"))
            .unwrap()
            .is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_utf8_toml_extends_preservation_and_pkg_name_validation() {
        let base = temp_dir("utf8");
        let reg_dir = build_test_registry(&base);
        write_file(
            &reg_dir.join("presets/parent.toml"),
            r#"schema_version = 1
[meta]
name = "parent"
display_name = "Nilix OS — 声明式基底"
[kernel]
channel = "stable"
confirm_mode = "manual"
boot_tries = 2
[userspace]
substrate = "glibc-debian-trixie"
[blocks]
enable = ["core.base", "core.nilix-suite"]
[packages]
extra_install = ["jq"]
[system]
hostname = "inherited-host"
"#,
        );
        let root = base.join("rootfs");
        write_file(
            &root.join("etc/nilix/system.toml"),
            r#"schema_version = 1
[meta]
name = "child-box"
extends = "presets/parent.toml"
"#,
        );
        let args = vec![
            "add".to_string(),
            "display.wayland".to_string(),
            "--no-apply".to_string(),
            "--registry".to_string(),
            reg_dir.to_string_lossy().to_string(),
            "--root".to_string(),
            root.to_string_lossy().to_string(),
        ];
        assert_eq!(run_block_cli(&args), 0);
        let updated = fs::read_to_string(root.join("etc/nilix/system.toml")).unwrap();
        assert!(updated.contains("Nilix OS — 声明式基底"));
        assert!(updated.contains("confirm_mode = \"manual\""));
        assert!(updated.contains("boot_tries = 2"));
        assert!(updated.contains("\"jq\""));
        assert!(updated.contains("hostname = \"inherited-host\""));
        assert!(updated.contains("\"display.wayland\""));

        // Option-like package name starting with '-' is rejected.
        write_file(
            &root.join("etc/nilix/bad.toml"),
            r#"schema_version = 1
[meta]
name = "bad"
[userspace]
substrate = "glibc-debian-trixie"
[blocks]
enable = ["core.base"]
[packages]
extra_install = ["--option-inject"]
"#,
        );
        let reg = Registry::load(&reg_dir).unwrap();
        let err = reg
            .resolve_config_file(&root.join("etc/nilix/bad.toml"), 14)
            .unwrap_err();
        assert!(
            err.contains("invalid package name"),
            "unexpected err: {}",
            err
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_audit_regressions_pending_pkg_esp_legacy_migrate_channel_and_gui_grace() {
        let base = temp_dir("audit-reg");
        let reg_dir = build_test_registry(&base);
        let root = base.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        // Seed existing kernel.toml with custom gui_confirm_grace_secs = 45.
        write_file(
            &root.join("etc/nilix/kernel.toml"),
            "channel = \"rolling\"\n\
             userspace_channel = \"verified\"\n\
             keep_generations = 5\n\
             auto_rollback = true\n\
             boot_tries = 3\n\
             confirm_mode = \"auto\"\n\
             gui_confirm_grace_secs = 45\n",
        );

        // Seed initial system.toml and p0001 lock (core.base + core.nilix-suite).
        write_file(
            &root.join("etc/nilix/system.toml"),
            r#"schema_version = 1
[meta]
name = "audit-box"
[kernel]
channel = "rolling"
[userspace]
substrate = "glibc-debian-trixie"
[blocks]
enable = ["core.base", "core.nilix-suite"]
"#,
        );
        let common_no_esp = vec![
            "--registry".to_string(),
            reg_dir.to_string_lossy().to_string(),
            "--root".to_string(),
            root.to_string_lossy().to_string(),
        ];

        // 1. Initial apply with `--no-pkg` records pending_packages_sync = true and
        //    preserves `gui_confirm_grace_secs = 45` in `/etc/nilix/kernel.toml`.
        let mut init_apply = vec!["--no-pkg".to_string()];
        init_apply.extend(common_no_esp.clone());
        assert_eq!(run_apply_cli(&init_apply), 0);

        let ktoml = fs::read_to_string(root.join("etc/nilix/kernel.toml")).unwrap();
        assert!(
            ktoml.contains("gui_confirm_grace_secs = 45"),
            "kernel.toml lost gui_confirm_grace_secs:\n{}",
            ktoml
        );
        let lock1 =
            ProfileLock::load(&root.join("var/lib/nilix/profiles/p0001/system.lock.json")).unwrap();
        assert!(lock1.pending_packages_sync);
        assert!(lock1.packages.is_empty());

        // Subsequent plan STILL wants to install core.base packages (`bash`, `coreutils`)!
        let reg = Registry::load(&reg_dir).unwrap();
        let mut paths = RuntimePaths::defaults();
        paths.registry_dir = reg_dir.clone();
        paths.root_dir = root.clone();
        paths.config_path = root.join("etc/nilix/system.toml");
        paths.profiles_dir = root.join("var/lib/nilix/profiles");
        paths.gen_state_dir = root.join("var/lib/nilix/generations");
        let target_prof = reg.resolve_config_file(&paths.config_path, 14).unwrap();
        let plan_after_nopkg =
            compute_apply_plan(&reg, &paths, Some(&lock1), &target_prof).unwrap();
        assert!(
            plan_after_nopkg
                .packages_to_install
                .contains(&"bash".to_string()),
            "deferred packages were lost after --no-pkg: {:?}",
            plan_after_nopkg.packages_to_install
        );

        // 2. Add `display.wayland` while ESP is NOT mounted: must defer boot sync!
        let mut add_wl = vec![
            "add".to_string(),
            "display.wayland".to_string(),
            "--no-pkg".to_string(),
        ];
        add_wl.extend(common_no_esp.clone());
        assert_eq!(run_block_cli(&add_wl), 0);
        let lock2 =
            ProfileLock::load(&root.join("var/lib/nilix/profiles/p0002/system.lock.json")).unwrap();
        assert!(
            lock2.pending_boot_cmdline_sync,
            "expected pending_boot_cmdline_sync when ESP is unmounted"
        );
        assert_eq!(lock2.applied_boot_cmdline_append, Some(Vec::new()));

        // 3. Now mount a fresh `nilix-install` legacy ESP (`kernel.elf` + legacy `loader/nilix.cfg`,
        //    NO `generations/index.json`!) and re-run `nilixctl apply --no-pkg --esp ...`.
        let esp = base.join("esp");
        fs::create_dir_all(esp.join("EFI/BOOT")).unwrap();
        fs::create_dir_all(esp.join("loader")).unwrap();
        write_file(&esp.join("kernel.elf"), "fake-kernel-elf-bytes");
        write_file(
            &esp.join("loader/nilix.cfg"),
            "timeout 3\ndefault 0\nentry Nilix OS\n    kernel \\kernel.elf\n    cmdline console=ttyS0 selftest=0 root=PARTUUID=11111111-2222-3333-4444-555555555555 init=/mnt/sbin/nilix-init\n",
        );
        let mut retry_apply = vec![
            "--no-pkg".to_string(),
            "--esp".to_string(),
            esp.to_string_lossy().to_string(),
        ];
        retry_apply.extend(common_no_esp.clone());
        assert_eq!(run_apply_cli(&retry_apply), 0);

        let lock3 =
            ProfileLock::load(&root.join("var/lib/nilix/profiles/p0003/system.lock.json")).unwrap();
        assert!(
            !lock3.pending_boot_cmdline_sync,
            "pending_boot_cmdline_sync should clear after mounted ESP retry"
        );
        assert_eq!(
            lock3.applied_boot_cmdline_append,
            Some(vec!["nilix.gui=1".to_string()])
        );
        let esp_cfg = fs::read_to_string(esp.join("loader/nilix.cfg")).unwrap();
        assert!(
            esp_cfg.contains("schema 2") && esp_cfg.contains("nilix.gui=1"),
            "fresh nilix-install ESP was not migrated & updated with nilix.gui=1:\n{}",
            esp_cfg
        );
        let gen_idx =
            fs::read_to_string(root.join("var/lib/nilix/generations/index.json")).unwrap();
        assert!(gen_idx.contains("nilix.gui=1"));
        assert!(gen_idx.contains("\"channel\": \"rolling\""));

        // 4. Switch `[kernel].channel` to `"stable"` without changing boot tokens and apply:
        //    both `kernel.toml` AND `generations/index.json` must update to `"stable"`.
        let sys_text = fs::read_to_string(root.join("etc/nilix/system.toml")).unwrap();
        write_file(
            &root.join("etc/nilix/system.toml"),
            &sys_text.replace("channel = \"rolling\"", "channel = \"stable\""),
        );
        assert_eq!(run_apply_cli(&retry_apply), 0);
        let ktoml2 = fs::read_to_string(root.join("etc/nilix/kernel.toml")).unwrap();
        assert!(ktoml2.contains("channel = \"stable\""));
        assert!(ktoml2.contains("gui_confirm_grace_secs = 45"));
        let gen_idx2 =
            fs::read_to_string(root.join("var/lib/nilix/generations/index.json")).unwrap();
        assert!(
            gen_idx2.contains("\"channel\": \"stable\""),
            "generations/index.json did not update channel to stable:\n{}",
            gen_idx2
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_round2_audit_esp_preflight_fresh_channel_launcher_pins_and_noop_diff() {
        let base = temp_dir("audit-r2");
        let reg_dir = build_test_registry(&base);
        // Add a block that pins `bash` (already requested by core.base) to a specific version.
        write_file(
            &reg_dir.join("blocks/app.pinbash.toml"),
            r#"schema_version = 1
[block]
id = "app.pinbash"
category = "app"
summary = "Pin bash version"
[compatibility]
substrates = ["glibc-debian-trixie"]
min_kernel_abi = 12
requires = ["core.base"]
[packages.glibc-debian-trixie]
install = ["bash"]
[packages.glibc-debian-trixie.pin]
bash = "5.2.37-1"
"#,
        );
        // Add a display.x11 block to test active display-launcher switching.
        write_file(
            &reg_dir.join("blocks/display.x11.toml"),
            r#"schema_version = 1
[block]
id = "display.x11"
category = "display"
summary = "X11"
[compatibility]
substrates = ["glibc-debian-trixie"]
min_kernel_abi = 13
requires = ["core.base", "core.nilix-suite"]
[packages.glibc-debian-trixie]
install = ["xserver-xorg-core"]
[boot]
cmdline_append = ["nilix.gui=1"]
"#,
        );

        let root = base.join("rootfs");
        fs::create_dir_all(&root).unwrap();
        // Seed p0001 with direct roots + transitive dependency row (`libapt-pkg7.0`).
        write_file(
            &root.join("etc/nilix/system.toml"),
            r#"schema_version = 1
[meta]
name = "r2-box"
[kernel]
channel = "stable"
[userspace]
substrate = "glibc-debian-trixie"
[blocks]
enable = ["core.base", "core.nilix-suite"]
"#,
        );
        write_file(
            &root.join("var/lib/nilix/profiles/p0001/system.lock.json"),
            r#"{
  "schema_version": 1,
  "profile_id": "p0001",
  "created_at": "2026-12-01T00:00:00Z",
  "source_config_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "kernel": {
    "generation_id": "g0001",
    "channel": "rolling",
    "version": "1.6.0",
    "kernel_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "kernel_abi_level": 14
  },
  "userspace": {
    "substrate": "glibc-debian-trixie",
    "channel": "verified",
    "snapshot": "unpinned",
    "resolved_blocks": ["core.base", "core.nilix-suite"],
    "packages": [
      {"name": "bash", "version": "5.2.21-1", "arch": "amd64", "requested_by": ["core.base"]},
      {"name": "coreutils", "version": "9.5-1", "arch": "amd64", "requested_by": ["core.base"]},
      {"name": "libapt-pkg7.0", "version": "3.0.0", "arch": "amd64", "requested_by": ["dependency"]}
    ],
    "managed_files": [],
    "enabled_services": ["network", "firewall"]
  }
}"#,
        );
        symlink("p0001", root.join("var/lib/nilix/profiles/current")).unwrap();

        let common = vec![
            "--registry".to_string(),
            reg_dir.to_string_lossy().to_string(),
            "--root".to_string(),
            root.to_string_lossy().to_string(),
        ];

        // 1. Fresh install with NO `generations/index.json`: no-op package apply with
        //    `[kernel].channel = "stable"` must persist `generations/index.json` with `"stable"`
        //    AND preserve `libapt-pkg7.0` dependency row in p0002!
        assert_eq!(run_apply_cli(&common), 0);
        let gen_idx =
            fs::read_to_string(root.join("var/lib/nilix/generations/index.json")).unwrap();
        assert!(
            gen_idx.contains("\"channel\": \"stable\""),
            "fresh install channel change was not persisted:\n{}",
            gen_idx
        );
        let lock2 =
            ProfileLock::load(&root.join("var/lib/nilix/profiles/p0002/system.lock.json")).unwrap();
        assert!(
            lock2.packages.iter().any(|p| p.name == "libapt-pkg7.0"),
            "no-op apply dropped dependency row from lock"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/nilix/display-launcher")).unwrap(),
            ""
        );

        // 2. Explicit invalid/unmounted `--esp` must fail BEFORE mutating overlays!
        let bad_esp = base.join("empty-esp");
        fs::create_dir_all(&bad_esp).unwrap();
        let mut bad_add = vec![
            "add".to_string(),
            "display.wayland".to_string(),
            "--no-pkg".to_string(),
            "--esp".to_string(),
            bad_esp.to_string_lossy().to_string(),
        ];
        bad_add.extend(common.clone());
        assert_ne!(run_block_cli(&bad_add), 0);
        assert!(
            !root.join("etc/xdg/weston/weston.ini").exists(),
            "overlay was mutated despite invalid explicit --esp"
        );

        // 3. Switch display.wayland -> display.x11 and verify `/etc/nilix/display-launcher` updates.
        let mut add_wl = vec![
            "add".to_string(),
            "display.wayland".to_string(),
            "--no-pkg".to_string(),
        ];
        add_wl.extend(common.clone());
        assert_eq!(run_block_cli(&add_wl), 0);
        assert_eq!(
            fs::read_to_string(root.join("etc/nilix/display-launcher")).unwrap(),
            "/usr/bin/start-weston-nilix\n"
        );
        let mut rm_wl = vec![
            "rm".to_string(),
            "display.wayland".to_string(),
            "--no-pkg".to_string(),
        ];
        rm_wl.extend(common.clone());
        assert_eq!(run_block_cli(&rm_wl), 0);
        let mut add_x11 = vec![
            "add".to_string(),
            "display.x11".to_string(),
            "--no-pkg".to_string(),
        ];
        add_x11.extend(common.clone());
        assert_eq!(run_block_cli(&add_x11), 0);
        assert_eq!(
            fs::read_to_string(root.join("etc/nilix/display-launcher")).unwrap(),
            "/usr/bin/startx-nilix\n"
        );

        // 4. Adding `app.pinbash` (which pins already-requested `bash` to `5.2.37-1`)
        //    under `--no-pkg` must mark `pending_packages_sync = true`, NOT record `5.2.37-1`,
        //    and schedule `bash` in `compute_apply_plan`!
        let mut add_pin = vec![
            "add".to_string(),
            "app.pinbash".to_string(),
            "--no-pkg".to_string(),
        ];
        add_pin.extend(common.clone());
        assert_eq!(run_block_cli(&add_pin), 0);
        let active_lock = read_active_lock(&root.join("var/lib/nilix/profiles"))
            .unwrap()
            .unwrap();
        assert!(
            active_lock.pending_packages_sync,
            "pin mismatch on existing package must set pending_packages_sync under --no-pkg"
        );
        let bash_entry = active_lock
            .packages
            .iter()
            .find(|p| p.name == "bash")
            .unwrap();
        assert_eq!(bash_entry.version, "5.2.21-1");
        let reg = Registry::load(&reg_dir).unwrap();
        let mut paths = RuntimePaths::defaults();
        paths.registry_dir = reg_dir.clone();
        paths.root_dir = root.clone();
        paths.config_path = root.join("etc/nilix/system.toml");
        paths.profiles_dir = root.join("var/lib/nilix/profiles");
        paths.gen_state_dir = root.join("var/lib/nilix/generations");
        let target_prof = reg.resolve_config_file(&paths.config_path, 14).unwrap();
        let plan = compute_apply_plan(&reg, &paths, Some(&active_lock), &target_prof).unwrap();
        assert!(
            plan.packages_to_install.contains(&"bash".to_string()),
            "pinned package version mismatch must schedule bash in packages_to_install: {:?}",
            plan.packages_to_install
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_round3_audit_ro_esp_abi_mode_drift_multi_rm_and_minimal_live() {
        let base = temp_dir("audit-r3");
        let reg_dir = build_test_registry(&base);
        // Add `nilix-minimal-live` substrate (`pkg_manager = "none"`) and dev.gcc/dev.rust pair.
        write_file(
            &reg_dir.join("substrates/nilix-minimal-live.toml"),
            r#"schema_version = 1
[substrate]
id = "nilix-minimal-live"
display_name = "Nilix Minimal Live"
libc = "musl"
pkg_manager = "none"
arch = "x86_64"
[upstream]
mirror = "https://github.com/Zero-kernel/Nilix"
suite = "live"
verified_snapshot = "self-contained"
"#,
        );
        write_file(
            &reg_dir.join("blocks/dev.gcc.toml"),
            r#"schema_version = 1
[block]
id = "dev.gcc"
category = "dev"
summary = "GCC"
[compatibility]
substrates = ["glibc-debian-trixie"]
min_kernel_abi = 12
requires = ["core.base"]
[packages.glibc-debian-trixie]
install = ["gcc"]
"#,
        );
        write_file(
            &reg_dir.join("blocks/dev.rust.toml"),
            r#"schema_version = 1
[block]
id = "dev.rust"
category = "dev"
summary = "Rust"
[compatibility]
substrates = ["glibc-debian-trixie"]
min_kernel_abi = 12
requires = ["core.base", "dev.gcc"]
[packages.glibc-debian-trixie]
install = ["rustc"]
"#,
        );
        write_file(
            &reg_dir.join("blocks/core.nilix-suite.toml"),
            r#"schema_version = 1
[block]
id = "core.nilix-suite"
category = "core"
summary = "Nilix suite"
[compatibility]
substrates = ["glibc-debian-trixie", "musl-alpine-3.22", "nilix-minimal-live"]
min_kernel_abi = 12
requires = ["core.base"]
[services]
enable = ["network", "firewall"]
"#,
        );
        write_file(
            &reg_dir.join("blocks/desktop.apps.toml"),
            &fs::read_to_string(reg_dir.join("blocks/desktop.apps.toml"))
                .unwrap()
                .replace("min_kernel_abi = 14", "min_kernel_abi = 13"),
        );
        write_file(
            &reg_dir.join("blocks/app.abi14.toml"),
            r#"schema_version = 1
[block]
id = "app.abi14"
category = "app"
summary = "Needs ABI 14"
[compatibility]
substrates = ["glibc-debian-trixie"]
min_kernel_abi = 14
requires = ["core.base"]
"#,
        );

        let root = base.join("rootfs");
        fs::create_dir_all(&root).unwrap();
        // 1. Dynamic target kernel ABI from `generations/index.json` (ABI 13) rejects `app.abi14`.
        write_file(
            &root.join("var/lib/nilix/generations/index.json"),
            r#"{
  "schema_version": 1,
  "channel": "rolling",
  "userspace_channel": "verified",
  "last_sequence": 1,
  "next_gen_seq": 2,
  "root_partuuid": "11111111-2222-3333-4444-555555555555",
  "base_cmdline": "console=ttyS0 selftest=0 init=/mnt/sbin/nilix-init",
  "timeout_secs": 3,
  "generations": [
    {
      "id": "g0001",
      "seq": 1,
      "version": "1.5.0",
      "channel": "rolling",
      "role": "known-good",
      "kernel_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "bootinfo_version": 3,
      "kernel_abi_level": 13,
      "tries": 0,
      "pinned": false,
      "published_at": "2026-12-01T00:00:00Z"
    }
  ]
}"#,
        );
        write_file(
            &root.join("etc/nilix/system.toml"),
            r#"schema_version = 1
[meta]
name = "r3-box"
[userspace]
substrate = "glibc-debian-trixie"
[blocks]
enable = ["core.base", "core.nilix-suite", "desktop.apps", "dev.gcc", "dev.rust"]
"#,
        );
        let common = vec![
            "--registry".to_string(),
            reg_dir.to_string_lossy().to_string(),
            "--root".to_string(),
            root.to_string_lossy().to_string(),
            "--no-pkg".to_string(),
        ];
        assert_eq!(run_apply_cli(&common), 0);

        // ABI 13 active generation rejects ABI 14 block without explicit `--kernel-abi`.
        let mut add_abi14 = vec!["add".to_string(), "app.abi14".to_string()];
        add_abi14.extend(common.clone());
        assert_ne!(run_block_cli(&add_abi14), 0);

        // 2. Mode drift on `overwrite` file (`/usr/bin/firefox-nilix`, declared `0755`):
        //    chmod to `0644` -> `apply` detects mode drift and restores `0755`!
        let ff = root.join("usr/bin/firefox-nilix");
        assert_eq!(
            fs::metadata(&ff).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::set_permissions(&ff, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(run_apply_cli(&common), 0);
        assert_eq!(
            fs::metadata(&ff).unwrap().permissions().mode() & 0o777,
            0o755,
            "overwrite file mode drift was not restored"
        );

        // 3. Multi-block removal `dev.gcc dev.rust` (dependency before dependent!) succeeds.
        let mut multi_rm = vec![
            "rm".to_string(),
            "dev.gcc".to_string(),
            "dev.rust".to_string(),
        ];
        multi_rm.extend(common.clone());
        assert_eq!(run_block_cli(&multi_rm), 0);
        let after_rm = fs::read_to_string(root.join("etc/nilix/system.toml")).unwrap();
        assert!(!after_rm.contains("dev.gcc"));
        assert!(!after_rm.contains("dev.rust"));

        // 4. Read-only explicit `--esp` fails BEFORE mutating overlays!
        let ro_esp = base.join("ro-esp");
        fs::create_dir_all(ro_esp.join("loader")).unwrap();
        write_file(&ro_esp.join("loader/nilix.cfg"), "schema 2\n");
        fs::set_permissions(ro_esp.join("loader"), fs::Permissions::from_mode(0o555)).unwrap();
        let mut add_wl_ro = vec![
            "add".to_string(),
            "display.wayland".to_string(),
            "--esp".to_string(),
            ro_esp.to_string_lossy().to_string(),
        ];
        add_wl_ro.extend(common.clone());
        let rc_ro = run_block_cli(&add_wl_ro);
        // Restore permissions before cleanup even if test fails.
        let _ = fs::set_permissions(ro_esp.join("loader"), fs::Permissions::from_mode(0o755));
        // Only assert failure when not running as root (root bypasses 0555 DAC bits).
        extern "C" {
            fn geteuid() -> u32;
        }
        if unsafe { geteuid() } != 0 {
            assert_ne!(rc_ro, 0, "read-only explicit --esp must fail preflight");
            assert!(
                !root.join("etc/xdg/weston/weston.ini").exists(),
                "overlay was created despite read-only explicit --esp"
            );
        }

        // 5. `pkg_manager = "none"` (`nilix-minimal-live`) succeeds on apply with zero packages.
        let live_root = base.join("live-root");
        fs::create_dir_all(&live_root).unwrap();
        write_file(
            &reg_dir.join("blocks/core.minimal.toml"),
            r#"schema_version = 1
[block]
id = "core.minimal"
category = "core"
summary = "Minimal live"
[compatibility]
substrates = ["nilix-minimal-live"]
min_kernel_abi = 12
"#,
        );
        write_file(
            &live_root.join("etc/nilix/system.toml"),
            r#"schema_version = 1
[meta]
name = "live"
[userspace]
substrate = "nilix-minimal-live"
[blocks]
enable = ["core.minimal"]
"#,
        );
        let live_apply = vec![
            "--registry".to_string(),
            reg_dir.to_string_lossy().to_string(),
            "--root".to_string(),
            live_root.to_string_lossy().to_string(),
        ];
        assert_eq!(run_apply_cli(&live_apply), 0);

        // 6. Removing a block that exceeds the current kernel ABI (`app.abi14` under ABI 13)
        //    must succeed so users can recover after rolling back to an older kernel ABI.
        let mut add_abi14_force = vec![
            "add".to_string(),
            "app.abi14".to_string(),
            "--kernel-abi".to_string(),
            "14".to_string(),
        ];
        add_abi14_force.extend(common.clone());
        assert_eq!(run_block_cli(&add_abi14_force), 0);
        let mut rm_abi14_under_13 = vec![
            "rm".to_string(),
            "app.abi14".to_string(),
            "--kernel-abi".to_string(),
            "13".to_string(),
        ];
        rm_abi14_under_13.extend(common.clone());
        assert_eq!(
            run_block_cli(&rm_abi14_under_13),
            0,
            "removing a block exceeding current kernel ABI must be allowed"
        );

        // 7. Changing mode on an `if-unmodified` file preserves it on block removal.
        let mut add_wl = vec!["add".to_string(), "display.wayland".to_string()];
        add_wl.extend(common.clone());
        assert_eq!(run_block_cli(&add_wl), 0);
        let weston = root.join("etc/xdg/weston/weston.ini");
        assert!(weston.is_file());
        fs::set_permissions(&weston, fs::Permissions::from_mode(0o600)).unwrap();
        let mut rm_wl = vec!["rm".to_string(), "display.wayland".to_string()];
        rm_wl.extend(common.clone());
        assert_eq!(run_block_cli(&rm_wl), 0);
        assert!(
            weston.is_file(),
            "mode-modified if-unmodified file must be preserved on block removal"
        );
        assert_eq!(
            fs::metadata(&weston).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // 8. Implicitly discovered read-only `--root <dir>/boot/efi` (WITHOUT `--esp`)
        //    must defer boot sync cleanly (`pending_boot_cmdline_sync = true`) rather than
        //    aborting mid-apply after mutating packages/overlays.
        let _ = fs::remove_file(&weston);
        let implicit_esp = root.join("boot/efi");
        fs::create_dir_all(implicit_esp.join("loader")).unwrap();
        write_file(
            &implicit_esp.join("loader/nilix.cfg"),
            "timeout 0\ndefault 0\nentry Nilix\n    kernel \\kernel.elf\n    cmdline console=ttyS0 selftest=0 root=PARTUUID=11111111-2222-3333-4444-555555555555 init=/mnt/sbin/nilix-init\n",
        );
        write_file(&implicit_esp.join("kernel.elf"), "fake-kernel");
        // Clear generations index so we also test legacy migration preserving `timeout 0`!
        let _ = fs::remove_file(root.join("var/lib/nilix/generations/index.json"));
        fs::set_permissions(
            implicit_esp.join("loader"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        let rc_impl_ro = run_block_cli(&add_wl);
        let _ = fs::set_permissions(
            implicit_esp.join("loader"),
            fs::Permissions::from_mode(0o755),
        );
        assert_eq!(
            rc_impl_ro, 0,
            "implicit read-only ESP under --root must defer boot sync instead of aborting"
        );
        if unsafe { geteuid() } != 0 {
            let lock_ro = read_active_lock(&root.join("var/lib/nilix/profiles"))
                .unwrap()
                .unwrap();
            assert!(
                lock_ro.pending_boot_cmdline_sync,
                "implicit read-only ESP must record pending_boot_cmdline_sync"
            );
        }
        // Now writable: retry `apply` migrates legacy ESP preserving `timeout 0` and writes `nilix.gui=1`.
        assert_eq!(run_apply_cli(&common), 0);
        let migrated_cfg = fs::read_to_string(implicit_esp.join("loader/nilix.cfg")).unwrap();
        assert!(
            migrated_cfg.contains("timeout 0\n"),
            "legacy ESP migration dropped timeout 0:\n{}",
            migrated_cfg
        );
        assert!(migrated_cfg.contains("nilix.gui=1"));

        // 9. GC staging cleanup ONLY removes `.tmp-p<digits>-<pid>`, preserving unrelated `.tmp-backup`,
        //    and prunes unactivated snapshots newer than `current` (leaving valid rollback history).
        let prof_dir = root.join("var/lib/nilix/profiles");
        fs::create_dir_all(prof_dir.join(".tmp-backup")).unwrap();
        fs::create_dir_all(prof_dir.join(".tmp-p9999-42")).unwrap();
        let orphan_dir = prof_dir.join("p9999");
        fs::create_dir_all(&orphan_dir).unwrap();
        let cur_id = read_active_profile_id(&prof_dir).unwrap();
        fs::copy(
            prof_dir.join(&cur_id).join("system.lock.json"),
            orphan_dir.join("system.lock.json"),
        )
        .unwrap();
        let mut gc_args = vec!["gc".to_string(), "--keep".to_string(), "10".to_string()];
        gc_args.extend(common.clone());
        assert_eq!(run_profile_cli(&gc_args), 0);
        assert!(
            prof_dir.join(".tmp-backup").is_dir(),
            "unrelated .tmp-backup directory must not be deleted by profile gc"
        );
        assert!(
            !prof_dir.join(".tmp-p9999-42").exists(),
            "stale writer staging dir .tmp-p9999-42 must be cleaned by profile gc"
        );
        assert!(
            !orphan_dir.exists(),
            "unactivated profile newer than current must be pruned by profile gc"
        );

        // 10. Preflight rejects a managed Schema v2 ESP paired with an empty state dir
        //     BEFORE removing packages or overlays (`weston.ini` remains untouched).
        let empty_state = base.join("empty-state");
        fs::create_dir_all(&empty_state).unwrap();
        let mut rm_wl_empty_state = vec![
            "rm".to_string(),
            "display.wayland".to_string(),
            "--no-pkg".to_string(),
            "--esp".to_string(),
            implicit_esp.to_string_lossy().into_owned(),
            "--state-dir".to_string(),
            empty_state.to_string_lossy().into_owned(),
            "--registry".to_string(),
            reg_dir.to_string_lossy().into_owned(),
            "--root".to_string(),
            root.to_string_lossy().into_owned(),
        ];
        assert!(weston.is_file());
        let rc_empty_state = run_block_cli(&rm_wl_empty_state);
        assert_ne!(
            rc_empty_state, 0,
            "managed Schema v2 ESP with empty state dir must fail preflight before mutating files"
        );
        assert!(
            weston.is_file(),
            "overlay must not be removed when managed ESP preflight rejects empty state dir"
        );
        rm_wl_empty_state.clear();

        // 11. Interrupted snapshot newer than `current` is cleaned on retry `apply`
        //     before assigning the next ID, so rollback still targets the previous
        //     activated profile and `gc --keep 2` preserves it.
        let prev_active = read_active_profile_id(&prof_dir).unwrap();
        let next_num = profile_seq(&prev_active) + 1;
        let ghost_id = format!("p{:04}", next_num);
        let ghost_dir = prof_dir.join(&ghost_id);
        fs::create_dir_all(&ghost_dir).unwrap();
        fs::copy(
            prof_dir.join(&prev_active).join("system.lock.json"),
            ghost_dir.join("system.lock.json"),
        )
        .unwrap();
        fs::copy(
            prof_dir.join(&prev_active).join("system.toml"),
            ghost_dir.join("system.toml"),
        )
        .unwrap();
        assert_eq!(run_apply_cli(&common), 0);
        let after_retry = read_active_profile_id(&prof_dir).unwrap();
        assert_eq!(
            after_retry, ghost_id,
            "retry apply must clean interrupted snapshot and reuse its slot instead of advancing"
        );

        // 12. `format_profile_diff` reports kernel and userspace channel changes.
        let mut lock_ch_a = read_active_lock(&prof_dir).unwrap().unwrap();
        let mut lock_ch_b = lock_ch_a.clone();
        lock_ch_a.profile_id = "p0001".to_string();
        lock_ch_b.profile_id = "p0002".to_string();
        lock_ch_a.kernel_channel = "rolling".to_string();
        lock_ch_b.kernel_channel = "stable".to_string();
        lock_ch_a.userspace_channel = "verified".to_string();
        lock_ch_b.userspace_channel = "rolling".to_string();
        let diff_text = format_profile_diff(&lock_ch_a, &lock_ch_b);
        assert!(
            diff_text.contains("~ kernel.channel    rolling -> stable"),
            "profile diff missing kernel.channel change:\n{}",
            diff_text
        );
        assert!(
            diff_text.contains("~ userspace.channel verified -> rolling"),
            "profile diff missing userspace.channel change:\n{}",
            diff_text
        );

        // 13. Incompatible optional recommendations (ABI 99) stay optional during
        //     `block add` / `block rm` edits, and `[packages.pin]` is preserved
        //     across `block add --no-apply`.
        write_file(
            &reg_dir.join("blocks/app.future.toml"),
            "schema_version = 1\n[block]\nid = \"app.future\"\ncategory = \"toolkit\"\nsummary = \"Future ABI\"\n[compatibility]\nsubstrates = [\"glibc-debian-trixie\"]\nmin_kernel_abi = 99\n[packages.glibc-debian-trixie]\ninstall = [\"future-tool\"]\n",
        );
        write_file(
            &reg_dir.join("blocks/app.recommender.toml"),
            "schema_version = 1\n[block]\nid = \"app.recommender\"\ncategory = \"toolkit\"\nsummary = \"Recommends future\"\n[compatibility]\nsubstrates = [\"glibc-debian-trixie\"]\nmin_kernel_abi = 12\nrecommends = [\"app.future\"]\n[packages.glibc-debian-trixie]\ninstall = []\n",
        );
        let rec_cfg = base.join("rec-pins.toml");
        write_file(
            &rec_cfg,
            "schema_version = 1\n\
             [meta]\nname = \"rec-pins\"\n\
             [userspace]\nsubstrate = \"glibc-debian-trixie\"\nrecommends = true\n\
             [blocks]\nenable = [\"core.base\", \"core.nilix-suite\", \"app.recommender\"]\ndisable = []\n\
             [packages]\nextra_install = [\"jq\"]\nexclude = []\n\
             [packages.pin]\ncurl = \"8.0.0\"\n\
             [system]\nhostname = \"pin-host\"\n",
        );
        let add_with_rec_and_pin = vec![
            "add".to_string(),
            "dev.gcc".to_string(),
            "--no-apply".to_string(),
            "--registry".to_string(),
            reg_dir.to_string_lossy().into_owned(),
            "--config".to_string(),
            rec_cfg.to_string_lossy().into_owned(),
            "--profiles-dir".to_string(),
            prof_dir.to_string_lossy().into_owned(),
            "--root".to_string(),
            root.to_string_lossy().into_owned(),
            "--kernel-abi".to_string(),
            "14".to_string(),
        ];
        assert_eq!(
            run_block_cli(&add_with_rec_and_pin),
            0,
            "block add must succeed when recommends=true skips an ABI-99 recommendation"
        );
        let updated_rec_cfg = fs::read_to_string(&rec_cfg).unwrap();
        assert!(
            !updated_rec_cfg.contains("app.future"),
            "incompatible ABI-99 recommendation must not be promoted into enable:\n{}",
            updated_rec_cfg
        );
        assert!(
            updated_rec_cfg.contains("\"dev.gcc\""),
            "dev.gcc missing from updated config:\n{}",
            updated_rec_cfg
        );
        assert!(
            updated_rec_cfg.contains("[packages.pin]")
                && updated_rec_cfg.contains("curl = \"8.0.0\""),
            "[packages.pin] was lost during block add:\n{}",
            updated_rec_cfg
        );
        let reg_reloaded = Registry::load(&reg_dir).unwrap();
        let resolved_pinned = reg_reloaded.resolve_config_file(&rec_cfg, 14).unwrap();
        assert_eq!(
            resolved_pinned.package_pins.get("curl").map(String::as_str),
            Some("8.0.0")
        );

        // 14. `format_profile_diff` shows version changes for direct packages.
        let mut lock_ver_a = read_active_lock(&prof_dir).unwrap().unwrap();
        let mut lock_ver_b = lock_ver_a.clone();
        lock_ver_a.packages = vec![LockPackage {
            name: "curl".to_string(),
            version: "8.0.0".to_string(),
            arch: "amd64".to_string(),
            requested_by: vec!["core.base".to_string()],
            pinned_version: Some("8.0.0".to_string()),
        }];
        lock_ver_b.packages = vec![LockPackage {
            name: "curl".to_string(),
            version: "8.1.0".to_string(),
            arch: "amd64".to_string(),
            requested_by: vec!["core.base".to_string()],
            pinned_version: Some("8.1.0".to_string()),
        }];
        let ver_diff = format_profile_diff(&lock_ver_a, &lock_ver_b);
        assert!(
            ver_diff.contains("~ pkg   curl 8.0.0 -> 8.1.0"),
            "profile diff missing direct package version transition:\n{}",
            ver_diff
        );

        // 15. Clearing an APK `[packages.pin]` schedules `apk add -- <pkg>` to remove
        //     the world constraint (detected via lock `pinned_version` and/or `/etc/apk/world`).
        let apk_base = base.join("apk-unpin");
        let apk_reg_dir = apk_base.join("reg");
        let apk_root = apk_base.join("rootfs");
        let apk_cfg = apk_root.join("etc/nilix/system.toml");
        write_file(
            &apk_reg_dir.join("substrates/musl-alpine-3.22.toml"),
            "schema_version = 1\n[substrate]\nid = \"musl-alpine-3.22\"\ndisplay_name = \"Alpine\"\nlibc = \"musl\"\npkg_manager = \"apk\"\narch = \"x86_64\"\n[upstream]\nmirror = \"https://example.invalid\"\nsuite = \"v3.22\"\nverified_snapshot = \"2026-12-01\"\nindex_path = \"x86_64/APKINDEX.tar.gz\"\n[policy]\nexclude_packages = []\n",
        );
        write_file(
            &apk_reg_dir.join("blocks/core.base.toml"),
            "schema_version = 1\n[block]\nid = \"core.base\"\ncategory = \"core\"\nsummary = \"Base\"\n[compatibility]\nsubstrates = [\"musl-alpine-3.22\"]\n[packages.\"musl-alpine-3.22\"]\ninstall = [\"busybox\"]\n",
        );
        write_file(
            &apk_reg_dir.join("blocks/core.nilix-suite.toml"),
            "schema_version = 1\n[block]\nid = \"core.nilix-suite\"\ncategory = \"core\"\nsummary = \"Suite\"\n[compatibility]\nsubstrates = [\"musl-alpine-3.22\"]\nrequires = [\"core.base\"]\n[packages.\"musl-alpine-3.22\"]\ninstall = []\n",
        );
        write_file(
            &apk_reg_dir.join("blocks/dev.python.toml"),
            "schema_version = 1\n[block]\nid = \"dev.python\"\ncategory = \"dev\"\nsummary = \"Python\"\n[compatibility]\nsubstrates = [\"musl-alpine-3.22\"]\nrequires = [\"core.base\"]\n[packages.\"musl-alpine-3.22\"]\ninstall = [\"python3\"]\n",
        );
        let pinned_toml = "schema_version = 1\n[meta]\nname = \"musl-pin\"\n[userspace]\nsubstrate = \"musl-alpine-3.22\"\n[blocks]\nenable = [\"core.base\", \"core.nilix-suite\", \"dev.python\"]\ndisable = []\n[packages.pin]\npython3 = \"3.12.10-r0\"\n";
        let unpinned_toml = "schema_version = 1\n[meta]\nname = \"musl-pin\"\n[userspace]\nsubstrate = \"musl-alpine-3.22\"\n[blocks]\nenable = [\"core.base\", \"core.nilix-suite\", \"dev.python\"]\ndisable = []\n";
        write_file(&apk_cfg, pinned_toml);
        let apk_reg = Registry::load(&apk_reg_dir).unwrap();
        let apk_paths = RuntimePaths {
            registry_dir: apk_reg_dir.clone(),
            config_path: apk_cfg.clone(),
            root_dir: apk_root.clone(),
            profiles_dir: apk_root.join("var/lib/nilix/profiles"),
            gen_state_dir: apk_root.join("var/lib/nilix/generations"),
            esp_dir: None,
            socket_path: apk_base.join("init.sock"),
            kernel_abi_level: Some(14),
        };
        let prof_pinned = apk_reg.resolve_config_file(&apk_cfg, 14).unwrap();
        let plan_pin = compute_apply_plan(&apk_reg, &apk_paths, None, &prof_pinned).unwrap();
        assert!(plan_pin
            .packages_to_install
            .contains(&"python3".to_string()));
        let lock_pinned = build_profile_lock(
            &prof_pinned,
            "p0001",
            pinned_toml.as_bytes(),
            &apk_paths,
            None,
            &plan_pin,
            false,
            false,
            Vec::new(),
        );
        let py_pinned = lock_pinned
            .packages
            .iter()
            .find(|p| p.name == "python3")
            .unwrap();
        assert_eq!(py_pinned.pinned_version.as_deref(), Some("3.12.10-r0"));
        assert_eq!(py_pinned.version, "3.12.10-r0");

        // Removing the pin must schedule `python3` in `packages_to_install` (for `apk add -- python3`)
        // both via `pinned_version` AND via `/etc/apk/world` fallback for older locks.
        write_file(&apk_cfg, unpinned_toml);
        let prof_unpinned = apk_reg.resolve_config_file(&apk_cfg, 14).unwrap();
        let plan_unpin =
            compute_apply_plan(&apk_reg, &apk_paths, Some(&lock_pinned), &prof_unpinned).unwrap();
        assert!(
            plan_unpin
                .packages_to_install
                .contains(&"python3".to_string()),
            "unpinning python3 on APK must schedule python3 install to clear world constraint"
        );
        assert!(
            !prof_unpinned.package_pins.contains_key("python3"),
            "unpinned profile must not carry python3 pin"
        );
        // Also verify `/etc/apk/world` detection when an older lock omitted `pinned_version`.
        let mut legacy_lock = lock_pinned.clone();
        for p in &mut legacy_lock.packages {
            p.pinned_version = None;
        }
        write_file(
            &apk_root.join("etc/apk/world"),
            "busybox\npython3=3.12.10-r0\n",
        );
        let plan_unpin_world =
            compute_apply_plan(&apk_reg, &apk_paths, Some(&legacy_lock), &prof_unpinned).unwrap();
        assert!(
            plan_unpin_world
                .packages_to_install
                .contains(&"python3".to_string()),
            "APK world constraint `python3=3.12.10-r0` must trigger unpin install even without lock pinned_version"
        );
        let lock_unpinned = build_profile_lock(
            &prof_unpinned,
            "p0002",
            unpinned_toml.as_bytes(),
            &apk_paths,
            Some(&lock_pinned),
            &plan_unpin,
            false,
            false,
            Vec::new(),
        );
        let py_unpinned = lock_unpinned
            .packages
            .iter()
            .find(|p| p.name == "python3")
            .unwrap();
        assert_eq!(py_unpinned.pinned_version, None);
        assert_eq!(py_unpinned.version, "unpinned");
        let unpin_diff = format_profile_diff(&lock_pinned, &lock_unpinned);
        assert!(
            unpin_diff.contains("~ pkg   python3 3.12.10-r0 -> unpinned"),
            "profile diff missing unpinned version transition:\n{}",
            unpin_diff
        );
        let _ = fs::remove_dir_all(&apk_base);

        let _ = fs::remove_dir_all(&base);
    }
}
