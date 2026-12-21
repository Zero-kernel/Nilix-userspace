//! `nilixctl kernel` — Rolling kernel generation manager for Nilix OS (P1).
//!
//! Manages signed `.nkpkg.tar.zst` kernel packages, Ed25519 channel index
//! verification (`release.pub` / `dev.pub`), monotonic sequence anti-rollback,
//! atomic FAT32 ESP generation staging (`\nilix\gen\gNNNN\`), Schema v2
//! `\loader\nilix.cfg` & `\loader\boot-tries.cfg` updates, boot health
//! confirmation, manual rollback, and capacity-aware garbage collection
//! (256 MiB default -> 5 generations; legacy 48 MiB -> 2 generations).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ed25519::{parse_pubkey_text, parse_sig_text, verify_ed25519};
use crate::sha256::{constant_time_eq, parse_hex_bytes, sha256_file, to_hex, Sha256};

const EXPECTED_BOOTINFO_VERSION: u64 = 4;
const MAX_BOOT_CFG_BYTES: usize = 16 * 1024;
const MAX_CMDLINE_BYTES: usize = 256;
const MAX_BOOT_ENTRIES: usize = 16;
const MAX_NKPKG_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_NKPKG_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_BOOT_TRIES: u8 = 3;

const DEFAULT_ESP_DIRS: &[&str] = &["/boot/efi", "/mnt/boot/efi"];
const DEFAULT_STATE_DIR: &str = "/var/lib/nilix/generations";
const DEFAULT_KEYS_DIR: &str = "/etc/nilix/keys";
const DEFAULT_CONFIG_PATH: &str = "/etc/nilix/kernel.toml";

// ============================================================================
// Minimal strict JSON parser & serializer (zero external dependencies)
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub(crate) fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Obj(m) => Some(m),
            _ => None,
        }
    }
    pub(crate) fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            JsonVal::Int(n) if *n >= 0 => Some(*n as u64),
            _ => None,
        }
    }
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

pub(crate) struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    pub(crate) fn parse(input: &'a str) -> Result<JsonVal, String> {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err("trailing data after JSON value".to_string());
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 32 {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(depth + 1),
            Some(b'[') => self.parse_arr(depth + 1),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't') => {
                self.expect_lit(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.expect_lit(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'n') => {
                self.expect_lit(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_int().map(JsonVal::Int),
            _ => Err(format!("unexpected JSON token at offset {}", self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("truncated JSON escape".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .and_then(|s| core::str::from_utf8(s).ok())
                                .ok_or("truncated \\u escape")?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "invalid \\u hex escape")?;
                            let ch = char::from_u32(code).ok_or("invalid unicode scalar")?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        _ => return Err("invalid JSON escape sequence".to_string()),
                    }
                }
                c if c < 0x20 => {
                    return Err("unescaped control character in JSON string".to_string())
                }
                _ => {
                    // Advance over UTF-8 sequence starting at `self.pos - 1`.
                    let start = self.pos - 1;
                    let rest = core::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    let ch = rest.chars().next().ok_or("unexpected EOF")?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_int(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err("invalid JSON number".to_string());
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid UTF-8")?;
        s.parse::<i64>()
            .map_err(|_| format!("JSON integer out of range: {}", s))
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ============================================================================
// Persistent local state (`/var/lib/nilix/generations/index.json`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenRole {
    Staged,
    KnownGood,
    Previous,
    Tainted,
}

impl GenRole {
    fn as_str(&self) -> &'static str {
        match self {
            GenRole::Staged => "staged",
            GenRole::KnownGood => "known-good",
            GenRole::Previous => "previous",
            GenRole::Tainted => "tainted",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "staged" => Some(GenRole::Staged),
            "known-good" | "known_good" => Some(GenRole::KnownGood),
            "previous" => Some(GenRole::Previous),
            "tainted" => Some(GenRole::Tainted),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct GenerationRecord {
    pub id: String,
    pub seq: u32,
    pub version: String,
    pub channel: String,
    pub role: GenRole,
    pub kernel_sha256: String,
    pub initramfs_sha256: Option<String>,
    pub bootinfo_version: u64,
    pub kernel_abi_level: u64,
    pub tries: u8,
    pub pinned: bool,
    pub published_at: String,
    pub core_files: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct LocalKernelState {
    pub schema_version: u64,
    pub channel: String,
    pub userspace_channel: String,
    pub last_sequence: u64,
    pub next_gen_seq: u32,
    pub root_partuuid: String,
    pub base_cmdline: String,
    pub timeout_secs: u32,
    pub generations: Vec<GenerationRecord>,
}

impl LocalKernelState {
    fn default_empty() -> Self {
        Self {
            schema_version: 1,
            channel: "rolling".to_string(),
            userspace_channel: "verified".to_string(),
            last_sequence: 0,
            next_gen_seq: 1,
            root_partuuid: String::new(),
            base_cmdline: "console=ttyS0 selftest=0 init=/mnt/sbin/nilix-init".to_string(),
            timeout_secs: 3,
            generations: Vec::new(),
        }
    }

    fn load(state_dir: &Path) -> Result<Self, String> {
        let path = state_dir.join("index.json");
        if !path.exists() {
            return Ok(Self::default_empty());
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed reading {}: {}", path.display(), e))?;
        let val = JsonParser::parse(&raw)?;
        let obj = val.as_obj().ok_or("state index.json root must be object")?;

        let schema_version = obj
            .get("schema_version")
            .and_then(JsonVal::as_u64)
            .unwrap_or(1);
        let channel = obj
            .get("channel")
            .and_then(JsonVal::as_str)
            .unwrap_or("rolling")
            .to_string();
        let userspace_channel = obj
            .get("userspace_channel")
            .and_then(JsonVal::as_str)
            .unwrap_or("verified")
            .to_string();
        let last_sequence = obj
            .get("last_sequence")
            .and_then(JsonVal::as_u64)
            .unwrap_or(0);
        let next_gen_seq = obj
            .get("next_gen_seq")
            .and_then(JsonVal::as_u64)
            .unwrap_or(1) as u32;
        let root_partuuid = obj
            .get("root_partuuid")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let base_cmdline = obj
            .get("base_cmdline")
            .and_then(JsonVal::as_str)
            .unwrap_or("console=ttyS0 selftest=0 init=/mnt/sbin/nilix-init")
            .to_string();
        let timeout_secs = obj
            .get("timeout_secs")
            .and_then(JsonVal::as_u64)
            .unwrap_or(3)
            .min(60) as u32;

        let mut generations = Vec::new();
        if let Some(arr) = obj.get("generations").and_then(JsonVal::as_arr) {
            for item in arr {
                let g = item
                    .as_obj()
                    .ok_or("generation entry in index.json must be object")?;
                let id = g
                    .get("id")
                    .and_then(JsonVal::as_str)
                    .ok_or("generation missing id")?
                    .to_string();
                let seq = g.get("seq").and_then(JsonVal::as_u64).unwrap_or(0) as u32;
                let version = g
                    .get("version")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("0.0.0")
                    .to_string();
                let gen_channel = g
                    .get("channel")
                    .and_then(JsonVal::as_str)
                    .unwrap_or(&channel)
                    .to_string();
                let role = g
                    .get("role")
                    .and_then(JsonVal::as_str)
                    .and_then(GenRole::parse)
                    .ok_or("generation has invalid role")?;
                let kernel_sha256 = g
                    .get("kernel_sha256")
                    .and_then(JsonVal::as_str)
                    .ok_or("generation missing kernel_sha256")?
                    .to_string();
                let initramfs_sha256 = g
                    .get("initramfs_sha256")
                    .and_then(JsonVal::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let bootinfo_version = g
                    .get("bootinfo_version")
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(EXPECTED_BOOTINFO_VERSION);
                let kernel_abi_level = g
                    .get("kernel_abi_level")
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(14);
                let tries = g.get("tries").and_then(JsonVal::as_u64).unwrap_or(0).min(9) as u8;
                let pinned = g.get("pinned").and_then(JsonVal::as_bool).unwrap_or(false);
                let published_at = g
                    .get("published_at")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut core_files = BTreeMap::new();
                if let Some(cf_obj) = g.get("core_files").and_then(JsonVal::as_obj) {
                    for (k, v) in cf_obj {
                        if let Some(hex) = v.as_str() {
                            core_files.insert(k.clone(), hex.to_string());
                        }
                    }
                }
                generations.push(GenerationRecord {
                    id,
                    seq,
                    version,
                    channel: gen_channel,
                    role,
                    kernel_sha256,
                    initramfs_sha256,
                    bootinfo_version,
                    kernel_abi_level,
                    tries,
                    pinned,
                    published_at,
                    core_files,
                });
            }
        }

        Ok(Self {
            schema_version,
            channel,
            userspace_channel,
            last_sequence,
            next_gen_seq,
            root_partuuid,
            base_cmdline,
            timeout_secs,
            generations,
        })
    }

    fn stage_save(&self, state_dir: &Path) -> Result<PathBuf, String> {
        fs::create_dir_all(state_dir)
            .map_err(|e| format!("failed creating {}: {}", state_dir.display(), e))?;
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"schema_version\": {},\n", self.schema_version));
        out.push_str(&format!("  \"channel\": {},\n", json_escape(&self.channel)));
        out.push_str(&format!(
            "  \"userspace_channel\": {},\n",
            json_escape(&self.userspace_channel)
        ));
        out.push_str(&format!("  \"last_sequence\": {},\n", self.last_sequence));
        out.push_str(&format!("  \"next_gen_seq\": {},\n", self.next_gen_seq));
        out.push_str(&format!(
            "  \"root_partuuid\": {},\n",
            json_escape(&self.root_partuuid)
        ));
        out.push_str(&format!(
            "  \"base_cmdline\": {},\n",
            json_escape(&self.base_cmdline)
        ));
        out.push_str(&format!("  \"timeout_secs\": {},\n", self.timeout_secs));
        out.push_str("  \"generations\": [\n");
        for (i, g) in self.generations.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"id\": {},\n", json_escape(&g.id)));
            out.push_str(&format!("      \"seq\": {},\n", g.seq));
            out.push_str(&format!(
                "      \"version\": {},\n",
                json_escape(&g.version)
            ));
            out.push_str(&format!(
                "      \"channel\": {},\n",
                json_escape(&g.channel)
            ));
            out.push_str(&format!(
                "      \"role\": {},\n",
                json_escape(g.role.as_str())
            ));
            out.push_str(&format!(
                "      \"kernel_sha256\": {},\n",
                json_escape(&g.kernel_sha256)
            ));
            match g.initramfs_sha256 {
                Some(ref d) => out.push_str(&format!(
                    "      \"initramfs_sha256\": {},\n",
                    json_escape(d)
                )),
                None => out.push_str("      \"initramfs_sha256\": null,\n"),
            }
            out.push_str(&format!(
                "      \"bootinfo_version\": {},\n",
                g.bootinfo_version
            ));
            out.push_str(&format!(
                "      \"kernel_abi_level\": {},\n",
                g.kernel_abi_level
            ));
            out.push_str(&format!("      \"tries\": {},\n", g.tries));
            out.push_str(&format!("      \"pinned\": {},\n", g.pinned));
            out.push_str(&format!(
                "      \"published_at\": {},\n",
                json_escape(&g.published_at)
            ));
            out.push_str("      \"core_files\": {");
            for (ci, (ck, cv)) in g.core_files.iter().enumerate() {
                if ci > 0 {
                    out.push_str(", ");
                }
                out.push_str(&format!("{}: {}", json_escape(ck), json_escape(cv)));
            }
            out.push_str("}\n");
            if i + 1 < self.generations.len() {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ]\n");
        out.push_str("}\n");

        let tmp = state_dir.join("index.json.tmp");
        write_file_synced(&tmp, out.as_bytes())?;
        Ok(tmp)
    }

    fn commit_staged_save(tmp: &Path, state_dir: &Path) -> Result<(), String> {
        let dst = state_dir.join("index.json");
        fs::rename(tmp, &dst).map_err(|e| {
            format!(
                "failed renaming {} -> {}: {}",
                tmp.display(),
                dst.display(),
                e
            )
        })
    }

    fn save(&self, state_dir: &Path) -> Result<(), String> {
        let tmp = self.stage_save(state_dir)?;
        Self::commit_staged_save(&tmp, state_dir)
    }

    fn known_good(&self) -> Option<&GenerationRecord> {
        self.generations
            .iter()
            .find(|g| g.role == GenRole::KnownGood)
    }

    fn staged(&self) -> Option<&GenerationRecord> {
        self.generations.iter().find(|g| g.role == GenRole::Staged)
    }
}

// ============================================================================
// ESP capacity & atomic file helpers
// ============================================================================

#[repr(C)]
struct StatVfs {
    f_bsize: u64,
    f_frsize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: u64,
    f_flag: u64,
    f_namemax: u64,
    __f_spare: [i32; 6],
}

extern "C" {
    fn statvfs(path: *const core::ffi::c_char, buf: *mut StatVfs) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
}

const LOCK_EX: i32 = 2;

pub(crate) struct DirLockGuard {
    _file: File,
}

/// Acquire an exclusive advisory lock inside `dir` so concurrent mutating
/// `nilixctl` commands serialize cleanly.
pub(crate) fn acquire_dir_lock(dir: &Path, lock_name: &str) -> Result<DirLockGuard, String> {
    fs::create_dir_all(dir).map_err(|e| format!("failed creating {}: {}", dir.display(), e))?;
    let lock_path = dir.join(lock_name);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("failed opening lock {}: {}", lock_path.display(), e))?;
    let fd = file.as_raw_fd();
    loop {
        let rc = unsafe { flock(fd, LOCK_EX) };
        if rc == 0 {
            return Ok(DirLockGuard { _file: file });
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!(
            "failed acquiring exclusive lock {}: {}",
            lock_path.display(),
            err
        ));
    }
}

fn acquire_state_lock(state_dir: &Path) -> Result<DirLockGuard, String> {
    acquire_dir_lock(state_dir, ".nilix-kernel.lock")
}

fn acquire_esp_lock(esp_dir: &Path) -> Result<DirLockGuard, String> {
    acquire_dir_lock(&esp_dir.join("loader"), ".nilix-kernel.lock")
}

fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed reading {}: {}", path.display(), e)),
    }
}

fn collect_boot_cfg_referenced_gens(esp_dir: &Path) -> Result<BTreeSet<String>, String> {
    let mut ids = BTreeSet::new();
    for rel in ["loader/nilix.cfg", "loader/nilix.cfg.bak"] {
        let path = esp_dir.join(rel);
        let Some(bytes) = read_optional_file(&path)? else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            for prefix in ["default ", "known_good ", "id "] {
                if let Some(rest) = line.strip_prefix(prefix) {
                    if let Some(tok) = rest.split_ascii_whitespace().next() {
                        if !tok.is_empty() {
                            ids.insert(tok.to_ascii_lowercase());
                        }
                    }
                }
            }
            if let Some(rest) = line.strip_prefix("kernel ") {
                let norm = rest.trim().replace('\\', "/").to_ascii_lowercase();
                if let Some(after) = norm.strip_prefix("/nilix/gen/") {
                    if let Some(gen_id) = after.split('/').next() {
                        if !gen_id.is_empty() {
                            ids.insert(gen_id.to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(ids)
}

/// Detect whether the ESP already contains a managed Schema v2 boot menu or any
/// generation subdirectories under `\nilix\gen\`. Used to refuse overwriting an
/// already-managed ESP when `/var/lib/nilix/generations/index.json` is missing.
fn esp_has_managed_layout(esp_dir: &Path) -> Result<bool, String> {
    let gen_root = esp_dir.join("nilix/gen");
    match fs::read_dir(&gen_root) {
        Ok(mut entries) => {
            if let Some(first) = entries.next() {
                first.map_err(|e| format!("failed reading {}: {}", gen_root.display(), e))?;
                return Ok(true);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed reading {}: {}", gen_root.display(), e)),
    }

    for rel in ["loader/nilix.cfg", "loader/nilix.cfg.bak"] {
        let path = esp_dir.join(rel);
        let Some(bytes) = read_optional_file(&path)? else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "schema 2"
                || line.to_ascii_lowercase().contains("\\nilix\\gen\\")
                || line.to_ascii_lowercase().contains("/nilix/gen/")
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Query `(total_bytes, available_bytes)` for a directory via `statvfs`.
fn fs_space_bytes(path: &Path) -> Option<(u64, u64)> {
    let mut cpath = path.to_string_lossy().as_bytes().to_vec();
    if cpath.contains(&0) {
        return None;
    }
    cpath.push(0);
    let mut st: StatVfs = unsafe { core::mem::zeroed() };
    let rc = unsafe { statvfs(cpath.as_ptr() as *const core::ffi::c_char, &mut st) };
    if rc != 0 {
        return None;
    }
    let unit = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    Some((
        st.f_blocks.saturating_mul(unit),
        st.f_bavail.saturating_mul(unit),
    ))
}

/// Compute retention budget from nominal ESP size (Decision #1):
/// - `< 128 MiB` (legacy 48 MiB ESP) -> `2`
/// - `128..255 MiB`                  -> `3`
/// - `>= 256 MiB` (default 256 MiB)  -> `5`
pub fn keep_generations_for_esp_mb(esp_mb: u64) -> usize {
    if esp_mb >= 256 {
        5
    } else if esp_mb >= 128 {
        3
    } else {
        2
    }
}

/// Convert `statvfs` total data-cluster bytes to nominal ESP MiB.
///
/// FAT32 `statvfs.f_blocks` excludes reserved sectors and FAT tables (~1–2.5%
/// of partition size on 36–512 MiB ESPs). Scaling by 1.025 compensates for that
/// FAT32 metadata overhead without bumping custom sizes like 120 MiB (~119 MiB
/// usable -> 122 MiB) across the 128 MiB threshold.
pub fn nominal_esp_mb_from_statvfs_bytes(total_bytes: u64) -> u64 {
    if total_bytes == 0 {
        return 0;
    }
    const MIB: u64 = 1024 * 1024;
    let compensated = total_bytes.saturating_mul(1025) / 1000;
    compensated
        .saturating_add(MIB / 2)
        .saturating_div(MIB)
        .max(1)
}

fn parse_kernel_toml_usize(config_path: &Path, key: &str) -> Option<usize> {
    let raw = fs::read_to_string(config_path).ok()?;
    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(val_str) = rest.strip_prefix('=') {
                if let Ok(n) = val_str.trim().parse::<usize>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn parse_kernel_toml_keep_generations(config_path: &Path) -> Option<usize> {
    parse_kernel_toml_usize(config_path, "keep_generations")
        .filter(|&n| (1..=MAX_BOOT_ENTRIES).contains(&n))
}

fn parse_kernel_toml_boot_tries(config_path: &Path) -> Option<u8> {
    parse_kernel_toml_usize(config_path, "boot_tries")
        .filter(|&n| (1..=9).contains(&n))
        .map(|n| n as u8)
}

fn parse_kernel_toml_string(config_path: &Path, key: &str) -> Option<String> {
    let raw = fs::read_to_string(config_path).ok()?;
    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(val_str) = rest.strip_prefix('=') {
                let val = val_str.trim().trim_matches('"').trim_matches('\'').trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn parse_kernel_toml_confirm_mode(config_path: &Path) -> Option<&'static str> {
    let v = parse_kernel_toml_string(config_path, "confirm_mode")?;
    if v.eq_ignore_ascii_case("manual") {
        Some("manual")
    } else if v.eq_ignore_ascii_case("auto") {
        Some("auto")
    } else {
        None
    }
}

fn parse_kernel_toml_gui_grace_secs(config_path: &Path) -> Option<u64> {
    parse_kernel_toml_usize(config_path, "gui_confirm_grace_secs")
        .filter(|&n| n <= 60)
        .map(|n| n as u64)
}

pub(crate) fn write_file_synced(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating {}: {}", parent.display(), e))?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("failed opening {}: {}", path.display(), e))?;
    f.write_all(data)
        .map_err(|e| format!("failed writing {}: {}", path.display(), e))?;
    f.sync_all()
        .map_err(|e| format!("failed syncing {}: {}", path.display(), e))
}

fn copy_and_verify_sha256(src_bytes: &[u8], dst: &Path, expected_hex: &str) -> Result<(), String> {
    let expected =
        parse_hex_bytes::<32>(expected_hex).ok_or("invalid expected SHA-256 hex digest")?;
    write_file_synced(dst, src_bytes)?;
    // Read back from storage to guard against truncated writes or FAT32 corruption.
    let actual =
        sha256_file(dst).map_err(|e| format!("failed reading back {}: {}", dst.display(), e))?;
    if !constant_time_eq(&actual, &expected) {
        let _ = fs::remove_file(dst);
        return Err(format!(
            "read-back SHA-256 mismatch on {}: expected {}, got {}",
            dst.display(),
            expected_hex,
            to_hex(&actual)
        ));
    }
    Ok(())
}

// ============================================================================
// Safe POSIX ustar tar extraction + `.nkpkg.tar.zst` verification
// ============================================================================

struct UnpackedNkpkg {
    version: String,
    channel: String,
    bootinfo_version: u64,
    kernel_abi_level: u64,
    manifest_bytes: Vec<u8>,
    kernel_bytes: Vec<u8>,
    kernel_sha256: String,
    initramfs_bytes: Option<Vec<u8>>,
    initramfs_sha256: Option<String>,
    bootloader_bytes: Option<Vec<u8>>,
    bootloader_sha256: Option<String>,
    core_files: BTreeMap<String, (Vec<u8>, String)>,
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    let s = core::str::from_utf8(field)
        .map_err(|_| "non-UTF8 tar octal field")?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid tar octal value '{}'", s))
}

fn validate_tar_member_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim_start_matches("./");
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(format!("unsafe tar member path: '{}'", raw));
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(format!("tar path traversal rejected: '{}'", raw));
        }
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Parse an uncompressed POSIX ustar tar stream into regular file payloads.
fn parse_ustar_bytes(tar_data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = BTreeMap::new();
    let mut offset = 0usize;
    let mut total_extracted: u64 = 0;

    while offset + 512 <= tar_data.len() {
        let hdr = &tar_data[offset..offset + 512];
        offset += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        // Validate header checksum.
        let stored_sum = parse_tar_octal(&hdr[148..156])?;
        let mut calc_sum: u64 = 0;
        for (i, &b) in hdr.iter().enumerate() {
            if (148..156).contains(&i) {
                calc_sum += b' ' as u64;
            } else {
                calc_sum += b as u64;
            }
        }
        if stored_sum != calc_sum {
            return Err("corrupt tar header checksum".to_string());
        }

        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = core::str::from_utf8(&hdr[0..name_end]).map_err(|_| "invalid tar name")?;
        let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix =
            core::str::from_utf8(&hdr[345..345 + prefix_end]).map_err(|_| "invalid tar prefix")?;
        let full_raw = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{}/{}", prefix, name)
        };
        let norm_path = validate_tar_member_path(&full_raw)?;
        let size = parse_tar_octal(&hdr[124..136])?;
        let typeflag = hdr[156];

        if size > MAX_NKPKG_FILE_BYTES {
            return Err(format!("tar member '{}' exceeds 64 MiB limit", norm_path));
        }
        let size_usize = usize::try_from(size).map_err(|_| "tar member size overflow")?;
        let padded = (size_usize + 511) & !511;
        if offset
            .checked_add(padded)
            .is_none_or(|end| end > tar_data.len())
        {
            return Err(format!("truncated tar payload for '{}'", norm_path));
        }

        match typeflag {
            b'0' | 0 => {
                total_extracted = total_extracted.saturating_add(size);
                if total_extracted > MAX_NKPKG_TOTAL_BYTES {
                    return Err("total unpacked nkpkg size exceeds 128 MiB limit".to_string());
                }
                if files.contains_key(&norm_path) {
                    return Err(format!("duplicate tar member '{}'", norm_path));
                }
                files.insert(norm_path, tar_data[offset..offset + size_usize].to_vec());
            }
            b'5' => {} // Directory entry
            other => {
                return Err(format!(
                    "disallowed tar entry type '{}' for '{}'",
                    other as char, norm_path
                ));
            }
        }
        offset += padded;
    }

    Ok(files)
}

fn decompress_nkpkg_to_tar(pkg_path: &Path) -> Result<Vec<u8>, String> {
    let raw_bytes = fs::read(pkg_path)
        .map_err(|e| format!("failed reading package {}: {}", pkg_path.display(), e))?;
    // Zstandard magic: 28 B5 2F FD — decode natively in pure Rust (`ruzstd`)
    // so minimal musl rootfs images need no external `zstd` binary.
    if raw_bytes.len() >= 4 && raw_bytes[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        let mut decoder = ruzstd::StreamingDecoder::new(Cursor::new(&raw_bytes))
            .map_err(|e| format!("zstd header error in {}: {}", pkg_path.display(), e))?;
        let mut out = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = decoder.read(&mut buf).map_err(|e| {
                format!(
                    "zstd decompression failed for {}: {}",
                    pkg_path.display(),
                    e
                )
            })?;
            if n == 0 {
                break;
            }
            if (out.len() + n) as u64 > MAX_NKPKG_TOTAL_BYTES {
                return Err("decompressed nkpkg exceeds 128 MiB safety bound".to_string());
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    } else {
        if raw_bytes.len() as u64 > MAX_NKPKG_TOTAL_BYTES {
            return Err("package exceeds 128 MiB safety bound".to_string());
        }
        Ok(raw_bytes)
    }
}

fn unpack_and_verify_nkpkg(
    pkg_path: &Path,
    expected_pkg_sha256: &str,
) -> Result<UnpackedNkpkg, String> {
    // 1. Verify outer `.nkpkg.tar.zst` SHA-256 BEFORE invoking zstd/tar!
    let expected_outer =
        parse_hex_bytes::<32>(expected_pkg_sha256).ok_or("invalid expected package SHA-256")?;
    let actual_outer = sha256_file(pkg_path)
        .map_err(|e| format!("failed hashing {}: {}", pkg_path.display(), e))?;
    if !constant_time_eq(&actual_outer, &expected_outer) {
        return Err(format!(
            "package SHA-256 mismatch: expected {}, got {}",
            expected_pkg_sha256,
            to_hex(&actual_outer)
        ));
    }

    // 2. Decompress and parse tar members safely.
    let tar_bytes = decompress_nkpkg_to_tar(pkg_path)?;
    let mut members = parse_ustar_bytes(&tar_bytes)?;

    // 3. Parse and validate `manifest.json`.
    let manifest_raw = members
        .remove("manifest.json")
        .ok_or("nkpkg missing manifest.json")?;
    let manifest_str =
        core::str::from_utf8(&manifest_raw).map_err(|_| "manifest.json is not valid UTF-8")?;
    let manifest_val = JsonParser::parse(manifest_str)?;
    let mobj = manifest_val
        .as_obj()
        .ok_or("manifest.json root must be object")?;

    let version = mobj
        .get("version")
        .and_then(JsonVal::as_str)
        .ok_or("manifest.json missing version")?
        .to_string();
    let channel = mobj
        .get("channel")
        .and_then(JsonVal::as_str)
        .ok_or("manifest.json missing channel")?
        .to_string();
    let bootinfo_version = mobj
        .get("bootinfo_version")
        .and_then(JsonVal::as_u64)
        .ok_or("manifest.json missing bootinfo_version")?;
    let kernel_abi_level = mobj
        .get("kernel_abi_level")
        .and_then(JsonVal::as_u64)
        .ok_or("manifest.json missing kernel_abi_level")?;
    let min_userspace_abi = mobj
        .get("min_userspace_abi")
        .and_then(JsonVal::as_u64)
        .unwrap_or(1);

    if kernel_abi_level < min_userspace_abi {
        return Err(format!(
            "incompatible kernel ABI: kernel_abi_level={} < min_userspace_abi={}",
            kernel_abi_level, min_userspace_abi
        ));
    }

    let files_obj = mobj
        .get("files")
        .and_then(JsonVal::as_obj)
        .ok_or("manifest.json missing files map")?;

    // Verify every file declared in manifest.json matches its exact SHA-256.
    for (rel_path, digest_val) in files_obj {
        let decl_hex = digest_val
            .as_str()
            .ok_or_else(|| format!("manifest.json digest for '{}' is not a string", rel_path))?;
        let decl_digest = parse_hex_bytes::<32>(decl_hex)
            .ok_or_else(|| format!("manifest.json invalid SHA-256 for '{}'", rel_path))?;
        let payload = members
            .get(rel_path)
            .ok_or_else(|| format!("nkpkg missing file declared in manifest: '{}'", rel_path))?;
        let actual = Sha256::digest(payload);
        if !constant_time_eq(&actual, &decl_digest) {
            return Err(format!(
                "inner SHA-256 mismatch for '{}': expected {}, got {}",
                rel_path,
                decl_hex,
                to_hex(&actual)
            ));
        }
    }

    let kernel_sha256 = files_obj
        .get("boot/kernel.elf")
        .and_then(JsonVal::as_str)
        .ok_or("manifest.json missing boot/kernel.elf digest")?
        .to_lowercase();
    let kernel_bytes = members
        .remove("boot/kernel.elf")
        .ok_or("nkpkg missing boot/kernel.elf")?;
    if kernel_bytes.len() < 64
        || &kernel_bytes[0..4] != b"\x7fELF"
        || kernel_bytes[4] != 2
        || kernel_bytes[18..20] != [0x3E, 0x00]
    {
        return Err("boot/kernel.elf is not a valid 64-bit x86_64 ELF".to_string());
    }

    let bootloader_sha256 = files_obj
        .get("boot/BOOTX64.EFI")
        .and_then(JsonVal::as_str)
        .map(|s| s.to_lowercase());
    let bootloader_bytes = members.remove("boot/BOOTX64.EFI");
    if bootloader_bytes.is_some() && bootloader_sha256.is_none() {
        return Err("boot/BOOTX64.EFI present in archive without manifest digest".to_string());
    }
    if bootinfo_version != EXPECTED_BOOTINFO_VERSION && bootloader_bytes.is_none() {
        return Err(format!(
            "incompatible bootinfo_version={} (expected {}) and no matching BOOTX64.EFI bundled",
            bootinfo_version, EXPECTED_BOOTINFO_VERSION
        ));
    }

    let initramfs_sha256 = files_obj
        .get("boot/initramfs.cpio")
        .and_then(JsonVal::as_str)
        .map(|s| s.to_lowercase());
    let initramfs_bytes = members.remove("boot/initramfs.cpio");
    if initramfs_bytes.is_some() && initramfs_sha256.is_none() {
        return Err("boot/initramfs.cpio present in archive without manifest digest".to_string());
    }

    // Collect optional `core/<name>` native suite binaries (each already verified
    // against `manifest.json["files"]` above).
    let mut core_files: BTreeMap<String, (Vec<u8>, String)> = BTreeMap::new();
    let remaining_keys: Vec<String> = members.keys().cloned().collect();
    for rel in remaining_keys {
        if let Some(name) = rel.strip_prefix("core/") {
            if name.is_empty()
                || name.len() > 64
                || name.contains('/')
                || name == "."
                || name == ".."
                || !name.as_bytes()[0].is_ascii_alphanumeric()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(format!("invalid core binary member name '{}'", rel));
            }
            let digest = files_obj
                .get(&rel)
                .and_then(JsonVal::as_str)
                .ok_or_else(|| format!("{} present in archive without manifest digest", rel))?
                .to_lowercase();
            let bytes = members.remove(&rel).unwrap_or_default();
            core_files.insert(name.to_string(), (bytes, digest));
        }
    }

    Ok(UnpackedNkpkg {
        version,
        channel,
        bootinfo_version,
        kernel_abi_level,
        manifest_bytes: manifest_raw,
        kernel_bytes,
        kernel_sha256,
        initramfs_bytes,
        initramfs_sha256,
        bootloader_bytes,
        bootloader_sha256,
        core_files,
    })
}

// ============================================================================
// Signed channel index verification (Ed25519 + monotonic sequence check)
// ============================================================================

struct VerifiedChannelLatest {
    channel: String,
    sequence: u64,
    published_at: String,
    version: String,
    url: String,
    sha256: String,
    bootinfo_version: u64,
    kernel_abi_level: u64,
}

fn load_trusted_pubkeys(
    explicit_key: Option<&Path>,
    keys_dir: &Path,
) -> Result<Vec<[u8; 32]>, String> {
    let mut keys = Vec::new();
    if let Some(kp) = explicit_key {
        let txt = fs::read_to_string(kp)
            .map_err(|e| format!("failed reading pubkey {}: {}", kp.display(), e))?;
        let pk = parse_pubkey_text(&txt)
            .ok_or_else(|| format!("invalid Ed25519 pubkey in {}", kp.display()))?;
        keys.push(pk);
        return Ok(keys);
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    for name in ["release.pub", "dev.pub"] {
        candidates.push(keys_dir.join(name));
    }
    if let Ok(entries) = fs::read_dir(keys_dir) {
        let mut extra: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("pub")
                    && !matches!(
                        p.file_name().and_then(|s| s.to_str()),
                        Some("release.pub") | Some("dev.pub")
                    )
            })
            .collect();
        extra.sort();
        candidates.extend(extra);
    }

    for p in candidates {
        if p.is_file() {
            let txt = fs::read_to_string(&p)
                .map_err(|e| format!("failed reading {}: {}", p.display(), e))?;
            if let Some(pk) = parse_pubkey_text(&txt) {
                if !keys.contains(&pk) {
                    keys.push(pk);
                }
            }
        }
    }
    if keys.is_empty() {
        return Err(format!(
            "no trusted Ed25519 public key found in {} (expected *.pub such as release.pub or dev.pub)",
            keys_dir.display()
        ));
    }
    Ok(keys)
}

/// Parse an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix epoch seconds.
fn parse_iso8601_utc_epoch(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u64 = s[11..13].parse().ok()?;
    let min: u64 = s[14..16].parse().ok()?;
    let sec: u64 = s[17..19].parse().ok()?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + (doe as i64) - 719468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86400 + hour * 3600 + min * 60 + sec)
}

fn verify_signed_channel_index(
    index_bytes: &[u8],
    sig_text: &str,
    trusted_keys: &[[u8; 32]],
    expected_channel: Option<&str>,
    min_sequence: u64,
    allow_downgrade: bool,
) -> Result<VerifiedChannelLatest, String> {
    let sig = parse_sig_text(sig_text).ok_or("malformed Ed25519 signature file")?;
    let verified = trusted_keys
        .iter()
        .any(|pk| verify_ed25519(pk, index_bytes, &sig));
    if !verified {
        return Err("Ed25519 signature verification FAILED for channel index".to_string());
    }

    let index_str =
        core::str::from_utf8(index_bytes).map_err(|_| "channel index.json is not valid UTF-8")?;
    let val = JsonParser::parse(index_str)?;
    let obj = val.as_obj().ok_or("channel index.json must be object")?;

    let schema_ver = obj
        .get("schema_version")
        .and_then(JsonVal::as_u64)
        .ok_or("channel index missing schema_version")?;
    if schema_ver != 1 {
        return Err(format!(
            "unsupported channel index schema_version={}",
            schema_ver
        ));
    }
    let arch = obj
        .get("arch")
        .and_then(JsonVal::as_str)
        .ok_or("channel index missing arch")?;
    if arch != "x86_64" {
        return Err(format!("unsupported arch '{}' (expected x86_64)", arch));
    }
    let channel = obj
        .get("channel")
        .and_then(JsonVal::as_str)
        .ok_or("channel index missing channel")?
        .to_string();
    if let Some(want) = expected_channel {
        if channel != want {
            return Err(format!(
                "channel mismatch: index is '{}', expected '{}'",
                channel, want
            ));
        }
    }
    let sequence = obj
        .get("sequence")
        .and_then(JsonVal::as_u64)
        .ok_or("channel index missing sequence")?;
    if !allow_downgrade && sequence <= min_sequence {
        return Err(format!(
            "anti-rollback rejection: index sequence {} <= local last_sequence {} (pass --allow-downgrade to override)",
            sequence, min_sequence
        ));
    }
    if let Some(exp_str) = obj.get("expires_at").and_then(JsonVal::as_str) {
        let exp_epoch = parse_iso8601_utc_epoch(exp_str)
            .ok_or_else(|| format!("malformed expires_at timestamp '{}'", exp_str))?;
        if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) {
            let now_secs = now.as_secs();
            if now_secs >= 1_700_000_000 && now_secs > exp_epoch {
                return Err(format!(
                    "channel index expired at {} (anti-freeze rejection)",
                    exp_str
                ));
            }
        }
    }
    let published_at = obj
        .get("published_at")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();

    let latest = obj
        .get("latest")
        .and_then(JsonVal::as_obj)
        .ok_or("channel index missing latest")?;
    let version = latest
        .get("version")
        .and_then(JsonVal::as_str)
        .ok_or("channel latest missing version")?
        .to_string();
    let url = latest
        .get("url")
        .and_then(JsonVal::as_str)
        .ok_or("channel latest missing url")?
        .to_string();
    let sha256 = latest
        .get("sha256")
        .and_then(JsonVal::as_str)
        .ok_or("channel latest missing sha256")?
        .to_lowercase();
    let bootinfo_version = latest
        .get("bootinfo_version")
        .and_then(JsonVal::as_u64)
        .ok_or("channel latest missing bootinfo_version")?;
    let kernel_abi_level = latest
        .get("kernel_abi_level")
        .and_then(JsonVal::as_u64)
        .ok_or("channel latest missing kernel_abi_level")?;

    Ok(VerifiedChannelLatest {
        channel,
        sequence,
        published_at,
        version,
        url,
        sha256,
        bootinfo_version,
        kernel_abi_level,
    })
}

// ============================================================================
// Schema v2 `\loader\nilix.cfg` + `\loader\boot-tries.cfg` atomic writer
// ============================================================================

fn build_entry_cmdline(
    state: &LocalKernelState,
    gen_id: &str,
    extra: Option<&str>,
) -> Result<String, String> {
    let mut parts: Vec<String> = Vec::new();
    for tok in state.base_cmdline.split_ascii_whitespace() {
        if tok.starts_with("nilix.gen=") || tok.starts_with("root=PARTUUID=") {
            continue;
        }
        parts.push(tok.to_string());
    }
    if !state.root_partuuid.is_empty() {
        parts.push(format!("root=PARTUUID={}", state.root_partuuid));
    }
    parts.push(format!("nilix.gen={}", gen_id));
    if let Some(ex) = extra {
        for tok in ex.split_ascii_whitespace() {
            if !parts.iter().any(|p| p == tok) {
                parts.push(tok.to_string());
            }
        }
    }
    let joined = parts.join(" ");
    if joined.len() > MAX_CMDLINE_BYTES {
        return Err(format!(
            "generated cmdline exceeds {}-byte BootInfo limit ({} bytes)",
            MAX_CMDLINE_BYTES,
            joined.len()
        ));
    }
    Ok(joined)
}

fn render_schema_v2_boot_cfg(
    state: &LocalKernelState,
    default_id: &str,
    known_good_id: &str,
) -> Result<String, String> {
    let mut out = String::new();
    out.push_str("# Nilix OS UEFI Bootloader Configuration (managed by nilixctl kernel)\n");
    out.push_str("schema 2\n");
    out.push_str(&format!("timeout {}\n", state.timeout_secs.min(60)));
    out.push_str(&format!("default {}\n", default_id));
    out.push_str(&format!("known_good {}\n\n", known_good_id));

    // Order entries: default first, known_good second (if different), then newest previous.
    let mut ordered: Vec<&GenerationRecord> = Vec::new();
    if let Some(def) = state.generations.iter().find(|g| g.id == default_id) {
        ordered.push(def);
    }
    if known_good_id != default_id {
        if let Some(kg) = state.generations.iter().find(|g| g.id == known_good_id) {
            ordered.push(kg);
        }
    }
    let mut others: Vec<&GenerationRecord> = state
        .generations
        .iter()
        .filter(|g| g.id != default_id && g.id != known_good_id && g.role != GenRole::Tainted)
        .collect();
    others.sort_by_key(|a| std::cmp::Reverse(a.seq));
    // Reserve 2 slots for Console + Recovery fallback entries within MAX_BOOT_ENTRIES (16).
    let max_gen_entries = MAX_BOOT_ENTRIES.saturating_sub(2);
    for g in others {
        if ordered.len() >= max_gen_entries {
            break;
        }
        ordered.push(g);
    }

    for g in &ordered {
        let tag = match g.role {
            GenRole::Staged => "Testing",
            GenRole::KnownGood => "Known Good",
            GenRole::Previous => "Previous",
            GenRole::Tainted => "Tainted",
        };
        out.push_str(&format!(
            "entry Nilix OS {} [{} - {}]\n",
            g.version, g.id, tag
        ));
        out.push_str(&format!("    id {}\n", g.id));
        out.push_str(&format!("    role {}\n", g.role.as_str()));
        if g.role == GenRole::Staged {
            out.push_str(&format!("    tries {}\n", g.tries.clamp(1, 9)));
        }
        out.push_str(&format!("    kernel \\nilix\\gen\\{}\\kernel.elf\n", g.id));
        out.push_str(&format!("    kernel_sha256 {}\n", g.kernel_sha256));
        if let Some(ref initrd_sha) = g.initramfs_sha256 {
            out.push_str(&format!(
                "    initramfs \\nilix\\gen\\{}\\initramfs.cpio\n",
                g.id
            ));
            out.push_str(&format!("    initramfs_sha256 {}\n", initrd_sha));
        }
        let cmdline = build_entry_cmdline(state, &g.id, None)?;
        out.push_str(&format!("    cmdline {}\n\n", cmdline));
    }

    // Console-only entry using known_good kernel.
    if let Some(kg) = state.generations.iter().find(|g| g.id == known_good_id) {
        let cli_base: Vec<&str> = state
            .base_cmdline
            .split_ascii_whitespace()
            .filter(|t| *t != "nilix.gui=1")
            .collect();
        let mut cli_state = state.clone();
        cli_state.base_cmdline = cli_base.join(" ");
        let cli_cmd = build_entry_cmdline(&cli_state, &kg.id, None)?;
        out.push_str(&format!(
            "entry Nilix OS {} [{} - Console Only]\n",
            kg.version, kg.id
        ));
        out.push_str(&format!("    id {}-cli\n", kg.id));
        out.push_str("    role console\n");
        out.push_str(&format!("    kernel \\nilix\\gen\\{}\\kernel.elf\n", kg.id));
        out.push_str(&format!("    kernel_sha256 {}\n", kg.kernel_sha256));
        out.push_str(&format!("    cmdline {}\n\n", cli_cmd));
    }

    // Recovery fallback entry (never garbage-collected).
    let rec_cmd = build_entry_cmdline(state, "recovery", Some("nilix.mode=recovery"))?;
    out.push_str("entry Nilix OS Recovery Shell (Fallback Kernel)\n");
    out.push_str("    id recovery\n");
    out.push_str("    role recovery\n");
    out.push_str("    kernel \\nilix\\fallback\\kernel.elf\n");
    out.push_str(&format!("    cmdline {}\n", rec_cmd));

    if out.len() > MAX_BOOT_CFG_BYTES {
        return Err(format!(
            "rendered nilix.cfg exceeds {}-byte bootloader limit ({} bytes)",
            MAX_BOOT_CFG_BYTES,
            out.len()
        ));
    }
    Ok(out)
}

#[derive(Copy, Clone, Debug)]
enum BootTriesAction<'a> {
    Write(&'a str, u8),
    Remove,
    PreserveExisting,
}

fn atomic_install_boot_config(
    esp_dir: &Path,
    cfg_text: &str,
    tries_action: BootTriesAction<'_>,
) -> Result<(), String> {
    let loader_dir = esp_dir.join("loader");
    fs::create_dir_all(&loader_dir)
        .map_err(|e| format!("failed creating {}: {}", loader_dir.display(), e))?;

    let cfg_path = loader_dir.join("nilix.cfg");
    let cfg_bak = loader_dir.join("nilix.cfg.bak");
    let cfg_new = loader_dir.join("nilix.cfg.new");

    // 1. Write & sync candidate config first.
    write_file_synced(&cfg_new, cfg_text.as_bytes())?;

    // 2. Preserve current valid `nilix.cfg` in `.bak` BEFORE replacing it.
    if cfg_path.is_file() {
        let cur = fs::read(&cfg_path)
            .map_err(|e| format!("failed reading existing {}: {}", cfg_path.display(), e))?;
        if !cur.is_empty() && cur.len() <= MAX_BOOT_CFG_BYTES {
            write_file_synced(&cfg_bak, &cur)?;
        }
    }

    // 3. Update, clear, or preserve `\loader\boot-tries.cfg`.
    let tries_path = loader_dir.join("boot-tries.cfg");
    let tries_bak = loader_dir.join("boot-tries.cfg.bak");
    match tries_action {
        BootTriesAction::Write(id, count) => {
            if tries_path.is_file() {
                if let Ok(prev) = fs::read(&tries_path) {
                    if !prev.is_empty() {
                        let _ = write_file_synced(&tries_bak, &prev);
                    }
                }
            }
            let body = format!(
                "# Nilix boot-tries state (staged by nilixctl)\n{} {}\n",
                id,
                count.min(9)
            );
            write_file_synced(&tries_path, body.as_bytes())?;
        }
        BootTriesAction::Remove => {
            let _ = fs::remove_file(&tries_path);
            let _ = fs::remove_file(&tries_bak);
        }
        BootTriesAction::PreserveExisting => {
            // GC rewrites nilix.cfg only; never clobber the bootloader's
            // decremented retry counter for an in-flight staged boot.
        }
    }

    // 4. Atomically swap `nilix.cfg.new` -> `nilix.cfg`.
    fs::rename(&cfg_new, &cfg_path).map_err(|e| {
        format!(
            "failed replacing {} -> {}: {}",
            cfg_new.display(),
            cfg_path.display(),
            e
        )
    })
}

fn restore_esp_boot_state(
    esp_dir: &Path,
    prev_cfg: Option<&[u8]>,
    prev_tries: Option<&[u8]>,
    prev_tries_bak: Option<&[u8]>,
    prev_efi: Option<&[u8]>,
    efi_swapped: bool,
) {
    let loader_dir = esp_dir.join("loader");
    let cfg_path = loader_dir.join("nilix.cfg");
    let tries_path = loader_dir.join("boot-tries.cfg");
    let tries_bak = loader_dir.join("boot-tries.cfg.bak");
    let efi_path = esp_dir.join("EFI/BOOT/BOOTX64.EFI");

    if let Some(old_cfg) = prev_cfg {
        let _ = write_file_synced(&cfg_path, old_cfg);
    }
    match prev_tries {
        Some(old_tries) => {
            let _ = write_file_synced(&tries_path, old_tries);
        }
        None => {
            let _ = fs::remove_file(&tries_path);
        }
    }
    match prev_tries_bak {
        Some(old_bak) => {
            let _ = write_file_synced(&tries_bak, old_bak);
        }
        None => {
            let _ = fs::remove_file(&tries_bak);
        }
    }
    if efi_swapped {
        match prev_efi {
            Some(old_efi) => {
                let _ = write_file_synced(&efi_path, old_efi);
            }
            None => {
                let _ = fs::remove_file(&efi_path);
            }
        }
    }
}

/// Stage and sync `index.json.tmp` BEFORE touching the ESP boot menu or active
/// `EFI/BOOT/BOOTX64.EFI`, then install the ESP updates and commit `index.json`.
/// On any failure after staging, restore the prior ESP config, retry files, and
/// active EFI binary so the ESP and state index stay consistent.
fn install_boot_config_and_commit_state_with_efi(
    paths: &CommonPaths,
    state: &LocalKernelState,
    cfg_text: &str,
    tries_action: BootTriesAction<'_>,
    staged_efi: Option<&Path>,
) -> Result<(), String> {
    let loader_dir = paths.esp_dir.join("loader");
    let cfg_path = loader_dir.join("nilix.cfg");
    let tries_path = loader_dir.join("boot-tries.cfg");
    let tries_bak = loader_dir.join("boot-tries.cfg.bak");
    let efi_path = paths.esp_dir.join("EFI/BOOT/BOOTX64.EFI");
    let efi_bak = paths.esp_dir.join("EFI/BOOT/BOOTX64.EFI.bak");

    let prev_cfg = read_optional_file(&cfg_path)?;
    let prev_tries = read_optional_file(&tries_path)?;
    let prev_tries_bak = read_optional_file(&tries_bak)?;
    let prev_efi = if staged_efi.is_some() {
        read_optional_file(&efi_path)?
    } else {
        None
    };

    // 1. Write & sync candidate state index first so a read-only/full state FS
    //    fails before mutating the active EFI binary or ESP boot default.
    let staged_tmp = state.stage_save(&paths.state_dir)?;

    // 2. If a new bootloader binary was staged, back up the active one and swap.
    let mut efi_swapped = false;
    if let Some(efi_new) = staged_efi {
        if let Some(ref old_efi) = prev_efi {
            if !old_efi.is_empty() {
                if let Err(e) = write_file_synced(&efi_bak, old_efi) {
                    let _ = fs::remove_file(&staged_tmp);
                    return Err(e);
                }
            }
        }
        if let Err(e) = fs::rename(efi_new, &efi_path) {
            let _ = fs::remove_file(&staged_tmp);
            return Err(format!(
                "failed atomically replacing {} -> {}: {}",
                efi_new.display(),
                efi_path.display(),
                e
            ));
        }
        efi_swapped = true;
    }

    // 3. Atomically switch ESP boot menu (+ tries); undo any partial ESP/EFI
    //    changes (including deleted retry counters) if menu replacement fails.
    if let Err(e) = atomic_install_boot_config(&paths.esp_dir, cfg_text, tries_action) {
        let _ = fs::remove_file(&staged_tmp);
        restore_esp_boot_state(
            &paths.esp_dir,
            prev_cfg.as_deref(),
            prev_tries.as_deref(),
            prev_tries_bak.as_deref(),
            prev_efi.as_deref(),
            efi_swapped,
        );
        return Err(e);
    }

    // 4. Commit candidate state index; restore prior ESP + EFI state if rename fails.
    if let Err(e) = LocalKernelState::commit_staged_save(&staged_tmp, &paths.state_dir) {
        let _ = fs::remove_file(&staged_tmp);
        restore_esp_boot_state(
            &paths.esp_dir,
            prev_cfg.as_deref(),
            prev_tries.as_deref(),
            prev_tries_bak.as_deref(),
            prev_efi.as_deref(),
            efi_swapped,
        );
        return Err(e);
    }
    Ok(())
}

fn install_boot_config_and_commit_state(
    paths: &CommonPaths,
    state: &LocalKernelState,
    cfg_text: &str,
    tries_action: BootTriesAction<'_>,
) -> Result<(), String> {
    install_boot_config_and_commit_state_with_efi(paths, state, cfg_text, tries_action, None)
}

// ============================================================================
// Runtime `/proc/cmdline` inspection & CLI options
// ============================================================================

fn parse_cmdline_kv(cmdline: &str, key: &str) -> Option<String> {
    let prefix = format!("{}=", key);
    for tok in cmdline.split_ascii_whitespace() {
        if let Some(val) = tok.strip_prefix(&prefix) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn read_proc_cmdline(override_cmdline: Option<&str>) -> String {
    if let Some(s) = override_cmdline {
        return s.to_string();
    }
    fs::read_to_string("/proc/cmdline").unwrap_or_default()
}

struct CommonPaths {
    esp_dir: PathBuf,
    esp_explicit: bool,
    state_dir: PathBuf,
    keys_dir: PathBuf,
    config_path: PathBuf,
    esp_mb_override: Option<u64>,
    cmdline_override: Option<String>,
    proc_root_override: Option<PathBuf>,
    gui_startup_wait_secs_override: Option<u64>,
    gui_grace_secs_override: Option<u64>,
}

fn proc_mounts_has_writable_esp(esp_dir: &Path, mounts_text: &str) -> bool {
    let target = fs::canonicalize(esp_dir).unwrap_or_else(|_| esp_dir.to_path_buf());
    let target_str = target.to_string_lossy();
    let raw_str = esp_dir.to_string_lossy();
    for line in mounts_text.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let mnt = parts[1];
        let fstype = parts[2];
        let opts = parts[3];
        let matches_path = mnt == target_str.as_ref() || mnt == raw_str.as_ref();
        let is_fat = matches!(fstype, "vfat" | "fat32" | "msdos");
        let is_ro = opts.split(',').any(|o| o == "ro");
        if matches_path && is_fat && !is_ro {
            return true;
        }
    }
    false
}

impl CommonPaths {
    fn default_detected() -> Self {
        let esp_dir = DEFAULT_ESP_DIRS
            .iter()
            .map(PathBuf::from)
            .find(|p| p.join("loader").is_dir() || p.join("EFI").is_dir())
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ESP_DIRS[0]));
        Self {
            esp_dir,
            esp_explicit: false,
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            keys_dir: PathBuf::from(DEFAULT_KEYS_DIR),
            config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
            esp_mb_override: None,
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        }
    }

    fn require_writable_esp(&self) -> Result<(), String> {
        if self.esp_explicit {
            return Ok(());
        }
        let has_esp_layout =
            self.esp_dir.join("EFI").is_dir() || self.esp_dir.join("loader").is_dir();
        if !has_esp_layout {
            return Err(format!(
                "ESP is not mounted at {} (missing EFI/ and loader/ directories); mount the FAT32 ESP writable or pass --esp <dir>",
                self.esp_dir.display()
            ));
        }
        if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
            if !proc_mounts_has_writable_esp(&self.esp_dir, &mounts) {
                return Err(format!(
                    "ESP at {} is not a writable mounted FAT32 filesystem in /proc/mounts; refusing implicit write",
                    self.esp_dir.display()
                ));
            }
        }
        Ok(())
    }

    fn effective_esp_mb(&self) -> u64 {
        if let Some(mb) = self.esp_mb_override {
            return mb;
        }
        if let Some((total, _)) = fs_space_bytes(&self.esp_dir) {
            return nominal_esp_mb_from_statvfs_bytes(total);
        }
        256
    }

    fn effective_keep_generations(&self, keep_override: Option<usize>) -> usize {
        if let Some(k) = keep_override {
            return k.max(1);
        }
        if let Some(mb) = self.esp_mb_override {
            return keep_generations_for_esp_mb(mb);
        }
        if let Some(cfg_keep) = parse_kernel_toml_keep_generations(&self.config_path) {
            return cfg_keep.max(1);
        }
        keep_generations_for_esp_mb(self.effective_esp_mb())
    }

    fn effective_boot_tries(&self, tries_override: Option<u8>) -> u8 {
        tries_override
            .or_else(|| parse_kernel_toml_boot_tries(&self.config_path))
            .unwrap_or(DEFAULT_BOOT_TRIES)
            .clamp(1, 9)
    }

    fn effective_confirm_mode(&self, cmdline: &str) -> &'static str {
        if cmdline
            .split_ascii_whitespace()
            .any(|t| t == "nilix.confirm=manual")
        {
            return "manual";
        }
        parse_kernel_toml_confirm_mode(&self.config_path).unwrap_or("auto")
    }

    fn effective_gui_grace_secs(&self) -> u64 {
        self.gui_grace_secs_override
            .or_else(|| parse_kernel_toml_gui_grace_secs(&self.config_path))
            .unwrap_or(10)
            .min(60)
    }

    fn effective_gui_startup_wait_secs(&self, grace_secs: u64) -> u64 {
        self.gui_startup_wait_secs_override
            .unwrap_or_else(|| grace_secs.max(30))
            .min(120)
    }

    fn proc_root(&self) -> &Path {
        self.proc_root_override
            .as_deref()
            .unwrap_or_else(|| Path::new("/proc"))
    }
}

const GUI_COMPOSITOR_NAMES: &[&str] = &["weston", "xorg", "gnome-shell", "mutter", "kwin_wayland"];

fn is_gui_compositor_name(name: &str) -> bool {
    let base = name
        .trim()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    GUI_COMPOSITOR_NAMES.iter().any(|&c| base == c)
}

fn proc_entry_is_zombie(pid_dir: &Path) -> bool {
    let Ok(status) = fs::read_to_string(pid_dir.join("status")) else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            if rest.trim_start().starts_with('Z') {
                return true;
            }
        }
    }
    false
}

fn find_running_gui_compositor(proc_root: &Path) -> Option<(u32, String)> {
    let entries = fs::read_dir(proc_root).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let pid_dir = entry.path();
        if !pid_dir.is_dir() || proc_entry_is_zombie(&pid_dir) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(pid_dir.join("comm")) {
            let trimmed = comm.trim();
            if is_gui_compositor_name(trimmed) {
                return Some((pid, trimmed.to_string()));
            }
        }
        if let Ok(raw_cmd) = fs::read(pid_dir.join("cmdline")) {
            if let Some(argv0) = raw_cmd.split(|&b| b == 0).next() {
                if let Ok(s) = core::str::from_utf8(argv0) {
                    if is_gui_compositor_name(s) {
                        return Some((pid, s.to_string()));
                    }
                }
            }
        }
    }
    None
}

fn check_gui_compositor_alive(
    proc_root: &Path,
    startup_wait_secs: u64,
    grace_secs: u64,
) -> Result<String, String> {
    let mut first_seen = None;
    for sec in 0..=startup_wait_secs {
        if let Some(found) = find_running_gui_compositor(proc_root) {
            first_seen = Some(found);
            break;
        }
        if sec < startup_wait_secs {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    let Some((first_pid, first_name)) = first_seen else {
        return Err(format!(
            "GUI display/compositor health check failed under nilix.gui=1: no compositor appeared within {}s; leaving generation staged",
            startup_wait_secs
        ));
    };
    if grace_secs == 0 {
        return Ok(format!("{} (pid={})", first_name, first_pid));
    }
    std::thread::sleep(Duration::from_secs(grace_secs));
    match find_running_gui_compositor(proc_root) {
        Some((pid, name)) => Ok(format!(
            "{} (pid={}, initial={} pid={})",
            name, pid, first_name, first_pid
        )),
        None => Err(format!(
            "GUI display/compositor '{}' (pid={}) exited within {}s grace window under nilix.gui=1; leaving generation staged",
            first_name, first_pid, grace_secs
        )),
    }
}

fn ensure_rustls_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());
    });
}

fn build_http_agent(timeout_secs: u64) -> ureq::Agent {
    ensure_rustls_crypto_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .build()
        .into()
}

fn fetch_http_bytes(url: &str, timeout_secs: u64, max_bytes: u64) -> Result<Vec<u8>, String> {
    let _sigpipe_guard = nilix_ipc::sys::SigpipeIgnoreGuard::enter();
    let agent = build_http_agent(timeout_secs);
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("HTTP fetch failed for {}: {}", url, e))?;
    let mut reader = resp.into_body().into_reader();
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("error reading HTTP response from {}: {}", url, e))?;
        if n == 0 {
            break;
        }
        if (out.len() + n) as u64 > max_bytes {
            return Err(format!(
                "remote payload from {} exceeds {}-byte safety bound",
                url, max_bytes
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn is_http_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

fn derive_sig_location(index_src: &str) -> String {
    if is_http_url(index_src) {
        if let Some(qpos) = index_src.find(['?', '#']) {
            return format!("{}.sig{}", &index_src[..qpos], &index_src[qpos..]);
        }
    }
    format!("{}.sig", index_src)
}

fn join_relative_url(base_url: &str, rel: &str) -> Result<String, String> {
    if is_http_url(rel) {
        return Ok(rel.to_string());
    }
    if rel.is_empty() || rel.bytes().any(|b| b <= 0x20 || b == b'\\') {
        return Err(format!("invalid relative package URL '{}'", rel));
    }
    let clean_base = base_url.split(['?', '#']).next().unwrap_or(base_url);
    let scheme_end = clean_base
        .find("://")
        .ok_or_else(|| format!("malformed base URL '{}'", base_url))?;
    let after_scheme = &clean_base[scheme_end + 3..];
    let authority_end = after_scheme
        .find('/')
        .map(|i| scheme_end + 3 + i)
        .unwrap_or(clean_base.len());
    let origin = &clean_base[..authority_end];

    let rel_path_only = rel.split(['?', '#']).next().unwrap_or(rel);
    if rel_path_only.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "relative package URL '{}' contains disallowed '..' traversal",
            rel
        ));
    }

    if rel.starts_with('/') {
        return Ok(format!("{}{}", origin, rel));
    }

    let trimmed = rel.trim_start_matches("./");
    let base_dir = match clean_base[authority_end..].rfind('/') {
        Some(pos) => &clean_base[..authority_end + pos + 1],
        None => return Ok(format!("{}/{}", origin, trimmed)),
    };
    Ok(format!("{}{}", base_dir, trimmed))
}

fn fetch_bytes_from_path_or_url(src: &str) -> Result<Vec<u8>, String> {
    if is_http_url(src) {
        return fetch_http_bytes(src, 60, MAX_NKPKG_TOTAL_BYTES);
    }
    let p = Path::new(src);
    if p.is_file() {
        return fs::read(p).map_err(|e| format!("failed reading {}: {}", p.display(), e));
    }
    Err(format!(
        "source '{}' is neither a local file nor http(s) URL",
        src
    ))
}

fn resolve_package_path(
    index_src: &str,
    pkg_url: &str,
    explicit_pkg: Option<&Path>,
    cache_dir: &Path,
) -> Result<PathBuf, String> {
    if let Some(p) = explicit_pkg {
        if !p.is_file() {
            return Err(format!("package file not found: {}", p.display()));
        }
        return Ok(p.to_path_buf());
    }
    if is_http_url(pkg_url) || is_http_url(index_src) {
        let resolved_url = if is_http_url(pkg_url) {
            pkg_url.to_string()
        } else {
            join_relative_url(index_src, pkg_url)?
        };
        fs::create_dir_all(cache_dir)
            .map_err(|e| format!("failed creating cache dir {}: {}", cache_dir.display(), e))?;
        let dst = cache_dir.join("staged.nkpkg.tar.zst");
        let payload = fetch_http_bytes(&resolved_url, 120, MAX_NKPKG_TOTAL_BYTES)?;
        write_file_synced(&dst, &payload)?;
        return Ok(dst);
    }
    // Local file path directly or relative to index.json directory.
    let direct = Path::new(pkg_url);
    if direct.is_file() {
        return Ok(direct.to_path_buf());
    }
    if let Some(rel) = pkg_url.strip_prefix("file://") {
        let fp = PathBuf::from(rel);
        if fp.is_file() {
            return Ok(fp);
        }
    }
    if let Some(idx_parent) = Path::new(index_src).parent() {
        let sibling = idx_parent.join(pkg_url);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    Err(format!("unable to resolve package '{}'", pkg_url))
}

// ============================================================================
// Subcommand implementations
// ============================================================================

fn cmd_list(paths: &CommonPaths) -> Result<(), String> {
    let state = LocalKernelState::load(&paths.state_dir)?;
    let cmdline = read_proc_cmdline(paths.cmdline_override.as_deref());
    let running = parse_cmdline_kv(&cmdline, "nilix.gen");
    let esp_mb = paths.effective_esp_mb();
    let keep = paths.effective_keep_generations(None);

    println!(
        "Channel: {} (userspace: {})  LastSeq: {}  ESP: {} MiB (keep={})",
        state.channel, state.userspace_channel, state.last_sequence, esp_mb, keep
    );
    if state.generations.is_empty() {
        println!("(no managed kernel generations; run 'nilixctl kernel migrate' on legacy ESP)");
        return Ok(());
    }
    println!(
        "{:<7} {:<11} {:<6} {:<16} VERSION",
        "ID", "ROLE", "PIN", "SHA256"
    );
    let mut gens = state.generations.clone();
    gens.sort_by_key(|a| std::cmp::Reverse(a.seq));
    for g in gens {
        let marker = if running.as_deref() == Some(g.id.as_str()) {
            "*"
        } else {
            " "
        };
        let pin = if g.pinned { "yes" } else { "-" };
        let short_sha = &g.kernel_sha256[..g.kernel_sha256.len().min(12)];
        println!(
            "{}{:<6} {:<11} {:<6} {:<16} {}",
            marker,
            g.id,
            g.role.as_str(),
            pin,
            short_sha,
            g.version
        );
    }
    Ok(())
}

fn cmd_status(paths: &CommonPaths) -> Result<(), String> {
    let state = LocalKernelState::load(&paths.state_dir)?;
    let cmdline = read_proc_cmdline(paths.cmdline_override.as_deref());
    let running = parse_cmdline_kv(&cmdline, "nilix.gen").unwrap_or_else(|| "unknown".to_string());
    let rollback_from = parse_cmdline_kv(&cmdline, "nilix.rollback_from");
    let esp_mb = paths.effective_esp_mb();

    let confirm_mode = paths.effective_confirm_mode(&cmdline);
    println!("Running Generation : {}", running);
    println!("Kernel Channel     : {}", state.channel);
    println!("Userspace Channel  : {}", state.userspace_channel);
    println!("Confirm Mode       : {}", confirm_mode);
    println!(
        "Known-Good Gen     : {}",
        state.known_good().map(|g| g.id.as_str()).unwrap_or("none")
    );
    println!(
        "Staged Gen         : {}",
        state.staged().map(|g| g.id.as_str()).unwrap_or("none")
    );
    println!(
        "ESP Capacity       : {} MiB (keep_generations={})",
        esp_mb,
        paths.effective_keep_generations(None)
    );
    if confirm_mode == "manual" && state.staged().is_some() {
        println!(
            "Action Required    : manual confirmation enabled; run 'nilixctl kernel confirm' to promote staged generation"
        );
    }
    if let Some(rb) = rollback_from {
        println!("Rollback Notice    : booted via auto-rollback from {}", rb);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_update(
    paths: &CommonPaths,
    index_src: &str,
    sig_src: Option<&str>,
    explicit_pkg: Option<&Path>,
    explicit_key: Option<&Path>,
    channel_override: Option<&str>,
    tries: u8,
    allow_downgrade: bool,
) -> Result<(), String> {
    paths.require_writable_esp()?;
    let _state_lock = acquire_state_lock(&paths.state_dir)?;
    let _esp_lock = acquire_esp_lock(&paths.esp_dir)?;
    let mut state = LocalKernelState::load(&paths.state_dir)?;
    let trusted_keys = load_trusted_pubkeys(explicit_key, &paths.keys_dir)?;

    let index_bytes = fetch_bytes_from_path_or_url(index_src)?;
    let sig_location = sig_src
        .map(str::to_string)
        .unwrap_or_else(|| derive_sig_location(index_src));
    let sig_bytes = fetch_bytes_from_path_or_url(&sig_location)?;
    let sig_text =
        core::str::from_utf8(&sig_bytes).map_err(|_| "signature file is not valid UTF-8")?;

    let expected_channel = channel_override.or(if state.channel == "pinned" {
        None
    } else {
        Some(state.channel.as_str())
    });

    let verified = verify_signed_channel_index(
        &index_bytes,
        sig_text,
        &trusted_keys,
        expected_channel,
        state.last_sequence,
        allow_downgrade,
    )?;

    let cache_dir = paths.state_dir.join(".cache");
    let pkg_path = resolve_package_path(index_src, &verified.url, explicit_pkg, &cache_dir)?;
    let unpacked = unpack_and_verify_nkpkg(&pkg_path, &verified.sha256)?;

    if unpacked.version != verified.version {
        return Err(format!(
            "manifest version '{}' does not match signed index version '{}'",
            unpacked.version, verified.version
        ));
    }
    if unpacked.channel != verified.channel {
        return Err(format!(
            "manifest channel '{}' does not match signed index channel '{}'",
            unpacked.channel, verified.channel
        ));
    }
    if unpacked.bootinfo_version != verified.bootinfo_version
        || unpacked.kernel_abi_level != verified.kernel_abi_level
    {
        return Err("manifest ABI metadata does not match signed channel index".to_string());
    }

    // If the state index is empty on an ESP that already has a managed Schema v2
    // layout or existing generation directories, refuse to overwrite or reset it!
    if state.generations.is_empty() {
        if esp_has_managed_layout(&paths.esp_dir)? {
            return Err(format!(
                "refusing update on {}: ESP already has a managed Schema v2 menu or generation directories, but state index in {} is missing/empty",
                paths.esp_dir.display(),
                paths.state_dir.display()
            ));
        }
        // Legitimate first update on a legacy ISO-install ESP (`\kernel.elf` only):
        // auto-migrate into `g0001` (known-good + fallback + preserved root PARTUUID).
        if paths.esp_dir.join("kernel.elf").is_file() {
            migrate_legacy_esp_into_state(paths, &mut state)?;
        }
    }

    // Ensure there is a known-good rollback baseline before staging a new generation.
    // If this is the first managed generation on an empty state, seed it directly as known-good.
    let existing_kg_id = state.known_good().map(|g| g.id.clone());

    // Capacity check + pre-GC on tight ESPs (e.g., legacy 48 MiB).
    let keep = paths.effective_keep_generations(None);
    let fallback_kernel = paths.esp_dir.join("nilix/fallback/kernel.elf");
    let need_fallback_copy = !fallback_kernel.is_file();
    let fallback_needed = if need_fallback_copy {
        unpacked.kernel_bytes.len() as u64
    } else {
        0
    };
    let efi_needed = unpacked
        .bootloader_bytes
        .as_ref()
        .map(|b| (b.len() as u64).saturating_mul(2))
        .unwrap_or(0);
    let needed_bytes = (unpacked.kernel_bytes.len() as u64)
        .saturating_add(
            unpacked
                .initramfs_bytes
                .as_ref()
                .map(|b| b.len() as u64)
                .unwrap_or(0),
        )
        .saturating_mul(3)
        / 2
        + fallback_needed
        + efi_needed;
    if let Some((_, avail)) = fs_space_bytes(&paths.esp_dir) {
        if avail < needed_bytes {
            run_gc_internal(&mut state, paths, Some(keep.saturating_sub(1).max(1)))?;
            if let Some((_, avail_after)) = fs_space_bytes(&paths.esp_dir) {
                if avail_after < needed_bytes {
                    return Err(format!(
                        "insufficient ESP free space: need {} bytes, available {} bytes",
                        needed_bytes, avail_after
                    ));
                }
            }
        }
    }

    // Allocate next monotonic generation ID (`g0001`, `g0002`, ...).
    let seq = state.next_gen_seq.max(
        state
            .generations
            .iter()
            .map(|g| g.seq.saturating_add(1))
            .max()
            .unwrap_or(1),
    );
    let new_id = format!("g{:04}", seq);
    let gen_root = paths.esp_dir.join("nilix/gen");
    let gen_dir = gen_root.join(&new_id);
    let state_gen_dir = paths.state_dir.join(&new_id);
    let efi_new_path = paths.esp_dir.join("EFI/BOOT/BOOTX64.EFI.new");
    let mut created_gen_dir = false;
    let mut created_state_gen_dir = false;
    let mut created_fallback = false;

    let stage_and_commit = (|| -> Result<GenRole, String> {
        // Reserve the new generation directory exclusively so staging can never
        // truncate an existing generation on ESP (including case-insensitive FAT32).
        fs::create_dir_all(&gen_root)
            .map_err(|e| format!("failed creating {}: {}", gen_root.display(), e))?;
        fs::create_dir(&gen_dir).map_err(|e| {
            format!(
                "refusing to overwrite existing generation directory {}: {}",
                gen_dir.display(),
                e
            )
        })?;
        created_gen_dir = true;

        // Reserve per-generation rootfs snapshot dir exclusively for manifest.json + optional core-bin/.
        fs::create_dir_all(&paths.state_dir)
            .map_err(|e| format!("failed creating {}: {}", paths.state_dir.display(), e))?;
        fs::create_dir(&state_gen_dir).map_err(|e| {
            format!(
                "refusing to overwrite existing generation state directory {}: {}",
                state_gen_dir.display(),
                e
            )
        })?;
        created_state_gen_dir = true;
        write_file_synced(
            &state_gen_dir.join("manifest.json"),
            &unpacked.manifest_bytes,
        )?;
        let mut recorded_core_files = BTreeMap::new();
        if !unpacked.core_files.is_empty() {
            let core_bin_dir = state_gen_dir.join("core-bin");
            fs::create_dir_all(&core_bin_dir)
                .map_err(|e| format!("failed creating {}: {}", core_bin_dir.display(), e))?;
            for (bin_name, (bin_bytes, bin_sha)) in &unpacked.core_files {
                let dst = core_bin_dir.join(bin_name);
                copy_and_verify_sha256(bin_bytes, &dst, bin_sha)?;
                fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("failed chmod 0755 {}: {}", dst.display(), e))?;
                recorded_core_files.insert(bin_name.clone(), bin_sha.clone());
            }
        }

        // Copy & read-back verify kernel.elf (+ optional initramfs.cpio).
        copy_and_verify_sha256(
            &unpacked.kernel_bytes,
            &gen_dir.join("kernel.elf"),
            &unpacked.kernel_sha256,
        )?;
        if let (Some(ref initrd_bytes), Some(ref initrd_sha)) =
            (&unpacked.initramfs_bytes, &unpacked.initramfs_sha256)
        {
            copy_and_verify_sha256(initrd_bytes, &gen_dir.join("initramfs.cpio"), initrd_sha)?;
        }

        // Seed `\nilix\fallback\kernel.elf` if not yet present on ESP.
        // Mark `created_fallback` BEFORE writing so partial short writes are
        // cleaned up on error and cannot leave a truncated recovery kernel.
        if need_fallback_copy {
            created_fallback = true;
            copy_and_verify_sha256(
                &unpacked.kernel_bytes,
                &fallback_kernel,
                &unpacked.kernel_sha256,
            )?;
        }

        // Optional bootloader update: write, sync & SHA-256 verify sibling `.new`,
        // keeping the active `EFI/BOOT/BOOTX64.EFI` untouched until `stage_save`
        // succeeds inside `install_boot_config_and_commit_state_with_efi`.
        let staged_efi_opt = if let (Some(ref efi_bytes), Some(ref efi_sha)) =
            (&unpacked.bootloader_bytes, &unpacked.bootloader_sha256)
        {
            copy_and_verify_sha256(efi_bytes, &efi_new_path, efi_sha)?;
            Some(efi_new_path.as_path())
        } else {
            None
        };

        // Write human-readable `meta.toml` inside the ESP generation directory.
        let meta_toml = format!(
            "id = \"{}\"\nversion = \"{}\"\nchannel = \"{}\"\nsequence = {}\nkernel_sha256 = \"{}\"\nbootinfo_version = {}\nkernel_abi_level = {}\npublished_at = \"{}\"\n",
            new_id,
            unpacked.version,
            verified.channel,
            verified.sequence,
            unpacked.kernel_sha256,
            unpacked.bootinfo_version,
            unpacked.kernel_abi_level,
            verified.published_at
        );
        write_file_synced(&gen_dir.join("meta.toml"), meta_toml.as_bytes())?;

        // Demote any prior unconfirmed staged generation to `previous`.
        for g in &mut state.generations {
            if g.role == GenRole::Staged {
                g.role = GenRole::Previous;
                g.tries = 0;
            }
        }

        let (new_role, effective_kg_id, tries_pair) = match existing_kg_id {
            Some(kg_id) => {
                let t = tries.clamp(1, 9);
                (GenRole::Staged, kg_id, Some((new_id.as_str(), t)))
            }
            None => (GenRole::KnownGood, new_id.clone(), None),
        };

        state.generations.push(GenerationRecord {
            id: new_id.clone(),
            seq,
            version: unpacked.version.clone(),
            channel: verified.channel.clone(),
            role: new_role.clone(),
            kernel_sha256: unpacked.kernel_sha256.clone(),
            initramfs_sha256: unpacked.initramfs_sha256.clone(),
            bootinfo_version: unpacked.bootinfo_version,
            kernel_abi_level: unpacked.kernel_abi_level,
            tries: tries_pair.map(|(_, t)| t).unwrap_or(0),
            pinned: false,
            published_at: verified.published_at,
            core_files: recorded_core_files,
        });
        state.last_sequence = verified.sequence;
        state.next_gen_seq = seq.saturating_add(1);

        // Render, stage state index, atomically swap optional EFI + ESP config,
        // and commit state (rolling back ESP + EFI on any commit failure).
        let cfg_text = render_schema_v2_boot_cfg(&state, &new_id, &effective_kg_id)?;
        let tries_action = match tries_pair {
            Some((id, count)) => BootTriesAction::Write(id, count),
            None => BootTriesAction::Remove,
        };
        install_boot_config_and_commit_state_with_efi(
            paths,
            &state,
            &cfg_text,
            tries_action,
            staged_efi_opt,
        )?;
        Ok(new_role)
    })();

    let new_role = match stage_and_commit {
        Ok(role) => role,
        Err(e) => {
            // Reclaim ONLY files created by this update so existing generations
            // are never deleted on error.
            if created_gen_dir {
                let _ = fs::remove_dir_all(&gen_dir);
            }
            if created_state_gen_dir {
                let _ = fs::remove_dir_all(&state_gen_dir);
            }
            let _ = fs::remove_file(&efi_new_path);
            if created_fallback {
                let _ = fs::remove_file(&fallback_kernel);
            }
            return Err(e);
        }
    };

    println!(
        "Staged kernel generation {} (version={}, role={}, sha256={}...)",
        new_id,
        unpacked.version,
        new_role.as_str(),
        &unpacked.kernel_sha256[..12]
    );
    Ok(())
}

fn cmd_confirm(
    paths: &CommonPaths,
    gen_override: Option<&str>,
    rollback_override: Option<&str>,
    auto_mode: bool,
) -> Result<(), String> {
    paths.require_writable_esp()?;
    let cmdline = read_proc_cmdline(paths.cmdline_override.as_deref());
    let running_id = gen_override
        .map(str::to_string)
        .or_else(|| parse_cmdline_kv(&cmdline, "nilix.gen"))
        .ok_or("cannot determine running generation (missing nilix.gen= in /proc/cmdline)")?;
    let rollback_from = rollback_override
        .map(str::to_string)
        .or_else(|| parse_cmdline_kv(&cmdline, "nilix.rollback_from"));

    // For automatic GUI boot confirmation, run the potentially multi-second
    // compositor health grace window BEFORE holding the state/ESP locks so
    // interactive `nilixctl` commands are never blocked during desktop startup.
    if auto_mode
        && rollback_from.is_none()
        && cmdline.split_ascii_whitespace().any(|t| t == "nilix.gui=1")
    {
        if paths.effective_confirm_mode(&cmdline) == "manual" {
            println!(
                "Auto-confirmation skipped for {} (confirm_mode=manual); run 'nilixctl kernel confirm' to promote.",
                running_id
            );
            return Ok(());
        }
        let need_gui_check = {
            let _state_lock = acquire_state_lock(&paths.state_dir)?;
            let pre_state = LocalKernelState::load(&paths.state_dir)?;
            pre_state
                .generations
                .iter()
                .find(|g| g.id == running_id)
                .is_some_and(|g| g.role == GenRole::Staged)
        };
        if need_gui_check {
            let grace = paths.effective_gui_grace_secs();
            let startup_wait = paths.effective_gui_startup_wait_secs(grace);
            let comp = check_gui_compositor_alive(paths.proc_root(), startup_wait, grace)?;
            println!(
                "GUI compositor health check passed ({}) after {}s grace window.",
                comp, grace
            );
        }
    }

    let _state_lock = acquire_state_lock(&paths.state_dir)?;
    let _esp_lock = acquire_esp_lock(&paths.esp_dir)?;
    let mut state = LocalKernelState::load(&paths.state_dir)?;

    let target_idx = state
        .generations
        .iter()
        .position(|g| g.id == running_id)
        .ok_or_else(|| format!("running generation '{}' not found in state", running_id))?;

    if state.generations[target_idx].role == GenRole::Tainted {
        return Err(format!(
            "refusing to confirm tainted generation '{}'",
            running_id
        ));
    }

    // Case 1: Booted via automatic rollback from a failed generation -> taint the failed one!
    if let Some(failed_id) = rollback_from {
        let mut changed = false;
        for g in &mut state.generations {
            if g.id == failed_id && g.role != GenRole::Tainted {
                g.role = GenRole::Tainted;
                g.tries = 0;
                changed = true;
            }
        }
        let kg_id = state
            .known_good()
            .map(|g| g.id.clone())
            .unwrap_or_else(|| running_id.clone());
        // If an unrelated generation is still `staged` (e.g. user manually booted
        // a damaged `previous` entry from the menu), keep that staged generation as
        // default and preserve its active `boot-tries.cfg` counter.
        let (def_id, tries_action) = match state.staged().map(|g| g.id.clone()) {
            Some(staged_id) => (staged_id, BootTriesAction::PreserveExisting),
            None => (kg_id.clone(), BootTriesAction::Remove),
        };
        let cfg_text = render_schema_v2_boot_cfg(&state, &def_id, &kg_id)?;
        install_boot_config_and_commit_state(paths, &state, &cfg_text, tries_action)?;
        println!(
            "Confirmed rollback on {}: marked {} as tainted (changed={})",
            kg_id, failed_id, changed
        );
        return Ok(());
    }

    // Case 2: Running generation is `staged` -> promote to `known-good` and clear tries!
    if state.generations[target_idx].role == GenRole::KnownGood {
        println!("Generation {} is already confirmed known-good.", running_id);
        return Ok(());
    }
    if state.generations[target_idx].role != GenRole::Staged {
        println!(
            "Generation {} has role '{}'; skipping automatic promotion (use 'nilixctl kernel rollback {}' to switch default).",
            running_id,
            state.generations[target_idx].role.as_str(),
            running_id
        );
        return Ok(());
    }

    if auto_mode && paths.effective_confirm_mode(&cmdline) == "manual" {
        println!(
            "Auto-confirmation skipped for {} (confirm_mode=manual); run 'nilixctl kernel confirm' to promote.",
            running_id
        );
        return Ok(());
    }

    for g in &mut state.generations {
        if g.role == GenRole::KnownGood {
            g.role = GenRole::Previous;
        }
    }
    state.generations[target_idx].role = GenRole::KnownGood;
    state.generations[target_idx].tries = 0;

    let cfg_text = render_schema_v2_boot_cfg(&state, &running_id, &running_id)?;
    install_boot_config_and_commit_state(paths, &state, &cfg_text, BootTriesAction::Remove)?;

    println!("Confirmed generation {} as new known-good.", running_id);
    Ok(())
}

fn verify_generation_on_esp(esp_dir: &Path, gen: &GenerationRecord) -> Result<(), String> {
    if gen.role == GenRole::Tainted {
        return Err(format!(
            "refusing to rollback to tainted generation '{}'",
            gen.id
        ));
    }
    let gen_dir = esp_dir.join("nilix/gen").join(&gen.id);
    let kernel_path = gen_dir.join("kernel.elf");
    if !kernel_path.is_file() {
        return Err(format!(
            "cannot rollback to {}: {} missing on ESP",
            gen.id,
            kernel_path.display()
        ));
    }
    let expected_kernel = parse_hex_bytes::<32>(&gen.kernel_sha256)
        .ok_or_else(|| format!("generation '{}' has invalid recorded kernel_sha256", gen.id))?;
    let actual_kernel = sha256_file(&kernel_path)
        .map_err(|e| format!("failed reading {}: {}", kernel_path.display(), e))?;
    if !constant_time_eq(&actual_kernel, &expected_kernel) {
        return Err(format!(
            "cannot rollback to {}: kernel SHA-256 mismatch on ESP (expected {}, got {})",
            gen.id,
            gen.kernel_sha256,
            to_hex(&actual_kernel)
        ));
    }
    if let Some(ref initrd_hex) = gen.initramfs_sha256 {
        let initrd_path = gen_dir.join("initramfs.cpio");
        if !initrd_path.is_file() {
            return Err(format!(
                "cannot rollback to {}: {} missing on ESP",
                gen.id,
                initrd_path.display()
            ));
        }
        let expected_initrd = parse_hex_bytes::<32>(initrd_hex).ok_or_else(|| {
            format!(
                "generation '{}' has invalid recorded initramfs_sha256",
                gen.id
            )
        })?;
        let actual_initrd = sha256_file(&initrd_path)
            .map_err(|e| format!("failed reading {}: {}", initrd_path.display(), e))?;
        if !constant_time_eq(&actual_initrd, &expected_initrd) {
            return Err(format!(
                "cannot rollback to {}: initramfs SHA-256 mismatch on ESP",
                gen.id
            ));
        }
    }
    Ok(())
}

fn cmd_rollback(paths: &CommonPaths, target_override: Option<&str>) -> Result<(), String> {
    paths.require_writable_esp()?;
    let _state_lock = acquire_state_lock(&paths.state_dir)?;
    let _esp_lock = acquire_esp_lock(&paths.esp_dir)?;
    let mut state = LocalKernelState::load(&paths.state_dir)?;
    let target_id = if let Some(id) = target_override {
        let rec = state
            .generations
            .iter()
            .find(|g| g.id == id)
            .ok_or_else(|| format!("generation '{}' not found", id))?;
        verify_generation_on_esp(&paths.esp_dir, rec)?;
        id.to_string()
    } else if let Some(kg) = state.known_good() {
        // If a staged update exists, roll back to verified known-good.
        // Otherwise pick the newest verified `previous` generation (or fall back to known-good).
        if state.staged().is_some() {
            verify_generation_on_esp(&paths.esp_dir, kg)?;
            kg.id.clone()
        } else {
            let mut prevs: Vec<&GenerationRecord> = state
                .generations
                .iter()
                .filter(|g| g.role == GenRole::Previous)
                .collect();
            prevs.sort_by_key(|a| std::cmp::Reverse(a.seq));
            let mut chosen: Option<String> = None;
            for cand in prevs {
                if verify_generation_on_esp(&paths.esp_dir, cand).is_ok() {
                    chosen = Some(cand.id.clone());
                    break;
                }
            }
            match chosen {
                Some(id) => id,
                None => {
                    verify_generation_on_esp(&paths.esp_dir, kg)?;
                    kg.id.clone()
                }
            }
        }
    } else {
        return Err("no rollback target available".to_string());
    };

    for g in &mut state.generations {
        if g.id == target_id {
            g.role = GenRole::KnownGood;
            g.tries = 0;
        } else if g.role == GenRole::KnownGood || g.role == GenRole::Staged {
            g.role = GenRole::Previous;
            g.tries = 0;
        }
    }

    let cfg_text = render_schema_v2_boot_cfg(&state, &target_id, &target_id)?;
    install_boot_config_and_commit_state(paths, &state, &cfg_text, BootTriesAction::Remove)?;

    println!(
        "Rolled back default boot entry to generation {}.",
        target_id
    );
    Ok(())
}

fn run_gc_internal(
    state: &mut LocalKernelState,
    paths: &CommonPaths,
    keep_override: Option<usize>,
) -> Result<Vec<String>, String> {
    paths.require_writable_esp()?;
    let keep = paths.effective_keep_generations(keep_override);
    let cmdline = read_proc_cmdline(paths.cmdline_override.as_deref());
    let running_id = parse_cmdline_kv(&cmdline, "nilix.gen");

    // Sort newest-first to decide which non-protected generations to prune.
    let mut seqs: Vec<(usize, u32)> = state
        .generations
        .iter()
        .enumerate()
        .map(|(idx, g)| (idx, g.seq))
        .collect();
    seqs.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut kept = 0usize;
    let mut remove_ids: Vec<String> = Vec::new();
    for (idx, _) in seqs {
        let g = &state.generations[idx];
        let protected = g.pinned
            || g.role == GenRole::KnownGood
            || g.role == GenRole::Staged
            || running_id.as_deref() == Some(g.id.as_str());
        if protected {
            kept += 1;
            continue;
        }
        if kept < keep {
            kept += 1;
        } else {
            remove_ids.push(g.id.clone());
        }
    }

    // Reclaim orphaned/unindexed generation directories ONLY when a reliable
    // non-empty state index exists on disk, while protecting any generation
    // still referenced by `\loader\nilix.cfg` or `\loader\nilix.cfg.bak`.
    let mut orphan_removed: Vec<String> = Vec::new();
    let mut failed_removals: Vec<String> = Vec::new();
    let has_reliable_index =
        !state.generations.is_empty() && paths.state_dir.join("index.json").is_file();
    if has_reliable_index {
        let cfg_refs = collect_boot_cfg_referenced_gens(&paths.esp_dir)?;
        let gen_root = paths.esp_dir.join("nilix/gen");
        match fs::read_dir(&gen_root) {
            Ok(entries) => {
                for entry_res in entries {
                    let entry = entry_res
                        .map_err(|e| format!("failed iterating {}: {}", gen_root.display(), e))?;
                    let name = match entry.file_name().into_string() {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let name_lower = name.to_ascii_lowercase();
                    let is_indexed = state
                        .generations
                        .iter()
                        .any(|g| g.id.eq_ignore_ascii_case(&name_lower));
                    let is_running = running_id
                        .as_deref()
                        .is_some_and(|r| r.eq_ignore_ascii_case(&name_lower));
                    let is_referenced = cfg_refs.contains(&name_lower);
                    if !is_indexed && !is_running && !is_referenced {
                        let path = entry.path();
                        match fs::remove_dir_all(&path) {
                            Ok(()) => orphan_removed.push(name),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                failed_removals.push(format!(
                                    "{} ({}): {}",
                                    name,
                                    path.display(),
                                    e
                                ));
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("failed reading {}: {}", gen_root.display(), e));
            }
        }

        // Also reclaim orphaned per-generation rootfs snapshot directories
        // (`<state_dir>/gNNNN`) left behind by interrupted updates, under the
        // exact same reliable-index, running-gen, and boot-cfg protections.
        match fs::read_dir(&paths.state_dir) {
            Ok(entries) => {
                for entry_res in entries {
                    let entry = entry_res.map_err(|e| {
                        format!("failed iterating {}: {}", paths.state_dir.display(), e)
                    })?;
                    let name = match entry.file_name().into_string() {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let name_lower = name.to_ascii_lowercase();
                    let is_gen_dir_name = name_lower.len() >= 2
                        && name_lower.starts_with('g')
                        && name_lower[1..].bytes().all(|b| b.is_ascii_digit());
                    if !is_gen_dir_name {
                        continue;
                    }
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let is_indexed = state
                        .generations
                        .iter()
                        .any(|g| g.id.eq_ignore_ascii_case(&name_lower));
                    let is_running = running_id
                        .as_deref()
                        .is_some_and(|r| r.eq_ignore_ascii_case(&name_lower));
                    let is_referenced = cfg_refs.contains(&name_lower);
                    if !is_indexed && !is_running && !is_referenced {
                        match fs::remove_dir_all(&path) {
                            Ok(()) => {
                                if !orphan_removed
                                    .iter()
                                    .any(|r| r.eq_ignore_ascii_case(&name_lower))
                                {
                                    orphan_removed.push(name);
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                failed_removals.push(format!(
                                    "{} ({}): {}",
                                    name,
                                    path.display(),
                                    e
                                ));
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "failed reading {}: {}",
                    paths.state_dir.display(),
                    e
                ));
            }
        }
    }

    if remove_ids.is_empty() {
        if !failed_removals.is_empty() {
            return Err(format!(
                "failed deleting orphan generation directory on ESP: {}",
                failed_removals.join("; ")
            ));
        }
        return Ok(orphan_removed);
    }

    let mut actually_removed: Vec<String> = Vec::new();
    for id in &remove_ids {
        let dir = paths.esp_dir.join("nilix/gen").join(id);
        match fs::remove_dir_all(&dir) {
            Ok(()) => actually_removed.push(id.clone()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                actually_removed.push(id.clone());
            }
            Err(e) => failed_removals.push(format!("{} ({}): {}", id, dir.display(), e)),
        }
    }

    if !actually_removed.is_empty() {
        for id in &actually_removed {
            let _ = fs::remove_dir_all(paths.state_dir.join(id));
        }
        state
            .generations
            .retain(|g| !actually_removed.iter().any(|r| r == &g.id));

        if let Some(kg_id) = state.known_good().map(|g| g.id.clone()) {
            let def_id = state
                .staged()
                .map(|g| g.id.clone())
                .unwrap_or_else(|| kg_id.clone());
            let cfg_text = render_schema_v2_boot_cfg(state, &def_id, &kg_id)?;
            install_boot_config_and_commit_state(
                paths,
                state,
                &cfg_text,
                BootTriesAction::PreserveExisting,
            )?;
        } else {
            state.save(&paths.state_dir)?;
        }
    }

    if !failed_removals.is_empty() {
        return Err(format!(
            "failed deleting generation directory on ESP (kept tracked in state): {}",
            failed_removals.join("; ")
        ));
    }
    actually_removed.extend(orphan_removed);
    Ok(actually_removed)
}

fn cmd_gc(paths: &CommonPaths, keep_override: Option<usize>) -> Result<(), String> {
    paths.require_writable_esp()?;
    let _state_lock = acquire_state_lock(&paths.state_dir)?;
    let _esp_lock = acquire_esp_lock(&paths.esp_dir)?;
    let mut state = LocalKernelState::load(&paths.state_dir)?;
    let removed = run_gc_internal(&mut state, paths, keep_override)?;
    if removed.is_empty() {
        println!(
            "No obsolete generations to reclaim (ESP={} MiB, keep={}).",
            paths.effective_esp_mb(),
            paths.effective_keep_generations(keep_override)
        );
    } else {
        println!("Reclaimed generations: {}", removed.join(", "));
    }
    Ok(())
}

fn cmd_pin(paths: &CommonPaths, target_id: &str, pin: bool) -> Result<(), String> {
    let _state_lock = acquire_state_lock(&paths.state_dir)?;
    let mut state = LocalKernelState::load(&paths.state_dir)?;
    let g = state
        .generations
        .iter_mut()
        .find(|g| g.id == target_id)
        .ok_or_else(|| format!("generation '{}' not found", target_id))?;
    g.pinned = pin;
    state.save(&paths.state_dir)?;
    println!(
        "Generation {} {}.",
        target_id,
        if pin { "pinned" } else { "unpinned" }
    );
    Ok(())
}

fn cmd_channel(paths: &CommonPaths, new_channel: Option<&str>) -> Result<(), String> {
    let _state_lock = if new_channel.is_some() {
        Some(acquire_state_lock(&paths.state_dir)?)
    } else {
        None
    };
    let mut state = LocalKernelState::load(&paths.state_dir)?;
    match new_channel {
        None => {
            println!("{}", state.channel);
            Ok(())
        }
        Some(ch) => {
            if !matches!(ch, "stable" | "rolling" | "nightly" | "pinned") {
                return Err(format!(
                    "invalid channel '{}' (expected stable, rolling, nightly, or pinned)",
                    ch
                ));
            }
            state.channel = ch.to_string();
            state.save(&paths.state_dir)?;
            let keep_gens = paths.effective_keep_generations(None);
            let boot_tries = paths.effective_boot_tries(None);
            let confirm_mode = parse_kernel_toml_confirm_mode(&paths.config_path).unwrap_or("auto");
            let mut toml = format!(
                "# Nilix OS Kernel Channel Configuration\nchannel = \"{}\"\nuserspace_channel = \"{}\"\nkeep_generations = {}\nauto_rollback = true\nboot_tries = {}\nconfirm_mode = \"{}\"\n",
                state.channel, state.userspace_channel, keep_gens, boot_tries, confirm_mode
            );
            if let Some(grace) = parse_kernel_toml_gui_grace_secs(&paths.config_path) {
                toml.push_str(&format!("gui_confirm_grace_secs = {}\n", grace));
            }
            let _ = write_file_synced(&paths.config_path, toml.as_bytes());
            println!("Kernel channel set to '{}'.", ch);
            Ok(())
        }
    }
}

fn migrate_legacy_esp_into_state(
    paths: &CommonPaths,
    state: &mut LocalKernelState,
) -> Result<(), String> {
    if esp_has_managed_layout(&paths.esp_dir)? {
        return Err(format!(
            "refusing legacy migration on {}: ESP already has a managed Schema v2 menu or generation directories",
            paths.esp_dir.display()
        ));
    }
    let legacy_kernel = paths.esp_dir.join("kernel.elf");
    if !legacy_kernel.is_file() {
        return Err(format!(
            "legacy kernel not found at {}",
            legacy_kernel.display()
        ));
    }
    let kbytes = fs::read(&legacy_kernel)
        .map_err(|e| format!("failed reading {}: {}", legacy_kernel.display(), e))?;
    let ksha = to_hex(&Sha256::digest(&kbytes));

    // Extract timeout, root=PARTUUID, and nilix.gui=1 from existing legacy nilix.cfg if present.
    let legacy_cfg_path = paths.esp_dir.join("loader/nilix.cfg");
    if let Ok(legacy_cfg) = fs::read_to_string(&legacy_cfg_path) {
        let mut saw_cmdline = false;
        for line in legacy_cfg.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("timeout ") {
                if let Ok(secs) = rest.trim().parse::<u32>() {
                    state.timeout_secs = secs.min(60);
                }
            } else if !saw_cmdline {
                if let Some(rest) = trimmed.strip_prefix("cmdline ") {
                    if let Some(uuid) = parse_cmdline_kv(rest, "root=PARTUUID") {
                        state.root_partuuid = uuid;
                    }
                    if rest.contains("nilix.gui=1") && !state.base_cmdline.contains("nilix.gui=1") {
                        state.base_cmdline.push_str(" nilix.gui=1");
                    }
                    saw_cmdline = true;
                }
            }
        }
    }

    let gen_id = "g0001".to_string();
    let gen_root = paths.esp_dir.join("nilix/gen");
    let gen_dir = gen_root.join(&gen_id);
    let fallback_kernel = paths.esp_dir.join("nilix/fallback/kernel.elf");
    let mut created_gen_dir = false;
    let mut created_fallback = false;
    let mut next_state = state.clone();

    let res = (|| -> Result<(), String> {
        fs::create_dir_all(&gen_root)
            .map_err(|e| format!("failed creating {}: {}", gen_root.display(), e))?;
        fs::create_dir(&gen_dir).map_err(|e| {
            format!(
                "refusing to overwrite existing generation directory {}: {}",
                gen_dir.display(),
                e
            )
        })?;
        created_gen_dir = true;

        copy_and_verify_sha256(&kbytes, &gen_dir.join("kernel.elf"), &ksha)?;

        if !fallback_kernel.is_file() {
            created_fallback = true;
            copy_and_verify_sha256(&kbytes, &fallback_kernel, &ksha)?;
        }

        next_state.generations.push(GenerationRecord {
            id: gen_id.clone(),
            seq: 1,
            version: "legacy-migrated".to_string(),
            channel: next_state.channel.clone(),
            role: GenRole::KnownGood,
            kernel_sha256: ksha,
            initramfs_sha256: None,
            bootinfo_version: EXPECTED_BOOTINFO_VERSION,
            kernel_abi_level: 14,
            tries: 0,
            pinned: false,
            published_at: String::new(),
            core_files: BTreeMap::new(),
        });
        next_state.next_gen_seq = 2;

        let cfg_text = render_schema_v2_boot_cfg(&next_state, &gen_id, &gen_id)?;
        install_boot_config_and_commit_state(
            paths,
            &next_state,
            &cfg_text,
            BootTriesAction::Remove,
        )?;
        Ok(())
    })();

    if let Err(e) = res {
        // Clean up any partial migration artifacts so retries are never blocked
        // by `esp_has_managed_layout`.
        if created_gen_dir {
            let _ = fs::remove_dir_all(&gen_dir);
        }
        if created_fallback {
            let _ = fs::remove_file(&fallback_kernel);
        }
        return Err(e);
    }

    *state = next_state;
    Ok(())
}

fn cmd_migrate(paths: &CommonPaths) -> Result<(), String> {
    paths.require_writable_esp()?;
    let _state_lock = acquire_state_lock(&paths.state_dir)?;
    let _esp_lock = acquire_esp_lock(&paths.esp_dir)?;
    let mut state = LocalKernelState::load(&paths.state_dir)?;
    if !state.generations.is_empty() {
        println!(
            "Already migrated ({} generations managed).",
            state.generations.len()
        );
        return Ok(());
    }
    migrate_legacy_esp_into_state(paths, &mut state)?;
    println!("Migrated legacy \\kernel.elf into managed generation g0001 (known-good).");
    Ok(())
}

fn print_kernel_usage() {
    println!(
        "Usage: nilixctl kernel <subcommand> [options]\n\
         \n\
         Subcommands:\n\
           list                                   List managed kernel generations\n\
           status                                 Show active, known-good, staged, and rollback status\n\
           update --index <path|url> [options]    Verify Ed25519 signature & stage new .nkpkg.tar.zst\n\
           confirm [--gen ID] [--rollback-from ID] [--auto] [--gui-grace-secs N]\n\
                                Promote staged gen to known-good (or taint failed rollback)\n\
           rollback [gen_id]                      Switch default boot entry back to known-good / gen_id\n\
           gc [--keep N]                          Reclaim obsolete generations (respects ESP size & pins)\n\
           pin <gen_id> | unpin <gen_id>          Protect or unprotect a generation from GC\n\
           channel [set <stable|rolling|nightly|pinned>]\n\
           migrate                                Migrate legacy \\kernel.elf ESP to Schema v2 g0001\n\
         \n\
         Common options:\n\
           --esp DIR            ESP mount path (default: auto-detect /boot/efi)\n\
           --state DIR          State directory (default: /var/lib/nilix/generations)\n\
           --keys DIR           Trusted pubkey directory (default: /etc/nilix/keys)\n\
           --config PATH        Kernel policy file (default: /etc/nilix/kernel.toml)\n\
           --key PATH           Explicit Ed25519 pubkey file (e.g. dev.pub)\n\
           --esp-mb N           Override detected ESP size in MiB (for testing)\n\
           --cmdline STR        Override /proc/cmdline (for testing)"
    );
}

pub fn run_kernel_cli(args: &[String]) -> i32 {
    let Some(subcmd) = args.first().map(String::as_str) else {
        print_kernel_usage();
        return 2;
    };
    if matches!(subcmd, "-h" | "--help" | "help") {
        print_kernel_usage();
        return 0;
    }

    let mut paths = CommonPaths::default_detected();
    let mut index_src: Option<String> = None;
    let mut sig_src: Option<String> = None;
    let mut explicit_pkg: Option<PathBuf> = None;
    let mut explicit_key: Option<PathBuf> = None;
    let mut channel_override: Option<String> = None;
    let mut tries_override: Option<u8> = None;
    let mut allow_downgrade = false;
    let mut keep_override: Option<usize> = None;
    let mut gen_override: Option<String> = None;
    let mut rollback_override: Option<String> = None;
    let mut auto_confirm = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--esp" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    paths.esp_dir = PathBuf::from(v);
                    paths.esp_explicit = true;
                } else {
                    eprintln!("nilixctl kernel: --esp requires a path");
                    return 2;
                }
            }
            "--config" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    paths.config_path = PathBuf::from(v);
                } else {
                    eprintln!("nilixctl kernel: --config requires a path");
                    return 2;
                }
            }
            "--state" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    paths.state_dir = PathBuf::from(v);
                } else {
                    eprintln!("nilixctl kernel: --state requires a path");
                    return 2;
                }
            }
            "--keys" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    paths.keys_dir = PathBuf::from(v);
                } else {
                    eprintln!("nilixctl kernel: --keys requires a path");
                    return 2;
                }
            }
            "--key" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    explicit_key = Some(PathBuf::from(v));
                } else {
                    eprintln!("nilixctl kernel: --key requires a path");
                    return 2;
                }
            }
            "--esp-mb" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                    Some(n) if n > 0 => paths.esp_mb_override = Some(n),
                    _ => {
                        eprintln!("nilixctl kernel: --esp-mb requires a positive integer");
                        return 2;
                    }
                }
            }
            "--cmdline" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    paths.cmdline_override = Some(v.clone());
                } else {
                    eprintln!("nilixctl kernel: --cmdline requires a value");
                    return 2;
                }
            }
            "--index" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    index_src = Some(v.clone());
                } else {
                    eprintln!("nilixctl kernel: --index requires a path or URL");
                    return 2;
                }
            }
            "--sig" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    sig_src = Some(v.clone());
                } else {
                    eprintln!("nilixctl kernel: --sig requires a path or URL");
                    return 2;
                }
            }
            "--package" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    explicit_pkg = Some(PathBuf::from(v));
                } else {
                    eprintln!("nilixctl kernel: --package requires a path");
                    return 2;
                }
            }
            "--channel" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    channel_override = Some(v.clone());
                } else {
                    eprintln!("nilixctl kernel: --channel requires a value");
                    return 2;
                }
            }
            "--tries" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u8>().ok()) {
                    Some(t) if (1..=9).contains(&t) => tries_override = Some(t),
                    _ => {
                        eprintln!("nilixctl kernel: --tries must be 1..=9");
                        return 2;
                    }
                }
            }
            "--allow-downgrade" => allow_downgrade = true,
            "--keep" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(k) if k >= 1 => keep_override = Some(k),
                    _ => {
                        eprintln!("nilixctl kernel: --keep requires >= 1");
                        return 2;
                    }
                }
            }
            "--gen" => {
                i += 1;
                gen_override = args.get(i).cloned();
            }
            "--rollback-from" => {
                i += 1;
                rollback_override = args.get(i).cloned();
            }
            "--auto" => auto_confirm = true,
            "--gui-grace-secs" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                    Some(secs) if secs <= 60 => paths.gui_grace_secs_override = Some(secs),
                    _ => {
                        eprintln!("nilixctl kernel: --gui-grace-secs must be 0..=60");
                        return 2;
                    }
                }
            }
            other if !other.starts_with('-') => positional.push(other.to_string()),
            other => {
                eprintln!("nilixctl kernel: unknown option '{}'", other);
                return 2;
            }
        }
        i += 1;
    }

    let res = match subcmd {
        "list" => cmd_list(&paths),
        "status" => cmd_status(&paths),
        "update" => match index_src.as_deref() {
            Some(idx) => {
                let effective_tries = paths.effective_boot_tries(tries_override);
                cmd_update(
                    &paths,
                    idx,
                    sig_src.as_deref(),
                    explicit_pkg.as_deref(),
                    explicit_key.as_deref(),
                    channel_override.as_deref(),
                    effective_tries,
                    allow_downgrade,
                )
            }
            None => Err("update requires --index <path|url>".to_string()),
        },
        "confirm" => cmd_confirm(
            &paths,
            gen_override.as_deref(),
            rollback_override.as_deref(),
            auto_confirm,
        ),
        "rollback" => cmd_rollback(&paths, positional.first().map(String::as_str)),
        "gc" => cmd_gc(&paths, keep_override),
        "pin" => match positional.first().map(String::as_str) {
            Some(id) => cmd_pin(&paths, id, true),
            None => Err("pin requires <gen_id>".to_string()),
        },
        "unpin" => match positional.first().map(String::as_str) {
            Some(id) => cmd_pin(&paths, id, false),
            None => Err("unpin requires <gen_id>".to_string()),
        },
        "channel" => match positional.first().map(String::as_str) {
            None => cmd_channel(&paths, None),
            Some("set") => match positional.get(1).map(String::as_str) {
                Some(ch) => cmd_channel(&paths, Some(ch)),
                None => Err("channel set requires <stable|rolling|nightly|pinned>".to_string()),
            },
            Some(ch) => cmd_channel(&paths, Some(ch)),
        },
        "migrate" => cmd_migrate(&paths),
        other => Err(format!("unknown kernel subcommand '{}'", other)),
    };

    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("nilixctl kernel: error: {}", e);
            1
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ActiveKernelInfo {
    pub generation_id: String,
    pub version: String,
    pub kernel_sha256: String,
    pub kernel_abi_level: u64,
}

pub(crate) fn read_active_kernel_info(state_dir: &Path) -> Option<ActiveKernelInfo> {
    let idx_path = state_dir.join("index.json");
    if !idx_path.is_file() {
        return None;
    }
    let state = LocalKernelState::load(state_dir).ok()?;
    let active = state
        .generations
        .iter()
        .find(|g| g.role == GenRole::Staged)
        .or_else(|| state.known_good())
        .or_else(|| state.generations.last())?;
    Some(ActiveKernelInfo {
        generation_id: active.id.clone(),
        version: active.version.clone(),
        kernel_sha256: active.kernel_sha256.clone(),
        kernel_abi_level: active.kernel_abi_level,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BootCmdlineSyncResult {
    Synced,
    PendingNoEsp,
}

pub(crate) fn sync_kernel_channels(
    state_dir: &Path,
    kernel_channel: &str,
    userspace_channel: &str,
) -> Result<bool, String> {
    let _state_lock = acquire_state_lock(state_dir)?;
    let mut state = LocalKernelState::load(state_dir)?;
    let mut changed = false;
    if state.channel != kernel_channel {
        state.channel = kernel_channel.to_string();
        changed = true;
    }
    if state.userspace_channel != userspace_channel {
        state.userspace_channel = userspace_channel.to_string();
        changed = true;
    }
    if !changed {
        return Ok(false);
    }
    state.save(state_dir)?;
    Ok(true)
}

pub(crate) fn preflight_boot_sync(
    state_dir: &Path,
    esp_dir: Option<&Path>,
    esp_explicit: bool,
    check_proc_mounts: bool,
    boot_cmdline_sync_needed: bool,
) -> Result<(), String> {
    // Acquire state lock and validate index parseability up front before any
    // package or overlay mutations run.
    let _state_lock = acquire_state_lock(state_dir)?;
    let state = LocalKernelState::load(state_dir)?;

    if !esp_explicit && !boot_cmdline_sync_needed {
        return Ok(());
    }
    let Some(esp) = esp_dir else {
        return Ok(());
    };
    let has_esp_layout = esp.join("loader/nilix.cfg").is_file() || esp.join("EFI").is_dir();
    if !has_esp_layout {
        if esp_explicit {
            return Err(format!(
                "explicit --esp {} does not look like a Nilix ESP (missing loader/nilix.cfg and EFI/)",
                esp.display()
            ));
        }
        return Ok(());
    }
    let paths = CommonPaths {
        esp_dir: esp.to_path_buf(),
        esp_explicit: !check_proc_mounts,
        state_dir: state_dir.to_path_buf(),
        keys_dir: PathBuf::from(DEFAULT_KEYS_DIR),
        config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
        esp_mb_override: None,
        cmdline_override: None,
        proc_root_override: None,
        gui_startup_wait_secs_override: None,
        gui_grace_secs_override: None,
    };
    if let Err(err) = paths.require_writable_esp() {
        if esp_explicit {
            return Err(err);
        }
        return Ok(());
    }
    // Verify actual write access to the ESP loader directory even when
    // `--esp` was explicitly supplied (catches read-only mounts/directories).
    let _esp_lock = match acquire_esp_lock(esp) {
        Ok(guard) => guard,
        Err(err) => {
            if esp_explicit {
                return Err(format!("ESP at {} is not writable: {}", esp.display(), err));
            }
            return Ok(());
        }
    };
    // When boot cmdline sync will run against a writable managed Schema v2 ESP,
    // refuse a missing/empty generation index before mutating packages or files.
    if boot_cmdline_sync_needed && state.generations.is_empty() && esp_has_managed_layout(esp)? {
        return Err(format!(
            "refusing boot cmdline sync on {}: ESP already has a managed Schema v2 menu or generation directories, but state index in {} is missing/empty",
            esp.display(),
            state_dir.display()
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_boot_cmdline_append(
    state_dir: &Path,
    esp_dir: Option<&Path>,
    esp_explicit: bool,
    check_proc_mounts: bool,
    prev_tokens: &[String],
    next_tokens: &[String],
    kernel_channel: &str,
    userspace_channel: &str,
    force_reconcile: bool,
) -> Result<BootCmdlineSyncResult, String> {
    let Some(esp) = esp_dir else {
        return Ok(BootCmdlineSyncResult::PendingNoEsp);
    };
    let has_esp_layout = esp.join("loader/nilix.cfg").is_file() || esp.join("EFI").is_dir();
    if !has_esp_layout {
        if esp_explicit {
            return Err(format!(
                "explicit --esp {} does not look like a Nilix ESP (missing loader/nilix.cfg and EFI/)",
                esp.display()
            ));
        }
        return Ok(BootCmdlineSyncResult::PendingNoEsp);
    }

    let paths = CommonPaths {
        esp_dir: esp.to_path_buf(),
        esp_explicit: !check_proc_mounts,
        state_dir: state_dir.to_path_buf(),
        keys_dir: PathBuf::from(DEFAULT_KEYS_DIR),
        config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
        esp_mb_override: None,
        cmdline_override: None,
        proc_root_override: None,
        gui_startup_wait_secs_override: None,
        gui_grace_secs_override: None,
    };
    if let Err(err) = paths.require_writable_esp() {
        if esp_explicit {
            return Err(err);
        }
        return Ok(BootCmdlineSyncResult::PendingNoEsp);
    }

    // Acquire locks in canonical state-then-ESP order to serialize with
    // `kernel update`, `confirm`, `rollback`, `gc`, `channel`, and `migrate`.
    let _state_lock = acquire_state_lock(state_dir)?;
    let _esp_lock = match acquire_esp_lock(esp) {
        Ok(guard) => guard,
        Err(err) => {
            if esp_explicit {
                return Err(err);
            }
            return Ok(BootCmdlineSyncResult::PendingNoEsp);
        }
    };
    let mut state = LocalKernelState::load(state_dir)?;
    let mut migrated = false;

    if state.generations.is_empty() {
        state.channel = kernel_channel.to_string();
        state.userspace_channel = userspace_channel.to_string();
        if esp_has_managed_layout(esp)? {
            return Err(format!(
                "refusing boot cmdline sync on {}: ESP already has a managed Schema v2 menu or generation directories, but state index in {} is missing/empty",
                esp.display(),
                state_dir.display()
            ));
        }
        if esp.join("kernel.elf").is_file() {
            migrate_legacy_esp_into_state(&paths, &mut state)?;
            migrated = true;
        } else {
            return Ok(BootCmdlineSyncResult::PendingNoEsp);
        }
    }

    let next_set: BTreeSet<&str> = next_tokens.iter().map(String::as_str).collect();
    let prev_set: BTreeSet<&str> = prev_tokens.iter().map(String::as_str).collect();

    let mut updated_tokens: Vec<String> = Vec::new();
    for tok in state.base_cmdline.split_ascii_whitespace() {
        if prev_set.contains(tok) && !next_set.contains(tok) {
            continue;
        }
        if !updated_tokens.iter().any(|existing| existing == tok) {
            updated_tokens.push(tok.to_string());
        }
    }
    for tok in next_tokens {
        if !updated_tokens.iter().any(|existing| existing == tok) {
            updated_tokens.push(tok.clone());
        }
    }
    let new_base = updated_tokens.join(" ");
    let base_changed = new_base != state.base_cmdline;
    let channel_changed =
        state.channel != kernel_channel || state.userspace_channel != userspace_channel;
    state.base_cmdline = new_base;
    state.channel = kernel_channel.to_string();
    state.userspace_channel = userspace_channel.to_string();

    let known_good_id = state
        .known_good()
        .map(|g| g.id.clone())
        .or_else(|| state.generations.first().map(|g| g.id.clone()));
    let default_id = state
        .generations
        .iter()
        .find(|g| g.role == GenRole::Staged)
        .map(|g| g.id.clone())
        .or_else(|| known_good_id.clone());

    let (Some(def_id), Some(kg_id)) = (&default_id, &known_good_id) else {
        return Ok(BootCmdlineSyncResult::PendingNoEsp);
    };
    let cfg_text = render_schema_v2_boot_cfg(&state, def_id, kg_id)?;
    let existing_cfg = fs::read_to_string(esp.join("loader/nilix.cfg")).ok();
    let cfg_differs = existing_cfg.as_deref() != Some(cfg_text.as_str());

    if !base_changed && !channel_changed && !cfg_differs && !migrated && !force_reconcile {
        return Ok(BootCmdlineSyncResult::Synced);
    }

    install_boot_config_and_commit_state(
        &paths,
        &state,
        &cfg_text,
        BootTriesAction::PreserveExisting,
    )?;
    Ok(BootCmdlineSyncResult::Synced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_generations_matches_esp_policy() {
        assert_eq!(keep_generations_for_esp_mb(36), 2);
        assert_eq!(keep_generations_for_esp_mb(48), 2);
        assert_eq!(keep_generations_for_esp_mb(127), 2);
        assert_eq!(keep_generations_for_esp_mb(128), 3);
        assert_eq!(keep_generations_for_esp_mb(255), 3);
        assert_eq!(keep_generations_for_esp_mb(256), 5);
        assert_eq!(keep_generations_for_esp_mb(512), 5);
    }

    #[test]
    fn json_parser_roundtrips_and_rejects_malformed() {
        let v = JsonParser::parse(r#"{"a": 42, "b": "hi\n", "c": [true, false, null]}"#).unwrap();
        let obj = v.as_obj().unwrap();
        assert_eq!(obj.get("a").and_then(JsonVal::as_u64), Some(42));
        assert_eq!(obj.get("b").and_then(JsonVal::as_str), Some("hi\n"));
        assert!(JsonParser::parse(r#"{"a": 1} trailing"#).is_err());
        assert!(JsonParser::parse(r#"{"unterminated": "#).is_err());
    }

    #[test]
    fn tar_path_validation_blocks_traversal_and_abs() {
        assert!(validate_tar_member_path("/etc/passwd").is_err());
        assert!(validate_tar_member_path("boot/../../evil").is_err());
        assert!(validate_tar_member_path("boot\\kernel.elf").is_err());
        assert_eq!(
            validate_tar_member_path("./boot/kernel.elf").unwrap(),
            "boot/kernel.elf"
        );
    }

    #[test]
    fn iso8601_utc_parser_handles_valid_and_invalid() {
        assert_eq!(parse_iso8601_utc_epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_utc_epoch("2026-12-16T12:00:00Z"),
            Some(1_797_422_400)
        );
        assert!(parse_iso8601_utc_epoch("2026-12-16").is_none());
        assert!(parse_iso8601_utc_epoch("2026-13-01T00:00:00Z").is_none());
    }

    #[test]
    fn gc_honors_esp_budget_and_protects_known_good_staged_and_pinned() {
        let base = std::env::temp_dir().join(format!("nilixctl-gc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let esp = base.join("esp");
        let state_dir = base.join("state");
        fs::create_dir_all(esp.join("loader")).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let mut st = LocalKernelState::default_empty();
        for seq in 1..=6u32 {
            let id = format!("g{:04}", seq);
            let dir = esp.join("nilix/gen").join(&id);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("kernel.elf"), b"dummy").unwrap();
            let role = match seq {
                5 => GenRole::KnownGood,
                6 => GenRole::Staged,
                _ => GenRole::Previous,
            };
            st.generations.push(GenerationRecord {
                id,
                seq,
                version: format!("1.5.0+rolling.{}", seq),
                channel: "rolling".to_string(),
                role,
                kernel_sha256: "a".repeat(64),
                initramfs_sha256: None,
                bootinfo_version: 4,
                kernel_abi_level: 14,
                tries: if seq == 6 { 3 } else { 0 },
                pinned: seq == 1, // g0001 explicitly pinned!
                published_at: "2026-12-16T00:00:00Z".to_string(),
                core_files: BTreeMap::new(),
            });
        }
        st.next_gen_seq = 7;

        // Pre-seed a decremented boot-tries.cfg (g0006 0) to verify GC preserves it!
        let tries_file = esp.join("loader/boot-tries.cfg");
        fs::write(&tries_file, "g0006 0\n").unwrap();

        // Legacy 48 MiB ESP -> keep=2: g0006(staged), g0005(known-good), g0001(pinned) all protected!
        let paths = CommonPaths {
            esp_dir: esp.clone(),
            esp_explicit: true,
            state_dir: state_dir.clone(),
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(48),
            cmdline_override: Some("nilix.gen=g0005".to_string()),
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        let removed = run_gc_internal(&mut st, &paths, None).unwrap();
        assert_eq!(removed, vec!["g0004", "g0003", "g0002"]);
        let remaining: Vec<&str> = st.generations.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(remaining, vec!["g0001", "g0005", "g0006"]);
        assert!(esp.join("nilix/gen/g0001/kernel.elf").is_file());
        assert!(!esp.join("nilix/gen/g0002").exists());

        // GC must NEVER clobber the bootloader's decremented boot-tries.cfg!
        assert_eq!(fs::read_to_string(&tries_file).unwrap(), "g0006 0\n");

        let cfg = fs::read_to_string(esp.join("loader/nilix.cfg")).unwrap();
        assert!(cfg.contains("schema 2"));
        assert!(cfg.contains("default g0006"));
        assert!(cfg.contains("known_good g0005"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fat32_statvfs_nominal_rounding_and_kernel_toml_policy() {
        // Formatted 256 MiB FAT32 reports ~251-254 MiB data clusters -> keep=5.
        assert_eq!(
            keep_generations_for_esp_mb(nominal_esp_mb_from_statvfs_bytes(251 * 1024 * 1024)),
            5
        );
        // Formatted 128 MiB FAT32 reports ~126 MiB -> keep=3.
        assert_eq!(
            keep_generations_for_esp_mb(nominal_esp_mb_from_statvfs_bytes(126 * 1024 * 1024)),
            3
        );
        // Custom 120 MiB FAT32 reports ~119 MiB -> stays < 128 MiB -> keep=2!
        assert_eq!(
            keep_generations_for_esp_mb(nominal_esp_mb_from_statvfs_bytes(119 * 1024 * 1024)),
            2
        );
        // Formatted 48 MiB FAT32 reports ~47 MiB -> keep=2.
        assert_eq!(
            keep_generations_for_esp_mb(nominal_esp_mb_from_statvfs_bytes(47 * 1024 * 1024)),
            2
        );

        let base = std::env::temp_dir().join(format!("nilixctl-toml-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let toml_path = base.join("kernel.toml");
        fs::write(
            &toml_path,
            "# policy\nchannel = \"rolling\"\nkeep_generations = 5 # nominal 256 MiB\nboot_tries = 1\nconfirm_mode = \"manual\"\ngui_confirm_grace_secs = 15\n",
        )
        .unwrap();
        assert_eq!(parse_kernel_toml_keep_generations(&toml_path), Some(5));
        assert_eq!(parse_kernel_toml_boot_tries(&toml_path), Some(1));
        assert_eq!(parse_kernel_toml_confirm_mode(&toml_path), Some("manual"));
        assert_eq!(parse_kernel_toml_gui_grace_secs(&toml_path), Some(15));
        let paths = CommonPaths {
            esp_dir: base.clone(),
            esp_explicit: true,
            state_dir: base.clone(),
            keys_dir: base.clone(),
            config_path: toml_path.clone(),
            esp_mb_override: None,
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        assert_eq!(paths.effective_keep_generations(None), 5);
        assert_eq!(paths.effective_keep_generations(Some(2)), 2);
        assert_eq!(paths.effective_boot_tries(None), 1);
        assert_eq!(paths.effective_boot_tries(Some(4)), 4);
        assert_eq!(paths.effective_confirm_mode(""), "manual");
        assert_eq!(paths.effective_gui_grace_secs(), 15);

        // Changing channel must preserve keep_generations, boot_tries, confirm_mode, and gui_confirm_grace_secs.
        cmd_channel(&paths, Some("stable")).unwrap();
        let updated_toml = fs::read_to_string(&toml_path).unwrap();
        assert!(updated_toml.contains("channel = \"stable\""));
        assert!(updated_toml.contains("keep_generations = 5"));
        assert!(updated_toml.contains("boot_tries = 1"));
        assert!(updated_toml.contains("confirm_mode = \"manual\""));
        assert!(updated_toml.contains("gui_confirm_grace_secs = 15"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn join_relative_url_handles_remote_indexes_and_blocks_traversal() {
        assert_eq!(
            join_relative_url(
                "https://mirror.nilix.org/kernels/rolling/index.json",
                "nilix-kernel-1.5.0.nkpkg.tar.zst"
            )
            .unwrap(),
            "https://mirror.nilix.org/kernels/rolling/nilix-kernel-1.5.0.nkpkg.tar.zst"
        );
        assert_eq!(
            join_relative_url(
                "https://mirror.nilix.org/kernels/rolling/index.json?v=1",
                "./pkg/k.nkpkg.tar.zst"
            )
            .unwrap(),
            "https://mirror.nilix.org/kernels/rolling/pkg/k.nkpkg.tar.zst"
        );
        assert_eq!(
            join_relative_url(
                "https://mirror.nilix.org/kernels/rolling/index.json",
                "/pool/k.nkpkg.tar.zst"
            )
            .unwrap(),
            "https://mirror.nilix.org/pool/k.nkpkg.tar.zst"
        );
        assert_eq!(
            join_relative_url(
                "https://mirror.nilix.org/kernels/rolling/index.json",
                "https://cdn.nilix.org/k.nkpkg.tar.zst"
            )
            .unwrap(),
            "https://cdn.nilix.org/k.nkpkg.tar.zst"
        );
        assert!(join_relative_url(
            "https://mirror.nilix.org/kernels/rolling/index.json",
            "../secret.nkpkg.tar.zst"
        )
        .is_err());
        assert_eq!(
            derive_sig_location("https://mirror.nilix.org/rolling/index.json?token=1"),
            "https://mirror.nilix.org/rolling/index.json.sig?token=1"
        );
    }

    #[test]
    fn implicit_unmounted_esp_is_rejected_and_proc_mounts_checked() {
        let base = std::env::temp_dir().join(format!("nilixctl-esp-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let unmounted = base.join("boot/efi");
        fs::create_dir_all(&unmounted).unwrap();
        let paths = CommonPaths {
            esp_dir: unmounted.clone(),
            esp_explicit: false,
            state_dir: base.join("state"),
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: None,
            cmdline_override: Some("nilix.gen=g0002".to_string()),
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        assert!(paths.require_writable_esp().is_err());
        assert!(cmd_confirm(&paths, Some("g0002"), None, false).is_err());
        assert!(!unmounted.join("loader").exists());

        let mounts_rw =
            "/dev/vda2 / ext3 rw,relatime 0 0\n/dev/vda1 /boot/efi vfat rw,umask=0077 0 0\n";
        let mounts_ro = "/dev/vda1 /boot/efi vfat ro,umask=0077 0 0\n";
        assert!(proc_mounts_has_writable_esp(
            Path::new("/boot/efi"),
            mounts_rw
        ));
        assert!(!proc_mounts_has_writable_esp(
            Path::new("/boot/efi"),
            mounts_ro
        ));
        assert!(!proc_mounts_has_writable_esp(
            Path::new("/boot/efi"),
            "/dev/vda2 / ext3 rw 0 0\n"
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn confirm_does_not_promote_previous_generation_or_clear_staged_tries() {
        let base =
            std::env::temp_dir().join(format!("nilixctl-prev-confirm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let esp = base.join("esp");
        let state_dir = base.join("state");
        fs::create_dir_all(esp.join("loader")).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let mut st = LocalKernelState::default_empty();
        for (seq, role, tries) in [
            (1, GenRole::Previous, 0),
            (2, GenRole::KnownGood, 0),
            (3, GenRole::Staged, 2),
        ] {
            let id = format!("g{:04}", seq);
            st.generations.push(GenerationRecord {
                id,
                seq,
                version: format!("1.5.0.{}", seq),
                channel: "rolling".to_string(),
                role,
                kernel_sha256: "a".repeat(64),
                initramfs_sha256: None,
                bootinfo_version: 4,
                kernel_abi_level: 14,
                tries,
                pinned: false,
                published_at: "2026-12-16T00:00:00Z".to_string(),
                core_files: BTreeMap::new(),
            });
        }
        st.next_gen_seq = 4;
        st.save(&state_dir).unwrap();
        let tries_path = esp.join("loader/boot-tries.cfg");
        fs::write(&tries_path, "g0003 2\n").unwrap();

        let paths = CommonPaths {
            esp_dir: esp.clone(),
            esp_explicit: true,
            state_dir: state_dir.clone(),
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: Some("nilix.gen=g0001".to_string()),
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        cmd_confirm(&paths, None, None, false).unwrap();

        // Roles and active staged boot-tries.cfg must remain untouched!
        let reloaded = LocalKernelState::load(&state_dir).unwrap();
        assert_eq!(reloaded.generations[0].role, GenRole::Previous);
        assert_eq!(reloaded.generations[1].role, GenRole::KnownGood);
        assert_eq!(reloaded.generations[2].role, GenRole::Staged);
        assert_eq!(fs::read_to_string(&tries_path).unwrap(), "g0003 2\n");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn legacy_esp_auto_migrates_preserving_uuid_and_gui() {
        let base = std::env::temp_dir().join(format!("nilixctl-legacy-mig-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let esp = base.join("esp");
        let state_dir = base.join("state");
        fs::create_dir_all(esp.join("loader")).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(esp.join("kernel.elf"), b"\x7fELFlegacy-kernel-bytes").unwrap();
        fs::write(
            esp.join("loader/nilix.cfg"),
            "timeout 3\ndefault 0\nentry Nilix\n    kernel \\kernel.elf\n    cmdline console=ttyS0 selftest=0 root=PARTUUID=deadbeef-1111-2222-3333-444455556666 init=/mnt/sbin/nilix-init nilix.gui=1\n",
        )
        .unwrap();

        let paths = CommonPaths {
            esp_dir: esp.clone(),
            esp_explicit: true,
            state_dir: state_dir.clone(),
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        let mut st = LocalKernelState::load(&state_dir).unwrap();
        migrate_legacy_esp_into_state(&paths, &mut st).unwrap();

        assert_eq!(st.root_partuuid, "deadbeef-1111-2222-3333-444455556666");
        assert!(st.base_cmdline.contains("nilix.gui=1"));
        assert_eq!(st.generations.len(), 1);
        assert_eq!(st.generations[0].id, "g0001");
        assert_eq!(st.generations[0].role, GenRole::KnownGood);
        assert!(esp.join("nilix/gen/g0001/kernel.elf").is_file());
        assert!(esp.join("nilix/fallback/kernel.elf").is_file());

        // Once managed, an empty state index must REFUSE re-migration and protect existing gens!
        assert!(esp_has_managed_layout(&esp).unwrap());
        let mut empty_st = LocalKernelState::default_empty();
        assert!(migrate_legacy_esp_into_state(&paths, &mut empty_st).is_err());
        assert!(esp.join("nilix/gen/g0001/kernel.elf").is_file());

        // Rollback confirmation with an empty state directory must fail BEFORE touching ESP!
        let empty_state_dir = base.join("empty-state-confirm");
        fs::create_dir_all(&empty_state_dir).unwrap();
        let orig_cfg = fs::read_to_string(esp.join("loader/nilix.cfg")).unwrap();
        fs::write(esp.join("loader/boot-tries.cfg"), "g0003 0\n").unwrap();
        let bad_confirm_paths = CommonPaths {
            esp_dir: esp.clone(),
            esp_explicit: true,
            state_dir: empty_state_dir,
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        assert!(cmd_confirm(&bad_confirm_paths, Some("g0001"), Some("g0003"), false).is_err());
        assert_eq!(
            fs::read_to_string(esp.join("loader/nilix.cfg")).unwrap(),
            orig_cfg
        );
        assert_eq!(
            fs::read_to_string(esp.join("loader/boot-tries.cfg")).unwrap(),
            "g0003 0\n"
        );

        // Failed legacy migration must clean up partial g0001 + fallback so retries work!
        let retry_esp = base.join("retry-esp");
        fs::create_dir_all(retry_esp.join("loader")).unwrap();
        fs::write(retry_esp.join("kernel.elf"), b"\x7fELFretry-legacy").unwrap();
        let bad_state_file = base.join("blocker-state-file");
        fs::write(&bad_state_file, b"not-a-dir").unwrap();
        let fail_mig_paths = CommonPaths {
            esp_dir: retry_esp.clone(),
            esp_explicit: true,
            state_dir: bad_state_file,
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        let mut retry_st = LocalKernelState::default_empty();
        assert!(migrate_legacy_esp_into_state(&fail_mig_paths, &mut retry_st).is_err());
        assert!(!retry_esp.join("nilix/gen/g0001").exists());
        assert!(!retry_esp.join("nilix/fallback/kernel.elf").exists());
        assert!(!esp_has_managed_layout(&retry_esp).unwrap());
        assert!(retry_st.generations.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rollback_rejects_tainted_and_corrupt_targets_and_confirm_preserves_unrelated_staged() {
        let base = std::env::temp_dir().join(format!("nilixctl-rb-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let esp = base.join("esp");
        let state_dir = base.join("state");
        fs::create_dir_all(esp.join("loader")).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let good_bytes = b"\x7fELFgood-kernel-bytes";
        let good_sha = to_hex(&Sha256::digest(good_bytes));
        let corrupt_bytes = b"\x7fELFcorrupt-kernel-bytes";

        for (id, payload) in [
            ("g0001", corrupt_bytes.as_slice()),
            ("g0002", good_bytes.as_slice()),
            ("g0003", good_bytes.as_slice()),
            ("g0004", corrupt_bytes.as_slice()),
        ] {
            let d = esp.join("nilix/gen").join(id);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("kernel.elf"), payload).unwrap();
        }

        let mut st = LocalKernelState::default_empty();
        st.generations = vec![
            GenerationRecord {
                id: "g0001".to_string(),
                seq: 1,
                version: "1.5.0.1".to_string(),
                channel: "rolling".to_string(),
                role: GenRole::Previous,
                kernel_sha256: good_sha.clone(), // mismatch on disk!
                initramfs_sha256: None,
                bootinfo_version: 4,
                kernel_abi_level: 14,
                tries: 0,
                pinned: false,
                published_at: "2026-12-16T00:00:00Z".to_string(),
                core_files: BTreeMap::new(),
            },
            GenerationRecord {
                id: "g0002".to_string(),
                seq: 2,
                version: "1.5.0.2".to_string(),
                channel: "rolling".to_string(),
                role: GenRole::KnownGood,
                kernel_sha256: good_sha.clone(),
                initramfs_sha256: None,
                bootinfo_version: 4,
                kernel_abi_level: 14,
                tries: 0,
                pinned: false,
                published_at: "2026-12-16T00:00:00Z".to_string(),
                core_files: BTreeMap::new(),
            },
            GenerationRecord {
                id: "g0003".to_string(),
                seq: 3,
                version: "1.5.0.3".to_string(),
                channel: "rolling".to_string(),
                role: GenRole::Staged,
                kernel_sha256: good_sha.clone(),
                initramfs_sha256: None,
                bootinfo_version: 4,
                kernel_abi_level: 14,
                tries: 2,
                pinned: false,
                published_at: "2026-12-16T00:00:00Z".to_string(),
                core_files: BTreeMap::new(),
            },
            GenerationRecord {
                id: "g0004".to_string(),
                seq: 4,
                version: "1.5.0.4".to_string(),
                channel: "rolling".to_string(),
                role: GenRole::Tainted,
                kernel_sha256: to_hex(&Sha256::digest(corrupt_bytes)),
                initramfs_sha256: None,
                bootinfo_version: 4,
                kernel_abi_level: 14,
                tries: 0,
                pinned: false,
                published_at: "2026-12-16T00:00:00Z".to_string(),
                core_files: BTreeMap::new(),
            },
        ];
        st.next_gen_seq = 5;
        st.save(&state_dir).unwrap();
        let tries_path = esp.join("loader/boot-tries.cfg");
        fs::write(&tries_path, "g0003 2\n").unwrap();

        let paths = CommonPaths {
            esp_dir: esp.clone(),
            esp_explicit: true,
            state_dir: state_dir.clone(),
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };

        // 1. Rollback must reject tainted g0004 AND corrupt g0001.
        assert!(cmd_rollback(&paths, Some("g0004")).is_err());
        assert!(cmd_rollback(&paths, Some("g0001")).is_err());

        // 2. Confirming rollback from failed menu choice g0001 must taint g0001
        //    while keeping unrelated staged g0003 as default AND preserving boot-tries.cfg!
        cmd_confirm(&paths, Some("g0002"), Some("g0001"), false).unwrap();
        let st_after = LocalKernelState::load(&state_dir).unwrap();
        assert_eq!(st_after.generations[0].role, GenRole::Tainted);
        assert_eq!(st_after.generations[2].role, GenRole::Staged);
        assert_eq!(fs::read_to_string(&tries_path).unwrap(), "g0003 2\n");
        let cfg = fs::read_to_string(esp.join("loader/nilix.cfg")).unwrap();
        assert!(cfg.contains("default g0003\n"));
        assert!(cfg.contains("known_good g0002\n"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn state_save_failure_leaves_esp_boot_config_untouched() {
        let base = std::env::temp_dir().join(format!("nilixctl-stage-fail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let esp = base.join("esp");
        fs::create_dir_all(esp.join("loader")).unwrap();
        // Use a regular file as state_dir so creating `index.json.tmp` fails deterministically!
        let bad_state_dir = base.join("not-a-dir");
        fs::write(&bad_state_dir, b"blocker").unwrap();

        let orig_cfg = "schema 2\ndefault g0001\nknown_good g0001\n";
        fs::write(esp.join("loader/nilix.cfg"), orig_cfg).unwrap();

        let paths = CommonPaths {
            esp_dir: esp.clone(),
            esp_explicit: true,
            state_dir: bad_state_dir,
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        let st = LocalKernelState::default_empty();
        assert!(install_boot_config_and_commit_state(
            &paths,
            &st,
            "schema 2\ndefault g0002\n",
            BootTriesAction::Write("g0002", 3),
        )
        .is_err());

        // ESP config and tries must be completely untouched!
        assert_eq!(
            fs::read_to_string(esp.join("loader/nilix.cfg")).unwrap(),
            orig_cfg
        );
        assert!(!esp.join("loader/boot-tries.cfg").exists());

        // Also verify bundled EFI staging leaves active BOOTX64.EFI untouched on state failure!
        let efi_dir = esp.join("EFI/BOOT");
        fs::create_dir_all(&efi_dir).unwrap();
        let active_efi = efi_dir.join("BOOTX64.EFI");
        let staged_efi = efi_dir.join("BOOTX64.EFI.new");
        fs::write(&active_efi, b"OLD_EFI_V1").unwrap();
        fs::write(&staged_efi, b"NEW_EFI_V2").unwrap();
        assert!(install_boot_config_and_commit_state_with_efi(
            &paths,
            &st,
            "schema 2\ndefault g0002\n",
            BootTriesAction::Write("g0002", 3),
            Some(&staged_efi),
        )
        .is_err());
        assert_eq!(fs::read(&active_efi).unwrap(), b"OLD_EFI_V1");

        // Verify unreadable snapshot (e.g., directory at EFI path) aborts BEFORE
        // modifying the ESP so rollback never deletes an unreadable active binary.
        let good_state_dir = base.join("good-state");
        fs::create_dir_all(&good_state_dir).unwrap();
        let tries_path = esp.join("loader/boot-tries.cfg");
        let tries_bak = esp.join("loader/boot-tries.cfg.bak");
        fs::write(&tries_path, "g0002 0\n").unwrap();
        fs::write(&tries_bak, "g0002 1\n").unwrap();

        let efi_dir_blocker = base.join("esp-bad-efi");
        fs::create_dir_all(efi_dir_blocker.join("loader")).unwrap();
        fs::create_dir_all(efi_dir_blocker.join("EFI/BOOT/BOOTX64.EFI")).unwrap();
        let staged_efi2 = efi_dir_blocker.join("EFI/BOOT/BOOTX64.EFI.new");
        fs::write(&staged_efi2, b"NEW_EFI").unwrap();
        let bad_efi_paths = CommonPaths {
            esp_dir: efi_dir_blocker.clone(),
            esp_explicit: true,
            state_dir: good_state_dir.clone(),
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        assert!(install_boot_config_and_commit_state_with_efi(
            &bad_efi_paths,
            &st,
            "schema 2\ndefault g0001\n",
            BootTriesAction::Remove,
            Some(&staged_efi2),
        )
        .is_err());
        assert!(efi_dir_blocker.join("EFI/BOOT/BOOTX64.EFI").is_dir());

        // Verify GC with missing/empty state index NEVER deletes generations on ESP!
        let orphan_esp = base.join("esp-orphan");
        fs::create_dir_all(orphan_esp.join("loader")).unwrap();
        fs::create_dir_all(orphan_esp.join("nilix/gen/g0001")).unwrap();
        fs::write(orphan_esp.join("nilix/gen/g0001/kernel.elf"), b"keep-me").unwrap();
        let empty_state_dir = base.join("empty-state");
        fs::create_dir_all(&empty_state_dir).unwrap();
        let mut empty_st = LocalKernelState::default_empty();
        let orphan_paths = CommonPaths {
            esp_dir: orphan_esp.clone(),
            esp_explicit: true,
            state_dir: empty_state_dir,
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: None,
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        let removed_empty = run_gc_internal(&mut empty_st, &orphan_paths, None).unwrap();
        assert!(removed_empty.is_empty());
        assert!(orphan_esp.join("nilix/gen/g0001/kernel.elf").is_file());

        // Verify FAT32 8.3 uppercase directory `G0001` matches lowercase `g0001` in index
        // and is NOT deleted during orphan cleanup, while true orphan `G9999` IS deleted.
        let fat_case_esp = base.join("esp-fat-case");
        fs::create_dir_all(fat_case_esp.join("loader")).unwrap();
        fs::create_dir_all(fat_case_esp.join("nilix/gen/G0001")).unwrap();
        fs::write(
            fat_case_esp.join("nilix/gen/G0001/kernel.elf"),
            b"known-good",
        )
        .unwrap();
        fs::create_dir_all(fat_case_esp.join("nilix/gen/G9999")).unwrap();
        fs::write(fat_case_esp.join("nilix/gen/G9999/kernel.elf"), b"orphan").unwrap();
        let fat_state_dir = base.join("fat-case-state");
        let mut fat_st = LocalKernelState::default_empty();
        fat_st.generations.push(GenerationRecord {
            id: "g0001".to_string(),
            seq: 1,
            version: "1.5.0".to_string(),
            channel: "rolling".to_string(),
            role: GenRole::KnownGood,
            kernel_sha256: "a".repeat(64),
            initramfs_sha256: None,
            bootinfo_version: 4,
            kernel_abi_level: 14,
            tries: 0,
            pinned: false,
            published_at: "2026-12-16T00:00:00Z".to_string(),
            core_files: BTreeMap::new(),
        });
        fat_st.save(&fat_state_dir).unwrap();
        let fat_paths = CommonPaths {
            esp_dir: fat_case_esp.clone(),
            esp_explicit: true,
            state_dir: fat_state_dir,
            keys_dir: base.join("keys"),
            config_path: base.join("kernel.toml"),
            esp_mb_override: Some(256),
            cmdline_override: Some("nilix.gen=g0001".to_string()),
            proc_root_override: None,
            gui_startup_wait_secs_override: None,
            gui_grace_secs_override: None,
        };
        // Also verify orphan per-generation state snapshot (`<state_dir>/g0099/core-bin`)
        // left behind by an interrupted update is reclaimed by GC while indexed `g0001` stays!
        let fat_state_dir_ref = fat_paths.state_dir.clone();
        fs::create_dir_all(fat_state_dir_ref.join("g0001/core-bin")).unwrap();
        fs::write(fat_state_dir_ref.join("g0001/core-bin/nilix-init"), b"keep").unwrap();
        fs::create_dir_all(fat_state_dir_ref.join("g0099/core-bin")).unwrap();
        fs::write(
            fat_state_dir_ref.join("g0099/core-bin/nilix-init"),
            b"orphan",
        )
        .unwrap();
        let removed_case = run_gc_internal(&mut fat_st, &fat_paths, None).unwrap();
        assert!(removed_case.contains(&"G9999".to_string()));
        assert!(removed_case.contains(&"g0099".to_string()));
        assert!(fat_case_esp.join("nilix/gen/G0001/kernel.elf").is_file());
        assert!(!fat_case_esp.join("nilix/gen/G9999").exists());
        assert!(fat_state_dir_ref
            .join("g0001/core-bin/nilix-init")
            .is_file());
        assert!(!fat_state_dir_ref.join("g0099").exists());

        // Verify `restore_esp_boot_state` restores tries + tries.bak + active EFI.
        fs::remove_file(&tries_path).unwrap();
        fs::remove_file(&tries_bak).unwrap();
        fs::write(&active_efi, b"NEW_EFI_V2").unwrap();
        restore_esp_boot_state(
            &esp,
            Some(orig_cfg.as_bytes()),
            Some(b"g0002 0\n"),
            Some(b"g0002 1\n"),
            Some(b"OLD_EFI_V1"),
            true,
        );
        assert_eq!(fs::read_to_string(&tries_path).unwrap(), "g0002 0\n");
        assert_eq!(fs::read_to_string(&tries_bak).unwrap(), "g0002 1\n");
        assert_eq!(fs::read(&active_efi).unwrap(), b"OLD_EFI_V1");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn multikey_rotation_loads_additional_pubkeys() {
        let base = std::env::temp_dir().join(format!("nilixctl-multikey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        fs::write(
            base.join("release-2027.pub"),
            format!("# rotated key\nnilix-ed25519-pub-v1:{}\n", k1),
        )
        .unwrap();
        fs::write(
            base.join("dev.pub"),
            format!("nilix-ed25519-pub-v1:{}\n", k2),
        )
        .unwrap();
        fs::write(base.join("README.md"), "not a key").unwrap();

        let keys = load_trusted_pubkeys(None, &base).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], [0x22; 32]); // dev.pub prioritized before extra *.pub
        assert_eq!(keys[1], [0x11; 32]); // rotated key loaded too
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn confirm_manual_mode_and_gui_compositor_health_gate() {
        let base =
            std::env::temp_dir().join(format!("nilixctl-confirm-gate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let esp = base.join("esp");
        let state_dir = base.join("state");
        let proc_dir = base.join("proc");
        fs::create_dir_all(esp.join("loader")).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&proc_dir).unwrap();

        let mut st = LocalKernelState::default_empty();
        st.generations = vec![
            GenerationRecord {
                id: "g0001".to_string(),
                seq: 1,
                version: "1.5.0.1".to_string(),
                channel: "rolling".to_string(),
                role: GenRole::KnownGood,
                kernel_sha256: "a".repeat(64),
                initramfs_sha256: None,
                bootinfo_version: 4,
                kernel_abi_level: 14,
                tries: 0,
                pinned: false,
                published_at: "2026-12-16T00:00:00Z".to_string(),
                core_files: BTreeMap::new(),
            },
            GenerationRecord {
                id: "g0002".to_string(),
                seq: 2,
                version: "1.5.0.2".to_string(),
                channel: "rolling".to_string(),
                role: GenRole::Staged,
                kernel_sha256: "b".repeat(64),
                initramfs_sha256: None,
                bootinfo_version: 4,
                kernel_abi_level: 14,
                tries: 2,
                pinned: false,
                published_at: "2026-12-16T00:00:00Z".to_string(),
                core_files: BTreeMap::new(),
            },
        ];
        st.next_gen_seq = 3;
        st.save(&state_dir).unwrap();
        let tries_path = esp.join("loader/boot-tries.cfg");
        fs::write(&tries_path, "g0002 2\n").unwrap();

        // 1. confirm_mode = "manual": --auto must skip promotion and preserve tries.
        let toml_path = base.join("kernel.toml");
        fs::write(
            &toml_path,
            "channel = \"rolling\"\nconfirm_mode = \"manual\"\n",
        )
        .unwrap();
        let manual_paths = CommonPaths {
            esp_dir: esp.clone(),
            esp_explicit: true,
            state_dir: state_dir.clone(),
            keys_dir: base.join("keys"),
            config_path: toml_path.clone(),
            esp_mb_override: Some(256),
            cmdline_override: Some("nilix.gen=g0002".to_string()),
            proc_root_override: Some(proc_dir.clone()),
            gui_startup_wait_secs_override: Some(0),
            gui_grace_secs_override: Some(0),
        };
        cmd_confirm(&manual_paths, None, None, true).unwrap();
        let st_mid = LocalKernelState::load(&state_dir).unwrap();
        assert_eq!(st_mid.generations[1].role, GenRole::Staged);
        assert_eq!(fs::read_to_string(&tries_path).unwrap(), "g0002 2\n");

        // 2. confirm_mode = "auto" with nilix.gui=1: missing, zombie compositor, or
        //    seatd/desktop-client-only processes must NOT satisfy the compositor gate!
        fs::write(
            &toml_path,
            "channel = \"rolling\"\nconfirm_mode = \"auto\"\n",
        )
        .unwrap();
        let zombie_pid = proc_dir.join("42");
        fs::create_dir_all(&zombie_pid).unwrap();
        fs::write(zombie_pid.join("comm"), "weston\n").unwrap();
        fs::write(
            zombie_pid.join("status"),
            "Name:\tweston\nState:\tZ (zombie)\n",
        )
        .unwrap();
        let seatd_pid = proc_dir.join("43");
        fs::create_dir_all(&seatd_pid).unwrap();
        fs::write(seatd_pid.join("comm"), "seatd\n").unwrap();
        fs::write(
            seatd_pid.join("status"),
            "Name:\tseatd\nState:\tS (sleeping)\n",
        )
        .unwrap();
        let plasma_pid = proc_dir.join("44");
        fs::create_dir_all(&plasma_pid).unwrap();
        fs::write(plasma_pid.join("comm"), "plasmashell\n").unwrap();
        fs::write(
            plasma_pid.join("status"),
            "Name:\tplasmashell\nState:\tS (sleeping)\n",
        )
        .unwrap();

        let gui_paths = CommonPaths {
            esp_dir: esp.clone(),
            esp_explicit: true,
            state_dir: state_dir.clone(),
            keys_dir: base.join("keys"),
            config_path: toml_path.clone(),
            esp_mb_override: Some(256),
            cmdline_override: Some("nilix.gen=g0002 nilix.gui=1".to_string()),
            proc_root_override: Some(proc_dir.clone()),
            gui_startup_wait_secs_override: Some(0),
            gui_grace_secs_override: Some(0),
        };
        assert!(cmd_confirm(&gui_paths, None, None, true).is_err());
        assert_eq!(
            LocalKernelState::load(&state_dir).unwrap().generations[1].role,
            GenRole::Staged
        );

        // 3. Zero grace_secs must STILL retain bounded startup wait for compositor launch!
        assert_eq!(gui_paths.effective_gui_grace_secs(), 0);
        let default_wait_paths = CommonPaths {
            gui_startup_wait_secs_override: None,
            ..gui_paths
        };
        assert!(default_wait_paths.effective_gui_startup_wait_secs(0) >= 30);

        let delayed_proc = proc_dir.clone();
        let spawner = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            let live_pid = delayed_proc.join("99");
            fs::create_dir_all(&live_pid).unwrap();
            fs::write(live_pid.join("comm"), "weston\n").unwrap();
            fs::write(
                live_pid.join("status"),
                "Name:\tweston\nState:\tS (sleeping)\n",
            )
            .unwrap();
        });
        let wait_paths = CommonPaths {
            gui_startup_wait_secs_override: Some(3),
            ..default_wait_paths
        };
        cmd_confirm(&wait_paths, None, None, true).unwrap();
        spawner.join().unwrap();
        let st_done = LocalKernelState::load(&state_dir).unwrap();
        assert_eq!(st_done.generations[1].role, GenRole::KnownGood);
        assert!(!tries_path.exists());

        let _ = fs::remove_dir_all(&base);
    }

    fn build_ustar_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut hdr = [0u8; 512];
            hdr[0..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..108].copy_from_slice(b"0000755\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
            let csum_oct = format!("{:06o}\0 ", csum);
            hdr[148..156].copy_from_slice(csum_oct.as_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
        out.extend(std::iter::repeat_n(0u8, 1024));
        out
    }

    #[test]
    fn unpack_verifies_core_suite_binaries_and_rejects_undeclared_core() {
        let base = std::env::temp_dir().join(format!("nilixctl-core-pkg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let mut fake_elf = vec![0u8; 64];
        fake_elf[0..4].copy_from_slice(b"\x7fELF");
        fake_elf[4] = 2; // 64-bit
        fake_elf[18..20].copy_from_slice(&[0x3E, 0x00]); // x86_64
        let kern_sha = to_hex(&Sha256::digest(&fake_elf));
        let init_bytes = b"\x7fELF-nilix-init-snapshot";
        let init_sha = to_hex(&Sha256::digest(init_bytes));

        let manifest = format!(
            "{{\"schema_version\":1,\"version\":\"1.6.0\",\"channel\":\"rolling\",\"bootinfo_version\":4,\"kernel_abi_level\":14,\"min_userspace_abi\":12,\"files\":{{\"boot/kernel.elf\":\"{}\",\"core/nilix-init\":\"{}\"}}}}\n",
            kern_sha, init_sha
        );
        let tar = build_ustar_archive(&[
            ("manifest.json", manifest.as_bytes()),
            ("boot/kernel.elf", &fake_elf),
            ("core/nilix-init", init_bytes),
        ]);
        let pkg_path = base.join("good.nkpkg.tar");
        fs::write(&pkg_path, &tar).unwrap();
        let pkg_sha = to_hex(&Sha256::digest(&tar));

        let unpacked = unpack_and_verify_nkpkg(&pkg_path, &pkg_sha).unwrap();
        assert_eq!(unpacked.core_files.len(), 1);
        let (got_bytes, got_sha) = unpacked.core_files.get("nilix-init").unwrap();
        assert_eq!(got_bytes.as_slice(), init_bytes);
        assert_eq!(got_sha, &init_sha);

        // Undeclared core binary must be rejected!
        let bad_tar = build_ustar_archive(&[
            ("manifest.json", manifest.as_bytes()),
            ("boot/kernel.elf", &fake_elf),
            ("core/nilix-init", init_bytes),
            ("core/rogue-bin", b"rogue"),
        ]);
        let bad_pkg = base.join("bad.nkpkg.tar");
        fs::write(&bad_pkg, &bad_tar).unwrap();
        let bad_sha = to_hex(&Sha256::digest(&bad_tar));
        assert!(unpack_and_verify_nkpkg(&bad_pkg, &bad_sha).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
