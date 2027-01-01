// Crash triage system - deduplication and minimization
// Phase 7: CI Integration & Continuous Fuzzing

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const MAX_DISCRIMINATING_CONTEXT_LEN: usize = 256;

macro_rules! klog {
    ($fmt:expr) => { klog($fmt) };
    ($fmt:expr, $($arg:tt)*) => { klog(&alloc::format!($fmt, $($arg)*)) };
}

/// Injectable clock source for deterministic testing and real runtime timestamps.
pub trait TriageClock {
    fn now_unix_secs(&self) -> u64;
}

/// Default wall-clock timestamp provider backed by `SystemTime`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemTriageClock;

impl TriageClock for SystemTriageClock {
    fn now_unix_secs(&self) -> u64 {
        #[cfg(not(target_os = "none"))]
        {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0)
        }
        #[cfg(target_os = "none")]
        {
            0
        }
    }
}

/// Process/guest termination class retained alongside output signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TerminationClass {
    CleanZero,
    ExitCode(i32),
    Signal(i32),
}

impl TerminationClass {
    pub fn from_exit_code(exit_code: i32) -> Self {
        if exit_code == 0 {
            Self::CleanZero
        } else if exit_code < 0 {
            Self::Signal(exit_code.saturating_neg())
        } else if (129..=192).contains(&exit_code) {
            Self::Signal(exit_code - 128)
        } else {
            Self::ExitCode(exit_code)
        }
    }

    pub fn as_label(&self) -> String {
        match self {
            Self::CleanZero => "clean_zero".to_string(),
            Self::ExitCode(code) => alloc::format!("exit:{code}"),
            Self::Signal(sig) => alloc::format!("signal:{sig}"),
        }
    }
}

/// Crash triage system.
pub struct CrashTriageSystem {
    seen_crashes: BTreeMap<CrashSignature, CrashInfo>,
    clock: Box<dyn TriageClock>,
    next_unconfirmed_id: u64,
}

/// Crash signature for deduplication.
///
/// Only confirmed structured crashes (`confirmed == true`, meaning a known
/// non-`Unknown` crash type paired with a non-empty panic message or non-zero
/// parsed stack-frame hash) are eligible to collapse into duplicate buckets.
/// Low-information / unclassified observations retain their termination class
/// and bounded discriminating context and remain unconfirmed so unrelated
/// crashes never collapse into a single empty-message + zero-hash bucket.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CrashSignature {
    pub crash_type: CrashType,
    pub termination: TerminationClass,
    pub panic_location: Option<String>,
    pub panic_message: Option<String>,
    pub stack_trace_hash: u64,
    pub confirmed: bool,
    pub discriminating_context: Option<String>,
    unconfirmed_id: Option<u64>,
}

/// Type of crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CrashType {
    Panic,
    PageFault,
    TripleFault,
    GeneralProtectionFault,
    DivideByZero,
    DoubleFault,
    Unknown,
}

impl CrashType {
    fn from_output(output: &str) -> Self {
        if output.contains("PANIC") || output.contains("panicked") {
            CrashType::Panic
        } else if output.contains("Page Fault") || output.contains("PAGE FAULT") {
            CrashType::PageFault
        } else if output.contains("Triple Fault") || output.contains("TRIPLE FAULT") {
            CrashType::TripleFault
        } else if output.contains("General Protection") || output.contains("#GP") {
            CrashType::GeneralProtectionFault
        } else if output.contains("Divide") || output.contains("#DE") {
            CrashType::DivideByZero
        } else if output.contains("Double Fault") || output.contains("#DF") {
            CrashType::DoubleFault
        } else {
            CrashType::Unknown
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            CrashType::Panic => "Panic",
            CrashType::PageFault => "PageFault",
            CrashType::TripleFault => "TripleFault",
            CrashType::GeneralProtectionFault => "GeneralProtectionFault",
            CrashType::DivideByZero => "DivideByZero",
            CrashType::DoubleFault => "DoubleFault",
            CrashType::Unknown => "Unknown",
        }
    }
}

/// Information about a crash.
pub struct CrashInfo {
    pub signature: CrashSignature,
    pub first_seen: u64,
    pub last_seen: u64,
    pub count: usize,
    pub reproducer: Vec<u8>,
    pub reproducer_minimized: bool,
    pub original_size: usize,
}

/// Triage result.
pub enum TriageResult {
    /// This is a new (or unconfirmed low-information) crash entry.
    NewCrash {
        signature: CrashSignature,
        reproducer: Vec<u8>,
        original_size: usize,
        minimized_size: usize,
    },

    /// This confirmed structured crash has been seen before.
    Duplicate {
        signature: CrashSignature,
        first_seen: u64,
        count: usize,
    },
}

/// Input for crash analysis.
pub struct CrashInput {
    pub input: Vec<u8>,
    pub output: String,
    pub exit_code: i32,
}

impl CrashTriageSystem {
    /// Create a new triage system backed by the real system clock.
    pub fn new() -> Self {
        Self::with_clock(Box::new(SystemTriageClock))
    }

    /// Create a new triage system with a caller-supplied clock source.
    pub fn with_clock(clock: Box<dyn TriageClock>) -> Self {
        Self {
            seen_crashes: BTreeMap::new(),
            clock,
            next_unconfirmed_id: 1,
        }
    }

    /// Process a crash and determine if it is new or a confirmed duplicate.
    pub fn process_crash(&mut self, crash: CrashInput) -> TriageResult {
        self.process_crash_with_tester(crash, |_candidate, _signature| false)
    }

    /// Process a crash while using a caller-provided reproducer oracle.
    pub fn process_crash_with_tester<F>(&mut self, crash: CrashInput, mut tester: F) -> TriageResult
    where
        F: FnMut(&[u8], &CrashSignature) -> bool,
    {
        let now = self.clock.now_unix_secs();
        let signature = self.extract_signature(&crash.output, crash.exit_code);

        klog!(
            "[Triage] Processing crash: type={:?}, confirmed={}",
            signature.crash_type,
            signature.confirmed
        );

        if signature.confirmed {
            if let Some(existing) = self.seen_crashes.get_mut(&signature) {
                existing.count += 1;
                existing.last_seen = now;

                klog!("[Triage] Duplicate crash (seen {} times)", existing.count);

                return TriageResult::Duplicate {
                    signature: signature.clone(),
                    first_seen: existing.first_seen,
                    count: existing.count,
                };
            }
        }

        klog!("[Triage] New crash! Minimizing reproducer...");

        let original_size = crash.input.len();
        let minimized = minimize_bytes(&crash.input, &signature, &mut tester);
        let minimized_size = minimized.len();
        let reduction = if original_size == 0 {
            0.0
        } else {
            100.0 * (1.0 - minimized_size as f64 / original_size as f64)
        };

        klog!(
            "[Triage] Minimization complete: {} -> {} bytes ({:.1}% reduction)",
            original_size,
            minimized_size,
            reduction
        );

        let info = CrashInfo {
            signature: signature.clone(),
            first_seen: now,
            last_seen: now,
            count: 1,
            reproducer: minimized.clone(),
            reproducer_minimized: minimized_size < original_size,
            original_size,
        };

        self.seen_crashes.insert(signature.clone(), info);

        TriageResult::NewCrash {
            signature,
            reproducer: minimized,
            original_size,
            minimized_size,
        }
    }

    /// Extract a crash signature from output and process termination code.
    fn extract_signature(&mut self, output: &str, exit_code: i32) -> CrashSignature {
        let crash_type = CrashType::from_output(output);
        let termination = TerminationClass::from_exit_code(exit_code);
        let (panic_location, panic_message) = extract_panic_details(output);
        let stack_trace_hash = hash_stack_trace(output);

        let confirmed =
            crash_type != CrashType::Unknown && (panic_message.is_some() || stack_trace_hash != 0);

        let (discriminating_context, unconfirmed_id) = if confirmed {
            (None, None)
        } else {
            let id = self.next_unconfirmed_id;
            self.next_unconfirmed_id = self.next_unconfirmed_id.saturating_add(1);
            (extract_discriminating_context(output), Some(id))
        };

        CrashSignature {
            crash_type,
            termination,
            panic_location,
            panic_message,
            stack_trace_hash,
            confirmed,
            discriminating_context,
            unconfirmed_id,
        }
    }

    /// Get summary statistics.
    pub fn stats(&self) -> TriageStats {
        TriageStats {
            total_crashes: self.seen_crashes.values().map(|c| c.count).sum(),
            unique_crashes: self.seen_crashes.len(),
        }
    }

    /// Export all triaged crashes.
    pub fn export_crashes(&self) -> Vec<CrashReport> {
        let mut reports = Vec::new();

        for (sig, info) in &self.seen_crashes {
            reports.push(CrashReport {
                crash_type: sig.crash_type.as_str().to_string(),
                termination: sig.termination.as_label(),
                confirmed: sig.confirmed,
                panic_location: sig.panic_location.clone(),
                panic_message: sig.panic_message.clone(),
                discriminating_context: sig.discriminating_context.clone(),
                stack_trace_hash: sig.stack_trace_hash,
                first_seen: info.first_seen,
                last_seen: info.last_seen,
                count: info.count,
                reproducer_size: info.reproducer.len(),
                original_size: info.original_size,
                reduction_percent: if info.original_size == 0 {
                    0.0
                } else {
                    100.0 * (1.0 - info.reproducer.len() as f64 / info.original_size as f64)
                },
            });
        }

        reports
    }
}

impl Default for CrashTriageSystem {
    fn default() -> Self {
        Self::new()
    }
}

fn is_payload_terminator_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("stack trace:")
        || lower.starts_with("backtrace:")
        || lower.starts_with("stack backtrace:")
        || lower.starts_with("note: run with")
        || lower.starts_with("registers:")
}

fn non_empty_trimmed(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Split `<file>:<line>:<col>:` (or `<file>:<line>:`) from optional inline message text.
fn split_source_location_prefix(text: &str) -> Option<(String, &str)> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' && i > 0 {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j] == b':' {
                let mut k = j + 1;
                while k < bytes.len() && bytes[k].is_ascii_digit() {
                    k += 1;
                }
                if k > j + 1 && k < bytes.len() && bytes[k] == b':' {
                    let loc = text[..k].trim();
                    if !loc.is_empty() && !loc.contains(' ') {
                        return Some((loc.to_string(), &text[k + 1..]));
                    }
                }
                // Also support `<file>:<line>:` without column when followed by end-of-line or space.
                if k == j + 1 && (j + 1 == bytes.len() || bytes[j + 1].is_ascii_whitespace()) {
                    let loc = text[..j].trim();
                    if !loc.is_empty() && !loc.contains(' ') {
                        return Some((loc.to_string(), &text[j + 1..]));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn collect_multiline_payload<'a>(
    first_line: &str,
    remaining_lines: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let mut lines: Vec<&str> = Vec::new();
    let first_trimmed = first_line.trim();
    if !first_trimmed.is_empty() {
        lines.push(first_trimmed);
    }
    for next_line in remaining_lines {
        let trimmed = next_line.trim();
        if is_payload_terminator_line(trimmed) {
            break;
        }
        lines.push(trimmed);
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

/// Extract `(panic_location, panic_message)` supporting modern multiline Rust panics,
/// legacy quoted multiline panics (`panicked at '...', file:line:col`), and `PANIC:` blocks.
fn extract_panic_details(output: &str) -> (Option<String>, Option<String>) {
    if let Some(idx) = output.find("panicked at") {
        let after = output[idx + "panicked at".len()..].trim_start();

        // Legacy quoted format: `panicked at 'multiline\npayload', path/file.rs:12:3`
        if let Some(quote) = after.chars().next().filter(|&c| c == '\'' || c == '"') {
            let body = &after[quote.len_utf8()..];
            let closing_pattern = alloc::format!("{quote}, ");
            if let Some(close_idx) = body.find(&closing_pattern) {
                let message = non_empty_trimmed(&body[..close_idx]);
                let after_loc = &body[close_idx + closing_pattern.len()..];
                let loc_line = after_loc.lines().next().unwrap_or("");
                let location = non_empty_trimmed(loc_line);
                return (location, message);
            }
            if let Some(close_idx) = body.find(quote) {
                return (None, non_empty_trimmed(&body[..close_idx]));
            }
        }

        // Modern Rust format: `panicked at path/file.rs:42:9:\npayload line 1\npayload line 2`
        // or `panicked at path/file.rs:42:9: inline payload`
        let mut iter = after.lines();
        if let Some(header_line) = iter.next() {
            if let Some((location, inline_tail)) = split_source_location_prefix(header_line.trim())
            {
                let message = collect_multiline_payload(inline_tail, iter);
                return (Some(location), message);
            }
            let message = collect_multiline_payload(header_line, iter);
            return (None, message);
        }
    }

    let mut lines = output.lines();
    while let Some(line) = lines.next() {
        if let Some(idx) = line.find("PANIC:") {
            let inline_tail = &line[idx + "PANIC:".len()..];
            let message = collect_multiline_payload(inline_tail, lines);
            return (None, message);
        }
    }

    (None, None)
}

fn strip_hex_token(text: &str) -> Option<&str> {
    let hex_body = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    let hex_len = hex_body
        .bytes()
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    if hex_len == 0 {
        return None;
    }
    Some(&hex_body[hex_len..])
}

fn strip_trailing_source_location(frame: &str) -> &str {
    let frame = if let Some(at_idx) = frame.rfind(" at ") {
        let suffix = &frame[at_idx + 4..];
        if suffix.contains(':') || suffix.contains('/') || suffix.contains(".rs") {
            frame[..at_idx].trim_end()
        } else {
            frame
        }
    } else {
        frame
    };

    if frame.ends_with(')') {
        if let Some(open_idx) = frame.rfind(" (") {
            let inside = &frame[open_idx + 2..frame.len() - 1];
            if inside.contains(':') && (inside.contains('/') || inside.contains('.')) {
                return frame[..open_idx].trim_end();
            }
        }
    }

    frame
}

/// Extract a clean function/symbol name from a stack-trace line without letting
/// Rust `::` separators or trailing `file.rs:123` colons clobber the frame name.
fn extract_frame_name(line: &str) -> Option<&str> {
    let mut rest = line.trim();
    if rest.is_empty() {
        return None;
    }
    // Skip Rust std::backtrace source-location continuation lines (`at src/foo.rs:12`).
    if rest.starts_with("at ") || rest.starts_with("note:") {
        return None;
    }

    // 1. Optional leading `#<digits>` frame index (GDB style: `#0 0x1234 in sym`).
    if let Some(after_hash) = rest.strip_prefix('#') {
        let digits = after_hash
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits > 0 {
            rest = after_hash[digits..].trim_start();
        }
    } else {
        // Optional leading `<digits>:` frame index (Rust style: `0: crate::sym`).
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0
            && rest.as_bytes().get(digits) == Some(&b':')
            && rest.as_bytes().get(digits + 1) != Some(&b':')
        {
            rest = rest[digits + 1..].trim_start();
        }
    }

    // 2. Optional leading hex instruction pointer (`0x... - sym`, `0x... in sym`, or `0x... sym`).
    if let Some(after_hex) = strip_hex_token(rest) {
        if let Some(after_dash) = after_hex.strip_prefix(" - ") {
            rest = after_dash.trim_start();
        } else if let Some(after_in) = after_hex.strip_prefix(" in ") {
            rest = after_in.trim_start();
        } else if after_hex.starts_with(char::is_whitespace) {
            let candidate = after_hex.trim_start();
            if !candidate.is_empty() {
                rest = candidate;
            }
        }
    } else if let Some(in_idx) = rest.find(" in ") {
        if !rest[..in_idx].contains("::") {
            rest = rest[in_idx + 4..].trim_start();
        }
    }

    // 3. Strip trailing ` at file:line` or ` (file:line)` location annotations.
    let cleaned = strip_trailing_source_location(rest).trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Hash up to the first 5 parsed stack frames. Returns `0` iff no frames were parsed.
fn hash_stack_trace(output: &str) -> u64 {
    let mut frames: Vec<&str> = Vec::new();
    let mut in_stack = false;

    for line in output.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if lower.starts_with("stack trace:")
            || lower.starts_with("backtrace:")
            || lower.starts_with("stack backtrace:")
        {
            in_stack = true;
            continue;
        }

        if in_stack {
            if line.trim().is_empty() {
                if !frames.is_empty() {
                    break;
                }
                continue;
            }
            if let Some(frame) = extract_frame_name(line) {
                frames.push(frame);
                if frames.len() >= 5 {
                    break;
                }
            }
        }
    }

    if frames.is_empty() {
        return 0;
    }

    // FNV-1a 64-bit hash with explicit frame separators, ensuring non-zero output.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for frame in frames {
        for &byte in frame.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

fn extract_discriminating_context(output: &str) -> Option<String> {
    let normalized = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    if normalized.is_empty() {
        return None;
    }
    let truncated: String = normalized
        .chars()
        .take(MAX_DISCRIMINATING_CONTEXT_LEN)
        .collect();
    Some(truncated)
}

/// Delta-debug a byte input while preserving a positive oracle result.
fn minimize_bytes<F>(input: &[u8], signature: &CrashSignature, tester: &mut F) -> Vec<u8>
where
    F: FnMut(&[u8], &CrashSignature) -> bool,
{
    if input.is_empty() || !tester(input, signature) {
        return input.to_vec();
    }

    let mut best = input.to_vec();
    let mut granularity = 2usize;
    let mut iterations = 0usize;
    const MAX_ITERATIONS: usize = 1_000;

    while best.len() > 1 && iterations < MAX_ITERATIONS {
        let chunk = best.len().div_ceil(granularity);
        let mut reduced = false;
        let mut start = 0usize;

        while start < best.len() && iterations < MAX_ITERATIONS {
            let end = (start + chunk).min(best.len());
            let mut candidate = Vec::with_capacity(best.len() - (end - start));
            candidate.extend_from_slice(&best[..start]);
            candidate.extend_from_slice(&best[end..]);
            iterations += 1;
            if tester(&candidate, signature) {
                best = candidate;
                granularity = 2;
                reduced = true;
                break;
            }
            start = end;
        }

        if !reduced {
            if granularity >= best.len() {
                break;
            }
            granularity = (granularity * 2).min(best.len());
        }
    }

    best
}

/// Triage statistics.
pub struct TriageStats {
    pub total_crashes: usize,
    pub unique_crashes: usize,
}

/// Crash report for export.
pub struct CrashReport {
    pub crash_type: String,
    pub termination: String,
    pub confirmed: bool,
    pub panic_location: Option<String>,
    pub panic_message: Option<String>,
    pub discriminating_context: Option<String>,
    pub stack_trace_hash: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub count: usize,
    pub reproducer_size: usize,
    pub original_size: usize,
    pub reduction_percent: f64,
}

fn klog(_msg: &str) {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    struct StepClock {
        next: Cell<u64>,
        step: u64,
    }

    impl StepClock {
        fn new(start: u64, step: u64) -> Self {
            Self {
                next: Cell::new(start),
                step,
            }
        }
    }

    impl TriageClock for StepClock {
        fn now_unix_secs(&self) -> u64 {
            let current = self.next.get();
            self.next.set(current + self.step);
            current
        }
    }

    #[test]
    fn byte_minimization_requires_a_positive_reproducer_oracle() {
        let mut triage = CrashTriageSystem::new();
        let result = triage.process_crash(CrashInput {
            input: alloc::vec![1, 2, 3, 4],
            output: "PANIC: stable".to_string(),
            exit_code: 1,
        });
        let TriageResult::NewCrash { reproducer, .. } = result else {
            panic!("first crash must be new");
        };
        assert_eq!(reproducer, alloc::vec![1, 2, 3, 4]);
    }

    #[test]
    fn verified_minimization_reduces_only_when_the_oracle_accepts() {
        let mut triage = CrashTriageSystem::new();
        let result = triage.process_crash_with_tester(
            CrashInput {
                input: alloc::vec![9, 8, 7, 6, 5, 4],
                output: "PANIC: stable".to_string(),
                exit_code: 1,
            },
            |candidate, _| candidate.len() >= 2,
        );
        let TriageResult::NewCrash { reproducer, .. } = result else {
            panic!("first crash must be new");
        };
        assert_eq!(reproducer.len(), 2);
    }

    #[test]
    fn distinct_unclassified_and_low_information_outputs_do_not_collapse() {
        let mut triage = CrashTriageSystem::with_clock(Box::new(StepClock::new(1_700_000_000, 10)));

        let first = triage.process_crash(CrashInput {
            input: alloc::vec![0xaa],
            output: "unexpected Ring-3 trap: vector=0x14 addr=0x401000".to_string(),
            exit_code: 139,
        });
        let second = triage.process_crash(CrashInput {
            input: alloc::vec![0xbb],
            output: "watchdog NMI reset on CPU 2".to_string(),
            exit_code: 134,
        });
        // Even two empty-output observations without message or frames remain unconfirmed.
        let third = triage.process_crash(CrashInput {
            input: alloc::vec![0xcc],
            output: String::new(),
            exit_code: 139,
        });
        let fourth = triage.process_crash(CrashInput {
            input: alloc::vec![0xdd],
            output: String::new(),
            exit_code: 139,
        });

        let TriageResult::NewCrash {
            signature: sig1, ..
        } = first
        else {
            panic!("first unclassified observation must not be marked duplicate");
        };
        let TriageResult::NewCrash {
            signature: sig2, ..
        } = second
        else {
            panic!("second distinct unclassified observation must not collapse into first");
        };
        assert!(!sig1.confirmed);
        assert!(!sig2.confirmed);
        assert_eq!(sig1.termination, TerminationClass::Signal(11));
        assert_eq!(sig2.termination, TerminationClass::Signal(6));
        assert_ne!(sig1.discriminating_context, sig2.discriminating_context);
        assert!(matches!(third, TriageResult::NewCrash { .. }));
        assert!(matches!(fourth, TriageResult::NewCrash { .. }));
        assert_eq!(triage.stats().unique_crashes, 4);
    }

    #[test]
    fn distinct_multiline_messages_from_same_source_location_stay_separate_while_repeats_dedup() {
        let mut triage = CrashTriageSystem::with_clock(Box::new(StepClock::new(2_000_000, 25)));

        let panic_a = "\
thread 'kernel-worker' panicked at kernel/src/mm/page_table.rs:142:9:
PTE invariant violated:
expected PRESENT bit on leaf mapping
Stack trace:
  0: 0xffffffff80104000 - kernel_core::mm::page_table::map_leaf at kernel/src/mm/page_table.rs:142
  #1 0xffffffff80105500 in kernel_core::syscall::sys_mmap at kernel/src/syscall/mm.rs:88
";
        let panic_b = "\
thread 'kernel-worker' panicked at kernel/src/mm/page_table.rs:142:9:
PTE invariant violated:
unexpected writable user alias in kernel range
Stack trace:
  0: 0xffffffff80104000 - kernel_core::mm::page_table::map_leaf at kernel/src/mm/page_table.rs:142
  #1 0xffffffff80105500 in kernel_core::syscall::sys_mmap at kernel/src/syscall/mm.rs:88
";

        let res_a1 = triage.process_crash(CrashInput {
            input: alloc::vec![1],
            output: panic_a.to_string(),
            exit_code: 1,
        });
        let res_b1 = triage.process_crash(CrashInput {
            input: alloc::vec![2],
            output: panic_b.to_string(),
            exit_code: 1,
        });
        let res_a2 = triage.process_crash(CrashInput {
            input: alloc::vec![3],
            output: panic_a.to_string(),
            exit_code: 1,
        });

        let TriageResult::NewCrash {
            signature: sig_a, ..
        } = res_a1
        else {
            panic!("first structured panic must be new");
        };
        let TriageResult::NewCrash {
            signature: sig_b, ..
        } = res_b1
        else {
            panic!("distinct message at same source location must remain separate");
        };
        assert!(sig_a.confirmed);
        assert!(sig_b.confirmed);
        assert_eq!(
            sig_a.panic_location.as_deref(),
            Some("kernel/src/mm/page_table.rs:142:9")
        );
        assert_eq!(
            sig_a.panic_message.as_deref(),
            Some("PTE invariant violated:\nexpected PRESENT bit on leaf mapping")
        );
        assert_eq!(
            sig_b.panic_message.as_deref(),
            Some("PTE invariant violated:\nunexpected writable user alias in kernel range")
        );
        assert_ne!(sig_a.stack_trace_hash, 0);

        let TriageResult::Duplicate {
            first_seen, count, ..
        } = res_a2
        else {
            panic!("repeated structured panic must deduplicate");
        };
        assert_eq!(first_seen, 2_000_000);
        assert_eq!(count, 2);
        assert_eq!(triage.stats().unique_crashes, 2);
        assert_eq!(triage.stats().total_crashes, 3);

        let exported = triage.export_crashes();
        let report_a = exported
            .iter()
            .find(|r| r.count == 2)
            .expect("deduplicated report");
        assert_eq!(report_a.first_seen, 2_000_000);
        assert_eq!(report_a.last_seen, 2_000_050);
    }

    #[test]
    fn frame_parser_preserves_rust_paths_and_strips_source_line_colons() {
        assert_eq!(
            extract_frame_name("  0: kernel_core::syscall::sys_read"),
            Some("kernel_core::syscall::sys_read")
        );
        assert_eq!(
            extract_frame_name(
                "#1 0xffffffff80102030 in kernel_core::vfs::open_path at kernel/vfs/open.rs:77"
            ),
            Some("kernel_core::vfs::open_path")
        );
        assert_eq!(
            extract_frame_name("#2 0x00401234 in trap_entry (arch/x86_64/trap.c:42)"),
            Some("trap_entry")
        );
        assert_eq!(
            extract_frame_name("  kernel_core::mm::fault_handler"),
            Some("kernel_core::mm::fault_handler")
        );
        assert_eq!(extract_frame_name("     at kernel/src/main.rs:99:5"), None);

        // Distinct Rust functions sharing the same crate prefix or line number must hash differently.
        let trace_one = "Backtrace:\n  0: kernel_core::vfs::sys_open at kernel/vfs.rs:42\n";
        let trace_two = "Backtrace:\n  0: kernel_core::vfs::sys_close at kernel/vfs.rs:42\n";
        assert_ne!(hash_stack_trace(trace_one), hash_stack_trace(trace_two));
    }

    #[test]
    fn default_system_clock_produces_real_nonzero_unix_timestamp() {
        let mut triage = CrashTriageSystem::new();
        let _ = triage.process_crash(CrashInput {
            input: alloc::vec![1],
            output: "PANIC: clock check".to_string(),
            exit_code: 1,
        });
        let reports = triage.export_crashes();
        assert_eq!(reports.len(), 1);
        assert!(
            reports[0].first_seen > 1_577_836_800,
            "expected real SystemTime >= 2020-01-01, got {}",
            reports[0].first_seen
        );
    }
}
