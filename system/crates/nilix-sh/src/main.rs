//! `nilix-sh` — Interactive and scriptable POSIX-style Rust shell for Nilix.
//!
//! Supports:
//! - Single/double quotes, backslash escapes, `#` comments
//! - `$VAR`, `${VAR}`, `$?`, `$$`, `$0`, `$1..$9` variable expansion
//! - Variable assignments (`FOO=bar`), `export`, `unset`, `env`
//! - Multi-stage pipelines (`a | b | c`)
//! - Redirections (`<`, `>`, `>>`, `2>`, `2>>`, `2>&1`)
//! - Command lists (`;`, `&&`, `||`) and background jobs (`&`)
//! - Built-ins (`cd`, `pwd`, `echo`, `export`, `unset`, `env`, `exit`, `true`, `false`,
//!   `test`/`[`, `which`, `jobs`, `wait`, `help`)
//! - Seamless PATH execution of both Rust core tools and dynamic musl Linux binaries.

use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use nilix_ipc::sys;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Pipe,
    Semi,
    AndIf,
    OrIf,
    Amp,
    RedirIn,
    RedirOut,
    RedirAppend,
    RedirErr,
    RedirErrAppend,
    RedirErrToOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Redir {
    Stdin(String),
    StdoutTrunc(String),
    StdoutAppend(String),
    StderrTrunc(String),
    StderrAppend(String),
    StderrToStdout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SimpleCmd {
    assignments: Vec<(String, String)>,
    argv: Vec<String>,
    redirs: Vec<Redir>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Pipeline {
    cmds: Vec<SimpleCmd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListOp {
    Always,
    And,
    Or,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ListEntry {
    op: ListOp,
    pipeline: Pipeline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AndOrList {
    entries: Vec<ListEntry>,
    background: bool,
}

enum TrackedChild {
    #[cfg(test)]
    Std(Child),
    Forked(i32),
}

fn exit_status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

fn read_line_from_fd0(out: &mut String) -> io::Result<usize> {
    let dup_fd = sys::dup_cloexec(0)?;
    let mut f = unsafe { File::from_raw_fd(dup_fd) };
    let mut bytes = Vec::new();
    let mut buf = [0u8; 1];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {
                bytes.push(buf[0]);
                if buf[0] == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let count = bytes.len();
    let text =
        String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    out.push_str(&text);
    Ok(count)
}

impl TrackedChild {
    fn id(&self) -> u32 {
        match self {
            #[cfg(test)]
            TrackedChild::Std(c) => c.id(),
            TrackedChild::Forked(pid) => *pid as u32,
        }
    }

    fn try_wait_code(&mut self) -> io::Result<Option<i32>> {
        match self {
            #[cfg(test)]
            TrackedChild::Std(c) => Ok(c.try_wait()?.map(exit_status_code)),
            TrackedChild::Forked(pid) => Ok(sys::waitpid_nohang(*pid)?.map(|(_, o)| o.exit_code())),
        }
    }

    fn wait_code(self) -> io::Result<i32> {
        match self {
            #[cfg(test)]
            TrackedChild::Std(mut c) => Ok(exit_status_code(c.wait()?)),
            TrackedChild::Forked(pid) => Ok(sys::waitpid_blocking(pid)?.1.exit_code()),
        }
    }
}

struct Job {
    /// Waitable PID identity owned by this job. Cleared to `None` if a newer
    /// background job reuses the same PID while upstream stages of this job
    /// are still alive, so remaining children stay reaped without colliding
    /// with the newer job's `wait` lookup or completion status.
    id: Option<u32>,
    /// PID of the final pipeline stage if it spawned; `None` when the final
    /// stage failed before spawn and its exit status is already recorded in
    /// `last_status`.
    last_pid: Option<u32>,
    desc: String,
    children: Vec<TrackedChild>,
    last_status: Option<i32>,
}

const MAX_COMPLETED_JOBS: usize = 256;

struct Shell {
    vars: HashMap<String, String>,
    exported: HashSet<String>,
    /// Inherited environment entries whose key is UTF-8 but value is non-UTF-8.
    opaque_env_by_key: HashMap<String, OsString>,
    /// Inherited environment entries whose key itself is non-UTF-8.
    opaque_env_raw: Vec<(OsString, OsString)>,
    last_status: i32,
    last_bg_pid: Option<u32>,
    args: Vec<String>,
    jobs: Vec<Job>,
    completed_jobs: VecDeque<(u32, i32)>,
    should_exit: Option<i32>,
    errexit: bool,
}

impl Shell {
    fn new(args: Vec<String>) -> Self {
        Self::from_env_iter(args, env::vars_os())
    }

    fn from_env_iter<I>(args: Vec<String>, iter: I) -> Self
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        let mut vars = HashMap::new();
        let mut exported = HashSet::new();
        let mut opaque_env_by_key = HashMap::new();
        let mut opaque_env_raw = Vec::new();
        for (k_os, v_os) in iter {
            match k_os.into_string() {
                Ok(k) => {
                    exported.insert(k.clone());
                    match v_os.into_string() {
                        Ok(v) => {
                            vars.insert(k, v);
                        }
                        Err(raw_v) => {
                            opaque_env_by_key.insert(k, raw_v);
                        }
                    }
                }
                Err(raw_k) => {
                    opaque_env_raw.push((raw_k, v_os));
                }
            }
        }
        Self {
            vars,
            exported,
            opaque_env_by_key,
            opaque_env_raw,
            last_status: 0,
            last_bg_pid: None,
            args,
            jobs: Vec::new(),
            completed_jobs: VecDeque::new(),
            should_exit: None,
            errexit: false,
        }
    }

    fn set_var(&mut self, key: String, val: String) {
        self.opaque_env_by_key.remove(&key);
        self.vars.insert(key, val);
    }

    fn unset_var(&mut self, key: &str) {
        self.vars.remove(key);
        self.opaque_env_by_key.remove(key);
        self.exported.remove(key);
    }

    fn record_completed_job(&mut self, pid: u32, status: i32) {
        self.completed_jobs.retain(|(p, _)| *p != pid);
        self.completed_jobs.push_back((pid, status));
        while self.completed_jobs.len() > MAX_COMPLETED_JOBS {
            self.completed_jobs.pop_front();
        }
    }

    fn lookup_var(&self, name: &str) -> String {
        match name {
            "?" => self.last_status.to_string(),
            "!" => self.last_bg_pid.map(|p| p.to_string()).unwrap_or_default(),
            "$" => sys::pid().to_string(),
            "0" => self
                .args
                .first()
                .cloned()
                .unwrap_or_else(|| "nilix-sh".to_string()),
            _ => {
                if let Ok(idx) = name.parse::<usize>() {
                    if idx > 0 {
                        return self.args.get(idx).cloned().unwrap_or_default();
                    }
                }
                if let Some(v) = self.vars.get(name) {
                    return v.clone();
                }
                String::new()
            }
        }
    }

    fn expand_word(&self, raw: &str) -> String {
        let mut out = String::new();
        let bytes = raw.as_bytes();
        let mut i = 0;
        let mut in_single = false;
        let mut in_double = false;

        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\'' && !in_double {
                in_single = !in_single;
                i += 1;
                continue;
            }
            if b == b'"' && !in_single {
                in_double = !in_double;
                i += 1;
                continue;
            }
            if b == b'\\' && !in_single && i + 1 < bytes.len() {
                let next_ch = raw[i + 1..].chars().next().unwrap();
                if !in_double || matches!(next_ch, '"' | '\\' | '$' | '`') {
                    out.push(next_ch);
                    i += 1 + next_ch.len_utf8();
                    continue;
                }
            }
            if b == b'$' && !in_single && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if next == b'{' {
                    if let Some(end_rel) = raw[i + 2..].find('}') {
                        let name = &raw[i + 2..i + 2 + end_rel];
                        out.push_str(&self.lookup_var(name));
                        i = i + 2 + end_rel + 1;
                        continue;
                    }
                } else if matches!(next, b'?' | b'!' | b'$' | b'0'..=b'9') {
                    let name = &raw[i + 1..i + 2];
                    out.push_str(&self.lookup_var(name));
                    i += 2;
                    continue;
                } else if next.is_ascii_alphabetic() || next == b'_' {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    let name = &raw[start..end];
                    out.push_str(&self.lookup_var(name));
                    i = end;
                    continue;
                }
            }
            // Push valid UTF-8 char
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn run_line(&mut self, line: &str) -> i32 {
        let tokens = match tokenize(line) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("nilix-sh: syntax error: {}", e);
                self.last_status = 2;
                if self.errexit {
                    self.should_exit = Some(2);
                }
                return 2;
            }
        };
        if tokens.is_empty() {
            return self.last_status;
        }
        let list = match parse_list(&tokens) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("nilix-sh: parse error: {}", e);
                self.last_status = 2;
                if self.errexit {
                    self.should_exit = Some(2);
                }
                return 2;
            }
        };

        for and_or in &list {
            if and_or.background {
                self.last_status = self.exec_background_and_or(and_or);
                if self.errexit && self.last_status != 0 {
                    self.should_exit = Some(self.last_status);
                    break;
                }
            } else {
                self.exec_and_or_fg(&and_or.entries);
                if self.should_exit.is_some() {
                    break;
                }
            }
        }
        self.reap_finished_jobs();
        self.last_status
    }

    fn exec_and_or_fg(&mut self, entries: &[ListEntry]) -> i32 {
        for (idx, entry) in entries.iter().enumerate() {
            let should_run = match entry.op {
                ListOp::Always => true,
                ListOp::And => self.last_status == 0,
                ListOp::Or => self.last_status != 0,
            };
            if !should_run {
                continue;
            }
            self.last_status = self.exec_pipeline(&entry.pipeline);
            if self.should_exit.is_some() {
                break;
            }
            // POSIX `set -e` ignores failures of commands guarded by a following `&&` or `||`,
            // while still exiting if the final command in an AND/OR list fails.
            let guarded_by_and_or = entries
                .get(idx + 1)
                .is_some_and(|next| matches!(next.op, ListOp::And | ListOp::Or));
            if self.errexit && self.last_status != 0 && !guarded_by_and_or {
                self.should_exit = Some(self.last_status);
                break;
            }
        }
        self.last_status
    }

    fn exec_external_in_place(&self, cmd: &SimpleCmd) -> ! {
        let mut resolved = match open_redirs(None, None, &cmd.redirs) {
            Ok(r) => r,
            Err((msg, mut err_target)) => {
                write_diag(&mut err_target, &format!("nilix-sh: {}\n", msg));
                sys::exit_now(1);
            }
        };
        if let Some(ref f) = resolved.stdin {
            if let Err(e) = sys::dup2_raw(f.as_raw_fd(), 0) {
                write_diag(
                    &mut resolved.stderr,
                    &format!("nilix-sh: dup2 stdin: {}\n", e),
                );
                sys::exit_now(1);
            }
        }
        if let Some(ref f) = resolved.stdout {
            if let Err(e) = sys::dup2_raw(f.as_raw_fd(), 1) {
                write_diag(
                    &mut resolved.stderr,
                    &format!("nilix-sh: dup2 stdout: {}\n", e),
                );
                sys::exit_now(1);
            }
        }
        if let Some(ref f) = resolved.stderr {
            if let Err(e) = sys::dup2_raw(f.as_raw_fd(), 2) {
                let _ =
                    io::stderr().write_all(format!("nilix-sh: dup2 stderr: {}\n", e).as_bytes());
                sys::exit_now(1);
            }
        }
        drop(resolved);

        let name = cmd.argv[0].as_str();
        let eff_path = self.effective_path(&cmd.assignments);
        let mut saw_denied = false;
        let mut last_err: Option<String> = None;

        if name.contains('/') {
            let mut proc_cmd = Command::new(name);
            if cmd.argv.len() > 1 {
                proc_cmd.args(&cmd.argv[1..]);
            }
            self.apply_child_env(&mut proc_cmd, &cmd.assignments);
            let err = proc_cmd.exec();
            let code = if err.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            let _ = io::stderr().write_all(format!("nilix-sh: {}: {}\n", name, err).as_bytes());
            let _ = io::stderr().flush();
            sys::exit_now(code);
        }

        for dir in eff_path.split(':') {
            let base = if dir.is_empty() { "." } else { dir };
            let candidate = Path::new(base).join(name);
            let Ok(meta) = fs::metadata(&candidate) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            if (meta.permissions().mode() & 0o111) == 0 {
                saw_denied = true;
                last_err = Some("Permission denied".to_string());
                continue;
            }
            let mut proc_cmd = Command::new(&candidate);
            if cmd.argv.len() > 1 {
                proc_cmd.args(&cmd.argv[1..]);
            }
            self.apply_child_env(&mut proc_cmd, &cmd.assignments);
            let err = proc_cmd.exec();
            if err.kind() == io::ErrorKind::PermissionDenied {
                saw_denied = true;
                last_err = Some(err.to_string());
                continue;
            }
            if err.kind() == io::ErrorKind::NotFound {
                continue;
            }
            let _ = io::stderr().write_all(format!("nilix-sh: {}: {}\n", name, err).as_bytes());
            let _ = io::stderr().flush();
            sys::exit_now(126);
        }

        if saw_denied {
            let msg = last_err.as_deref().unwrap_or("Permission denied");
            let _ = io::stderr().write_all(format!("nilix-sh: {}: {}\n", name, msg).as_bytes());
            let _ = io::stderr().flush();
            sys::exit_now(126);
        } else if let Some(msg) = last_err {
            let _ = io::stderr().write_all(format!("nilix-sh: {}: {}\n", name, msg).as_bytes());
            let _ = io::stderr().flush();
            sys::exit_now(126);
        } else {
            let _ = io::stderr()
                .write_all(format!("nilix-sh: {}: command not found\n", name).as_bytes());
            let _ = io::stderr().flush();
            sys::exit_now(127);
        }
    }

    fn exec_background_and_or(&mut self, and_or: &AndOrList) -> i32 {
        if and_or.entries.is_empty() {
            return 0;
        }
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        match unsafe { sys::fork_process() } {
            Ok(0) => {
                let _ = sys::reset_sigpipe();
                // POSIX asynchronous list with job control disabled: connect
                // stdin to `/dev/null` before applying any explicit redirection
                // so unredirected background jobs never consume foreground input.
                match sys::open_raw(Path::new("/dev/null"), sys::O_RDONLY, 0) {
                    Ok(fd) => {
                        if fd != 0 {
                            let dup_res = sys::dup2_raw(fd, 0);
                            sys::close_raw(fd);
                            if let Err(e) = dup_res {
                                let _ = io::stderr().write_all(
                                    format!("nilix-sh: dup2 /dev/null: {}\n", e).as_bytes(),
                                );
                                sys::exit_now(1);
                            }
                        }
                    }
                    Err(e) => {
                        let _ = io::stderr()
                            .write_all(format!("nilix-sh: /dev/null: {}\n", e).as_bytes());
                        sys::exit_now(1);
                    }
                }
                // For a single external background command (e.g. `sleep 60 &`),
                // exec in place so `$!` IS the executable's own PID.
                if and_or.entries.len() == 1 && and_or.entries[0].pipeline.cmds.len() == 1 {
                    let expanded = self.expand_cmd(&and_or.entries[0].pipeline.cmds[0]);
                    if !expanded.argv.is_empty() && !is_builtin(&expanded.argv[0]) {
                        self.exec_external_in_place(&expanded);
                    }
                }
                let code = self.exec_and_or_fg(&and_or.entries);
                let _ = io::stdout().flush();
                let _ = io::stderr().flush();
                sys::exit_now(code);
            }
            Ok(bg_pid) => {
                let pid = bg_pid as u32;
                let desc = and_or
                    .entries
                    .iter()
                    .map(|e| {
                        e.pipeline
                            .cmds
                            .iter()
                            .map(|c| c.argv.join(" "))
                            .collect::<Vec<_>>()
                            .join(" | ")
                    })
                    .collect::<Vec<_>>()
                    .join(" && ");
                self.register_background_job(
                    pid,
                    Some(pid),
                    None,
                    desc,
                    vec![TrackedChild::Forked(bg_pid)],
                );
                0
            }
            Err(e) => {
                eprintln!("nilix-sh: fork failed: {}", e);
                1
            }
        }
    }

    fn register_background_job(
        &mut self,
        job_id: u32,
        last_pid: Option<u32>,
        initial_last_status: Option<i32>,
        desc: String,
        children: Vec<TrackedChild>,
    ) {
        // Discard any stale unwaited status from an earlier job whose PID was reused.
        self.completed_jobs.retain(|(p, _)| *p != job_id);
        // Transfer sole PID ownership from any older pipeline whose last stage
        // exited (releasing `job_id`) while upstream stages are still running.
        for existing in &mut self.jobs {
            if existing.id == Some(job_id) {
                existing.id = None;
            }
        }
        self.last_bg_pid = Some(job_id);
        self.jobs.push(Job {
            id: Some(job_id),
            last_pid,
            desc,
            children,
            last_status: initial_last_status,
        });
    }

    fn reap_finished_jobs(&mut self) {
        let mut completed = Vec::new();
        self.jobs.retain_mut(|job| {
            let last_pid = job.last_pid;
            job.children
                .retain_mut(|child| match child.try_wait_code() {
                    Ok(None) => true,
                    Ok(Some(code)) => {
                        if last_pid == Some(child.id()) {
                            job.last_status = Some(code);
                        }
                        false
                    }
                    Err(_) => false,
                });
            if job.children.is_empty() {
                if let Some(id) = job.id {
                    completed.push((id, job.last_status.unwrap_or(0)));
                }
                false
            } else {
                true
            }
        });
        for (pid, status) in completed {
            self.record_completed_job(pid, status);
        }
    }

    fn exec_pipeline(&mut self, pipeline: &Pipeline) -> i32 {
        if pipeline.cmds.is_empty() {
            return 0;
        }

        // Fast path: single foreground command can run built-ins in-process.
        if pipeline.cmds.len() == 1 {
            return self.exec_single_cmd(&pipeline.cmds[0]);
        }

        let count = pipeline.cmds.len();
        let mut children: Vec<Child> = Vec::with_capacity(count);
        let mut prev_stdin: Option<File> = None;
        let mut last_stage_pid: Option<u32> = None;
        let mut last_stage_status: Option<i32> = None;

        for (idx, raw_cmd) in pipeline.cmds.iter().enumerate() {
            let expanded = self.expand_cmd(raw_cmd);
            let is_last = idx + 1 == count;
            let (pipe_out, next_in) = if !is_last {
                match sys::create_pipe_cloexec() {
                    Ok((r_fd, w_fd)) => {
                        let r_file = unsafe { File::from_raw_fd(r_fd) };
                        let w_file = unsafe { File::from_raw_fd(w_fd) };
                        (Some(w_file), Some(r_file))
                    }
                    Err(e) => {
                        eprintln!("nilix-sh: pipe error: {}", e);
                        drop(prev_stdin.take());
                        for mut c in children {
                            let _ = c.wait();
                        }
                        return 1;
                    }
                }
            } else {
                (None, None)
            };

            let mut resolved = match open_redirs(prev_stdin.take(), pipe_out, &expanded.redirs) {
                Ok(r) => r,
                Err((msg, mut err_target)) => {
                    write_diag(&mut err_target, &format!("nilix-sh: {}\n", msg));
                    if is_last {
                        last_stage_pid = None;
                        last_stage_status = Some(1);
                    }
                    prev_stdin = next_in;
                    continue;
                }
            };

            if expanded.argv.is_empty() {
                drop(resolved);
                if is_last {
                    last_stage_pid = None;
                    last_stage_status = Some(0);
                }
                prev_stdin = next_in;
                continue;
            }

            let eff_path = self.effective_path(&expanded.assignments);
            match self.spawn_external_with_redirs(
                &expanded.argv,
                &eff_path,
                &expanded.assignments,
                &mut resolved,
                true,
            ) {
                Ok(child) => {
                    if is_last {
                        last_stage_pid = Some(child.id());
                        last_stage_status = None;
                    }
                    drop(resolved);
                    prev_stdin = next_in;
                    children.push(child);
                }
                Err(code) => {
                    // Close this stage's pipe ends so upstream producers see
                    // SIGPIPE/EPIPE and downstream stages see EOF, while still
                    // launching all remaining downstream stages.
                    drop(resolved);
                    if is_last {
                        last_stage_pid = None;
                        last_stage_status = Some(code);
                    }
                    prev_stdin = next_in;
                }
            }
        }

        drop(prev_stdin.take());

        let mut last_code = last_stage_status.unwrap_or(0);
        for mut child in children {
            let is_last = last_stage_pid == Some(child.id());
            let rc = match child.wait() {
                Ok(status) => exit_status_code(status),
                Err(_) => 1,
            };
            if is_last {
                last_code = rc;
            }
        }
        last_code
    }

    fn expand_cmd(&self, raw: &SimpleCmd) -> SimpleCmd {
        let assignments = raw
            .assignments
            .iter()
            .map(|(k, v)| (k.clone(), self.expand_word(v)))
            .collect();
        let argv = raw.argv.iter().map(|w| self.expand_word(w)).collect();
        let redirs = raw
            .redirs
            .iter()
            .map(|r| match r {
                Redir::Stdin(p) => Redir::Stdin(self.expand_word(p)),
                Redir::StdoutTrunc(p) => Redir::StdoutTrunc(self.expand_word(p)),
                Redir::StdoutAppend(p) => Redir::StdoutAppend(self.expand_word(p)),
                Redir::StderrTrunc(p) => Redir::StderrTrunc(self.expand_word(p)),
                Redir::StderrAppend(p) => Redir::StderrAppend(self.expand_word(p)),
                Redir::StderrToStdout => Redir::StderrToStdout,
            })
            .collect();
        SimpleCmd {
            assignments,
            argv,
            redirs,
        }
    }

    fn effective_path(&self, assignments: &[(String, String)]) -> String {
        if let Some((_, val)) = assignments.iter().rev().find(|(k, _)| k == "PATH") {
            return val.clone();
        }
        if let Some(val) = self.vars.get("PATH") {
            return val.clone();
        }
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
    }

    fn apply_child_env(&self, cmd: &mut Command, assignments: &[(String, String)]) {
        cmd.env_clear();
        for (k, v) in &self.opaque_env_raw {
            cmd.env(k, v);
        }
        for k in &self.exported {
            if let Some(v) = self.vars.get(k) {
                cmd.env(k, v);
            } else if let Some(raw_v) = self.opaque_env_by_key.get(k) {
                cmd.env(k, raw_v);
            }
        }
        for (k, v) in assignments {
            cmd.env(k, v);
        }
    }

    fn spawn_candidate(
        &self,
        prog: &Path,
        args: &[String],
        assignments: &[(String, String)],
        resolved: &ResolvedRedirs,
    ) -> io::Result<Child> {
        let mut proc_cmd = Command::new(prog);
        if !args.is_empty() {
            proc_cmd.args(args);
        }
        self.apply_child_env(&mut proc_cmd, assignments);
        if let Some(ref f) = resolved.stdin {
            proc_cmd.stdin(Stdio::from(f.try_clone()?));
        }
        if let Some(ref f) = resolved.stdout {
            proc_cmd.stdout(Stdio::from(f.try_clone()?));
        }
        if let Some(ref f) = resolved.stderr {
            proc_cmd.stderr(Stdio::from(f.try_clone()?));
        }
        proc_cmd.spawn()
    }

    fn spawn_external_with_redirs(
        &self,
        argv: &[String],
        path_var: &str,
        assignments: &[(String, String)],
        resolved: &mut ResolvedRedirs,
        allow_builtin_subshell: bool,
    ) -> Result<Child, i32> {
        let name = argv[0].as_str();
        let mut saw_denied = false;
        let mut last_err: Option<String> = None;

        if name.contains('/') {
            match self.spawn_candidate(Path::new(name), &argv[1..], assignments, resolved) {
                Ok(child) => return Ok(child),
                Err(e) => {
                    let code = if e.kind() == io::ErrorKind::NotFound {
                        127
                    } else {
                        126
                    };
                    write_diag(
                        &mut resolved.stderr,
                        &format!("nilix-sh: {}: {}\n", name, e),
                    );
                    return Err(code);
                }
            }
        }

        for dir in path_var.split(':') {
            let base = if dir.is_empty() { "." } else { dir };
            let candidate = Path::new(base).join(name);
            let Ok(meta) = fs::metadata(&candidate) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            if (meta.permissions().mode() & 0o111) == 0 {
                saw_denied = true;
                last_err = Some("Permission denied".to_string());
                continue;
            }
            match self.spawn_candidate(&candidate, &argv[1..], assignments, resolved) {
                Ok(child) => return Ok(child),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    saw_denied = true;
                    last_err = Some(e.to_string());
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    write_diag(
                        &mut resolved.stderr,
                        &format!("nilix-sh: {}: {}\n", name, e),
                    );
                    return Err(126);
                }
            }
        }

        if allow_builtin_subshell && is_builtin(name) {
            if let Ok(self_exe) = env::current_exe() {
                let sub_args = vec!["-c".to_string(), shell_quote_argv(argv)];
                match self.spawn_candidate(&self_exe, &sub_args, assignments, resolved) {
                    Ok(child) => return Ok(child),
                    Err(e) => {
                        write_diag(
                            &mut resolved.stderr,
                            &format!("nilix-sh: {}: {}\n", name, e),
                        );
                        return Err(126);
                    }
                }
            }
        }

        if saw_denied {
            let msg = last_err.as_deref().unwrap_or("Permission denied");
            write_diag(
                &mut resolved.stderr,
                &format!("nilix-sh: {}: {}\n", name, msg),
            );
            Err(126)
        } else if let Some(msg) = last_err {
            write_diag(
                &mut resolved.stderr,
                &format!("nilix-sh: {}: {}\n", name, msg),
            );
            Err(126)
        } else {
            write_diag(
                &mut resolved.stderr,
                &format!("nilix-sh: {}: command not found\n", name),
            );
            Err(127)
        }
    }

    fn exec_single_cmd(&mut self, raw: &SimpleCmd) -> i32 {
        let cmd = self.expand_cmd(raw);
        if cmd.argv.is_empty() {
            for (k, v) in cmd.assignments {
                self.set_var(k, v);
            }
            if !cmd.redirs.is_empty() {
                if let Err((msg, mut err_target)) = open_redirs(None, None, &cmd.redirs) {
                    write_diag(&mut err_target, &format!("nilix-sh: {}\n", msg));
                    return 1;
                }
            }
            return 0;
        }

        let name = cmd.argv[0].as_str();
        let eff_path = self.effective_path(&cmd.assignments);
        if is_builtin(name) {
            return self.exec_builtin(
                name,
                &cmd.argv[1..],
                &cmd.assignments,
                &cmd.redirs,
                &eff_path,
            );
        }

        let mut resolved = match open_redirs(None, None, &cmd.redirs) {
            Ok(r) => r,
            Err((msg, mut err_target)) => {
                write_diag(&mut err_target, &format!("nilix-sh: {}\n", msg));
                return 1;
            }
        };

        let mut child = match self.spawn_external_with_redirs(
            &cmd.argv,
            &eff_path,
            &cmd.assignments,
            &mut resolved,
            false,
        ) {
            Ok(c) => c,
            Err(code) => return code,
        };
        drop(resolved);

        match child.wait() {
            Ok(st) => exit_status_code(st),
            Err(e) => {
                eprintln!("nilix-sh: {}: {}", name, e);
                126
            }
        }
    }

    fn exec_builtin(
        &mut self,
        name: &str,
        args: &[String],
        assignments: &[(String, String)],
        redirs: &[Redir],
        eff_path: &str,
    ) -> i32 {
        // Apply input, stdout, and stderr redirections in strict left-to-right order
        // (including `2>`, `2>>`, and `2>&1`) for foreground builtins, routing any
        // setup diagnostic through the stderr destination selected so far.
        let ResolvedRedirs {
            stdin: in_file,
            stdout: mut out_file,
            stderr: mut err_file,
        } = match open_redirs(None, None, redirs) {
            Ok(r) => r,
            Err((msg, mut err_target)) => {
                write_diag(&mut err_target, &format!("nilix-sh: {}\n", msg));
                return 1;
            }
        };

        let mut write_err = |s: &str| {
            if let Some(ref mut f) = err_file {
                let _ = f.write_all(s.as_bytes());
                let _ = f.flush();
            } else {
                let _ = io::stderr().write_all(s.as_bytes());
                let _ = io::stderr().flush();
            }
        };

        let mut write_out = |s: &str| -> io::Result<()> {
            if let Some(ref mut f) = out_file {
                f.write_all(s.as_bytes())?;
                f.flush()
            } else {
                let mut stdout = io::stdout();
                stdout.write_all(s.as_bytes())?;
                stdout.flush()
            }
        };

        match name {
            "true" => 0,
            "false" => 1,
            "pwd" => match env::current_dir() {
                Ok(d) => match write_out(&format!("{}\n", d.display())) {
                    Ok(()) => 0,
                    Err(e) => {
                        write_err(&format!("pwd: write error: {}\n", e));
                        1
                    }
                },
                Err(e) => {
                    write_err(&format!("pwd: {}\n", e));
                    1
                }
            },
            "cd" => {
                let target = args
                    .first()
                    .cloned()
                    .or_else(|| self.vars.get("HOME").cloned())
                    .unwrap_or_else(|| "/".to_string());
                match env::set_current_dir(&target) {
                    Ok(()) => 0,
                    Err(e) => {
                        write_err(&format!("cd: {}: {}\n", target, e));
                        1
                    }
                }
            }
            "echo" => {
                let (no_nl, rest) = if args.first().map(|s| s.as_str()) == Some("-n") {
                    (true, &args[1..])
                } else {
                    (false, args)
                };
                let joined = rest.join(" ");
                let res = if no_nl {
                    write_out(&joined)
                } else {
                    write_out(&format!("{}\n", joined))
                };
                match res {
                    Ok(()) => 0,
                    Err(e) => {
                        write_err(&format!("echo: write error: {}\n", e));
                        1
                    }
                }
            }
            "export" => {
                if args.is_empty() {
                    let mut pairs: Vec<(&String, &String)> = self
                        .exported
                        .iter()
                        .filter_map(|k| self.vars.get(k).map(|v| (k, v)))
                        .collect();
                    pairs.sort_by(|a, b| a.0.cmp(b.0));
                    for (k, v) in pairs {
                        if let Err(e) = write_out(&format!("export {}={}\n", k, v)) {
                            write_err(&format!("export: write error: {}\n", e));
                            return 1;
                        }
                    }
                    return 0;
                }
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        self.set_var(k.to_string(), v.to_string());
                        self.exported.insert(k.to_string());
                    } else {
                        self.exported.insert(a.to_string());
                    }
                }
                0
            }
            "unset" => {
                for a in args {
                    self.unset_var(a);
                }
                0
            }
            "env" => {
                let mut map: HashMap<String, String> = self
                    .exported
                    .iter()
                    .filter_map(|k| self.vars.get(k).map(|v| (k.clone(), v.clone())))
                    .collect();
                for (k, v) in assignments {
                    map.insert(k.clone(), v.clone());
                }
                let mut pairs: Vec<(String, String)> = map.into_iter().collect();
                pairs.sort_by(|a, b| a.0.cmp(&b.0));
                for (k, v) in pairs {
                    if let Err(e) = write_out(&format!("{}={}\n", k, v)) {
                        write_err(&format!("env: write error: {}\n", e));
                        return 1;
                    }
                }
                0
            }
            "set" => {
                for a in args {
                    if a == "-e" || a == "-eu" || a == "-euo" {
                        self.errexit = true;
                    } else if a == "+e" {
                        self.errexit = false;
                    }
                }
                0
            }
            "which" => {
                let mut rc = 0;
                for a in args {
                    if let Some(p) = resolve_in_path_with(a, eff_path) {
                        if let Err(e) = write_out(&format!("{}\n", p.display())) {
                            write_err(&format!("which: write error: {}\n", e));
                            return 1;
                        }
                    } else if is_builtin(a) {
                        if let Err(e) = write_out(&format!("{}: shell builtin\n", a)) {
                            write_err(&format!("which: write error: {}\n", e));
                            return 1;
                        }
                    } else {
                        rc = 1;
                    }
                }
                rc
            }
            "test" | "[" => {
                let slice = if name == "[" && args.last().map(|s| s.as_str()) == Some("]") {
                    &args[..args.len() - 1]
                } else {
                    args
                };
                if eval_test(slice) {
                    0
                } else {
                    1
                }
            }
            "read" => {
                let var_name = args.first().map(|s| s.as_str()).unwrap_or("REPLY");
                let mut line = String::new();
                let read_res = if let Some(f) = in_file {
                    let mut reader = io::BufReader::new(f);
                    reader.read_line(&mut line)
                } else {
                    read_line_from_fd0(&mut line)
                };
                match read_res {
                    Ok(0) => {
                        self.set_var(var_name.to_string(), String::new());
                        1
                    }
                    Ok(_) => {
                        while line.ends_with('\n') || line.ends_with('\r') {
                            line.pop();
                        }
                        self.set_var(var_name.to_string(), line);
                        0
                    }
                    Err(e) => {
                        write_err(&format!("read: {}\n", e));
                        1
                    }
                }
            }
            "jobs" => {
                self.reap_finished_jobs();
                let mut idx = 1usize;
                for job in &self.jobs {
                    if let Some(pid) = job.id {
                        if let Err(e) =
                            write_out(&format!("[{}] {} Running {}\n", idx, pid, job.desc))
                        {
                            write_err(&format!("jobs: write error: {}\n", e));
                            return 1;
                        }
                        idx += 1;
                    }
                }
                0
            }
            "wait" => {
                self.reap_finished_jobs();
                if !args.is_empty() {
                    let mut pids = Vec::with_capacity(args.len());
                    for raw_arg in args {
                        let Ok(pid_arg) = raw_arg.parse::<u32>() else {
                            write_err(&format!("nilix-sh: wait: invalid pid '{}'\n", raw_arg));
                            return 2;
                        };
                        pids.push(pid_arg);
                    }
                    let mut last_rc = 0;
                    for pid_arg in pids {
                        if let Some(pos) = self.jobs.iter().position(|j| j.id == Some(pid_arg)) {
                            let job = self.jobs.remove(pos);
                            last_rc = wait_job(job);
                        } else if let Some(pos) =
                            self.completed_jobs.iter().position(|(p, _)| *p == pid_arg)
                        {
                            last_rc = self
                                .completed_jobs
                                .remove(pos)
                                .map(|(_, s)| s)
                                .unwrap_or(127);
                        } else {
                            write_err(&format!(
                                "nilix-sh: wait: pid {} is not a child of this shell\n",
                                pid_arg
                            ));
                            last_rc = 127;
                        }
                    }
                    last_rc
                } else {
                    self.completed_jobs.clear();
                    for job in self.jobs.drain(..) {
                        let _ = wait_job(job);
                    }
                    0
                }
            }
            "exit" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(self.last_status);
                self.should_exit = Some(code);
                code
            }
            "help" => match write_out(
                "nilix-sh built-ins: cd pwd echo export unset env set which test [ read jobs wait true false exit help\n",
            ) {
                Ok(()) => 0,
                Err(e) => {
                    write_err(&format!("help: write error: {}\n", e));
                    1
                }
            },
            _ => 127,
        }
    }
}

fn wait_job(job: Job) -> i32 {
    let mut last_code = job.last_status.unwrap_or(0);
    for child in job.children {
        let is_last = job.last_pid == Some(child.id());
        let rc = child.wait_code().unwrap_or(1);
        if is_last {
            last_code = rc;
        }
    }
    last_code
}

fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        "cd" | "pwd"
            | "echo"
            | "export"
            | "unset"
            | "env"
            | "set"
            | "which"
            | "test"
            | "["
            | "read"
            | "jobs"
            | "wait"
            | "true"
            | "false"
            | "exit"
            | "help"
    )
}

fn eval_test(args: &[String]) -> bool {
    if args.is_empty() {
        return false;
    }
    if args[0] == "!" {
        return !eval_test(&args[1..]);
    }
    match args.len() {
        1 => !args[0].is_empty(),
        2 => match args[0].as_str() {
            "-z" => args[1].is_empty(),
            "-n" => !args[1].is_empty(),
            "-e" => Path::new(&args[1]).exists(),
            "-f" => Path::new(&args[1]).is_file(),
            "-d" => Path::new(&args[1]).is_dir(),
            "-s" => fs::metadata(&args[1]).map(|m| m.len() > 0).unwrap_or(false),
            _ => false,
        },
        3 => match args[1].as_str() {
            "=" | "==" => args[0] == args[2],
            "!=" => args[0] != args[2],
            "-eq" => parse_pair(&args[0], &args[2]).is_some_and(|(a, b)| a == b),
            "-ne" => parse_pair(&args[0], &args[2]).is_some_and(|(a, b)| a != b),
            "-gt" => parse_pair(&args[0], &args[2]).is_some_and(|(a, b)| a > b),
            "-ge" => parse_pair(&args[0], &args[2]).is_some_and(|(a, b)| a >= b),
            "-lt" => parse_pair(&args[0], &args[2]).is_some_and(|(a, b)| a < b),
            "-le" => parse_pair(&args[0], &args[2]).is_some_and(|(a, b)| a <= b),
            _ => false,
        },
        _ => false,
    }
}

fn parse_pair(a: &str, b: &str) -> Option<(i64, i64)> {
    Some((a.parse().ok()?, b.parse().ok()?))
}

fn write_diag(err_file: &mut Option<File>, msg: &str) {
    if let Some(ref mut f) = err_file {
        let _ = f.write_all(msg.as_bytes());
        let _ = f.flush();
    } else {
        let _ = io::stderr().write_all(msg.as_bytes());
        let _ = io::stderr().flush();
    }
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn resolve_in_path_with(cmd: &str, path_var: &str) -> Option<PathBuf> {
    if cmd.contains('/') {
        let p = PathBuf::from(cmd);
        return if is_executable_file(&p) {
            Some(p)
        } else {
            None
        };
    }
    for dir in path_var.split(':') {
        let base = if dir.is_empty() { "." } else { dir };
        let candidate = Path::new(base).join(cmd);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn shell_quote_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

struct ResolvedRedirs {
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
}

fn open_redirs(
    initial_stdin: Option<File>,
    initial_stdout: Option<File>,
    redirs: &[Redir],
) -> Result<ResolvedRedirs, (String, Option<File>)> {
    let mut cur_stdin: Option<File> = initial_stdin;
    let mut cur_stdout: Option<File> = initial_stdout;
    let mut cur_stderr: Option<File> = None;

    for r in redirs {
        match r {
            Redir::Stdin(p) => match File::open(p) {
                Ok(f) => cur_stdin = Some(f),
                Err(e) => return Err((format!("{}: {}", p, e), cur_stderr)),
            },
            Redir::StdoutTrunc(p) => match File::create(p) {
                Ok(f) => cur_stdout = Some(f),
                Err(e) => return Err((format!("{}: {}", p, e), cur_stderr)),
            },
            Redir::StdoutAppend(p) => match OpenOptions::new().create(true).append(true).open(p) {
                Ok(f) => cur_stdout = Some(f),
                Err(e) => return Err((format!("{}: {}", p, e), cur_stderr)),
            },
            Redir::StderrTrunc(p) => match File::create(p) {
                Ok(f) => cur_stderr = Some(f),
                Err(e) => return Err((format!("{}: {}", p, e), cur_stderr)),
            },
            Redir::StderrAppend(p) => match OpenOptions::new().create(true).append(true).open(p) {
                Ok(f) => cur_stderr = Some(f),
                Err(e) => return Err((format!("{}: {}", p, e), cur_stderr)),
            },
            Redir::StderrToStdout => {
                if let Some(ref out_f) = cur_stdout {
                    match out_f.try_clone() {
                        Ok(cloned) => cur_stderr = Some(cloned),
                        Err(e) => return Err((format!("2>&1: {}", e), cur_stderr)),
                    }
                } else {
                    match sys::dup_cloexec(1) {
                        Ok(dup_fd) => cur_stderr = Some(unsafe { File::from_raw_fd(dup_fd) }),
                        Err(e) => return Err((format!("2>&1: {}", e), cur_stderr)),
                    }
                }
            }
        }
    }

    Ok(ResolvedRedirs {
        stdin: cur_stdin,
        stdout: cur_stdout,
        stderr: cur_stderr,
    })
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Two-char / multi-char operators
        if input[i..].starts_with("2>&1") {
            tokens.push(Token::RedirErrToOut);
            i += 4;
            continue;
        }
        if input[i..].starts_with("2>>") {
            tokens.push(Token::RedirErrAppend);
            i += 3;
            continue;
        }
        if input[i..].starts_with("2>") {
            tokens.push(Token::RedirErr);
            i += 2;
            continue;
        }
        if input[i..].starts_with("&&") {
            tokens.push(Token::AndIf);
            i += 2;
            continue;
        }
        if input[i..].starts_with("||") {
            tokens.push(Token::OrIf);
            i += 2;
            continue;
        }
        if input[i..].starts_with(">>") {
            tokens.push(Token::RedirAppend);
            i += 2;
            continue;
        }
        match b {
            b'|' => {
                tokens.push(Token::Pipe);
                i += 1;
                continue;
            }
            b';' => {
                tokens.push(Token::Semi);
                i += 1;
                continue;
            }
            b'&' => {
                tokens.push(Token::Amp);
                i += 1;
                continue;
            }
            b'<' => {
                tokens.push(Token::RedirIn);
                i += 1;
                continue;
            }
            b'>' => {
                tokens.push(Token::RedirOut);
                i += 1;
                continue;
            }
            _ => {}
        }

        // Read a word preserving quote characters for expansion stage.
        let start = i;
        let mut in_single = false;
        let mut in_double = false;
        while i < bytes.len() {
            let c = bytes[i];
            if c == b'\'' && !in_double {
                in_single = !in_single;
                i += 1;
            } else if c == b'"' && !in_single {
                in_double = !in_double;
                i += 1;
            } else if c == b'\\' && !in_single {
                i += 1;
                if i < bytes.len() {
                    let ch = input[i..].chars().next().unwrap();
                    i += ch.len_utf8();
                }
            } else if !in_single
                && !in_double
                && (c.is_ascii_whitespace() || matches!(c, b'|' | b';' | b'&' | b'<' | b'>' | b'#'))
            {
                break;
            } else {
                i += 1;
            }
        }
        if in_single || in_double {
            return Err("unterminated quote".to_string());
        }
        tokens.push(Token::Word(input[start..i].to_string()));
    }
    Ok(tokens)
}

fn is_valid_assignment(word: &str) -> Option<(String, String)> {
    let (k, v) = word.split_once('=')?;
    if k.is_empty() {
        return None;
    }
    let mut chars = k.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((k.to_string(), v.to_string()))
}

fn parse_list(tokens: &[Token]) -> Result<Vec<AndOrList>, String> {
    let mut lists = Vec::new();
    let mut entries = Vec::new();
    let mut idx = 0;
    let mut next_op = ListOp::Always;
    let mut expect_cmd_after: Option<&'static str> = None;

    while idx < tokens.len() {
        let mut cmds = Vec::new();
        let mut cur = SimpleCmd {
            assignments: Vec::new(),
            argv: Vec::new(),
            redirs: Vec::new(),
        };

        while idx < tokens.len() {
            match &tokens[idx] {
                Token::Word(w) => {
                    expect_cmd_after = None;
                    if cur.argv.is_empty() {
                        if let Some((k, v)) = is_valid_assignment(w) {
                            cur.assignments.push((k, v));
                            idx += 1;
                            continue;
                        }
                    }
                    cur.argv.push(w.clone());
                    idx += 1;
                }
                Token::RedirIn
                | Token::RedirOut
                | Token::RedirAppend
                | Token::RedirErr
                | Token::RedirErrAppend => {
                    expect_cmd_after = None;
                    let op = tokens[idx].clone();
                    idx += 1;
                    let Some(Token::Word(target)) = tokens.get(idx) else {
                        return Err("expected filename after redirection".to_string());
                    };
                    let redir = match op {
                        Token::RedirIn => Redir::Stdin(target.clone()),
                        Token::RedirOut => Redir::StdoutTrunc(target.clone()),
                        Token::RedirAppend => Redir::StdoutAppend(target.clone()),
                        Token::RedirErr => Redir::StderrTrunc(target.clone()),
                        Token::RedirErrAppend => Redir::StderrAppend(target.clone()),
                        _ => unreachable!(),
                    };
                    cur.redirs.push(redir);
                    idx += 1;
                }
                Token::RedirErrToOut => {
                    expect_cmd_after = None;
                    cur.redirs.push(Redir::StderrToStdout);
                    idx += 1;
                }
                Token::Pipe => {
                    if cur.argv.is_empty() && cur.assignments.is_empty() && cur.redirs.is_empty() {
                        return Err("unexpected '|'".to_string());
                    }
                    cmds.push(cur);
                    cur = SimpleCmd {
                        assignments: Vec::new(),
                        argv: Vec::new(),
                        redirs: Vec::new(),
                    };
                    expect_cmd_after = Some("|");
                    idx += 1;
                }
                Token::AndIf | Token::OrIf => {
                    let (op_after, op_str) = match tokens[idx] {
                        Token::AndIf => (ListOp::And, "&&"),
                        Token::OrIf => (ListOp::Or, "||"),
                        _ => unreachable!(),
                    };
                    if let Some(prev) = expect_cmd_after {
                        return Err(format!("unexpected '{}' after '{}'", op_str, prev));
                    }
                    idx += 1;
                    if !cur.argv.is_empty() || !cur.assignments.is_empty() || !cur.redirs.is_empty()
                    {
                        cmds.push(cur);
                    }
                    if cmds.is_empty() {
                        return Err(format!("unexpected '{}'", op_str));
                    }
                    entries.push(ListEntry {
                        op: next_op,
                        pipeline: Pipeline { cmds },
                    });
                    next_op = op_after;
                    expect_cmd_after = Some(op_str);
                    cmds = Vec::new();
                    cur = SimpleCmd {
                        assignments: Vec::new(),
                        argv: Vec::new(),
                        redirs: Vec::new(),
                    };
                    break;
                }
                Token::Semi | Token::Amp => {
                    let (background, op_str) = if tokens[idx] == Token::Amp {
                        (true, "&")
                    } else {
                        (false, ";")
                    };
                    if let Some(prev) = expect_cmd_after {
                        return Err(format!("unexpected '{}' after '{}'", op_str, prev));
                    }
                    idx += 1;
                    if !cur.argv.is_empty() || !cur.assignments.is_empty() || !cur.redirs.is_empty()
                    {
                        cmds.push(cur);
                    }
                    if !cmds.is_empty() {
                        entries.push(ListEntry {
                            op: next_op,
                            pipeline: Pipeline { cmds },
                        });
                    }
                    if !entries.is_empty() {
                        lists.push(AndOrList {
                            entries: std::mem::take(&mut entries),
                            background,
                        });
                    }
                    next_op = ListOp::Always;
                    expect_cmd_after = None;
                    cmds = Vec::new();
                    cur = SimpleCmd {
                        assignments: Vec::new(),
                        argv: Vec::new(),
                        redirs: Vec::new(),
                    };
                    break;
                }
            }
        }
        if !cur.argv.is_empty() || !cur.assignments.is_empty() || !cur.redirs.is_empty() {
            cmds.push(cur);
        }
        if !cmds.is_empty() {
            entries.push(ListEntry {
                op: next_op,
                pipeline: Pipeline { cmds },
            });
            next_op = ListOp::Always;
        }
    }
    if let Some(op) = expect_cmd_after {
        return Err(format!("incomplete command after '{}'", op));
    }
    if !entries.is_empty() {
        lists.push(AndOrList {
            entries,
            background: false,
        });
    }
    Ok(lists)
}

fn needs_continuation(pending: &str) -> bool {
    match tokenize(pending) {
        Ok(tokens) => matches!(
            tokens.last(),
            Some(Token::Pipe | Token::AndIf | Token::OrIf)
        ),
        Err(_) => false,
    }
}

fn run_script(shell: &mut Shell, content: &str) -> i32 {
    let mut pending = String::new();
    for line in content.lines() {
        if !pending.is_empty() {
            pending.push('\n');
        }
        pending.push_str(line);
        if needs_continuation(&pending) {
            continue;
        }
        shell.run_line(&pending);
        pending.clear();
        if let Some(code) = shell.should_exit {
            return code;
        }
    }
    if !pending.is_empty() {
        shell.run_line(&pending);
        if let Some(code) = shell.should_exit {
            return code;
        }
    }
    shell.last_status
}

fn shell_args_for_c(argv: &[String]) -> Vec<String> {
    if argv.len() >= 4 {
        argv[3..].to_vec()
    } else {
        vec![argv
            .first()
            .cloned()
            .unwrap_or_else(|| "nilix-sh".to_string())]
    }
}

fn is_interactive_session(args: &[String], stdin_is_tty: bool, stderr_is_tty: bool) -> bool {
    args.get(1).is_some_and(|a| a == "-i") || (stdin_is_tty && stderr_is_tty)
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() >= 3 && args[1] == "-c" {
        let _ = sys::reset_sigpipe();
        let mut sh = Shell::new(shell_args_for_c(&args));
        let code = run_script(&mut sh, &args[2]);
        std::process::exit(code);
    }

    if args.len() >= 2 && args[1] != "-i" {
        let _ = sys::reset_sigpipe();
        let script_path = &args[1];
        let content = match fs::read_to_string(script_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("nilix-sh: {}: {}", script_path, e);
                std::process::exit(127);
            }
        };
        let mut sh = Shell::new(args[1..].to_vec());
        let code = run_script(&mut sh, &content);
        std::process::exit(code);
    }

    // Interactive / stdin REPL. Only print prompts when `-i` is requested or
    // stdin & stderr are terminals, and write prompts to stderr so piped
    // scripts never see prompt text mixed into stdout. Read directly from fd 0
    // one line at a time (without Rust's global `io::stdin()` BufReader) so
    // forked background children never inherit buffered script lines.
    let interactive = is_interactive_session(&args, sys::is_tty(0), sys::is_tty(2));
    if !interactive {
        let _ = sys::reset_sigpipe();
    }
    let mut sh = Shell::new(args);
    let mut pending = String::new();
    loop {
        if interactive {
            let prompt = if pending.is_empty() {
                sh.vars
                    .get("PS1")
                    .cloned()
                    .unwrap_or_else(|| "nilix# ".to_string())
            } else {
                sh.vars
                    .get("PS2")
                    .cloned()
                    .unwrap_or_else(|| "> ".to_string())
            };
            let _ = io::stderr().write_all(prompt.as_bytes());
            let _ = io::stderr().flush();
        }

        let mut line = String::new();
        match read_line_from_fd0(&mut line) {
            Ok(0) => {
                if !pending.is_empty() {
                    sh.run_line(&pending);
                    if let Some(code) = sh.should_exit {
                        std::process::exit(code);
                    }
                }
                break;
            }
            Ok(_) => {
                pending.push_str(&line);
                if needs_continuation(&pending) {
                    continue;
                }
                sh.run_line(&pending);
                pending.clear();
                if let Some(code) = sh.should_exit {
                    std::process::exit(code);
                }
            }
            Err(_) => break,
        }
    }
    std::process::exit(sh.last_status);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tokenize_and_parse_pipeline() {
        let toks = tokenize("echo \"hello world\" | tr a-z A-Z > /tmp/out.txt && echo ok").unwrap();
        let list = parse_list(&toks).unwrap();
        assert_eq!(list.len(), 1);
        assert!(!list[0].background);
        assert_eq!(list[0].entries.len(), 2);
        assert_eq!(list[0].entries[0].pipeline.cmds.len(), 2);
        assert_eq!(list[0].entries[1].op, ListOp::And);

        let bg_toks = tokenize("cd /tmp && true &").unwrap();
        let bg_list = parse_list(&bg_toks).unwrap();
        assert_eq!(bg_list.len(), 1);
        assert!(bg_list[0].background);
        assert_eq!(bg_list[0].entries.len(), 2);
    }

    #[test]
    fn test_variable_expansion_and_quotes() {
        let mut sh = Shell::new(vec!["nilix-sh".into(), "arg1".into()]);
        sh.run_line("FOO=nilix");
        assert_eq!(sh.expand_word("$FOO-${FOO}-$1"), "nilix-nilix-arg1");
        assert_eq!(sh.expand_word("'$FOO'"), "$FOO");
        assert_eq!(sh.expand_word("\"$FOO\""), "nilix");
    }

    #[test]
    fn test_script_execution_with_pipes_and_redirs() {
        let dir = env::temp_dir().join(format!("nilix-sh-test-{}", sys::pid()));
        let _ = fs::create_dir_all(&dir);
        let out = dir.join("result.txt");
        let script = format!(
            "NAME=hybrid\n\
             echo \"hello $NAME\" > {out}\n\
             test -f {out} && echo ok >> {out}\n\
             false || echo recovered >> {out}\n",
            out = out.display()
        );
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        let rc = run_script(&mut sh, &script);
        assert_eq!(rc, 0);
        let content = fs::read_to_string(&out).unwrap();
        assert_eq!(content, "hello hybrid\nok\nrecovered\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_errexit_and_or_semantics() {
        // `false || echo recovered` must NOT trigger set -e.
        let mut sh1 = Shell::new(vec!["nilix-sh".into()]);
        let rc1 = run_script(&mut sh1, "set -e\nfalse || true\ntrue\n");
        assert_eq!(rc1, 0);
        assert!(sh1.should_exit.is_none());

        // `true && false` fails as the final command in an AND/OR list and MUST trigger set -e.
        let mut sh2 = Shell::new(vec!["nilix-sh".into()]);
        let rc2 = run_script(&mut sh2, "set -e\ntrue && false\ntrue\n");
        assert_eq!(rc2, 1);
        assert_eq!(sh2.should_exit, Some(1));

        // `false && true` is guarded by `&&`, so the subsequent line still runs.
        let mut sh3 = Shell::new(vec!["nilix-sh".into()]);
        let rc3 = run_script(&mut sh3, "set -e\nfalse && true\ntrue\n");
        assert_eq!(rc3, 0);
        assert!(sh3.should_exit.is_none());
    }

    #[test]
    fn test_pipeline_missing_downstream_does_not_deadlock_large_producer() {
        // Producer emits > 128 KiB (exceeding standard 64 KiB Linux pipe capacity) into a
        // nonexistent downstream command; dropping the unused read end avoids hanging.
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        let rc =
            sh.run_line("dd if=/dev/zero bs=1024 count=256 2>/dev/null | __nilix_no_such_cmd__");
        assert_eq!(rc, 127);
    }

    #[test]
    fn test_background_pipeline_returns_immediately() {
        let dir = env::temp_dir().join(format!("nilix-sh-bg-test-{}", sys::pid()));
        let _ = fs::create_dir_all(&dir);
        let out = dir.join("bg.txt");
        let mut sh = Shell::new(vec!["nilix-sh".into()]);

        let start = std::time::Instant::now();
        let line = format!(
            "sh -c 'sleep 1; echo bg-pipe-ok' | cat > {} &",
            out.display()
        );
        let rc = sh.run_line(&line);
        let elapsed = start.elapsed();

        assert_eq!(rc, 0);
        assert!(
            elapsed < std::time::Duration::from_millis(600),
            "background pipeline blocked shell for {:?}",
            elapsed
        );
        assert_eq!(sh.jobs.len(), 1);
        assert_eq!(sh.jobs[0].children.len(), 1);

        let wait_rc = sh.run_line("wait");
        assert_eq!(wait_rc, 0);
        assert!(sh.jobs.is_empty());
        assert_eq!(fs::read_to_string(&out).unwrap(), "bg-pipe-ok\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wait_preserves_completed_job_status_and_rejects_unknown_pid() {
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        assert_eq!(sh.run_line("sh -c 'exit 42' &"), 0);
        let bg_pid = sh.last_bg_pid.expect("last_bg_pid recorded");
        // Allow background job to exit and be reaped during a subsequent foreground command.
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_eq!(sh.run_line("true"), 0);
        assert!(sh.jobs.is_empty());
        // `wait <pid>` must still observe the preserved exit status 42.
        assert_eq!(sh.run_line(&format!("wait {}", bg_pid)), 42);
        // Once consumed, waiting on the same PID again (or an unknown PID) must fail with 127.
        assert_eq!(sh.run_line(&format!("wait {}", bg_pid)), 127);
        assert_eq!(sh.run_line("wait 999999"), 127);
        assert_eq!(sh.run_line("wait notapid"), 2);
    }

    #[test]
    fn test_stderr_to_stdout_into_pipe_and_redir_order() {
        let dir = env::temp_dir().join(format!("nilix-sh-redir-test-{}", sys::pid()));
        let _ = fs::create_dir_all(&dir);
        let pipe_out = dir.join("pipe.txt");
        let file_out = dir.join("file.txt");
        let mut sh = Shell::new(vec!["nilix-sh".into()]);

        // `2>&1 | cat` must forward producer stderr into the pipeline.
        let rc1 = sh.run_line(&format!(
            "sh -c 'echo from-err >&2' 2>&1 | cat > {}",
            pipe_out.display()
        ));
        assert_eq!(rc1, 0);
        assert_eq!(fs::read_to_string(&pipe_out).unwrap(), "from-err\n");

        // `2>&1 > file | cat` must send stderr to the pipe and stdout to `file`.
        let rc2 = sh.run_line(&format!(
            "sh -c 'echo to-file; echo to-pipe >&2' 2>&1 > {} | cat > {}",
            file_out.display(),
            pipe_out.display()
        ));
        assert_eq!(rc2, 0);
        assert_eq!(fs::read_to_string(&file_out).unwrap(), "to-file\n");
        assert_eq!(fs::read_to_string(&pipe_out).unwrap(), "to-pipe\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_utf8_backslash_escape_in_tokenize_and_expand() {
        let sh = Shell::new(vec!["nilix-sh".into()]);
        let toks = tokenize(r"echo \中\文").expect("tokenize escaped UTF-8");
        assert_eq!(
            toks,
            vec![Token::Word("echo".into()), Token::Word(r"\中\文".into()),]
        );
        assert_eq!(sh.expand_word(r"\中\文"), "中文");
        assert_eq!(sh.expand_word(r"\éa"), "éa");
    }

    #[test]
    fn test_completed_job_history_invalidates_pid_reuse_and_is_bounded() {
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        sh.record_completed_job(555, 11);
        sh.record_completed_job(555, 22);
        assert_eq!(sh.completed_jobs.len(), 1);
        assert_eq!(sh.run_line("wait 555"), 22);
        assert_eq!(sh.run_line("wait 555"), 127);

        for pid in 1..=(MAX_COMPLETED_JOBS as u32 + 50) {
            sh.record_completed_job(pid, (pid % 100) as i32);
        }
        assert_eq!(sh.completed_jobs.len(), MAX_COMPLETED_JOBS);
        // Oldest entries were evicted while newest entries remain waitable.
        assert_eq!(sh.run_line("wait 1"), 127);
        let newest = MAX_COMPLETED_JOBS as u32 + 50;
        assert_eq!(
            sh.run_line(&format!("wait {}", newest)),
            (newest % 100) as i32
        );
    }

    #[test]
    fn test_pid_reuse_supersedes_older_pipeline_with_live_upstream_stage() {
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        // Simulate an older pipeline whose last stage already exited with 9
        // (releasing PID 77777) while an upstream stage is still running.
        let upstream = Command::new("/bin/sh")
            .args(["-c", "sleep 0.4"])
            .spawn()
            .unwrap();
        sh.jobs.push(Job {
            id: Some(77777),
            last_pid: Some(77777),
            desc: "old-pipeline".into(),
            children: vec![TrackedChild::Std(upstream)],
            last_status: Some(9),
        });

        // Register a newer job reusing PID 77777 that exits with 33.
        let new_child = Command::new("/bin/sh")
            .args(["-c", "exit 33"])
            .spawn()
            .unwrap();
        let real_new_pid = new_child.id();
        sh.register_background_job(
            77777,
            Some(real_new_pid),
            None,
            "new-job".into(),
            vec![TrackedChild::Std(new_child)],
        );

        // Older job must still be tracked for reaping, but no longer own PID 77777.
        assert_eq!(sh.jobs.len(), 2);
        assert_eq!(sh.jobs[0].id, None);
        assert_eq!(sh.jobs[1].id, Some(77777));

        // `wait 77777` must wait for and return the NEW job's status (33), not 9.
        assert_eq!(sh.run_line("wait 77777"), 33);
        // Clean up the remaining older upstream stage.
        assert_eq!(sh.run_line("wait"), 0);
        // Superseded older job must NOT have published status 9 under PID 77777.
        assert_eq!(sh.run_line("wait 77777"), 127);
    }

    #[test]
    fn test_read_builtin_with_stdin_redirection() {
        let dir = env::temp_dir().join(format!("nilix-sh-read-test-{}", sys::pid()));
        let _ = fs::create_dir_all(&dir);
        let f = dir.join("in.txt");
        fs::write(&f, "MUSL-DYN-HELLO-OK tag=hybrid-rootfs\n").unwrap();
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        assert_eq!(sh.run_line(&format!("read GOT < {}", f.display())), 0);
        assert_eq!(sh.lookup_var("GOT"), "MUSL-DYN-HELLO-OK tag=hybrid-rootfs");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_builtin_stderr_redirection_and_write_error_status() {
        let dir = env::temp_dir().join(format!("nilix-sh-builtin-redir-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let err_path = dir.join("err.txt");
        let out_path = dir.join("combined.txt");
        let mut sh = Shell::new(vec!["nilix-sh".into()]);

        // `cd /missing 2>err_path` must create err_path and capture the error.
        let rc = sh.run_line(&format!(
            "cd /__nilix_missing_dir__ 2>{}",
            err_path.display()
        ));
        assert_eq!(rc, 1);
        let err_text = fs::read_to_string(&err_path).expect("err_path created");
        assert!(
            err_text.contains("cd:"),
            "expected cd error, got: {}",
            err_text
        );

        // `cd /missing >out_path 2>&1` must route builtin stderr into out_path.
        let rc2 = sh.run_line(&format!(
            "cd /__nilix_missing_dir__ >{} 2>&1",
            out_path.display()
        ));
        assert_eq!(rc2, 1);
        let out_text = fs::read_to_string(&out_path).expect("out_path created");
        assert!(
            out_text.contains("cd:"),
            "expected cd error, got: {}",
            out_text
        );

        // Writing to `/dev/full` fails with ENOSPC; `echo` must return nonzero
        // and trigger `set -e`.
        if Path::new("/dev/full").exists() {
            let mut sh_e = Shell::new(vec!["nilix-sh".into()]);
            let rc3 = run_script(&mut sh_e, "set -e\necho fail-me > /dev/full\ntrue\n");
            assert_eq!(rc3, 1);
            assert_eq!(sh_e.should_exit, Some(1));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_effective_path_override_and_redir_setup_error_routing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = env::temp_dir().join(format!("nilix-sh-path-redir-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        let tools = dir.join("tools");
        fs::create_dir_all(&tools).unwrap();
        let tool_bin = tools.join("my_custom_tool");
        fs::write(&tool_bin, "#!/bin/sh\necho custom-tool-ran\n").unwrap();
        fs::set_permissions(&tool_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let out_file = dir.join("tool.out");
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        // Command-scoped `PATH=... tool` must resolve `tool` in the assigned PATH.
        let rc1 = sh.run_line(&format!(
            "PATH={} my_custom_tool > {}",
            tools.display(),
            out_file.display()
        ));
        assert_eq!(rc1, 0);
        assert_eq!(fs::read_to_string(&out_file).unwrap(), "custom-tool-ran\n");

        // Standalone shell variable `PATH=...` must also be used for foreground & pipelines.
        let pipe_out = dir.join("pipe.out");
        let rc2 = sh.run_line(&format!(
            "PATH={}:/bin:/usr/bin; my_custom_tool | cat > {}",
            tools.display(),
            pipe_out.display()
        ));
        assert_eq!(rc2, 0);
        assert_eq!(fs::read_to_string(&pipe_out).unwrap(), "custom-tool-ran\n");

        // Redirection setup errors must be routed to stderr selected by preceding `2>`.
        let builtin_err = dir.join("builtin_err.txt");
        let rc3 = sh.run_line(&format!(
            "read VALUE 2>{} < {}/missing.in",
            builtin_err.display(),
            dir.display()
        ));
        assert_eq!(rc3, 1);
        let b_diag = fs::read_to_string(&builtin_err).unwrap();
        assert!(
            b_diag.contains("missing.in"),
            "builtin setup error missing from redirected stderr: {}",
            b_diag
        );

        let ext_err = dir.join("ext_err.txt");
        let rc4 = sh.run_line(&format!(
            "/bin/cat 2>{} < {}/missing2.in",
            ext_err.display(),
            dir.display()
        ));
        assert_eq!(rc4, 1);
        let e_diag = fs::read_to_string(&ext_err).unwrap();
        assert!(
            e_diag.contains("missing2.in"),
            "external setup error missing from redirected stderr: {}",
            e_diag
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_unexported_vars_nonexec_path_shadowing_and_empty_or_missing_redirs() {
        let dir = env::temp_dir().join(format!("nilix-sh-posix-edge-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        let dir_noexec = dir.join("noexec_bin");
        let dir_exec = dir.join("exec_bin");
        fs::create_dir_all(&dir_noexec).unwrap();
        fs::create_dir_all(&dir_exec).unwrap();

        // 1. Unexported shell variable (via assignment or `read`) must NOT leak to external commands.
        let secret_in = dir.join("secret.in");
        fs::write(&secret_in, "top-secret\n").unwrap();
        let env_out = dir.join("env.out");
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        assert_eq!(sh.run_line("PRIVATE_ASSIGN=hidden"), 0);
        assert_eq!(
            sh.run_line(&format!("read PRIVATE_READ < {}", secret_in.display())),
            0
        );
        assert_eq!(sh.run_line("export PUBLIC_EXPORT=visible"), 0);
        assert_eq!(
            sh.run_line(&format!(
                "SCOPED_ONLY=once /bin/sh -c 'echo \"$PRIVATE_ASSIGN|$PRIVATE_READ|$PUBLIC_EXPORT|$SCOPED_ONLY\"' > {}",
                env_out.display()
            )),
            0
        );
        assert_eq!(fs::read_to_string(&env_out).unwrap(), "||visible|once\n");
        // Prefix assignment must not persist into subsequent commands.
        assert_eq!(
            sh.run_line(&format!(
                "/bin/sh -c 'echo \"$SCOPED_ONLY\"' > {}",
                env_out.display()
            )),
            0
        );
        assert_eq!(fs::read_to_string(&env_out).unwrap(), "\n");

        // 2. Non-executable regular file in earlier PATH dir must NOT shadow executable in later dir.
        let shadowed = dir_noexec.join("dup_tool");
        let real_bin = dir_exec.join("dup_tool");
        let only_denied = dir_noexec.join("denied_only");
        fs::write(&shadowed, "#!/bin/sh\necho wrong\n").unwrap();
        fs::set_permissions(&shadowed, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&real_bin, "#!/bin/sh\necho real-exec-ok\n").unwrap();
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&only_denied, "#!/bin/sh\necho denied\n").unwrap();
        fs::set_permissions(&only_denied, fs::Permissions::from_mode(0o644)).unwrap();

        let tool_out = dir.join("dup.out");
        let rc_ok = sh.run_line(&format!(
            "PATH={}:{} dup_tool > {}",
            dir_noexec.display(),
            dir_exec.display(),
            tool_out.display()
        ));
        assert_eq!(rc_ok, 0);
        assert_eq!(fs::read_to_string(&tool_out).unwrap(), "real-exec-ok\n");

        // When all matching PATH candidates are denied, status must be 126 and diag routed to `2>`.
        let denied_err = dir.join("denied.err");
        let rc_denied = sh.run_line(&format!(
            "PATH={}:{} denied_only 2>{}",
            dir_noexec.display(),
            dir_exec.display(),
            denied_err.display()
        ));
        assert_eq!(rc_denied, 126);
        assert!(fs::read_to_string(&denied_err)
            .unwrap()
            .contains("denied_only"));

        // 3. Redirection-only command `>log` truncates existing file; `missing 2>err` captures 127 diag.
        let trunc_log = dir.join("trunc.log");
        fs::write(&trunc_log, "stale-content\n").unwrap();
        assert_eq!(sh.run_line(&format!("> {}", trunc_log.display())), 0);
        assert_eq!(fs::read_to_string(&trunc_log).unwrap(), "");

        let missing_err = dir.join("missing.err");
        let rc_missing = sh.run_line(&format!(
            "__nilix_missing_tool__ 2>{}",
            missing_err.display()
        ));
        assert_eq!(rc_missing, 127);
        assert!(fs::read_to_string(&missing_err)
            .unwrap()
            .contains("command not found"));

        // Pipeline missing stage must also route its 127 diagnostic to its `2>` file.
        let pipe_missing_err = dir.join("pipe_missing.err");
        let rc_pipe_missing = sh.run_line(&format!(
            "/bin/echo hi | __nilix_missing_pipe_tool__ 2>{}",
            pipe_missing_err.display()
        ));
        assert_eq!(rc_pipe_missing, 127);
        assert!(fs::read_to_string(&pipe_missing_err)
            .unwrap()
            .contains("command not found"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_non_utf8_env_downstream_pipeline_failure_and_dash_c_args() {
        use std::os::unix::ffi::OsStringExt;

        // 1. Non-UTF-8 inherited environment entry must not panic and must be preserved for children.
        let dir = env::temp_dir().join(format!("nilix-sh-r11-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let raw_val = OsString::from_vec(vec![b'o', b'k', 0xff, b'!']);
        let mut init_env: Vec<(OsString, OsString)> = env::vars_os().collect();
        init_env.push((OsString::from("NILIX_RAW_BYTES"), raw_val));
        let mut sh_raw = Shell::from_env_iter(vec!["nilix-sh".into()], init_env);
        let raw_out = dir.join("raw.out");
        let rc_raw = sh_raw.run_line(&format!(
            "/bin/sh -c 'printf \"%s\" \"$NILIX_RAW_BYTES\"' > {}",
            raw_out.display()
        ));
        assert_eq!(rc_raw, 0);
        assert_eq!(fs::read(&raw_out).unwrap(), vec![b'o', b'k', 0xff, b'!']);

        // 2. Downstream stages still execute when an upstream pipeline stage fails lookup,
        // and background pipelines with a failed last stage do not block synchronously.
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        let down_out = dir.join("down.out");
        let down_err = dir.join("down.err");
        let rc_pipe = sh.run_line(&format!(
            "__nilix_missing_upstream__ 2>{} | /bin/echo done > {}",
            down_err.display(),
            down_out.display()
        ));
        assert_eq!(rc_pipe, 0);
        assert_eq!(fs::read_to_string(&down_out).unwrap(), "done\n");
        assert!(fs::read_to_string(&down_err)
            .unwrap()
            .contains("command not found"));

        let start = std::time::Instant::now();
        let bg_err = dir.join("bg_fail.err");
        let rc_bg = sh.run_line(&format!(
            "/bin/sleep 1 | __nilix_missing_last__ 2>{} &",
            bg_err.display()
        ));
        let elapsed = start.elapsed();
        assert_eq!(rc_bg, 0);
        assert!(
            elapsed < std::time::Duration::from_millis(600),
            "background pipeline with failed last stage blocked for {:?}",
            elapsed
        );
        let bg_pid = sh.last_bg_pid.expect("bg pid recorded");
        assert_eq!(sh.run_line(&format!("wait {}", bg_pid)), 127);

        // 3. `sh -c <cmd> [command_name [arg1 ...]]` maps $0 and $1.. per POSIX.
        let c_args = shell_args_for_c(&[
            "nilix-sh".into(),
            "-c".into(),
            "echo $0 $1 $2".into(),
            "job".into(),
            "report".into(),
            "extra".into(),
        ]);
        let sh_c = Shell::new(c_args);
        assert_eq!(sh_c.expand_word("$0|$1|$2"), "job|report|extra");

        let c_no_name = shell_args_for_c(&["nilix-sh".into(), "-c".into(), "echo $0".into()]);
        let sh_c0 = Shell::new(c_no_name);
        assert_eq!(sh_c0.expand_word("$0|$1"), "nilix-sh|");

        // 4. Background command with FIFO input redirection MUST NOT block the parent shell,
        // and a background command that fails lookup still updates `$!` to a waitable 127 job.
        let fifo = dir.join("test.fifo");
        let mkfifo_ok = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if mkfifo_ok {
            let fifo_out = dir.join("fifo.out");
            let start_fifo = std::time::Instant::now();
            assert_eq!(
                sh.run_line(&format!(
                    "/bin/cat < {} > {} &",
                    fifo.display(),
                    fifo_out.display()
                )),
                0
            );
            assert!(
                start_fifo.elapsed() < std::time::Duration::from_millis(500),
                "background FIFO redirection blocked parent shell"
            );
            let fifo_pid = sh.last_bg_pid.expect("fifo bg pid");
            assert_eq!(
                sh.run_line(&format!("echo from-fifo > {}", fifo.display())),
                0
            );
            assert_eq!(sh.run_line(&format!("wait {}", fifo_pid)), 0);
            assert_eq!(fs::read_to_string(&fifo_out).unwrap(), "from-fifo\n");
        }

        let prev_bg = sh.last_bg_pid;
        let bg_miss_err = dir.join("bg_miss.err");
        assert_eq!(
            sh.run_line(&format!(
                "__nilix_bg_missing__ 2>{} &",
                bg_miss_err.display()
            )),
            0
        );
        let miss_pid = sh.last_bg_pid.expect("missing bg job must update $!");
        assert_ne!(Some(miss_pid), prev_bg);
        assert_eq!(sh.run_line(&format!("wait {}", miss_pid)), 127);

        // 5. Piped stdin suppresses interactive prompts while `-i` or TTY enables them.
        assert!(!is_interactive_session(&["nilix-sh".into()], false, false));
        assert!(!is_interactive_session(&["nilix-sh".into()], false, true));
        assert!(is_interactive_session(&["nilix-sh".into()], true, true));
        assert!(is_interactive_session(
            &["nilix-sh".into(), "-i".into()],
            false,
            false
        ));

        // 6. Whole `&&` conditional list runs in the background without mutating parent cwd,
        // and unredirected background `read` gets EOF from `/dev/null` immediately.
        let orig_cwd = env::current_dir().unwrap();
        let bg_and_out = dir.join("bg_and.out");
        let start_and = std::time::Instant::now();
        assert_eq!(
            sh.run_line(&format!(
                "cd {} && /bin/pwd > {} &",
                dir.display(),
                bg_and_out.display()
            )),
            0
        );
        assert!(start_and.elapsed() < std::time::Duration::from_millis(500));
        assert_eq!(
            env::current_dir().unwrap(),
            orig_cwd,
            "background `cd && ... &` must not change parent shell cwd"
        );
        let and_pid = sh.last_bg_pid.expect("bg and-or pid");
        assert_eq!(sh.run_line(&format!("wait {}", and_pid)), 0);
        assert_eq!(
            fs::read_to_string(&bg_and_out).unwrap().trim(),
            dir.canonicalize().unwrap().display().to_string()
        );

        // Background `read` with no explicit redirection must receive EOF from `/dev/null` (exit 1).
        assert_eq!(sh.run_line("read IGNORED &"), 0);
        let read_pid = sh.last_bg_pid.expect("bg read pid");
        assert_eq!(sh.run_line(&format!("wait {}", read_pid)), 1);

        // Simple external background command execs in place so `$!` IS that executable's PID.
        assert_eq!(sh.run_line("/bin/sleep 30 &"), 0);
        let sleep_pid = sh.last_bg_pid.expect("bg sleep pid");
        std::thread::sleep(std::time::Duration::from_millis(100));
        // Verify `/proc/<sleep_pid>/comm` is `sleep` (exec'd in place, not a wrapper shell).
        if let Ok(comm) = fs::read_to_string(format!("/proc/{}/comm", sleep_pid)) {
            assert_eq!(
                comm.trim(),
                "sleep",
                "$! must be the actual exec'd process, not a wrapper shell"
            );
        }
        let _ = sys::send_signal(sleep_pid as i32, sys::SIGTERM);
        let killed_rc = sh.run_line(&format!("wait {}", sleep_pid));
        assert_eq!(killed_rc, 128 + sys::SIGTERM);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_multiline_conditionals_multi_wait_and_signal_exit_status() {
        let dir = env::temp_dir().join(format!("nilix-sh-r14-test-{}", sys::pid()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Multiline `false &&\n echo ...` keeps the right-hand command guarded,
        // including across intermediate `#` comments, and trailing `&&` at EOF fails with 2.
        let guarded_out = dir.join("guarded.out");
        let or_out = dir.join("or.out");
        let pipe_out = dir.join("pipe.out");
        let mut sh = Shell::new(vec!["nilix-sh".into()]);
        let script = format!(
            "false &&\n\
             # comment between operator and command\n\
             echo should-not-run > {guarded}\n\
             false ||\n\
             echo ran-or > {or_out}\n\
             /bin/echo piped-multiline |\n\
             /bin/cat > {pipe_out}\n",
            guarded = guarded_out.display(),
            or_out = or_out.display(),
            pipe_out = pipe_out.display(),
        );
        assert_eq!(run_script(&mut sh, &script), 0);
        assert!(
            !guarded_out.exists(),
            "right-hand side of multiline `false &&` must not execute"
        );
        assert_eq!(fs::read_to_string(&or_out).unwrap(), "ran-or\n");
        assert_eq!(fs::read_to_string(&pipe_out).unwrap(), "piped-multiline\n");

        let mut sh_eof = Shell::new(vec!["nilix-sh".into()]);
        let eof_marker = dir.join("eof_should_not_run");
        assert_eq!(
            run_script(
                &mut sh_eof,
                &format!("echo ran > {} &&\n", eof_marker.display())
            ),
            2
        );
        assert!(
            !eof_marker.exists(),
            "incomplete trailing `&&` at EOF must fail parse before executing left-hand side"
        );

        // 2. `wait` with multiple PIDs waits for every PID and returns the last operand's status;
        // bare `wait` waits for all jobs and returns 0.
        let mut sh_wait = Shell::new(vec!["nilix-sh".into()]);
        assert_eq!(sh_wait.run_line("/bin/sh -c 'exit 11' &"), 0);
        let fast_pid = sh_wait.last_bg_pid.unwrap();
        let slow_done = dir.join("slow.done");
        assert_eq!(
            sh_wait.run_line(&format!(
                "/bin/sh -c 'sleep 0.2; echo done > {}; exit 23' &",
                slow_done.display()
            )),
            0
        );
        let slow_pid = sh_wait.last_bg_pid.unwrap();
        assert_eq!(
            sh_wait.run_line(&format!("wait {} {}", fast_pid, slow_pid)),
            23
        );
        assert!(
            slow_done.exists(),
            "wait with multiple PIDs must wait for the second (slower) PID"
        );
        assert!(sh_wait.jobs.is_empty());

        assert_eq!(sh_wait.run_line("/bin/sh -c 'exit 7' &"), 0);
        assert_eq!(sh_wait.run_line("wait"), 0);

        // 3. Foreground command and pipeline killed by SIGTERM report `128 + SIGTERM` (143).
        let mut sh_sig = Shell::new(vec!["nilix-sh".into()]);
        let rc_fg = sh_sig.run_line("/bin/sh -c 'kill -TERM $$'");
        assert_eq!(rc_fg, 128 + sys::SIGTERM);
        let rc_pipe = sh_sig.run_line("/bin/echo hi | /bin/sh -c 'kill -TERM $$'");
        assert_eq!(rc_pipe, 128 + sys::SIGTERM);

        // 4. Piped multi-line stdin with `read VAL &` must NOT feed subsequent script
        // lines into the background builtin; background `read` must see EOF from `/dev/null`
        // while the foreground REPL reads and executes the following line.
        let bg_leaked = dir.join("bg_leaked.out");
        let fg_next = dir.join("fg_next.out");
        let (r_fd, w_fd) = sys::create_pipe().unwrap();
        let piped_script = format!(
            "read VAL && echo \"$VAL\" > {} &\necho NEXT-LINE-OK > {}\n",
            bg_leaked.display(),
            fg_next.display()
        );
        {
            let mut w_file = unsafe { File::from_raw_fd(w_fd) };
            w_file.write_all(piped_script.as_bytes()).unwrap();
        }
        match unsafe { sys::fork_process() }.unwrap() {
            0 => {
                if sys::dup2_raw(r_fd, 0).is_err() {
                    sys::exit_now(99);
                }
                if r_fd != 0 {
                    sys::close_raw(r_fd);
                }
                let mut child_sh = Shell::new(vec!["nilix-sh".into()]);
                let mut pending = String::new();
                loop {
                    let mut line = String::new();
                    match read_line_from_fd0(&mut line) {
                        Ok(0) => {
                            if !pending.is_empty() {
                                child_sh.run_line(&pending);
                            }
                            break;
                        }
                        Ok(_) => {
                            pending.push_str(&line);
                            if needs_continuation(&pending) {
                                continue;
                            }
                            child_sh.run_line(&pending);
                            pending.clear();
                        }
                        Err(_) => sys::exit_now(98),
                    }
                }
                let _ = child_sh.run_line("wait");
                sys::exit_now(0);
            }
            child_pid => {
                sys::close_raw(r_fd);
                let (_, outcome) = sys::waitpid_blocking(child_pid).unwrap();
                assert_eq!(outcome.exit_code(), 0);
            }
        }
        assert!(
            !bg_leaked.exists(),
            "background `read` consumed buffered stdin instead of /dev/null"
        );
        assert_eq!(fs::read_to_string(&fg_next).unwrap(), "NEXT-LINE-OK\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
