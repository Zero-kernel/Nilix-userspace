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

use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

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
    background: bool,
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

struct Job {
    id: u32,
    desc: String,
    children: Vec<Child>,
    last_status: Option<i32>,
}

struct Shell {
    vars: HashMap<String, String>,
    last_status: i32,
    args: Vec<String>,
    jobs: Vec<Job>,
    should_exit: Option<i32>,
    errexit: bool,
}

impl Shell {
    fn new(args: Vec<String>) -> Self {
        Self {
            vars: HashMap::new(),
            last_status: 0,
            args,
            jobs: Vec::new(),
            should_exit: None,
            errexit: false,
        }
    }

    fn lookup_var(&self, name: &str) -> String {
        match name {
            "?" => self.last_status.to_string(),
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
                env::var(name).unwrap_or_default()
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
                let next = bytes[i + 1];
                if !in_double || matches!(next, b'"' | b'\\' | b'$' | b'`') {
                    out.push(next as char);
                    i += 2;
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
                } else if matches!(next, b'?' | b'$' | b'0'..=b'9') {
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
                return 2;
            }
        };

        for (idx, entry) in list.iter().enumerate() {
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
            let guarded_by_and_or = list
                .get(idx + 1)
                .is_some_and(|next| matches!(next.op, ListOp::And | ListOp::Or));
            if self.errexit && self.last_status != 0 && !guarded_by_and_or {
                self.should_exit = Some(self.last_status);
                break;
            }
        }
        self.reap_finished_jobs();
        self.last_status
    }

    fn reap_finished_jobs(&mut self) {
        self.jobs.retain_mut(|job| {
            let last_pid = job.id;
            job.children.retain_mut(|child| match child.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    if child.id() == last_pid {
                        job.last_status = Some(status.code().unwrap_or(1));
                    }
                    false
                }
                Err(_) => false,
            });
            !job.children.is_empty()
        });
    }

    fn exec_pipeline(&mut self, pipeline: &Pipeline) -> i32 {
        if pipeline.cmds.is_empty() {
            return 0;
        }

        // Fast path: single command without pipeline can run built-ins in-process.
        if pipeline.cmds.len() == 1 && !pipeline.background {
            return self.exec_single_cmd(&pipeline.cmds[0]);
        }

        let count = pipeline.cmds.len();
        let mut children: Vec<Child> = Vec::with_capacity(count);
        let mut prev_stdout: Option<std::process::ChildStdout> = None;

        for (idx, raw_cmd) in pipeline.cmds.iter().enumerate() {
            let expanded = self.expand_cmd(raw_cmd);
            if expanded.argv.is_empty() {
                drop(prev_stdout.take());
                continue;
            }
            let is_last = idx + 1 == count;
            let prog_path = match self.resolve_command_for_pipeline(&expanded.argv[0]) {
                Some(p) => p,
                None => {
                    eprintln!("nilix-sh: {}: command not found", expanded.argv[0]);
                    // Close unused pipe read ends before waiting so upstream producers
                    // receive SIGPIPE/EPIPE instead of blocking on a full pipe buffer.
                    drop(prev_stdout.take());
                    for mut c in children {
                        let _ = c.wait();
                    }
                    return 127;
                }
            };

            let mut cmd = Command::new(&prog_path);
            if prog_path.file_name().and_then(|s| s.to_str()) == Some("nilix-sh")
                && expanded.argv[0] != "nilix-sh"
            {
                // Execute shell builtin in subshell inside pipeline
                cmd.arg("-c").arg(shell_quote_argv(&expanded.argv));
            } else if expanded.argv.len() > 1 {
                cmd.args(&expanded.argv[1..]);
            }

            for (k, v) in &self.vars {
                cmd.env(k, v);
            }
            for (k, v) in &expanded.assignments {
                cmd.env(k, v);
            }

            if let Some(prev) = prev_stdout.take() {
                cmd.stdin(Stdio::from(prev));
            }
            if !is_last {
                cmd.stdout(Stdio::piped());
            }

            if let Err(e) = apply_redirs_to_command(&mut cmd, &expanded.redirs) {
                eprintln!("nilix-sh: redirection error: {}", e);
                drop(cmd);
                drop(prev_stdout.take());
                for mut c in children {
                    let _ = c.wait();
                }
                return 1;
            }

            match cmd.spawn() {
                Ok(mut child) => {
                    if !is_last {
                        prev_stdout = child.stdout.take();
                    }
                    children.push(child);
                }
                Err(e) => {
                    eprintln!("nilix-sh: {}: {}", expanded.argv[0], e);
                    drop(cmd);
                    drop(prev_stdout.take());
                    for mut c in children {
                        let _ = c.wait();
                    }
                    return 126;
                }
            }
        }

        drop(prev_stdout.take());

        if pipeline.background {
            if let Some(last) = children.last() {
                let pid = last.id();
                let desc = pipeline
                    .cmds
                    .iter()
                    .map(|c| c.argv.join(" "))
                    .collect::<Vec<_>>()
                    .join(" | ");
                self.jobs.push(Job {
                    id: pid,
                    desc,
                    children,
                    last_status: None,
                });
            }
            return 0;
        }

        let mut last_code = 0;
        for mut child in children {
            match child.wait() {
                Ok(status) => last_code = status.code().unwrap_or(1),
                Err(_) => last_code = 1,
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

    fn resolve_command_for_pipeline(&self, name: &str) -> Option<PathBuf> {
        if let Some(p) = resolve_in_path(name) {
            return Some(p);
        }
        if is_builtin(name) {
            return env::current_exe().ok();
        }
        None
    }

    fn exec_single_cmd(&mut self, raw: &SimpleCmd) -> i32 {
        let cmd = self.expand_cmd(raw);
        if cmd.argv.is_empty() {
            for (k, v) in cmd.assignments {
                self.vars.insert(k, v);
            }
            return 0;
        }

        let name = cmd.argv[0].as_str();
        if is_builtin(name) {
            return self.exec_builtin(name, &cmd.argv[1..], &cmd.redirs);
        }

        let Some(prog_path) = resolve_in_path(name) else {
            eprintln!("nilix-sh: {}: command not found", name);
            return 127;
        };

        let mut proc_cmd = Command::new(&prog_path);
        if cmd.argv.len() > 1 {
            proc_cmd.args(&cmd.argv[1..]);
        }
        for (k, v) in &self.vars {
            proc_cmd.env(k, v);
        }
        for (k, v) in &cmd.assignments {
            proc_cmd.env(k, v);
        }
        if let Err(e) = apply_redirs_to_command(&mut proc_cmd, &cmd.redirs) {
            eprintln!("nilix-sh: redirection error: {}", e);
            return 1;
        }

        match proc_cmd.status() {
            Ok(st) => st.code().unwrap_or(1),
            Err(e) => {
                eprintln!("nilix-sh: {}: {}", name, e);
                126
            }
        }
    }

    fn exec_builtin(&mut self, name: &str, args: &[String], redirs: &[Redir]) -> i32 {
        // Capture output redirection if present on a builtin (e.g., `echo hi > /tmp/x`).
        let mut out_file: Option<File> = None;
        for r in redirs {
            match r {
                Redir::StdoutTrunc(p) => match File::create(p) {
                    Ok(f) => out_file = Some(f),
                    Err(e) => {
                        eprintln!("nilix-sh: {}: {}", p, e);
                        return 1;
                    }
                },
                Redir::StdoutAppend(p) => {
                    match OpenOptions::new().create(true).append(true).open(p) {
                        Ok(f) => out_file = Some(f),
                        Err(e) => {
                            eprintln!("nilix-sh: {}: {}", p, e);
                            return 1;
                        }
                    }
                }
                _ => {}
            }
        }

        let mut write_out = |s: &str| {
            if let Some(ref mut f) = out_file {
                let _ = f.write_all(s.as_bytes());
            } else {
                let _ = io::stdout().write_all(s.as_bytes());
                let _ = io::stdout().flush();
            }
        };

        match name {
            "true" => 0,
            "false" => 1,
            "pwd" => match env::current_dir() {
                Ok(d) => {
                    write_out(&format!("{}\n", d.display()));
                    0
                }
                Err(e) => {
                    eprintln!("pwd: {}", e);
                    1
                }
            },
            "cd" => {
                let target = args
                    .first()
                    .cloned()
                    .or_else(|| env::var("HOME").ok())
                    .unwrap_or_else(|| "/".to_string());
                match env::set_current_dir(&target) {
                    Ok(()) => 0,
                    Err(e) => {
                        eprintln!("cd: {}: {}", target, e);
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
                if no_nl {
                    write_out(&joined);
                } else {
                    write_out(&format!("{}\n", joined));
                }
                0
            }
            "export" => {
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        env::set_var(k, v);
                        self.vars.insert(k.to_string(), v.to_string());
                    } else if let Some(v) = self.vars.get(a) {
                        env::set_var(a, v);
                    }
                }
                0
            }
            "unset" => {
                for a in args {
                    env::remove_var(a);
                    self.vars.remove(a);
                }
                0
            }
            "env" => {
                let mut pairs: Vec<(String, String)> = env::vars().collect();
                pairs.sort_by(|a, b| a.0.cmp(&b.0));
                for (k, v) in pairs {
                    write_out(&format!("{}={}\n", k, v));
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
                    if let Some(p) = resolve_in_path(a) {
                        write_out(&format!("{}\n", p.display()));
                    } else if is_builtin(a) {
                        write_out(&format!("{}: shell builtin\n", a));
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
            "jobs" => {
                self.reap_finished_jobs();
                for (i, job) in self.jobs.iter().enumerate() {
                    write_out(&format!("[{}] {} Running {}\n", i + 1, job.id, job.desc));
                }
                0
            }
            "wait" => {
                let mut code = 0;
                if let Some(pid_arg) = args.first().and_then(|s| s.parse::<u32>().ok()) {
                    if let Some(pos) = self.jobs.iter().position(|j| j.id == pid_arg) {
                        let job = self.jobs.remove(pos);
                        code = wait_job(job);
                    }
                } else {
                    for job in self.jobs.drain(..) {
                        code = wait_job(job);
                    }
                }
                code
            }
            "exit" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(self.last_status);
                self.should_exit = Some(code);
                code
            }
            "help" => {
                write_out(
                    "nilix-sh built-ins: cd pwd echo export unset env set which test [ jobs wait true false exit help\n",
                );
                0
            }
            _ => 127,
        }
    }
}

fn wait_job(job: Job) -> i32 {
    let mut last_code = job.last_status.unwrap_or(0);
    for mut child in job.children {
        let is_last = child.id() == job.id;
        let rc = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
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

fn resolve_in_path(cmd: &str) -> Option<PathBuf> {
    if cmd.contains('/') {
        let p = PathBuf::from(cmd);
        return if p.is_file() { Some(p) } else { None };
    }
    let path_var = env::var("PATH")
        .unwrap_or_else(|_| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    for dir in path_var.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join(cmd);
        if candidate.is_file() {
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

fn apply_redirs_to_command(cmd: &mut Command, redirs: &[Redir]) -> io::Result<()> {
    let mut last_stdout_file: Option<File> = None;
    for r in redirs {
        match r {
            Redir::Stdin(p) => {
                let f = File::open(p)?;
                cmd.stdin(Stdio::from(f));
            }
            Redir::StdoutTrunc(p) => {
                let f = File::create(p)?;
                last_stdout_file = f.try_clone().ok();
                cmd.stdout(Stdio::from(f));
            }
            Redir::StdoutAppend(p) => {
                let f = OpenOptions::new().create(true).append(true).open(p)?;
                last_stdout_file = f.try_clone().ok();
                cmd.stdout(Stdio::from(f));
            }
            Redir::StderrTrunc(p) => {
                let f = File::create(p)?;
                cmd.stderr(Stdio::from(f));
            }
            Redir::StderrAppend(p) => {
                let f = OpenOptions::new().create(true).append(true).open(p)?;
                cmd.stderr(Stdio::from(f));
            }
            Redir::StderrToStdout => {
                if let Some(ref out_f) = last_stdout_file {
                    cmd.stderr(Stdio::from(out_f.try_clone()?));
                }
            }
        }
    }
    Ok(())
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
            break;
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
                    i += 1;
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

fn parse_list(tokens: &[Token]) -> Result<Vec<ListEntry>, String> {
    let mut entries = Vec::new();
    let mut idx = 0;
    let mut next_op = ListOp::Always;

    while idx < tokens.len() {
        let mut cmds = Vec::new();
        let mut cur = SimpleCmd {
            assignments: Vec::new(),
            argv: Vec::new(),
            redirs: Vec::new(),
        };
        let mut background = false;

        while idx < tokens.len() {
            match &tokens[idx] {
                Token::Word(w) => {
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
                    cur.redirs.push(Redir::StderrToStdout);
                    idx += 1;
                }
                Token::Pipe => {
                    if cur.argv.is_empty() && cur.assignments.is_empty() {
                        return Err("unexpected '|'".to_string());
                    }
                    cmds.push(cur);
                    cur = SimpleCmd {
                        assignments: Vec::new(),
                        argv: Vec::new(),
                        redirs: Vec::new(),
                    };
                    idx += 1;
                }
                Token::Semi | Token::AndIf | Token::OrIf | Token::Amp => {
                    if tokens[idx] == Token::Amp {
                        background = true;
                    }
                    let op_after = match tokens[idx] {
                        Token::AndIf => ListOp::And,
                        Token::OrIf => ListOp::Or,
                        _ => ListOp::Always,
                    };
                    idx += 1;
                    if !cur.argv.is_empty() || !cur.assignments.is_empty() {
                        cmds.push(cur);
                    }
                    if !cmds.is_empty() {
                        entries.push(ListEntry {
                            op: next_op,
                            pipeline: Pipeline { cmds, background },
                        });
                    }
                    next_op = op_after;
                    cmds = Vec::new();
                    cur = SimpleCmd {
                        assignments: Vec::new(),
                        argv: Vec::new(),
                        redirs: Vec::new(),
                    };
                    background = false;
                    break;
                }
            }
        }
        if !cur.argv.is_empty() || !cur.assignments.is_empty() {
            cmds.push(cur);
        }
        if !cmds.is_empty() {
            entries.push(ListEntry {
                op: next_op,
                pipeline: Pipeline { cmds, background },
            });
            next_op = ListOp::Always;
        }
    }
    Ok(entries)
}

fn run_script(shell: &mut Shell, content: &str) -> i32 {
    for line in content.lines() {
        shell.run_line(line);
        if let Some(code) = shell.should_exit {
            return code;
        }
    }
    shell.last_status
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() >= 3 && args[1] == "-c" {
        let mut sh = Shell::new(args.clone());
        let code = run_script(&mut sh, &args[2]);
        std::process::exit(code);
    }

    if args.len() >= 2 && args[1] != "-i" {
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

    // Interactive / stdin REPL
    let mut sh = Shell::new(args);
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    loop {
        let prompt = env::var("PS1").unwrap_or_else(|_| "nilix# ".to_string());
        print!("{}", prompt);
        let _ = io::stdout().flush();

        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                sh.run_line(&line);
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
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].pipeline.cmds.len(), 2);
        assert_eq!(list[1].op, ListOp::And);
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
        assert_eq!(sh.jobs[0].children.len(), 2);

        let wait_rc = sh.run_line("wait");
        assert_eq!(wait_rc, 0);
        assert!(sh.jobs.is_empty());
        assert_eq!(fs::read_to_string(&out).unwrap(), "bg-pipe-ok\n");
        let _ = fs::remove_dir_all(&dir);
    }
}
