//! `nilixctl` — Unified service & system control CLI for Nilix.

mod distro;
mod ed25519;
mod kernel;
mod sha256;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use nilix_ipc::protocol::{send_control_request, ControlRequest, DEFAULT_SOCKET_PATH};
use nilix_ipc::sys;

fn print_usage() {
    println!(
        "Usage: nilixctl [--socket PATH] <command> [args]\n\
         \n\
         Service control (via nilix-init AF_UNIX socket):\n\
           ping                  Verify nilix-init control socket responsiveness\n\
           list                  List all registered services and states\n\
           status <service>      Show detailed status for a service\n\
           start <service>       Start a service\n\
           stop <service>        Stop a service\n\
           restart <service>     Restart a service\n\
           shutdown | poweroff   Orderly system shutdown\n\
           reboot                Orderly system reboot\n\
         \n\
         System inspection:\n\
           sysinfo               Show kernel, hostname, uptime, and memory summary\n\
           ps                    List running processes from /proc\n\
           mounts                Show mounted filesystems from /proc/mounts\n\
           mem                   Show memory counters from /proc/meminfo\n\
         \n\
         Rolling kernel management:\n\
           kernel <subcmd> ...   Manage rolling kernel generations (list/status/update/confirm/rollback/gc/pin/channel/migrate)\n\
         \n\
         Declarative userspace blocks & profiles (P3):\n\
           block <subcmd> ...    Manage declarative blocks (list/info/add/rm)\n\
           apply [options]       Converge system to /etc/nilix/system.toml\n\
           profile <subcmd> ...  Inspect or roll back userspace profiles (list/status/diff/rollback/gc)"
    );
}

fn cmd_sysinfo() -> i32 {
    if let Ok(u) = sys::get_uname() {
        println!(
            "OS: {} {} ({}) host={}",
            u.sysname, u.release, u.machine, u.nodename
        );
    }
    if let Ok(osrel) = fs::read_to_string("/etc/os-release") {
        for line in osrel.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                println!("Distro: {}", val.trim_matches('"'));
            }
        }
    }
    if let Ok(si) = sys::get_sysinfo() {
        let total_mib = si.total_ram_bytes / (1024 * 1024);
        let free_mib = si.free_ram_bytes / (1024 * 1024);
        println!(
            "Uptime: {}s  RAM: {} MiB free / {} MiB total  Procs: {}",
            si.uptime_secs, free_mib, total_mib, si.procs
        );
    }
    0
}

fn cmd_ps() -> i32 {
    println!("{:>6}  {:<10}  COMM", "PID", "STATE");
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(e) => {
            eprintln!("nilixctl: cannot read /proc: {}", e);
            return 1;
        }
    };
    let mut pids: Vec<u32> = Vec::new();
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if let Ok(pid) = name.parse::<u32>() {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    for pid in pids {
        let pdir = Path::new("/proc").join(pid.to_string());
        let comm = fs::read_to_string(pdir.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "?".to_string());
        let state = fs::read_to_string(pdir.join("status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("State:"))
                    .map(|l| l.trim_start_matches("State:").trim().to_string())
            })
            .unwrap_or_else(|| "?".to_string());
        println!("{:>6}  {:<10}  {}", pid, state, comm);
    }
    0
}

fn cmd_mounts() -> i32 {
    match fs::read_to_string("/proc/mounts") {
        Ok(content) => {
            print!("{}", content);
            0
        }
        Err(e) => {
            eprintln!("nilixctl: cannot read /proc/mounts: {}", e);
            1
        }
    }
}

fn cmd_mem() -> i32 {
    if let Ok(content) = fs::read_to_string("/proc/meminfo") {
        print!("{}", content);
        return 0;
    }
    match sys::get_sysinfo() {
        Ok(si) => {
            println!("MemTotal: {} kB", si.total_ram_bytes / 1024);
            println!("MemFree:  {} kB", si.free_ram_bytes / 1024);
            0
        }
        Err(e) => {
            eprintln!("nilixctl: sysinfo failed: {}", e);
            1
        }
    }
}

fn run_control(socket: &Path, req: ControlRequest) -> i32 {
    match send_control_request(socket, &req) {
        Ok(resp) => {
            if resp.ok {
                if !resp.summary.is_empty() {
                    println!("{}", resp.summary);
                }
                for line in resp.lines {
                    println!("{}", line);
                }
                0
            } else {
                eprintln!("nilixctl: error: {}", resp.summary);
                1
            }
        }
        Err(e) => {
            eprintln!("nilixctl: failed to reach {}: {}", socket.display(), e);
            1
        }
    }
}

fn main() {
    let _ = sys::reset_sigpipe();
    let args: Vec<String> = env::args().collect();
    let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
    let mut idx = 1;

    while idx < args.len() {
        match args[idx].as_str() {
            "--socket" => {
                idx += 1;
                if let Some(p) = args.get(idx) {
                    socket = PathBuf::from(p);
                } else {
                    eprintln!("nilixctl: --socket requires a path");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            _ => break,
        }
    }

    let Some(cmd) = args.get(idx).map(|s| s.as_str()) else {
        print_usage();
        std::process::exit(2);
    };

    let code = match cmd {
        "ping" => run_control(&socket, ControlRequest::Ping),
        "list" => run_control(&socket, ControlRequest::List),
        "status" => match args.get(idx + 1) {
            Some(name) => run_control(&socket, ControlRequest::Status(name.clone())),
            None => {
                eprintln!("nilixctl: status requires <service>");
                2
            }
        },
        "start" => match args.get(idx + 1) {
            Some(name) => run_control(&socket, ControlRequest::Start(name.clone())),
            None => {
                eprintln!("nilixctl: start requires <service>");
                2
            }
        },
        "stop" => match args.get(idx + 1) {
            Some(name) => run_control(&socket, ControlRequest::Stop(name.clone())),
            None => {
                eprintln!("nilixctl: stop requires <service>");
                2
            }
        },
        "restart" => match args.get(idx + 1) {
            Some(name) => run_control(&socket, ControlRequest::Restart(name.clone())),
            None => {
                eprintln!("nilixctl: restart requires <service>");
                2
            }
        },
        "shutdown" | "poweroff" => run_control(&socket, ControlRequest::Shutdown),
        "reboot" => run_control(&socket, ControlRequest::Reboot),
        "sysinfo" => cmd_sysinfo(),
        "ps" => cmd_ps(),
        "mounts" => cmd_mounts(),
        "mem" => cmd_mem(),
        "kernel" => kernel::run_kernel_cli(&args[idx + 1..]),
        "block" => distro::run_block_cli(&args[idx + 1..]),
        "apply" => distro::run_apply_cli(&args[idx + 1..]),
        "profile" => distro::run_profile_cli(&args[idx + 1..]),
        other => {
            eprintln!("nilixctl: unknown command '{}'", other);
            print_usage();
            2
        }
    };

    std::process::exit(code);
}
