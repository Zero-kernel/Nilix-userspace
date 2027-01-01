//! Zero-OS User-Space Library
//!
//! Provides system call wrappers and runtime support for user-space programs.
//!
//! ## Modules
//!
//! - `syscall`: Raw system call wrappers
//! - `libc`: Minimal C library functions (string, memory, I/O)
//!
//! ## Usage
//!
//! The runtime defines the assembly `_start` symbol. Supply a diverging C ABI
//! body so its first instruction sees a normal call frame.
//!
//! ```no_run
//! #![no_std]
//! #![no_main]
//!
//! use userspace::libc::{print, read_line};
//! use userspace::syscall::sys_exit;
//!
//! #[no_mangle]
//! pub extern "C" fn nilix_main() -> ! {
//!     let mut buf = [0u8; 64];
//!     print("Enter your name: ");
//!     let failed = read_line(&mut buf).is_err();
//!     unsafe { sys_exit(failed as u64) }
//! }
//! ```

// Hosted tests use the host runtime, including its panic handler.
#![cfg_attr(target_os = "none", no_std)]

pub mod libc;
pub mod shell_parse;
pub mod syscall;

#[cfg(target_os = "none")]
core::arch::global_asm!(include!("entry.inc"), options(att_syntax));

/// Panic handler for user-space programs.
///
/// Attempts to print an error message and exits with code 1.
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Try to print panic message to stderr
    unsafe {
        let msg = b"PANIC in user program\n";
        let _ = syscall::sys_write(2, msg.as_ptr(), msg.len() as u64);
        syscall::sys_exit(1);
    }
}
