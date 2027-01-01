//! Minimal libc Implementation for Zero-OS
//!
//! This module provides essential C library functions for user-space programs:
//! - Memory operations: memcpy, memset, memcmp, memmove
//! - String operations: strlen, strcpy, strncpy, strcmp, strncmp
//! - I/O operations: putchar, puts, getchar, read_line, gets_s
//! - Number conversion: itoa, atoi
//!
//! # Safety
//!
//! Most functions in this module are `unsafe` as they operate on raw pointers.
//! Care must be taken to ensure pointers are valid and buffers are properly sized.

use crate::syscall::{errno, is_error, sys_read, sys_write, sys_yield};

// ============================================================================
// Memory Operations
// ============================================================================

/// Copy `n` bytes from `src` to `dest`.
///
/// The memory regions must not overlap. For overlapping regions, use `memmove`.
///
/// # Safety
///
/// Both pointers must be valid for reads/writes of `n` bytes.
#[inline]
pub unsafe fn memcpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        *dest.add(i) = *src.add(i);
        i += 1;
    }
    dest
}

/// Set `n` bytes starting at `dest` to value `c`.
///
/// # Safety
///
/// `dest` must be valid for writes of `n` bytes.
#[inline]
pub unsafe fn memset(dest: *mut u8, c: u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        *dest.add(i) = c;
        i += 1;
    }
    dest
}

/// Compare `n` bytes of memory at `s1` and `s2`.
///
/// Returns:
/// - `0` if equal
/// - `< 0` if first differing byte in `s1` is less than `s2`
/// - `> 0` if first differing byte in `s1` is greater than `s2`
///
/// # Safety
///
/// Both pointers must be valid for reads of `n` bytes.
#[inline]
pub unsafe fn memcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b {
            return (a as i32) - (b as i32);
        }
        i += 1;
    }
    0
}

/// Copy `n` bytes from `src` to `dest`, handling overlapping regions correctly.
///
/// # Safety
///
/// Both pointers must be valid for their respective operations.
#[inline]
pub unsafe fn memmove(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dest as usize) < (src as usize) {
        // Copy forward
        let mut i = 0;
        while i < n {
            *dest.add(i) = *src.add(i);
            i += 1;
        }
    } else if (dest as usize) > (src as usize) {
        // Copy backward
        let mut i = n;
        while i > 0 {
            i -= 1;
            *dest.add(i) = *src.add(i);
        }
    }
    dest
}

// ============================================================================
// String Operations
// ============================================================================

/// Calculate the length of a null-terminated string.
///
/// # Safety
///
/// `s` must point to a valid null-terminated string.
#[inline]
pub unsafe fn strlen(s: *const u8) -> usize {
    let mut len = 0;
    while *s.add(len) != 0 {
        len += 1;
    }
    len
}

/// Copy a null-terminated string from `src` to `dest`.
///
/// # Safety
///
/// `src` must be null-terminated. `dest` must have enough space.
#[inline]
pub unsafe fn strcpy(dest: *mut u8, src: *const u8) -> *mut u8 {
    let mut i = 0;
    loop {
        let c = *src.add(i);
        *dest.add(i) = c;
        if c == 0 {
            break;
        }
        i += 1;
    }
    dest
}

/// Copy at most `n` bytes from `src` to `dest`.
///
/// If `src` is shorter than `n`, the remainder is filled with zeros.
///
/// # Safety
///
/// Both pointers must be valid for their operations.
#[inline]
pub unsafe fn strncpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    // Copy until null terminator or n bytes
    while i < n {
        let c = *src.add(i);
        *dest.add(i) = c;
        if c == 0 {
            i += 1;
            break;
        }
        i += 1;
    }
    // Fill remainder with zeros
    while i < n {
        *dest.add(i) = 0;
        i += 1;
    }
    dest
}

/// Compare two null-terminated strings.
///
/// Returns:
/// - `0` if equal
/// - `< 0` if `s1` < `s2`
/// - `> 0` if `s1` > `s2`
///
/// # Safety
///
/// Both strings must be null-terminated.
#[inline]
pub unsafe fn strcmp(s1: *const u8, s2: *const u8) -> i32 {
    let mut i = 0;
    loop {
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b || a == 0 {
            return (a as i32) - (b as i32);
        }
        i += 1;
    }
}

/// Compare at most `n` bytes of two strings.
///
/// # Safety
///
/// Both pointers must be valid for reads.
#[inline]
pub unsafe fn strncmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b || a == 0 {
            return (a as i32) - (b as i32);
        }
        i += 1;
    }
    0
}

/// Find the first occurrence of character `c` in string `s`.
///
/// Returns a pointer to the character, or null if not found.
///
/// # Safety
///
/// `s` must be a valid null-terminated string.
#[inline]
pub unsafe fn strchr(s: *const u8, c: u8) -> *const u8 {
    let mut p = s;
    loop {
        let ch = *p;
        if ch == c {
            return p;
        }
        if ch == 0 {
            return core::ptr::null();
        }
        p = p.add(1);
    }
}

// ============================================================================
// I/O Operations
// ============================================================================

/// Write a single character to stdout.
///
/// Returns the character written, or -1 on error.
pub fn putchar(c: u8) -> i32 {
    let buf = [c];
    let result = unsafe { sys_write(1, buf.as_ptr(), 1) };
    if result == 1 {
        c as i32
    } else {
        -1
    }
}

/// Write a null-terminated string to stdout, followed by a newline.
///
/// Returns a non-negative value on success, or -1 on error.
///
/// # Safety
///
/// `s` must be a valid null-terminated string.
pub unsafe fn puts(s: *const u8) -> i32 {
    let len = strlen(s);
    let result = sys_write(1, s, len as u64);
    if result != len as u64 {
        return -1;
    }
    // Write newline
    let nl = b"\n";
    let result2 = sys_write(1, nl.as_ptr(), 1);
    if result2 != 1 {
        return -1;
    }
    0
}

const EINTR: i32 = 4;
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;

fn decode_byte(result: u64, byte: u8) -> Result<Option<u8>, i32> {
    match result {
        1 => Ok(Some(byte)),
        0 => Ok(None),
        error if is_error(error) => Err(errno(error)),
        _ => Err(EIO), // A one-byte read cannot return a larger count.
    }
}

/// Read once from stdin. None is EOF, and errors carry a positive errno.
pub fn getchar() -> Result<Option<u8>, i32> {
    let mut byte = 0;
    let result = unsafe { sys_read(0, &mut byte, 1) };
    decode_byte(result, byte)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    Complete(usize),
    /// A final, possibly empty, line with no newline.
    Eof(usize),
    Cancelled,
}

/// Read and echo one line into a buffer of at least two bytes.
/// Lengths exclude the trailing NUL. An empty
/// line is distinct from a closed stdin or a permanent read error.
pub fn read_line(buf: &mut [u8]) -> Result<Line, i32> {
    read_line_with(
        buf,
        getchar,
        || unsafe {
            sys_yield();
        },
        |c| {
            putchar(c);
        },
    )
}

fn read_line_with(
    buf: &mut [u8],
    mut read: impl FnMut() -> Result<Option<u8>, i32>,
    mut wait: impl FnMut(),
    mut echo: impl FnMut(u8),
) -> Result<Line, i32> {
    if buf.len() < 2 {
        return Err(EINVAL);
    }
    let mut len = 0;
    let line = loop {
        if len == buf.len() - 1 {
            break Line::Complete(len);
        }
        match read() {
            Err(EINTR) => continue,
            Err(EAGAIN) => wait(),
            Err(error) => {
                buf[0] = 0;
                return Err(error);
            }
            Ok(None) => break Line::Eof(len),
            Ok(Some(b'\n' | b'\r')) => break Line::Complete(len),
            Ok(Some(0x04)) if len == 0 => break Line::Eof(0),
            Ok(Some(0x04)) => break Line::Complete(len),
            Ok(Some(0x03)) => {
                buf[0] = 0;
                return Ok(Line::Cancelled);
            }
            Ok(Some(0x7f | 0x08)) if len > 0 => {
                len -= 1;
                echo(0x08);
                echo(b' ');
                echo(0x08);
            }
            Ok(Some(c @ 0x20..=0x7e)) => {
                buf[len] = c;
                len += 1;
                echo(c);
            }
            _ => {}
        }
    };
    buf[len] = 0;
    echo(b'\n');
    Ok(line)
}

/// Read a NUL-terminated line. Returns null on empty EOF, cancellation or
/// error. Call read_line directly to distinguish these outcomes.
///
/// # Safety
///
/// `buf` must be exclusively writable for `size` bytes in one allocation.
pub unsafe fn gets_s(buf: *mut u8, size: usize) -> *mut u8 {
    if size == 0 || buf.is_null() {
        return core::ptr::null_mut();
    }
    // The caller may have supplied uninitialized storage.
    core::ptr::write_bytes(buf, 0, size);
    match read_line(core::slice::from_raw_parts_mut(buf, size)) {
        Ok(Line::Complete(_) | Line::Eof(1..)) => buf,
        _ => core::ptr::null_mut(),
    }
}

// ============================================================================
// Number Conversion
// ============================================================================

/// Convert an integer to a null-terminated string.
///
/// # Arguments
///
/// * `value` - The integer to convert
/// * `buf` - Buffer to write the string (must be at least 21 bytes for i64)
/// * `base` - Number base (2-36)
///
/// Returns a pointer to the beginning of the string in the buffer.
///
/// # Safety
///
/// `buf` must be valid for writes of at least 21 bytes.
pub unsafe fn itoa(value: i64, buf: *mut u8, base: i32) -> *mut u8 {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

    if base < 2 || base > 36 {
        *buf = 0;
        return buf;
    }

    let base = base as u64;
    let negative = value < 0;
    // `-i64::MIN` overflows.  Convert the magnitude in unsigned space so the
    // complete 19-digit value (and its sign) is emitted.
    let mut magnitude = if negative {
        value.wrapping_neg() as u64
    } else {
        value as u64
    };

    // The historical API promises a 21-byte decimal buffer (20 digits plus
    // NUL).  Smaller bases can require more digits (for example, i64::MIN in
    // binary needs 65 bytes), and this function has no capacity argument with
    // which to make a larger write safe.  Reject representations that do not
    // fit instead of overrunning the caller's buffer.
    let mut required_digits = 1usize;
    let mut probe = magnitude;
    while probe >= base {
        probe /= base;
        required_digits += 1;
    }
    if required_digits + if negative { 1 } else { 0 } > 20 {
        *buf = 0;
        return buf;
    }

    // Convert digits in reverse order
    let mut i = 20usize;
    *buf.add(i) = 0; // Null terminator

    if magnitude == 0 {
        i -= 1;
        *buf.add(i) = b'0';
    } else {
        while magnitude > 0 && i > 0 {
            i -= 1;
            *buf.add(i) = DIGITS[(magnitude % base) as usize];
            magnitude /= base;
        }
    }

    // Add negative sign if needed
    if negative && i > 0 {
        i -= 1;
        *buf.add(i) = b'-';
    }

    buf.add(i)
}

/// Convert an unsigned integer to a null-terminated string.
///
/// # Safety
///
/// `buf` must be valid for writes of at least 21 bytes.
pub unsafe fn utoa(mut value: u64, buf: *mut u8, base: i32) -> *mut u8 {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

    if base < 2 || base > 36 {
        *buf = 0;
        return buf;
    }

    let base = base as u64;

    // Convert digits in reverse order
    let mut i = 20usize;
    *buf.add(i) = 0; // Null terminator

    if value == 0 {
        i -= 1;
        *buf.add(i) = b'0';
    } else {
        while value > 0 && i > 0 {
            i -= 1;
            *buf.add(i) = DIGITS[(value % base) as usize];
            value /= base;
        }
    }

    buf.add(i)
}

/// Convert a null-terminated string to an integer.
///
/// Skips leading whitespace and handles optional sign.
///
/// # Safety
///
/// `s` must be a valid null-terminated string.
pub unsafe fn atoi(s: *const u8) -> i64 {
    let mut p = s;
    let mut result: i64 = 0;
    let mut negative = false;

    // Skip whitespace
    while *p == b' ' || *p == b'\t' || *p == b'\n' || *p == b'\r' {
        p = p.add(1);
    }

    // Handle sign
    if *p == b'-' {
        negative = true;
        p = p.add(1);
    } else if *p == b'+' {
        p = p.add(1);
    }

    // Convert digits
    while *p >= b'0' && *p <= b'9' {
        result = result * 10 + (*p - b'0') as i64;
        p = p.add(1);
    }

    if negative {
        -result
    } else {
        result
    }
}

// ============================================================================
// Convenience Macros and Functions
// ============================================================================

/// Write a string slice to stdout.
pub fn print(s: &str) {
    unsafe {
        sys_write(1, s.as_ptr(), s.len() as u64);
    }
}

/// Write a string slice to stdout with a newline.
pub fn println(s: &str) {
    print(s);
    putchar(b'\n');
}

/// Print an integer to stdout.
pub fn print_int(value: i64) {
    let mut buf = [0u8; 21];
    unsafe {
        let s = itoa(value, buf.as_mut_ptr(), 10);
        let len = strlen(s);
        sys_write(1, s, len as u64);
    }
}

/// Print an integer to stdout with a newline.
pub fn println_int(value: i64) {
    print_int(value);
    putchar(b'\n');
}

/// Print an unsigned integer in hexadecimal.
pub fn print_hex(value: u64) {
    let mut buf = [0u8; 21];
    unsafe {
        print("0x");
        let s = utoa(value, buf.as_mut_ptr(), 16);
        let len = strlen(s);
        sys_write(1, s, len as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_read_keeps_nul_eof_and_errno_distinct() {
        assert_eq!(decode_byte(1, 0), Ok(Some(0)));
        assert_eq!(decode_byte(0, 42), Ok(None));
        for error in [EINTR, EAGAIN, 9, EIO] {
            assert_eq!(decode_byte(-(error as i64) as u64, 0), Err(error));
        }
        assert_eq!(decode_byte(2, 42), Err(EIO));
    }

    #[test]
    fn line_retries_eintr_but_only_yields_for_would_block() {
        let mut input = [Err(EINTR), Err(EAGAIN), Ok(Some(b'x')), Ok(None)].into_iter();
        let mut buf = [0xff; 4];
        let mut waits = 0;
        let line = read_line_with(&mut buf, || input.next().unwrap(), || waits += 1, |_| {});
        assert_eq!(line, Ok(Line::Eof(1)));
        assert_eq!(&buf[..2], b"x\0");
        assert_eq!(waits, 1);
    }

    #[test]
    fn empty_line_cancel_eof_and_bad_fd_stop_without_retry() {
        for (input, expected) in [
            (Ok(Some(b'\n')), Ok(Line::Complete(0))),
            (Ok(Some(3)), Ok(Line::Cancelled)),
            (Ok(None), Ok(Line::Eof(0))),
            (Err(9), Err(9)),
        ] {
            let mut buf = [0xff; 4];
            let mut input = Some(input);
            let line = read_line_with(&mut buf, || input.take().unwrap(), || panic!(), |_| {});
            assert_eq!(line, expected);
            assert_eq!(buf[0], 0);
        }
    }

    #[test]
    fn failed_input_discards_partial_commands_and_requires_space_for_nul() {
        let mut buf = [0xff; 3];
        let mut input = [Ok(Some(b'x')), Err(EIO)].into_iter();
        let line = read_line_with(&mut buf, || input.next().unwrap(), || panic!(), |_| {});
        assert_eq!(line, Err(EIO));
        assert_eq!(buf[0], 0);
        for size in 0..=1 {
            let line = read_line_with(&mut buf[..size], || panic!(), || panic!(), |_| panic!());
            assert_eq!(line, Err(EINVAL));
        }
    }

    fn as_str(buffer: &[u8; 21], pointer: *mut u8) -> &str {
        let offset = pointer as usize - buffer.as_ptr() as usize;
        let bytes = &buffer[offset..];
        let end = bytes.iter().position(|byte| *byte == 0).unwrap();
        core::str::from_utf8(&bytes[..end]).unwrap()
    }

    #[test]
    fn itoa_handles_i64_min_without_overflow_or_truncation() {
        let mut buffer = [0u8; 21];
        let pointer = unsafe { itoa(i64::MIN, buffer.as_mut_ptr(), 10) };
        assert_eq!(as_str(&buffer, pointer), "-9223372036854775808");
    }

    #[test]
    fn itoa_handles_zero_and_invalid_bases() {
        let mut buffer = [0u8; 21];
        let zero = unsafe { itoa(0, buffer.as_mut_ptr(), 10) };
        assert_eq!(as_str(&buffer, zero), "0");
        let invalid = unsafe { itoa(123, buffer.as_mut_ptr(), 1) };
        assert_eq!(as_str(&buffer, invalid), "");
    }

    #[test]
    fn itoa_rejects_representations_larger_than_its_documented_buffer() {
        let mut buffer = [0u8; 21];
        let pointer = unsafe { itoa(i64::MIN, buffer.as_mut_ptr(), 2) };
        assert_eq!(as_str(&buffer, pointer), "");
    }
}
