//! Verify the Nilix KCOV byte bitmap and reset contract.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

const BITMAP_BYTES: usize = 4096;
const PROBES: [u64; 6] = [39, 110, 102, 107, 104, 108]; // pid, ppid, uid, euid, gid, egid

fn check_dump(ret: usize, bitmap: &[u8], after_reset: bool) -> Result<usize, &'static str> {
    if (ret as isize) < 0 {
        return Err("KCOV dump failed");
    }
    let count: usize = bitmap.iter().map(|byte| byte.count_ones() as usize).sum();
    if ret != count {
        return Err("KCOV count differs from bitmap popcount");
    }
    if after_reset {
        if count != 0 {
            return Err("KCOV reset left coverage bits set");
        }
    } else if count < PROBES.len() {
        return Err("KCOV collected too few edges");
    }
    Ok(count)
}

#[cfg(not(test))]
mod guest {
    use super::*;
    use userspace::libc::{print, print_int, println};
    use userspace::syscall::{sys_exit, syscall0, syscall1, syscall2};

    const SYS_KCOV_INIT: u64 = 520;
    const SYS_KCOV_ENABLE: u64 = 521;
    const SYS_KCOV_DISABLE: u64 = 522;
    const SYS_KCOV_DUMP: u64 = 523;
    const SYS_KCOV_RESET: u64 = 524;

    fn dump(bitmap: &mut [u8; BITMAP_BYTES], after_reset: bool) -> Result<usize, &'static str> {
        // A missing or short copy must not look like a successful reset.
        bitmap.fill(0xa5);
        let ret = unsafe {
            syscall2(
                SYS_KCOV_DUMP,
                bitmap.as_mut_ptr() as u64,
                bitmap.len() as u64,
            )
        };
        check_dump(ret as usize, bitmap, after_reset)
    }

    fn run() -> Result<usize, &'static str> {
        let mut bitmap = [0; BITMAP_BYTES];
        if unsafe { syscall1(SYS_KCOV_INIT, bitmap.len() as u64) } != 0 {
            return Err("KCOV init failed");
        }
        if unsafe { syscall0(SYS_KCOV_ENABLE) } != 0 {
            return Err("KCOV enable failed");
        }
        let mut failed = false;
        for number in PROBES {
            failed |= (unsafe { syscall0(number) } as isize) < 0;
        }
        if unsafe { syscall0(SYS_KCOV_DISABLE) } != 0 {
            return Err("KCOV disable failed");
        }
        if failed {
            return Err("KCOV instrumented syscall failed");
        }
        let count = dump(&mut bitmap, false)?;
        if unsafe { syscall0(SYS_KCOV_RESET) } != 0 {
            return Err("KCOV reset failed");
        }
        dump(&mut bitmap, true)?;
        Ok(count)
    }

    #[no_mangle]
    pub extern "C" fn nilix_main() -> ! {
        match run() {
            Ok(count) => {
                print("[TEST] Coverage collected: ");
                print_int(count as i64);
                println(" unique edges");
                println("[TEST] KCOV reset verified");
                unsafe { sys_exit(0) }
            }
            Err(message) => {
                println(message);
                unsafe { sys_exit(1) }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_requires_success_and_the_actual_number_of_set_bits() {
        let mut bitmap = [0; BITMAP_BYTES];
        bitmap[0] = 0b1010_1010;
        bitmap[BITMAP_BYTES - 1] = 0b1000_0001;
        assert_eq!(check_dump(6, &bitmap, false), Ok(6));
        assert!(check_dump(7, &bitmap, false).is_err());
        assert!(check_dump(0, &[0; BITMAP_BYTES], false).is_err());
        for error in [-1isize, -14, -22, -4095] {
            for reset in [false, true] {
                assert_eq!(
                    check_dump(error as usize, &bitmap, reset),
                    Err("KCOV dump failed")
                );
            }
        }
    }

    #[test]
    fn reset_requires_both_a_zero_count_and_a_clear_bitmap() {
        assert_eq!(check_dump(0, &[0; BITMAP_BYTES], true), Ok(0));
        assert!(check_dump(0, &[1], true).is_err());
        assert!(check_dump(1, &[0], true).is_err());
        assert!(check_dump(1, &[1], true).is_err());
    }
}
