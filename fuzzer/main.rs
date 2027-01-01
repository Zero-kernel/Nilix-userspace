// Coverage-guided fuzzer main loop
// Phase 4: Corpus management + mutation + coverage feedback

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

extern crate alloc;

#[cfg(not(test))]
use core::panic::PanicInfo;

pub(crate) mod corpus;
pub(crate) mod executor;
pub(crate) mod mutator;
pub(crate) mod seeds;

use corpus::{has_new_coverage, Corpus, CorpusEntry};
use executor::Executor;
use mutator::Mutator;

// Syscall numbers
const SYS_WRITE: usize = 1;
const SYS_EXIT: usize = 60;

// Configuration
const MAX_ITERATIONS: usize = 10_000;
const CORPUS_MAX_SIZE: usize = 1000;
const ENERGY_UPDATE_INTERVAL: usize = 100;
const STATS_INTERVAL: usize = 1000;

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    let code = run_guest_fuzzer();
    exit(code)
}

pub(crate) fn run_guest_fuzzer() -> i32 {
    write_str("=== Phase 4: Coverage-Guided Fuzzer ===\n\n");

    let mut corpus = Corpus::new(CORPUS_MAX_SIZE);
    let mut mutator = Mutator::new(12345);
    let mut executor = Executor::new();

    if !executor.init() {
        write_str("ERROR: KCOV initialization failed\n");
        return 1;
    }
    write_str("[OK] KCOV initialized\n\n");

    write_str("Loading seed corpus...\n");
    let seeds = seeds::get_seeds();

    for (i, seed) in seeds.iter().enumerate() {
        let result = executor.execute(seed);

        if result.success {
            let occupied_slot_count = result.occupied_slots.len();
            let entry = CorpusEntry::new(seed.clone(), result.occupied_slots, result.exec_time_us);
            corpus.add(entry);

            write_str("  Seed ");
            write_num(i + 1);
            write_str(": ");
            write_num(occupied_slot_count);
            write_str(" occupied slots\n");
        }
    }

    write_str("\nSeed corpus: ");
    write_num(corpus.len());
    write_str(" entries, ");
    write_num(corpus.total_occupied_slots());
    write_str(" occupied slots\n\n");

    write_str("Starting fuzzing loop...\n");
    write_str("Target: >=25 occupied KCOV slots\n\n");

    let mut new_coverage_count = 0;
    let mut last_new_iteration = 0;

    for iteration in 0..MAX_ITERATIONS {
        if iteration % ENERGY_UPDATE_INTERVAL == 0 && iteration > 0 {
            corpus.update_energy();
        }

        let mut seed_val = (iteration as u64) * 7919;
        if let Some(entry_index) = corpus.select(&mut seed_val) {
            let parent_sequence = {
                let Some(entry) = corpus.get_mut(entry_index) else {
                    continue;
                };
                entry.descendant_count += 1;
                entry.sequence.clone()
            };

            let mutant = mutator.mutate(&parent_sequence);
            let result = executor.execute(&mutant);

            if !result.success {
                continue;
            }

            let (has_new, new_slots) =
                has_new_coverage(&result.occupied_slots, corpus.get_occupied_slots());

            if has_new {
                let Some(entry) = corpus.get_mut(entry_index) else {
                    continue;
                };
                entry.productive_descendants += 1;

                let new_entry =
                    CorpusEntry::new(mutant, result.occupied_slots.clone(), result.exec_time_us);
                if corpus.add(new_entry) {
                    new_coverage_count += 1;
                    last_new_iteration = iteration;

                    write_str("[+] Iter ");
                    write_num(iteration);
                    write_str(": ");
                    write_num(new_slots.len());
                    write_str(" new occupied slots (total: ");
                    write_num(corpus.total_occupied_slots());
                    write_str(", corpus: ");
                    write_num(corpus.len());
                    write_str(")\n");
                }
            }
        }

        if iteration % STATS_INTERVAL == 0 && iteration > 0 {
            print_stats(iteration, &corpus, new_coverage_count, last_new_iteration);
        }

        if iteration > last_new_iteration + 2000 {
            write_str("\n[!] Coverage saturated (no new slots in 2000 iterations)\n");
            write_str("    Stopping early at iteration ");
            write_num(iteration);
            write_str("\n\n");
            break;
        }
    }

    write_str("\n=== Final Report ===\n\n");
    write_str("Total iterations: ");
    write_num(MAX_ITERATIONS.min(last_new_iteration + 2001));
    write_str("\n");

    write_str("New coverage discoveries: ");
    write_num(new_coverage_count);
    write_str("\n");

    write_str("Final corpus size: ");
    write_num(corpus.len());
    write_str("\n");

    write_str("Total occupied KCOV slots: ");
    write_num(corpus.total_occupied_slots());
    write_str("\n\n");

    if corpus.total_occupied_slots() >= 25 {
        write_str("✓ SUCCESS: Occupied-slot target achieved (>=25 slots)\n");
        0
    } else {
        write_str("✗ Target not reached (target: >=25 occupied slots)\n");
        1
    }
}

fn print_stats(iteration: usize, corpus: &Corpus, new_coverage_count: usize, last_new: usize) {
    write_str("\n--- Stats (iteration ");
    write_num(iteration);
    write_str(") ---\n");

    write_str("  Corpus size: ");
    write_num(corpus.len());
    write_str("\n");

    write_str("  Total occupied slots: ");
    write_num(corpus.total_occupied_slots());
    write_str("\n");

    write_str("  New coverage events: ");
    write_num(new_coverage_count);
    write_str("\n");

    write_str("  Iterations since last: ");
    write_num(iteration - last_new);
    write_str("\n\n");
}

fn write_str(s: &str) {
    syscall3(SYS_WRITE, 1, s.as_ptr() as usize, s.len());
}

fn write_num(mut n: usize) {
    if n == 0 {
        write_str("0");
        return;
    }

    let mut buf = [0u8; 20];
    let mut i = 0;

    while n > 0 {
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
    }

    for j in 0..i / 2 {
        buf.swap(j, i - 1 - j);
    }

    let s = core::str::from_utf8(&buf[..i]).unwrap_or("?");
    write_str(s);
}

fn syscall3(n: usize, arg1: usize, arg2: usize, arg3: usize) -> usize {
    let ret: usize;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") n,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    ret
}

/// Diverging guest exit trap without illegal `lateout` on `options(noreturn)`.
pub(crate) fn exit(code: i32) -> ! {
    unsafe {
        core::arch::asm!(
            "syscall",
            "ud2",
            in("rax") SYS_EXIT,
            in("rdi") code as usize,
            options(noreturn)
        );
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    write_str("\nPANIC\n");
    exit(1)
}
