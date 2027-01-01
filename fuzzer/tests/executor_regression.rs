//! Host-test registration for the Phase-4 `no_std` guest KCOV fuzzer modules.
//!
//! Including `main.rs` here compiles the entire guest module tree (`main.rs`,
//! `corpus.rs`, `executor.rs`, `mutator.rs`, and `seeds.rs`) under Cargo's
//! `--all-targets` build and runs all embedded pure-logic unit tests without
//! invoking raw guest syscalls.

#![allow(dead_code)]

#[path = "../main.rs"]
mod guest_fuzzer;

use guest_fuzzer::corpus::{Corpus, CorpusEntry, Syscall};

#[test]
fn corpus_capacity_zero_retains_nothing_and_returns_false() {
    let mut corpus = Corpus::new(0);
    let entry = CorpusEntry::new(vec![Syscall::new(39, [0; 6])], vec![1, 2], 10);
    assert!(!corpus.add(entry));
    assert!(corpus.is_empty());
    assert_eq!(corpus.total_occupied_slots(), 0);
}

#[test]
fn corpus_at_capacity_one_handles_tied_and_higher_resident_energy() {
    let mut corpus = Corpus::new(1);

    let resident = CorpusEntry::new(vec![Syscall::new(1, [0; 6])], vec![10, 11], 5);
    assert!(corpus.add(resident));
    assert_eq!(corpus.len(), 1);
    assert_eq!(corpus.get(0).unwrap().sequence[0].number, 1);

    // Tied energy (default 1.0 == 1.0): newer unique discovery evicts older tied resident.
    let tied_newcomer = CorpusEntry::new(vec![Syscall::new(2, [0; 6])], vec![20], 5);
    assert!(corpus.add(tied_newcomer));
    assert_eq!(corpus.len(), 1);
    assert_eq!(corpus.get(0).unwrap().sequence[0].number, 2);
    assert_eq!(
        corpus
            .get_occupied_slots()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![20]
    );

    // Boost resident energy above incoming default (8.0 > 1.0): resident stays, add() returns false,
    // and global_slots retains only slot 20 so slot 30 remains discoverable later.
    corpus.get_mut(0).unwrap().energy = 8.0;
    let lower_newcomer = CorpusEntry::new(vec![Syscall::new(3, [0; 6])], vec![30], 5);
    assert!(!corpus.add(lower_newcomer));
    assert_eq!(corpus.len(), 1);
    assert_eq!(corpus.get(0).unwrap().sequence[0].number, 2);
    assert_eq!(
        corpus
            .get_occupied_slots()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![20]
    );
}

#[test]
fn mutator_and_seed_modules_produce_nonempty_sequences() {
    let seeds = guest_fuzzer::seeds::get_seeds();
    assert!(!seeds.is_empty());
    let mut mutator = guest_fuzzer::mutator::Mutator::new(42);
    let mutated = mutator.mutate(&seeds[0]);
    assert!(!mutated.is_empty());
    corpus_energy_updates_without_std_sqrt(&seeds[0]);
}

fn corpus_energy_updates_without_std_sqrt(seed: &[Syscall]) {
    let mut corpus = Corpus::new(4);
    assert!(corpus.add(CorpusEntry::new(seed.to_vec(), vec![1, 2, 3], 250)));
    let mut rng = 7;
    let _ = corpus.select(&mut rng);
    corpus.update_energy();
    assert!(corpus.get(0).unwrap().energy >= 0.01);
}
