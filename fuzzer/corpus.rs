// Corpus management for coverage-guided fuzzing
// Phase 4: Stores test cases that increase coverage

// `main.rs` owns the crate-level `#![no_std]` contract. Keeping this as a
// normal module also lets the host regression harness compile the real types.

extern crate alloc;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// A single syscall with arguments
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Syscall {
    pub number: usize,
    pub args: [u64; 6],
}

impl Syscall {
    pub fn new(number: usize, args: [u64; 6]) -> Self {
        Self { number, args }
    }
}

/// Entry in the corpus
#[derive(Clone, Debug)]
pub struct CorpusEntry {
    /// Syscall sequence
    pub sequence: Vec<Syscall>,

    /// Occupied KCOV bitmap slots hit by this input
    pub occupied_slots: Vec<u32>,

    /// Number of occupied bitmap slots
    pub occupied_slot_count: usize,

    /// Execution time in microseconds
    pub exec_time_us: u64,

    /// Number of times selected for mutation
    pub selection_count: u32,

    /// Total descendants (mutants) generated
    pub descendant_count: u32,

    /// Number of descendants that found new coverage
    pub productive_descendants: u32,

    /// Energy (priority for selection)
    pub energy: f32,

    /// Monotonic insertion order assigned by `Corpus::add` for deterministic tie-breaking.
    insertion_id: u64,
}

impl CorpusEntry {
    pub fn new(sequence: Vec<Syscall>, occupied_slots: Vec<u32>, exec_time_us: u64) -> Self {
        let occupied_slot_count = occupied_slots.len();
        Self {
            sequence,
            occupied_slots,
            occupied_slot_count,
            exec_time_us,
            selection_count: 0,
            descendant_count: 0,
            productive_descendants: 0,
            energy: 1.0,
            insertion_id: 0,
        }
    }
}

/// Corpus manager
pub struct Corpus {
    /// Retained test cases
    entries: Vec<CorpusEntry>,

    /// Union of occupied KCOV bitmap slots across currently retained entries
    global_slots: BTreeSet<u32>,

    /// Maximum corpus size
    max_size: usize,

    /// Monotonic ticket generator used to identify incoming entries across culling
    next_insertion_id: u64,
}

impl Corpus {
    pub fn new(max_size: usize) -> Self {
        Self {
            entries: Vec::new(),
            global_slots: BTreeSet::new(),
            max_size,
            next_insertion_id: 1,
        }
    }

    /// Add an entry if it occupies at least one previously unseen bitmap slot
    /// and wins retention under the corpus capacity policy.
    ///
    /// Retention rule at capacity (`entries.len() == max_size`):
    /// - If `max_size == 0`, no entry can be retained (`false`).
    /// - Entries are ranked by sanitized `energy` descending (`NaN` -> `0.0`).
    /// - Ties in energy break in favor of the newer entry (`insertion_id`
    ///   descending), evicting the oldest lowest-energy resident so fresh
    ///   coverage discoveries at default energy replace stale tied entries
    ///   while strictly higher-energy residents are preserved.
    /// - `global_slots` is rebuilt strictly from the retained entries, and
    ///   `add()` returns `true` iff the newly submitted entry itself was
    ///   retained.
    pub fn add(&mut self, mut entry: CorpusEntry) -> bool {
        if self.max_size == 0 {
            return false;
        }

        let has_new = entry
            .occupied_slots
            .iter()
            .any(|slot| !self.global_slots.contains(slot));
        if !has_new {
            return false;
        }

        let incoming_id = self.next_insertion_id;
        self.next_insertion_id = self.next_insertion_id.saturating_add(1);
        entry.insertion_id = incoming_id;
        self.entries.push(entry);

        if self.entries.len() > self.max_size {
            self.entries.sort_by(|a, b| {
                sanitize_energy(b.energy)
                    .total_cmp(&sanitize_energy(a.energy))
                    .then_with(|| b.insertion_id.cmp(&a.insertion_id))
            });
            self.entries.truncate(self.max_size);
        }

        self.rebuild_global_slots();
        self.entries
            .iter()
            .any(|retained| retained.insertion_id == incoming_id)
    }

    fn rebuild_global_slots(&mut self) {
        self.global_slots.clear();
        for retained in &self.entries {
            for &slot in &retained.occupied_slots {
                self.global_slots.insert(slot);
            }
        }
    }

    /// Select an entry based on energy (weighted random) and return its index.
    pub fn select(&mut self, seed: &mut u64) -> Option<usize> {
        if self.entries.is_empty() {
            return None;
        }

        let total_energy: f32 = self.entries.iter().map(|e| sanitize_energy(e.energy)).sum();

        if total_energy <= 0.0 {
            let idx = (simple_rand(seed) % self.entries.len() as u64) as usize;
            self.entries[idx].selection_count += 1;
            return Some(idx);
        }

        let mut target = (simple_rand(seed) as f32 / u64::MAX as f32) * total_energy;
        let mut selected = None;

        for (index, entry) in self.entries.iter().enumerate() {
            target -= sanitize_energy(entry.energy);
            if target <= 0.0 {
                selected = Some(index);
                break;
            }
        }

        if let Some(index) = selected {
            self.entries[index].selection_count += 1;
            return Some(index);
        }

        let last_index = self.entries.len() - 1;
        self.entries[last_index].selection_count += 1;
        Some(last_index)
    }

    /// Update energy for all entries
    pub fn update_energy(&mut self) {
        for entry in &mut self.entries {
            entry.energy = calculate_energy(entry);
        }
    }

    /// Get the global set of occupied bitmap slots.
    pub fn get_occupied_slots(&self) -> &BTreeSet<u32> {
        &self.global_slots
    }

    /// Get the number of distinct occupied bitmap slots discovered.
    pub fn total_occupied_slots(&self) -> usize {
        self.global_slots.len()
    }

    /// Get corpus size
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if corpus is empty
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Get entry at index
    pub fn get(&self, index: usize) -> Option<&CorpusEntry> {
        self.entries.get(index)
    }

    /// Get a mutable corpus entry by a previously selected stable index.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut CorpusEntry> {
        self.entries.get_mut(index)
    }
}

#[inline]
fn sanitize_energy(energy: f32) -> f32 {
    if energy.is_nan() || energy < 0.0 {
        0.0
    } else {
        energy
    }
}

/// Pure `no_std` (`core`-only) square-root approximation for non-negative `f32`
/// values using IEEE-754 exponent halving followed by Newton-Raphson steps.
pub(crate) fn sqrt_f32_nostd(x: f32) -> f32 {
    if x.is_nan() || x <= 0.0 {
        return 0.0;
    }
    if !x.is_finite() {
        return x;
    }
    let mut guess = f32::from_bits((x.to_bits() >> 1) + 0x1fc0_0000);
    for _ in 0..5 {
        guess = 0.5 * (guess + x / guess);
    }
    guess
}

/// Calculate energy for an entry without relying on `std`-only float methods.
fn calculate_energy(entry: &CorpusEntry) -> f32 {
    let mut energy = 1.0;

    // Boost: fewer selections = more energy
    energy *= 1.0 / (1.0 + sqrt_f32_nostd(entry.selection_count as f32));

    // Boost: more occupied slots = more energy
    energy *= entry.occupied_slot_count as f32 / 10.0;

    // Boost: higher productivity = more energy
    let productivity = if entry.descendant_count > 0 {
        entry.productive_descendants as f32 / entry.descendant_count as f32
    } else {
        1.0
    };
    energy *= productivity;

    // Penalty: longer execution = less energy
    energy /= (entry.exec_time_us as f32 / 1000.0).max(1.0);

    energy.max(0.01)
}

/// Simple PRNG (xorshift64)
fn simple_rand(seed: &mut u64) -> u64 {
    let mut x = *seed;
    if x == 0 {
        x = 88172645463325252u64;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *seed = x;
    x
}

/// Check whether a bitmap snapshot contains previously unoccupied slots.
pub fn has_new_coverage(occupied_slots: &[u32], global_slots: &BTreeSet<u32>) -> (bool, Vec<u32>) {
    let mut new_slots = Vec::new();
    let mut seen = BTreeSet::new();

    for &slot in occupied_slots {
        if !global_slots.contains(&slot) && seen.insert(slot) {
            new_slots.push(slot);
        }
    }

    (!new_slots.is_empty(), new_slots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_tracks_occupied_slots_without_source_edge_claims() {
        let mut corpus = Corpus::new(4);
        let first = CorpusEntry::new(Vec::new(), alloc::vec![0, 3, 31], 1);
        assert!(corpus.add(first));
        assert_eq!(corpus.total_occupied_slots(), 3);

        let duplicate = CorpusEntry::new(Vec::new(), alloc::vec![3, 31], 1);
        assert!(!corpus.add(duplicate));

        let mut seed = 1;
        let selected = corpus.select(&mut seed).expect("populated corpus");
        assert_eq!(corpus.get_occupied_slots().len(), 3);
        let selected_entry = corpus.get_mut(selected).expect("stable selected index");
        selected_entry.productive_descendants += 1;
        assert_eq!(selected_entry.selection_count, 1);

        let (has_new, new_slots) = has_new_coverage(&[3, 7, 31], corpus.get_occupied_slots());
        assert!(has_new);
        assert_eq!(new_slots, alloc::vec![7]);

        let (has_duplicate_new, duplicate_slots) =
            has_new_coverage(&[7, 7, 8], corpus.get_occupied_slots());
        assert!(has_duplicate_new);
        assert_eq!(duplicate_slots, alloc::vec![7, 8]);
    }

    #[test]
    fn culled_entries_do_not_leave_stale_global_slots() {
        let mut corpus = Corpus::new(1);
        let mut first = CorpusEntry::new(alloc::vec![Syscall::new(1, [0; 6])], alloc::vec![11], 1);
        first.energy = 0.1;
        assert!(corpus.add(first));

        let mut second = CorpusEntry::new(alloc::vec![Syscall::new(2, [0; 6])], alloc::vec![22], 1);
        second.energy = 1.0;
        assert!(corpus.add(second));
        assert_eq!(corpus.len(), 1);
        assert_eq!(
            corpus
                .get_occupied_slots()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            alloc::vec![22]
        );

        // Slot 11 belonged only to the evicted entry and ties energy (1.0 == 1.0),
        // so the newer discovery replaces the older tied resident and updates slots.
        let reintroduced =
            CorpusEntry::new(alloc::vec![Syscall::new(3, [0; 6])], alloc::vec![11], 1);
        assert!(corpus.add(reintroduced));
        assert_eq!(corpus.len(), 1);
        assert_eq!(corpus.get(0).unwrap().sequence[0].number, 3);
        assert_eq!(
            corpus
                .get_occupied_slots()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            alloc::vec![11]
        );
    }

    #[test]
    fn capacity_one_retention_distinguishes_tied_and_higher_resident_energy() {
        // Tied energy (1.0 vs 1.0): newer unique entry replaces resident and returns true.
        let mut tied_corpus = Corpus::new(1);
        let resident_tied = CorpusEntry::new(
            alloc::vec![Syscall::new(10, [0; 6])],
            alloc::vec![100, 101],
            1,
        );
        assert!(tied_corpus.add(resident_tied));

        let challenger_tied =
            CorpusEntry::new(alloc::vec![Syscall::new(20, [0; 6])], alloc::vec![200], 1);
        assert!(tied_corpus.add(challenger_tied));
        assert_eq!(tied_corpus.len(), 1);
        assert_eq!(tied_corpus.get(0).unwrap().sequence[0].number, 20);
        assert_eq!(
            tied_corpus
                .get_occupied_slots()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            alloc::vec![200]
        );

        // Higher resident energy (5.0 vs 1.0): resident is preserved, add() returns false,
        // and global_slots is rebuilt strictly from the retained resident.
        let mut higher_corpus = Corpus::new(1);
        let mut resident_high =
            CorpusEntry::new(alloc::vec![Syscall::new(30, [0; 6])], alloc::vec![300], 1);
        resident_high.energy = 5.0;
        assert!(higher_corpus.add(resident_high));

        let mut challenger_low =
            CorpusEntry::new(alloc::vec![Syscall::new(40, [0; 6])], alloc::vec![400], 1);
        challenger_low.energy = 1.0;
        assert!(
            !higher_corpus.add(challenger_low),
            "add() must return false when the incoming entry is evicted by a higher-energy resident"
        );
        assert_eq!(higher_corpus.len(), 1);
        assert_eq!(higher_corpus.get(0).unwrap().sequence[0].number, 30);
        assert_eq!(
            higher_corpus
                .get_occupied_slots()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            alloc::vec![300]
        );
    }

    #[test]
    fn nostd_sqrt_matches_expected_energy_scaling() {
        assert_eq!(sqrt_f32_nostd(0.0), 0.0);
        assert_eq!(sqrt_f32_nostd(-4.0), 0.0);
        for &(input, expected) in &[(1.0f32, 1.0f32), (4.0, 2.0), (9.0, 3.0), (100.0, 10.0)] {
            assert!((sqrt_f32_nostd(input) - expected).abs() < 1e-5);
        }
    }
}
