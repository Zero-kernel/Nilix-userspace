use anyhow::{bail, Context, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::program::{
    sync_directory, SyscallProgram, OWNED_PROGRAM_STAGE_PREFIX, OWNED_PROGRAM_STAGE_SUFFIX,
};
use crate::stats::FuzzStats;

const STAGING_DIR_SUFFIX: &str = ".nilix-corpus-staging";

#[derive(Debug, Serialize, Deserialize)]
struct StagedCommitRecord {
    id: usize,
    sha256: String,
}

pub struct Corpus {
    dir: PathBuf,
    staging_dir: PathBuf,
    entries: Vec<CorpusEntry>,
    /// Monotonic on-disk identifier allocator. It is independent of
    /// `entries.len()` because files can be deleted or imported with gaps.
    next_id: usize,
}

struct CorpusEntry {
    #[allow(dead_code)]
    id: usize,
    program: SyscallProgram,
    #[allow(dead_code)]
    coverage: Vec<u8>,
    energy: f64,
}

impl Corpus {
    pub fn new(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create corpus directory {}", dir.display()))?;
        let staging_dir = staging_dir_for(dir)?;

        let mut corpus = Self {
            dir: dir.to_path_buf(),
            staging_dir,
            entries: Vec::new(),
            next_id: 0,
        };

        corpus.recover_staging_and_owned_temps()?;
        corpus.load_from_disk()?;

        Ok(corpus)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Atomically stage and publish `prog-<id>.bin` and `prog-<id>.json` using
    /// an owned sibling staging transaction directory outside `self.dir`.
    pub fn add(&mut self, program: SyscallProgram, coverage: Vec<u8>) -> Result<()> {
        let id = self.next_id;
        let next_id = self
            .next_id
            .checked_add(1)
            .context("corpus entry identifier space exhausted")?;

        let payload = program.canonical_json()?;
        let digest_hex = sha256_hex(&payload);

        fs::create_dir_all(&self.staging_dir).with_context(|| {
            format!(
                "failed to create corpus staging directory {}",
                self.staging_dir.display()
            )
        })?;

        let payload_stage = self.staging_dir.join(format!("stage-{id}.payload"));
        let commit_marker = self.staging_dir.join(format!("commit-{id}.json"));
        let bin_publish_stage = self.staging_dir.join(format!("publish-{id}.bin.tmp"));
        let json_publish_stage = self.staging_dir.join(format!("publish-{id}.json.tmp"));
        let program_path = self.dir.join(format!("prog-{id}.bin"));
        let json_path = self.dir.join(format!("prog-{id}.json"));

        if let Err(stage_err) = (|| -> Result<()> {
            write_atomic_in_dir(&self.staging_dir, &payload_stage, &payload)?;
            write_synced_temp(&bin_publish_stage, &payload)?;
            write_synced_temp(&json_publish_stage, &payload)?;
            let marker_bytes = serde_json::to_vec(&StagedCommitRecord {
                id,
                sha256: digest_hex,
            })
            .context("failed to encode corpus transaction commit marker")?;
            write_atomic_in_dir(&self.staging_dir, &commit_marker, &marker_bytes)?;
            sync_directory(&self.staging_dir)?;
            Ok(())
        })() {
            let cleanup_res = remove_checked_paths(&[
                &commit_marker,
                &payload_stage,
                &bin_publish_stage,
                &json_publish_stage,
            ]);
            cleanup_empty_staging_dir(&self.staging_dir);
            return Err(chain_rollback_error(
                stage_err.context(format!("failed to stage corpus entry {id}")),
                cleanup_res,
            ));
        }

        if let Err(publish_err) = (|| -> Result<()> {
            publish_staged_file(&bin_publish_stage, &program_path, &payload)?;
            publish_staged_file(&json_publish_stage, &json_path, &payload)?;
            sync_directory(&self.dir)?;
            Ok(())
        })() {
            let rollback_res = remove_checked_paths(&[
                &program_path,
                &json_path,
                &bin_publish_stage,
                &json_publish_stage,
                &commit_marker,
                &payload_stage,
            ]);
            let _ = sync_directory(&self.dir);
            cleanup_empty_staging_dir(&self.staging_dir);
            return Err(chain_rollback_error(
                publish_err.context(format!("failed to publish corpus entry {id}")),
                rollback_res,
            ));
        }

        remove_checked_paths(&[&commit_marker, &payload_stage])
            .with_context(|| format!("failed to finalize staged corpus transaction {id}"))?;
        let _ = sync_directory(&self.staging_dir);
        cleanup_empty_staging_dir(&self.staging_dir);

        self.next_id = next_id;
        self.entries.push(CorpusEntry {
            id,
            program,
            coverage,
            energy: 1.0,
        });

        Ok(())
    }

    pub fn select_seed(&mut self, _stats: &FuzzStats) -> Result<SyscallProgram> {
        if self.entries.is_empty() {
            anyhow::bail!("Corpus is empty");
        }

        let mut rng = rand::thread_rng();
        let len = self.entries.len();
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            if idx + 10 >= len {
                entry.energy = 10.0;
            } else {
                entry.energy *= 0.99;
            }
        }

        let total_energy: f64 = self.entries.iter().map(|e| e.energy).sum();
        let mut threshold = rng.gen::<f64>() * total_energy;

        for entry in &self.entries {
            threshold -= entry.energy;
            if threshold <= 0.0 {
                return Ok(entry.program.clone());
            }
        }

        Ok(self.entries.last().unwrap().program.clone())
    }

    /// Recover sealed transactions interrupted mid-publication and clean up
    /// incomplete owned staging artifacts without masking corrupted committed files.
    fn recover_staging_and_owned_temps(&self) -> Result<()> {
        // 1. Clean incomplete owned `.nilix-prog-stage-*.tmp` files inside `self.dir`.
        if self.dir.exists() {
            for entry in fs::read_dir(&self.dir)? {
                let entry = entry?;
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                if is_owned_program_stage_name(name) {
                    let file_type = entry.file_type()?;
                    if !file_type.is_file() || file_type.is_symlink() {
                        bail!(
                            "corpus contains a non-regular staging artifact: {}",
                            entry.path().display()
                        );
                    }
                    remove_checked_file(&entry.path())?;
                }
            }
        }

        // 2. Recover or clean owned transactions in the sibling staging directory.
        if !self.staging_dir.exists() {
            return Ok(());
        }
        let staging_meta = fs::symlink_metadata(&self.staging_dir).with_context(|| {
            format!(
                "failed to inspect corpus staging directory {}",
                self.staging_dir.display()
            )
        })?;
        if !staging_meta.file_type().is_dir() || staging_meta.file_type().is_symlink() {
            bail!(
                "corpus staging path is not a regular directory: {}",
                self.staging_dir.display()
            );
        }

        let mut commit_files = Vec::new();
        let mut transient_files = Vec::new();

        for entry in fs::read_dir(&self.staging_dir)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if !file_type.is_file() || file_type.is_symlink() {
                bail!(
                    "corpus staging directory contains a non-regular entry: {}",
                    path.display()
                );
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                bail!(
                    "corpus staging filename is not valid UTF-8: {}",
                    path.display()
                );
            };
            if name.starts_with("commit-") && name.ends_with(".json") {
                commit_files.push(path);
            } else if name.ends_with(".part")
                || name.ends_with(".tmp")
                || (name.starts_with("stage-") && name.ends_with(".payload"))
            {
                transient_files.push(path);
            } else {
                bail!(
                    "corpus staging directory contains an unrecognized file: {}",
                    path.display()
                );
            }
        }

        commit_files.sort();
        for commit_path in commit_files {
            self.recover_one_commit(&commit_path)?;
        }

        // Any remaining `.part`, `.tmp`, or uncommitted `stage-*.payload` files
        // belonged to transactions interrupted before sealing `commit-<id>.json`.
        for path in transient_files {
            if path.exists() {
                remove_checked_file(&path)?;
            }
        }
        let _ = sync_directory(&self.staging_dir);
        cleanup_empty_staging_dir(&self.staging_dir);
        Ok(())
    }

    fn recover_one_commit(&self, commit_path: &Path) -> Result<()> {
        let raw_marker = fs::read(commit_path).with_context(|| {
            format!(
                "failed to read staged corpus commit {}",
                commit_path.display()
            )
        })?;
        let Ok(record) = serde_json::from_slice::<StagedCommitRecord>(&raw_marker) else {
            remove_checked_file(commit_path)?;
            return Ok(());
        };
        let expected_name = format!("commit-{}.json", record.id);
        if commit_path.file_name().and_then(|n| n.to_str()) != Some(expected_name.as_str()) {
            bail!(
                "staged corpus commit id mismatch in {}",
                commit_path.display()
            );
        }

        let payload_stage = self
            .staging_dir
            .join(format!("stage-{}.payload", record.id));
        let program_path = self.dir.join(format!("prog-{}.bin", record.id));
        let json_path = self.dir.join(format!("prog-{}.json", record.id));

        if !payload_stage.is_file() {
            // If neither target file was published yet, the commit marker alone is
            // harmlessly incomplete; otherwise load_from_disk will validate target files.
            remove_checked_file(commit_path)?;
            return Ok(());
        }

        let payload = fs::read(&payload_stage).with_context(|| {
            format!(
                "failed to read staged corpus payload {}",
                payload_stage.display()
            )
        })?;
        if sha256_hex(&payload) != record.sha256 {
            // Never overwrite any existing corpus file from an unverified stage payload.
            if !program_path.exists() && !json_path.exists() {
                remove_checked_paths(&[commit_path, &payload_stage])?;
                return Ok(());
            }
            bail!(
                "staged corpus payload digest mismatch during recovery for entry {}",
                record.id
            );
        }

        // Validate payload decodes as a legal SyscallProgram before completing publication.
        let staged_program: SyscallProgram = serde_json::from_slice(&payload)
            .with_context(|| format!("invalid staged program JSON for entry {}", record.id))?;
        staged_program
            .validate()
            .with_context(|| format!("invalid staged program for entry {}", record.id))?;

        // Verify any already-published target file matches the sealed transaction;
        // never overwrite a corrupted committed record on disk.
        for existing in [&program_path, &json_path] {
            if existing.exists() {
                let disk_bytes = fs::read(existing).with_context(|| {
                    format!("failed to read partially published {}", existing.display())
                })?;
                if disk_bytes != payload {
                    bail!(
                        "committed corpus file {} disagrees with sealed transaction {}",
                        existing.display(),
                        record.id
                    );
                }
            }
        }

        if !program_path.exists() {
            let temp = self
                .staging_dir
                .join(format!("recover-{}.bin.tmp", record.id));
            write_synced_temp(&temp, &payload)?;
            publish_staged_file(&temp, &program_path, &payload)?;
        }
        if !json_path.exists() {
            let temp = self
                .staging_dir
                .join(format!("recover-{}.json.tmp", record.id));
            write_synced_temp(&temp, &payload)?;
            publish_staged_file(&temp, &json_path, &payload)?;
        }
        sync_directory(&self.dir)?;
        remove_checked_paths(&[commit_path, &payload_stage])?;
        Ok(())
    }

    fn load_from_disk(&mut self) -> Result<()> {
        if !self.dir.exists() {
            return Ok(());
        }

        let mut disk_entries = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();

            let file_type = entry.file_type()?;
            if !file_type.is_file() || file_type.is_symlink() {
                bail!("corpus contains a non-regular entry: {}", path.display());
            }

            let Some(extension) = path.extension().and_then(|s| s.to_str()) else {
                bail!(
                    "corpus contains an entry without a recognized extension: {}",
                    path.display()
                );
            };
            if extension != "bin" && extension != "json" {
                bail!("corpus contains an unexpected file: {}", path.display());
            }

            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                bail!(
                    "corpus entry filename is not valid UTF-8: {}",
                    path.display()
                );
            };
            let Some(id_text) = stem.strip_prefix("prog-") else {
                bail!(
                    "corpus entry has a non-canonical filename: {}",
                    path.display()
                );
            };
            let id = id_text.parse::<usize>().with_context(|| {
                format!("invalid corpus entry identifier in {}", path.display())
            })?;
            if id_text != id.to_string() {
                bail!(
                    "corpus entry identifier is not canonical: {}",
                    path.display()
                );
            }
            disk_entries.push((id, extension.to_string(), path));
        }

        disk_entries.sort_by_key(|(id, _, _)| *id);
        let bin_ids: std::collections::HashSet<usize> = disk_entries
            .iter()
            .filter_map(|(id, extension, _)| (extension == "bin").then_some(*id))
            .collect();
        for (id, extension, path) in &disk_entries {
            if extension == "json" && !bin_ids.contains(id) {
                bail!(
                    "corpus metadata has no corresponding binary entry: {}",
                    path.display()
                );
            }
        }
        let mut loaded = 0usize;
        let mut previous_id = None;
        for (id, extension, path) in disk_entries {
            if extension != "bin" {
                continue;
            }
            if previous_id == Some(id) {
                bail!("corpus contains duplicate files for entry {id}");
            }
            previous_id = Some(id);

            let program = SyscallProgram::load_from_file(&path)
                .with_context(|| format!("corrupt or invalid corpus entry {}", path.display()))?;
            let metadata_path = self.dir.join(format!("prog-{id}.json"));
            let metadata_type = match fs::symlink_metadata(&metadata_path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    bail!("corpus entry {id} is missing its metadata companion")
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "failed to inspect corpus metadata {}",
                            metadata_path.display()
                        )
                    })
                }
            };
            if !metadata_type.file_type().is_file() || metadata_type.file_type().is_symlink() {
                bail!("corpus entry {id} is missing its metadata companion");
            }
            let metadata = fs::read_to_string(&metadata_path).with_context(|| {
                format!("failed to read corpus metadata {}", metadata_path.display())
            })?;
            let metadata_program: SyscallProgram = serde_json::from_str(&metadata)
                .with_context(|| format!("corrupt corpus metadata {}", metadata_path.display()))?;
            metadata_program
                .validate()
                .with_context(|| format!("invalid corpus metadata {}", metadata_path.display()))?;
            if metadata_program != program {
                bail!("corpus metadata disagrees with binary entry {id}");
            }

            self.entries.push(CorpusEntry {
                id,
                program,
                coverage: vec![0; 4096],
                energy: 1.0,
            });
            loaded += 1;
            self.next_id = id
                .checked_add(1)
                .context("corpus entry identifier space exhausted")?;
        }

        if loaded > 0 {
            println!("Loaded {} corpus entries from disk", loaded);
        }

        Ok(())
    }
}

fn staging_dir_for(corpus_dir: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(corpus_dir)
        .with_context(|| format!("failed to resolve corpus path {}", corpus_dir.display()))?;
    let parent = canonical
        .parent()
        .context("corpus directory cannot be the filesystem root")?;
    let name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .context("corpus directory name must be valid UTF-8")?;
    Ok(parent.join(format!(".{name}{STAGING_DIR_SUFFIX}")))
}

fn is_owned_program_stage_name(name: &str) -> bool {
    name.starts_with(OWNED_PROGRAM_STAGE_PREFIX)
        && name.ends_with(OWNED_PROGRAM_STAGE_SUFFIX)
        && name.len() > OWNED_PROGRAM_STAGE_PREFIX.len() + OWNED_PROGRAM_STAGE_SUFFIX.len()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_synced_temp(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("failed to open staging file {}", path.display()))?;
    file.write_all(data)
        .with_context(|| format!("failed to write staging file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync staging file {}", path.display()))
}

fn write_atomic_in_dir(dir: &Path, final_path: &Path, data: &[u8]) -> Result<()> {
    let file_name = final_path
        .file_name()
        .and_then(|s| s.to_str())
        .context("staging target has invalid filename")?;
    let part_path = dir.join(format!(".{file_name}.part"));
    write_synced_temp(&part_path, data)?;
    fs::rename(&part_path, final_path).with_context(|| {
        format!(
            "failed to rename {} to {}",
            part_path.display(),
            final_path.display()
        )
    })
}

fn publish_staged_file(staged_source: &Path, destination: &Path, payload: &[u8]) -> Result<()> {
    match fs::rename(staged_source, destination) {
        Ok(()) => Ok(()),
        Err(_cross_device_or_io) => {
            let parent = destination
                .parent()
                .context("destination corpus file has no parent")?;
            let mut temp = tempfile::Builder::new()
                .prefix(OWNED_PROGRAM_STAGE_PREFIX)
                .suffix(OWNED_PROGRAM_STAGE_SUFFIX)
                .tempfile_in(parent)
                .context("failed to create fallback staging file")?;
            temp.write_all(payload)
                .context("failed to write fallback staging file")?;
            temp.as_file()
                .sync_all()
                .context("failed to sync fallback staging file")?;
            temp.persist(destination)
                .map_err(|e| e.error)
                .with_context(|| format!("failed to publish {}", destination.display()))?;
            remove_checked_file(staged_source)?;
            Ok(())
        }
    }
}

fn remove_checked_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("failed to remove {}", path.display())),
    }
}

fn remove_checked_paths(paths: &[&Path]) -> Result<()> {
    let mut errors = Vec::new();
    for path in paths {
        if let Err(err) = remove_checked_file(path) {
            errors.push(format!("{err:#}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("rollback cleanup failed: {}", errors.join("; "))
    }
}

fn chain_rollback_error(primary: anyhow::Error, rollback: Result<()>) -> anyhow::Error {
    match rollback {
        Ok(()) => primary,
        Err(rollback_err) => primary.context(format!(
            "additionally failed while rolling back corpus publication: {rollback_err:#}"
        )),
    }
}

fn cleanup_empty_staging_dir(staging_dir: &Path) {
    let _ = fs::remove_dir(staging_dir);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::{Syscall, SYS_GETPID, SYS_GETUID};

    fn sample_program() -> SyscallProgram {
        SyscallProgram {
            syscalls: vec![Syscall {
                number: SYS_GETPID,
                args: vec![],
            }],
        }
    }

    fn second_program() -> SyscallProgram {
        SyscallProgram {
            syscalls: vec![Syscall {
                number: SYS_GETUID,
                args: vec![],
            }],
        }
    }

    #[test]
    fn allocates_ids_above_existing_gaps_instead_of_entries_len() {
        let directory = tempfile::tempdir().unwrap();
        let first = sample_program();
        let first_bin = directory.path().join("prog-0.bin");
        first.save_to_file(&first_bin).unwrap();
        std::fs::write(
            directory.path().join("prog-0.json"),
            first.to_json().unwrap(),
        )
        .unwrap();

        let third = sample_program();
        let third_bin = directory.path().join("prog-2.bin");
        third.save_to_file(&third_bin).unwrap();
        std::fs::write(
            directory.path().join("prog-2.json"),
            third.to_json().unwrap(),
        )
        .unwrap();

        let mut corpus = Corpus::new(directory.path()).unwrap();
        let staging_dir = corpus.staging_dir().to_path_buf();
        corpus.add(sample_program(), vec![0; 4096]).unwrap();
        assert!(directory.path().join("prog-3.bin").is_file());
        assert!(directory.path().join("prog-3.json").is_file());
        assert!(
            !staging_dir.exists(),
            "staging directory must be cleaned up after atomic commit"
        );
    }

    #[test]
    fn rejects_corrupt_entries_instead_of_silently_dropping_them() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("prog-0.bin"), b"not-json").unwrap();
        let error = match Corpus::new(directory.path()) {
            Ok(_) => panic!("corrupt corpus unexpectedly loaded"),
            Err(error) => error,
        };
        assert!(error
            .to_string()
            .contains("corrupt or invalid corpus entry"));
    }

    #[test]
    fn rejects_orphan_metadata_files() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("prog-4.json"), "{}").unwrap();
        let error = match Corpus::new(directory.path()) {
            Ok(_) => panic!("orphan metadata unexpectedly loaded"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("no corresponding binary"));
    }

    #[test]
    fn rejects_binary_entries_without_metadata_companions() {
        let directory = tempfile::tempdir().unwrap();
        sample_program()
            .save_to_file(&directory.path().join("prog-0.bin"))
            .unwrap();
        let error = match Corpus::new(directory.path()) {
            Ok(_) => panic!("entry without metadata unexpectedly loaded"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("missing its metadata companion"));
    }

    #[test]
    fn recovers_interrupted_staged_publication_between_bin_and_json_writes() {
        let root = tempfile::tempdir().unwrap();
        let corpus_dir = root.path().join("syz-corpus");
        let mut corpus = Corpus::new(&corpus_dir).unwrap();
        corpus.add(sample_program(), vec![0; 4096]).unwrap();
        assert_eq!(corpus.len(), 1);

        // Simulate crash AFTER sealing commit-1.json and publishing prog-1.bin,
        // BEFORE prog-1.json reached corpus_dir, plus incomplete uncommitted stage-2 files.
        let staging_dir = corpus.staging_dir().to_path_buf();
        fs::create_dir_all(&staging_dir).unwrap();
        let prog1 = second_program();
        let payload1 = prog1.canonical_json().unwrap();
        fs::write(staging_dir.join("stage-1.payload"), &payload1).unwrap();
        fs::write(
            staging_dir.join("commit-1.json"),
            serde_json::to_vec(&StagedCommitRecord {
                id: 1,
                sha256: sha256_hex(&payload1),
            })
            .unwrap(),
        )
        .unwrap();
        fs::write(corpus_dir.join("prog-1.bin"), &payload1).unwrap();

        // Incomplete owned staging leftovers that must be cleaned up safely:
        fs::write(staging_dir.join(".stage-2.payload.part"), b"partial").unwrap();
        fs::write(staging_dir.join("stage-2.payload"), b"uncommitted").unwrap();
        fs::write(
            corpus_dir.join(".nilix-prog-stage-interrupted.tmp"),
            b"interrupted-direct-save",
        )
        .unwrap();

        let reopened = Corpus::new(&corpus_dir).unwrap();
        assert_eq!(reopened.len(), 2);
        assert!(corpus_dir.join("prog-1.bin").is_file());
        assert!(corpus_dir.join("prog-1.json").is_file());
        assert!(!corpus_dir
            .join(".nilix-prog-stage-interrupted.tmp")
            .exists());
        assert!(!staging_dir.exists());
    }

    #[test]
    fn recovery_still_rejects_corrupted_committed_file_against_sealed_stage() {
        let root = tempfile::tempdir().unwrap();
        let corpus_dir = root.path().join("syz-corpus");
        fs::create_dir_all(&corpus_dir).unwrap();
        let staging_dir = staging_dir_for(&corpus_dir).unwrap();
        fs::create_dir_all(&staging_dir).unwrap();

        let prog = sample_program();
        let payload = prog.canonical_json().unwrap();
        fs::write(staging_dir.join("stage-0.payload"), &payload).unwrap();
        fs::write(
            staging_dir.join("commit-0.json"),
            serde_json::to_vec(&StagedCommitRecord {
                id: 0,
                sha256: sha256_hex(&payload),
            })
            .unwrap(),
        )
        .unwrap();
        // Committed prog-0.bin on disk was corrupted to different bytes!
        fs::write(corpus_dir.join("prog-0.bin"), b"corrupted-committed-bytes").unwrap();

        let err = match Corpus::new(&corpus_dir) {
            Ok(_) => panic!("corrupted committed file must never be overwritten by recovery"),
            Err(err) => err,
        };
        let _ = fs::remove_dir_all(&staging_dir);
        assert!(err
            .to_string()
            .contains("disagrees with sealed transaction"));
    }

    #[test]
    fn rollback_checker_surfaces_non_notfound_filesystem_errors() {
        let root = tempfile::tempdir().unwrap();
        // Passing a directory path to `remove_file` reliably fails with EISDIR / PermissionDenied.
        let non_removable_as_file = root.path().join("directory-entry");
        fs::create_dir_all(&non_removable_as_file).unwrap();

        let rollback = remove_checked_paths(&[&non_removable_as_file]);
        assert!(rollback.is_err());
        let chained = chain_rollback_error(anyhow::anyhow!("publish failed"), rollback);
        let msg = format!("{chained:#}");
        assert!(msg.contains("publish failed"));
        assert!(msg.contains("rolling back corpus publication"));
    }
}
