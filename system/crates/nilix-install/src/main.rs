//! `nilix-install` — Native Nilix OS UEFI Disk Installer.
//!
//! Installs Nilix OS from a booted UEFI Live ISO onto a target block device
//! (`/dev/vda`, `/dev/sda`, `/dev/nvme0n1`, etc.) without external host tools:
//!   1. Writes Protective MBR + Primary/Backup UEFI GPT (p1 = FAT32 ESP, p2 = Linux Root)
//!   2. Flushes & invokes `BLKRRPART` so kernel partition nodes appear immediately
//!   3. Formats p1 as FAT32 (`NILIX_ESP`) and p2 as Ext2 (`NILIX_ROOT`)
//!   4. Mounts p2 on `/target`, copies live FHS rootfs, writes `/etc/{hostname,fstab,os-release,nilix-installed}`
//!   5. Mounts p1 on `/target/boot/efi`, installs `BOOTX64.EFI`, `kernel.elf`, and `\loader\nilix.cfg`
//!      configured with `root=PARTUUID=<root_partuuid>`
//!   6. Syncs and cleanly unmounts both filesystems.

mod gpt;
mod mkfs_ext2;
mod mkfs_fat32;

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use nilix_ipc::sys;

const DEFAULT_ESP_MB: u64 = 36;
const DEFAULT_HOSTNAME: &str = "nilix";
const DEFAULT_BOOT_TIMEOUT: u32 = 3;

struct InstallOptions {
    auto: bool,
    disk: Option<String>,
    hostname: String,
    esp_mb: u64,
    boot_timeout: u32,
    target_boot_script: Option<PathBuf>,
}

fn format_partition_path(disk_path: &str, part_num: u32) -> String {
    let needs_p = disk_path.as_bytes().last().is_some_and(u8::is_ascii_digit);
    if needs_p {
        format!("{}p{}", disk_path, part_num)
    } else {
        format!("{}{}", disk_path, part_num)
    }
}

fn probe_disk_info(disk_path: &str) -> io::Result<(u64, u32)> {
    let f = OpenOptions::new().read(true).open(disk_path)?;
    let fd = f.as_raw_fd();
    let size_bytes = sys::blk_get_size64(fd)?;
    let sector_size = sys::blk_get_sector_size(fd)?;
    Ok((size_bytes, sector_size))
}

fn discover_disks() -> Vec<(String, u64)> {
    let mut found = Vec::new();
    let candidates = [
        "/dev/vda",
        "/dev/vdb",
        "/dev/sda",
        "/dev/sdb",
        "/dev/nvme0n1",
        "/dev/nvme1n1",
    ];
    for dev in candidates {
        if let Ok((bytes, sector_sz)) = probe_disk_info(dev) {
            if sector_sz == 512 && bytes >= 64 * 1024 * 1024 {
                found.push((dev.to_string(), bytes));
            }
        }
    }
    found
}

fn validate_hostname(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 63 {
        return Err("hostname must be 1..=63 characters".to_string());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err("hostname must contain only ASCII alphanumeric, '-', or '.'".to_string());
    }
    Ok(())
}

fn copy_file_preserve_mode(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let meta = fs::symlink_metadata(src)?;
    let mode = meta.permissions().mode() & 0o7777;
    if dst.exists() || fs::symlink_metadata(dst).is_ok() {
        let _ = fs::remove_file(dst);
    }
    fs::copy(src, dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn copy_tree_recursive(src_root: &Path, dst_root: &Path, skip_rel: &[&str]) -> io::Result<usize> {
    let mut copied = 0usize;
    fn walk(
        base: &Path,
        cur: &Path,
        dst_root: &Path,
        skip_rel: &[&str],
        copied: &mut usize,
    ) -> io::Result<()> {
        let rel = cur.strip_prefix(base).unwrap_or(Path::new(""));
        let rel_str = rel.to_string_lossy();
        if skip_rel.iter().any(|&s| rel_str == s) {
            return Ok(());
        }
        let meta = fs::symlink_metadata(cur)?;
        let dst = if rel.as_os_str().is_empty() {
            dst_root.to_path_buf()
        } else {
            dst_root.join(rel)
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link_target = fs::read_link(cur)?;
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            if fs::symlink_metadata(&dst).is_ok() {
                let _ = fs::remove_file(&dst);
            }
            symlink(&link_target, &dst)?;
            *copied += 1;
        } else if ft.is_dir() {
            fs::create_dir_all(&dst)?;
            let mode = meta.permissions().mode() & 0o7777;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode));
            let mut entries: Vec<PathBuf> = fs::read_dir(cur)?
                .filter_map(|e| e.ok().map(|de| de.path()))
                .collect();
            entries.sort();
            for entry in entries {
                walk(base, &entry, dst_root, skip_rel, copied)?;
            }
        } else if ft.is_file() {
            copy_file_preserve_mode(cur, &dst)?;
            *copied += 1;
        }
        Ok(())
    }
    walk(src_root, src_root, dst_root, skip_rel, &mut copied)?;
    Ok(copied)
}

const O_EXCL_FLAG: i32 = 0o200;

fn decode_major_minor(rdev: u64) -> (u32, u32) {
    let major = (((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff)) as u32;
    let minor = ((rdev & 0xff) | ((rdev >> 12) & !0xff)) as u32;
    (major, minor)
}

fn read_sysfs_trimmed(path: &str) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("failed to read {}: {}", path, e))
}

fn verify_live_install_source() -> Result<(), String> {
    let etc_meta = fs::symlink_metadata("/etc")
        .map_err(|e| format!("missing live source /etc directory: {}", e))?;
    if etc_meta.file_type().is_symlink() || !etc_meta.file_type().is_dir() {
        return Err(
            "refusing to install from non-live root (/etc is a symlink; boot from Live ISO)"
                .to_string(),
        );
    }
    for required in [
        "/boot/BOOTX64.EFI",
        "/boot/kernel.elf",
        "/sbin/nilix-init",
    ] {
        let meta = fs::symlink_metadata(required).map_err(|e| {
            format!(
                "missing live boot payload {} (must run from booted Live ISO): {}",
                required, e
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() == 0 {
            return Err(format!(
                "live boot payload {} is not a non-empty regular file",
                required
            ));
        }
    }
    Ok(())
}

fn verify_canonical_block_device(path: &str) -> Result<(String, String, u64), String> {
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("failed to canonicalize target disk {}: {}", path, e))?;
    let canon_str = canon
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 canonical disk path for {}", path))?
        .to_string();
    let Some(leaf) = canon_str.strip_prefix("/dev/") else {
        return Err(format!(
            "target disk {} resolves to {} outside /dev",
            path, canon_str
        ));
    };
    if leaf.is_empty() || leaf.contains('/') {
        return Err(format!(
            "target disk {} resolves to unsupported device path {}",
            path, canon_str
        ));
    }
    let meta = fs::symlink_metadata(&canon)
        .map_err(|e| format!("failed to stat {}: {}", canon_str, e))?;
    if !meta.file_type().is_block_device() {
        return Err(format!("{} is not a block device", canon_str));
    }
    let leaf = leaf.to_string();
    Ok((canon_str, leaf, meta.rdev()))
}

fn open_verified_partition(
    disk_leaf: &str,
    part_path: &str,
    expected_start_lba: u64,
    expected_sectors: u64,
    expected_sector_size: u32,
) -> Result<File, String> {
    let part_leaf = part_path
        .strip_prefix("/dev/")
        .ok_or_else(|| format!("invalid partition path {}", part_path))?;
    let meta = fs::symlink_metadata(part_path)
        .map_err(|e| format!("failed to stat partition {}: {}", part_path, e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_block_device() {
        return Err(format!(
            "partition {} must be a real block device node (not a symlink)",
            part_path
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(O_EXCL_FLAG)
        .open(part_path)
        .map_err(|e| format!("failed to open {} exclusively: {}", part_path, e))?;
    let fd_meta = f
        .metadata()
        .map_err(|e| format!("failed to fstat {}: {}", part_path, e))?;
    if !fd_meta.file_type().is_block_device() || fd_meta.rdev() != meta.rdev() {
        return Err(format!(
            "partition {} changed identity after open",
            part_path
        ));
    }
    // Bind the opened partition fd directly to its parent disk and LBA range via sysfs.
    let (maj, min) = decode_major_minor(fd_meta.rdev());
    let expected_dev = format!("{}:{}", maj, min);
    let sys_part_base = format!("/sys/block/{}/{}", disk_leaf, part_leaf);
    let sys_dev = read_sysfs_trimmed(&format!("{}/dev", sys_part_base))?;
    if sys_dev != expected_dev {
        return Err(format!(
            "partition {} rdev {} does not match {} ({})",
            part_path, expected_dev, sys_part_base, sys_dev
        ));
    }
    let sys_start: u64 = read_sysfs_trimmed(&format!("{}/start", sys_part_base))?
        .parse()
        .map_err(|_| format!("invalid sysfs start for {}", sys_part_base))?;
    let sys_size: u64 = read_sysfs_trimmed(&format!("{}/size", sys_part_base))?
        .parse()
        .map_err(|_| format!("invalid sysfs size for {}", sys_part_base))?;
    if sys_start != expected_start_lba || sys_size != expected_sectors {
        return Err(format!(
            "partition {} sysfs LBA range ({}+{}) does not match GPT ({}+{})",
            part_path, sys_start, sys_size, expected_start_lba, expected_sectors
        ));
    }
    let expected_bytes = expected_sectors * u64::from(expected_sector_size);
    let size = sys::blk_get_size64(f.as_raw_fd())
        .map_err(|e| format!("BLKGETSIZE64 failed on {}: {}", part_path, e))?;
    let ssz = sys::blk_get_sector_size(f.as_raw_fd())
        .map_err(|e| format!("BLKSSZGET failed on {}: {}", part_path, e))?;
    if ssz != expected_sector_size || size != expected_bytes {
        return Err(format!(
            "partition {} geometry mismatch (got {} bytes/{}B sectors, expected {} bytes/{}B sectors)",
            part_path, size, ssz, expected_bytes, expected_sector_size
        ));
    }
    Ok(f)
}

const LOOP_DEV_MAJOR: u32 = 7;

fn estimate_live_rootfs_usage() -> Result<(u64, u64), String> {
    fn walk_usage(
        base: &Path,
        cur: &Path,
        skip_rel: &[&str],
        blocks: &mut u64,
        inodes: &mut u64,
    ) -> io::Result<()> {
        let meta = fs::symlink_metadata(cur)?;
        *inodes += 1;
        if meta.file_type().is_dir() {
            *blocks += 1;
            for entry in fs::read_dir(cur)? {
                let entry = entry?;
                let child = entry.path();
                if let Ok(rel) = child.strip_prefix(base) {
                    let rel_str = rel.to_string_lossy();
                    if skip_rel.iter().any(|s| *s == rel_str.as_ref()) {
                        continue;
                    }
                }
                walk_usage(base, &child, skip_rel, blocks, inodes)?;
            }
        } else if meta.file_type().is_symlink() {
            let target_len = fs::read_link(cur)?.as_os_str().len() as u64;
            if target_len > 60 {
                *blocks += target_len.div_ceil(4096);
            }
        } else if meta.file_type().is_file() {
            let data_blocks = meta.len().div_ceil(4096);
            // Account for single/double indirect blocks on files > 12 direct blocks.
            let indirect = if data_blocks > 12 {
                1 + (data_blocks - 12).div_ceil(1024)
            } else {
                0
            };
            *blocks += data_blocks + indirect;
        }
        Ok(())
    }

    let mut blocks = 32u64; // Reserve for /etc/{hostname,fstab,os-release,nilix-installed} + runtime dirs
    let mut inodes = 32u64;
    for dir in [
        "bin", "sbin", "usr", "lib", "lib64", "etc", "opt", "var", "root", "home",
    ] {
        let src = Path::new("/").join(dir);
        if !src.exists() {
            continue;
        }
        let skip: &[&str] = match dir {
            "etc" => &[
                "nilix/boot-script.sh",
                "hostname",
                "fstab",
                "os-release",
                "nilix-installed",
            ],
            "var" => &["log/nilix"],
            _ => &[],
        };
        walk_usage(&src, &src, skip, &mut blocks, &mut inodes)
            .map_err(|e| format!("failed estimating live rootfs size for /{}: {}", dir, e))?;
    }
    // Add 10% safety headroom for directory growth and metadata blocks.
    blocks = blocks.saturating_add(blocks / 10).saturating_add(16);
    Ok((blocks, inodes))
}

fn verify_gpt_guids_on_disk(disk_path: &str, layout: &gpt::GptLayout) -> Result<(), String> {
    let mut f = File::open(disk_path)
        .map_err(|e| format!("failed opening {} to verify written GPT: {}", disk_path, e))?;
    f.seek(SeekFrom::Start(2 * 512))
        .map_err(|e| format!("failed seeking GPT entries on {}: {}", disk_path, e))?;
    let mut entries = [0u8; 256];
    f.read_exact(&mut entries)
        .map_err(|e| format!("failed reading GPT entries on {}: {}", disk_path, e))?;
    if &entries[16..32] != &layout.esp_guid || &entries[128 + 16..128 + 32] != &layout.root_guid {
        return Err(format!(
            "GPT partition GUIDs on {} changed concurrently after BLKRRPART",
            disk_path
        ));
    }
    Ok(())
}

fn run_install(opts: &InstallOptions) -> Result<(), String> {
    validate_hostname(&opts.hostname)?;
    verify_live_install_source()?;
    // Preflight optional `--target-boot-script` BEFORE erasing the target disk.
    let target_script_bytes: Option<Vec<u8>> = if let Some(ref script_src) = opts.target_boot_script
    {
        let meta = fs::metadata(script_src).map_err(|e| {
            format!(
                "missing or unreadable --target-boot-script {}: {}",
                script_src.display(),
                e
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "--target-boot-script {} is not a regular file",
                script_src.display()
            ));
        }
        let data = fs::read(script_src).map_err(|e| {
            format!(
                "failed reading --target-boot-script {}: {}",
                script_src.display(),
                e
            )
        })?;
        Some(data)
    } else {
        None
    };

    let raw_disk_path = opts
        .disk
        .as_deref()
        .ok_or_else(|| "missing target disk (--disk /dev/vda)".to_string())?;
    let (disk_path, disk_leaf, disk_rdev) = verify_canonical_block_device(raw_disk_path)?;
    let (disk_major, _) = decode_major_minor(disk_rdev);
    if disk_major == LOOP_DEV_MAJOR {
        return Err(format!(
            "loop device {} is not supported as an installation target",
            disk_path
        ));
    }

    let (disk_bytes, sector_size) = probe_disk_info(&disk_path)
        .map_err(|e| format!("failed to probe target disk {}: {}", disk_path, e))?;
    if sector_size != 512 {
        return Err(format!(
            "unsupported sector size {} on {} (expected 512)",
            sector_size, disk_path
        ));
    }

    // Preflight GPT, FAT32, Ext3 geometry, and ESP + live-rootfs capacity BEFORE writing any sector.
    let (planned_esp_bytes, planned_root_bytes) =
        gpt::plan_gpt_sizes(disk_bytes, opts.esp_mb)
            .map_err(|e| format!("invalid partition layout for {}: {}", disk_path, e))?;
    let (usable_esp_clusters, esp_cluster_bytes) =
        mkfs_fat32::usable_data_clusters(planned_esp_bytes)
            .map_err(|e| format!("invalid ESP FAT32 geometry: {}", e))?;
    let efi_len = fs::metadata("/boot/BOOTX64.EFI")
        .map_err(|e| format!("failed to stat /boot/BOOTX64.EFI: {}", e))?
        .len();
    let kern_len = fs::metadata("/boot/kernel.elf")
        .map_err(|e| format!("failed to stat /boot/kernel.elf: {}", e))?
        .len();
    // Reserve clusters for BOOTX64.EFI, kernel.elf, loader/nilix.cfg, plus EFI/EFI/BOOT/loader dirs.
    let need_esp_clusters = efi_len.div_ceil(esp_cluster_bytes)
        + kern_len.div_ceil(esp_cluster_bytes)
        + 4096u64.div_ceil(esp_cluster_bytes)
        + 16;
    if need_esp_clusters > usable_esp_clusters {
        return Err(format!(
            "planned ESP ({} MiB) is too small for boot payloads (need {} clusters, usable {} clusters of {} bytes)",
            opts.esp_mb, need_esp_clusters, usable_esp_clusters, esp_cluster_bytes
        ));
    }
    let (usable_blocks, usable_inodes) = mkfs_ext2::usable_capacity(planned_root_bytes)
        .map_err(|e| format!("invalid Root Ext3 geometry: {}", e))?;
    let (need_blocks, need_inodes) = estimate_live_rootfs_usage()?;
    let script_blocks = target_script_bytes
        .as_ref()
        .map(|b| (b.len() as u64).div_ceil(4096))
        .unwrap_or(0);
    if need_blocks + script_blocks > usable_blocks || need_inodes > usable_inodes {
        return Err(format!(
            "planned root partition ({} MiB) is too small for live rootfs (need {} blocks / {} inodes, usable {} blocks / {} inodes)",
            planned_root_bytes / (1024 * 1024),
            need_blocks + script_blocks,
            need_inodes,
            usable_blocks,
            usable_inodes
        ));
    }

    println!(
        "[nilix-install] Target disk: {} ({} MiB, {}-byte sectors)",
        disk_path,
        disk_bytes / (1024 * 1024),
        sector_size
    );

    // 1. Open target disk with O_EXCL (holding an unbroken exclusive whole-disk
    //    lease across preflight, GPT write, sync_all, and final BLKRRPART).
    println!(
        "[nilix-install] [1/6] Writing GPT partition table (p1={} MiB ESP, p2=Root)...",
        opts.esp_mb
    );
    let layout = {
        let mut disk_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_EXCL_FLAG)
            .open(&disk_path)
            .map_err(|e| format!("failed to open {} exclusively: {}", disk_path, e))?;
        let opened_meta = disk_file
            .metadata()
            .map_err(|e| format!("failed to fstat {}: {}", disk_path, e))?;
        if !opened_meta.file_type().is_block_device() || opened_meta.rdev() != disk_rdev {
            return Err(format!("{} changed identity after open", disk_path));
        }
        let (maj, min) = decode_major_minor(opened_meta.rdev());
        if maj == LOOP_DEV_MAJOR {
            return Err(format!(
                "loop device {} is not supported as an installation target",
                disk_path
            ));
        }
        // Verify opened disk fd matches `/sys/block/<disk>/dev` so bind-mounted
        // aliases cannot write GPT to one disk while formatting partitions of another.
        let expected_dev = format!("{}:{}", maj, min);
        let sys_disk_dev = read_sysfs_trimmed(&format!("/sys/block/{}/dev", disk_leaf))?;
        if sys_disk_dev != expected_dev {
            return Err(format!(
                "target disk {} rdev {} does not match /sys/block/{}/dev ({})",
                disk_path, expected_dev, disk_leaf, sys_disk_dev
            ));
        }
        // Preflight durability barrier BEFORE writing GPT so disks without flush
        // support fail closed prior to modifying LBA 0.
        disk_file.sync_all().map_err(|e| {
            format!(
                "preflight sync_all rejected {} (device does not support flush barriers): {}",
                disk_path, e
            )
        })?;
        // Preflight whole-disk eligibility (rejects partitions with EINVAL and
        // unsupported devices with EOPNOTSUPP) while holding O_EXCL.
        sys::blk_reread_partitions(disk_file.as_raw_fd()).map_err(|e| {
            format!(
                "preflight BLKRRPART rejected {} (must be an unmounted whole disk with no open partitions): {}",
                disk_path, e
            )
        })?;
        let layout = gpt::write_gpt_layout(&mut disk_file, disk_bytes, opts.esp_mb)
            .map_err(|e| format!("GPT write failed on {}: {}", disk_path, e))?;
        let _ = sys::blk_flush_buf(disk_file.as_raw_fd());
        sys::blk_reread_partitions(disk_file.as_raw_fd())
            .map_err(|e| format!("BLKRRPART failed on {}: {}", disk_path, e))?;
        layout
    };

    let esp_dev = format_partition_path(&disk_path, 1);
    let root_dev = format_partition_path(&disk_path, 2);
    let esp_uuid = gpt::format_guid(&layout.esp_guid);
    let root_uuid = gpt::format_guid(&layout.root_guid);
    println!(
        "[nilix-install]       ESP : {} (LBA {}..+{}, PARTUUID={})",
        esp_dev, layout.esp_start_lba, layout.esp_sectors, esp_uuid
    );
    println!(
        "[nilix-install]       Root: {} (LBA {}..+{}, PARTUUID={})",
        root_dev, layout.root_start_lba, layout.root_sectors, root_uuid
    );

    // Open and pin BOTH child partitions with O_EXCL simultaneously BEFORE
    // running either mkfs, then verify the on-disk GPT GUIDs match `layout`
    // while both children are pinned (blocking any concurrent disk re-partition).
    let mut esp_file = open_verified_partition(
        &disk_leaf,
        &esp_dev,
        layout.esp_start_lba,
        layout.esp_sectors,
        512,
    )?;
    let mut root_file = open_verified_partition(
        &disk_leaf,
        &root_dev,
        layout.root_start_lba,
        layout.root_sectors,
        512,
    )?;
    verify_gpt_guids_on_disk(&disk_path, &layout)?;

    // 2. Format ESP as FAT32 and Root as Ext3 while both children stay pinned.
    println!(
        "[nilix-install] [2/6] Formatting {} as FAT32 (NILIX_ESP)...",
        esp_dev
    );
    {
        let esp_bytes = layout.esp_sectors * 512;
        mkfs_fat32::format_fat32(&mut esp_file, esp_bytes, "NILIX_ESP")
            .map_err(|e| format!("FAT32 format failed on {}: {}", esp_dev, e))?;
        let _ = sys::blk_flush_buf(esp_file.as_raw_fd());
    }

    println!(
        "[nilix-install] [3/6] Formatting {} as Ext3 (NILIX_ROOT)...",
        root_dev
    );
    {
        let root_bytes = layout.root_sectors * 512;
        mkfs_ext2::format_ext2(&mut root_file, root_bytes, "NILIX_ROOT")
            .map_err(|e| format!("Ext3 format failed on {}: {}", root_dev, e))?;
        let _ = sys::blk_flush_buf(root_file.as_raw_fd());
    }
    // Release root_file only right before mounting root_dev; keep esp_file
    // exclusively pinned across root mount/copy until right before ESP mount.
    drop(root_file);
    let mut esp_pin = Some(esp_file);

    // 3. Mount root Ext3 filesystem on a unique per-process mount directory so
    //    concurrent installations to distinct disks cannot stack on `/target`.
    let target_buf = PathBuf::from(format!("/run/nilix-install-{}", std::process::id()));
    let target = target_buf.as_path();
    fs::create_dir_all("/run")
        .map_err(|e| format!("failed to create /run: {}", e))?;
    fs::create_dir(target)
        .map_err(|e| format!("failed to create unique mount dir {}: {}", target.display(), e))?;
    if let Err(e) = sys::mount_fs(&root_dev, target, "ext2", 0, None) {
        let _ = fs::remove_dir(target);
        return Err(format!(
            "failed to mount {} on {}: {}",
            root_dev,
            target.display(),
            e
        ));
    }

    let install_result = (|| -> Result<(), String> {
        // 4. Copy live FHS directories onto /target.
        println!(
            "[nilix-install] [4/6] Copying Nilix OS rootfs to {}...",
            target.display()
        );
        let mut total_copied = 0usize;
        for dir in [
            "bin", "sbin", "usr", "lib", "lib64", "etc", "opt", "var", "root", "home",
        ] {
            let src = Path::new("/").join(dir);
            if !src.exists() {
                continue;
            }
            let dst = target.join(dir);
            let skip: &[&str] = match dir {
                "etc" => &[
                    "nilix/boot-script.sh",
                    "hostname",
                    "fstab",
                    "os-release",
                    "nilix-installed",
                ],
                "var" => &["log/nilix"],
                _ => &[],
            };
            let n = copy_tree_recursive(&src, &dst, skip)
                .map_err(|e| format!("failed copying /{}: {}", dir, e))?;
            total_copied += n;
        }
        // Verify the copied init binary exists and is non-empty before writing boot config.
        let installed_init = target.join("sbin/nilix-init");
        let init_meta = fs::symlink_metadata(&installed_init).map_err(|e| {
            format!(
                "installed init {} missing after copy: {}",
                installed_init.display(),
                e
            )
        })?;
        if init_meta.file_type().is_symlink()
            || !init_meta.file_type().is_file()
            || init_meta.len() == 0
        {
            return Err(format!(
                "installed init {} is not a non-empty regular file",
                installed_init.display()
            ));
        }

        // Recreate runtime/mountpoint directories on installed rootfs.
        for dir in [
            "dev",
            "proc",
            "sys",
            "tmp",
            "run",
            "mnt",
            "boot",
            "boot/efi",
            "var/log/nilix",
            "var/run",
        ] {
            let p = target.join(dir);
            fs::create_dir_all(&p)
                .map_err(|e| format!("failed creating {}: {}", p.display(), e))?;
        }
        let _ = fs::set_permissions(target.join("tmp"), fs::Permissions::from_mode(0o1777));

        // 5. Write installed system configuration.
        println!(
            "[nilix-install] [5/6] Writing installed system configuration ({} items copied)...",
            total_copied
        );
        fs::write(target.join("etc/hostname"), format!("{}\n", opts.hostname))
            .map_err(|e| format!("failed writing /etc/hostname: {}", e))?;
        fs::write(
            target.join("etc/nilix/network.conf"),
            format!(
                "# Nilix OS Installed Network Configuration\n\
                 interface = eth0\n\
                 address = 10.0.2.15/24\n\
                 gateway = 10.0.2.2\n\
                 dns = 10.0.2.3\n\
                 hostname = {}\n",
                opts.hostname
            ),
        )
        .map_err(|e| format!("failed writing /etc/nilix/network.conf: {}", e))?;
        let live_version = read_live_version_id("/etc/os-release");
        fs::write(
            target.join("etc/os-release"),
            format!(
                "NAME=\"Nilix OS\"\n\
                 ID=nilix\n\
                 VERSION=\"{v} (Installed)\"\n\
                 VERSION_ID=\"{v}\"\n\
                 PRETTY_NAME=\"Nilix OS {v} Installed x86_64\"\n",
                v = live_version
            ),
        )
        .map_err(|e| format!("failed writing /etc/os-release: {}", e))?;
        fs::write(
            target.join("etc/fstab"),
            format!(
                "# /etc/fstab — generated by nilix-install\n\
                 PARTUUID={}  /          ext3  rw,relatime  0 1\n\
                 PARTUUID={}  /boot/efi  vfat  rw,umask=0077  0 2\n",
                root_uuid, esp_uuid
            ),
        )
        .map_err(|e| format!("failed writing /etc/fstab: {}", e))?;
        fs::write(
            target.join("etc/nilix-installed"),
            format!(
                "disk={}\n\
                 esp_dev={}\n\
                 root_dev={}\n\
                 esp_partuuid={}\n\
                 root_partuuid={}\n\
                 hostname={}\n",
                disk_path, esp_dev, root_dev, esp_uuid, root_uuid, opts.hostname
            ),
        )
        .map_err(|e| format!("failed writing /etc/nilix-installed: {}", e))?;

        if let Some(ref script_bytes) = target_script_bytes {
            let script_dst = target.join("etc/nilix/boot-script.sh");
            fs::write(&script_dst, script_bytes)
                .map_err(|e| format!("failed installing target boot script: {}", e))?;
            fs::set_permissions(&script_dst, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("failed chmod target boot script: {}", e))?;
        }

        // 6. Mount ESP (FAT32) on /target/boot/efi and install bootloader + kernel + nilix.cfg.
        println!(
            "[nilix-install] [6/6] Installing UEFI bootloader and kernel to {}...",
            esp_dev
        );
        let efi_mount = target.join("boot/efi");
        drop(esp_pin.take());
        sys::mount_fs(&esp_dev, &efi_mount, "vfat", 0, None).map_err(|e| {
            format!(
                "failed mounting ESP {} on {}: {}",
                esp_dev,
                efi_mount.display(),
                e
            )
        })?;

        let esp_result = (|| -> Result<(), String> {
            fs::create_dir_all(efi_mount.join("EFI/BOOT"))
                .map_err(|e| format!("failed creating EFI/BOOT on ESP: {}", e))?;
            fs::create_dir_all(efi_mount.join("loader"))
                .map_err(|e| format!("failed creating loader on ESP: {}", e))?;

            let src_efi = Path::new("/boot/BOOTX64.EFI");
            let src_kernel = Path::new("/boot/kernel.elf");
            if !src_efi.is_file() || !src_kernel.is_file() {
                return Err(
                    "missing /boot/BOOTX64.EFI or /boot/kernel.elf in Live environment".to_string(),
                );
            }

            let efi_bytes = fs::read(src_efi)
                .map_err(|e| format!("failed reading /boot/BOOTX64.EFI: {}", e))?;
            let mut efi_dst = File::create(efi_mount.join("EFI/BOOT/BOOTX64.EFI"))
                .map_err(|e| format!("failed creating BOOTX64.EFI on ESP: {}", e))?;
            efi_dst
                .write_all(&efi_bytes)
                .map_err(|e| format!("failed writing BOOTX64.EFI to ESP: {}", e))?;
            efi_dst
                .sync_all()
                .map_err(|e| format!("failed syncing BOOTX64.EFI: {}", e))?;

            let kern_bytes = fs::read(src_kernel)
                .map_err(|e| format!("failed reading /boot/kernel.elf: {}", e))?;
            let mut kern_dst = File::create(efi_mount.join("kernel.elf"))
                .map_err(|e| format!("failed creating kernel.elf on ESP: {}", e))?;
            kern_dst
                .write_all(&kern_bytes)
                .map_err(|e| format!("failed writing kernel.elf to ESP: {}", e))?;
            kern_dst
                .sync_all()
                .map_err(|e| format!("failed syncing kernel.elf: {}", e))?;

            let cfg_text = format!(
                "# Nilix OS Installed System Boot Configuration\n\
                 timeout {}\n\
                 default 0\n\
                 \n\
                 entry Nilix OS ({})\n\
                     kernel \\kernel.elf\n\
                     cmdline console=ttyS0 selftest=0 root=PARTUUID={} init=/mnt/sbin/nilix-init\n\
                 \n\
                 entry Nilix OS (Recovery Shell)\n\
                     kernel \\kernel.elf\n\
                     cmdline console=ttyS0 selftest=0 root=PARTUUID={} init=/mnt/sbin/nilix-init nilix.mode=recovery\n",
                opts.boot_timeout, opts.hostname, root_uuid, root_uuid
            );
            let mut cfg_dst = File::create(efi_mount.join("loader/nilix.cfg"))
                .map_err(|e| format!("failed creating loader/nilix.cfg on ESP: {}", e))?;
            cfg_dst
                .write_all(cfg_text.as_bytes())
                .map_err(|e| format!("failed writing loader/nilix.cfg: {}", e))?;
            cfg_dst
                .sync_all()
                .map_err(|e| format!("failed syncing loader/nilix.cfg: {}", e))?;

            Ok(())
        })();

        sys::sync_all();
        let umount_esp = sys::umount_fs(&efi_mount, 0);
        esp_result?;
        umount_esp.map_err(|e| format!("failed unmounting ESP {}: {}", efi_mount.display(), e))?;
        Ok(())
    })();

    sys::sync_all();
    let umount_root = sys::umount_fs(target, 0);
    let _ = fs::remove_dir(target);
    install_result?;
    umount_root.map_err(|e| format!("failed unmounting root {}: {}", target.display(), e))?;
    sys::sync_all();

    println!(
        "NILIX-INSTALL-COMPLETE disk={} esp={} root={} esp_partuuid={} root_partuuid={} hostname={}",
        disk_path, esp_dev, root_dev, esp_uuid, root_uuid, opts.hostname
    );
    Ok(())
}

fn run_interactive(opts: &mut InstallOptions) -> Result<(), String> {
    println!("============================================================");
    println!("  Nilix OS Interactive UEFI Disk Installer");
    println!("============================================================");
    let disks = discover_disks();
    if disks.is_empty() {
        return Err("no eligible target disks (>= 64 MiB) detected".to_string());
    }
    println!("Detected target disks:");
    for (idx, (path, bytes)) in disks.iter().enumerate() {
        println!("  [{}] {} ({} MiB)", idx + 1, path, bytes / (1024 * 1024));
    }

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();

    if opts.disk.is_none() {
        print!("Select target disk path [{}]: ", disks[0].0);
        let _ = io::stdout().flush();
        let line = lines
            .next()
            .transpose()
            .map_err(|e| format!("stdin error: {}", e))?
            .unwrap_or_default();
        let trimmed = line.trim();
        opts.disk = Some(if trimmed.is_empty() {
            disks[0].0.clone()
        } else {
            trimmed.to_string()
        });
    }

    print!("Hostname [{}]: ", opts.hostname);
    let _ = io::stdout().flush();
    if let Some(Ok(line)) = lines.next() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            opts.hostname = trimmed.to_string();
        }
    }

    print!(
        "WARNING: All data on {} will be erased. Type YES to proceed: ",
        opts.disk.as_deref().unwrap_or("")
    );
    let _ = io::stdout().flush();
    let confirm = lines
        .next()
        .transpose()
        .map_err(|e| format!("stdin error: {}", e))?
        .unwrap_or_default();
    if confirm.trim() != "YES" {
        return Err("installation aborted by user".to_string());
    }
    Ok(())
}

fn print_usage() {
    println!("Usage:");
    println!("  nilix-install list");
    println!("  nilix-install [--auto] --disk <dev> [--hostname <name>] [--esp-mb <mb>] [--boot-timeout <secs>] [--target-boot-script <path>]");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("list") {
        let disks = discover_disks();
        if disks.is_empty() {
            println!("No eligible disks found.");
        } else {
            for (path, bytes) in disks {
                println!("{}\t{} MiB", path, bytes / (1024 * 1024));
            }
        }
        return;
    }

    let mut opts = InstallOptions {
        auto: false,
        disk: None,
        hostname: DEFAULT_HOSTNAME.to_string(),
        esp_mb: DEFAULT_ESP_MB,
        boot_timeout: DEFAULT_BOOT_TIMEOUT,
        target_boot_script: None,
    };

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "--auto" => opts.auto = true,
            "--disk" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("[nilix-install] --disk requires a device path");
                    print_usage();
                    std::process::exit(2);
                };
                opts.disk = Some(v.clone());
            }
            "--hostname" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("[nilix-install] --hostname requires a value");
                    print_usage();
                    std::process::exit(2);
                };
                opts.hostname = v.clone();
            }
            "--esp-mb" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    eprintln!("[nilix-install] --esp-mb requires an integer size in MiB");
                    print_usage();
                    std::process::exit(2);
                };
                match raw.parse::<u64>() {
                    Ok(v) => opts.esp_mb = v,
                    Err(_) => {
                        eprintln!("[nilix-install] invalid --esp-mb value '{}'", raw);
                        print_usage();
                        std::process::exit(2);
                    }
                }
            }
            "--boot-timeout" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    eprintln!("[nilix-install] --boot-timeout requires an integer in seconds");
                    print_usage();
                    std::process::exit(2);
                };
                match raw.parse::<u32>() {
                    Ok(v) => opts.boot_timeout = v,
                    Err(_) => {
                        eprintln!("[nilix-install] invalid --boot-timeout value '{}'", raw);
                        print_usage();
                        std::process::exit(2);
                    }
                }
            }
            "--target-boot-script" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("[nilix-install] --target-boot-script requires a file path");
                    print_usage();
                    std::process::exit(2);
                };
                opts.target_boot_script = Some(PathBuf::from(v));
            }
            other => {
                eprintln!("[nilix-install] unknown argument: {}", other);
                print_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if !opts.auto {
        if let Err(e) = run_interactive(&mut opts) {
            eprintln!("[nilix-install] {}", e);
            std::process::exit(1);
        }
    }

    if let Err(e) = run_install(&opts) {
        eprintln!("[nilix-install] ERROR: {}", e);
        std::process::exit(1);
    }
}

fn read_live_version_id(path: &str) -> String {
    let Ok(text) = fs::read_to_string(path) else {
        return String::from("1.0.0");
    };
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("VERSION_ID=") else {
            continue;
        };
        let clean = rest.trim().trim_matches('"').trim_matches('\'').trim();
        if !clean.is_empty()
            && clean.len() <= 64
            && clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
        {
            return String::from(clean);
        }
    }
    String::from("1.0.0")
}
