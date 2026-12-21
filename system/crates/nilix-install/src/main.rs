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

mod font8x16;
mod gpt;
mod gui;
mod gui_fb;
mod gui_wayland;
mod gzip;
mod http;
mod mkfs_ext2;
mod mkfs_fat32;
mod payload;
mod sha256;
mod tar;

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use nilix_ipc::sys;

const DEFAULT_ESP_MB: u64 = 36;
const DEFAULT_HOSTNAME: &str = "nilix";
const DEFAULT_BOOT_TIMEOUT: u32 = 3;
const LINUX_REBOOT_CMD_RESTART: i32 = 0x0123_4567;

fn edition_wants_gui_boot(effective_edition: &str, pkgs: Option<&[String]>) -> bool {
    let is_gui_edition = matches!(
        effective_edition,
        "glibc-x11" | "glibc-wayland" | "glibc-workstation" | "glibc-gnome" | "glibc-kde"
    );
    if !is_gui_edition {
        return false;
    }
    match pkgs {
        None => true,
        Some(list) => list.iter().any(|p| p == "wayland" || p == "x11"),
    }
}

fn desktop_label_for_edition(effective_edition: &str) -> &'static str {
    match effective_edition {
        "glibc-gnome" => "GNOME Shell 48",
        "glibc-kde" => "KDE Plasma 6",
        "glibc-workstation" => "Wayland Workstation",
        "glibc-wayland" => "Wayland Desktop",
        "glibc-x11" => "X11 Desktop",
        _ => "Desktop",
    }
}

fn build_installed_nilix_cfg(
    boot_timeout: u32,
    hostname: &str,
    root_uuid: &str,
    effective_edition: &str,
    wants_gui: bool,
) -> String {
    if wants_gui {
        let label = desktop_label_for_edition(effective_edition);
        format!(
            "# Nilix OS Installed System Boot Configuration\n\
             timeout {timeout}\n\
             default 0\n\
             \n\
             entry Nilix OS ({host} - {label})\n\
                 kernel \\kernel.elf\n\
                 cmdline console=ttyS0 selftest=0 root=PARTUUID={uuid} init=/mnt/sbin/nilix-init nilix.gui=1\n\
             \n\
             entry Nilix OS ({host} - Console CLI)\n\
                 kernel \\kernel.elf\n\
                 cmdline console=ttyS0 selftest=0 root=PARTUUID={uuid} init=/mnt/sbin/nilix-init\n\
             \n\
             entry Nilix OS (Recovery Shell)\n\
                 kernel \\kernel.elf\n\
                 cmdline console=ttyS0 selftest=0 root=PARTUUID={uuid} init=/mnt/sbin/nilix-init nilix.mode=recovery\n",
            timeout = boot_timeout,
            host = hostname,
            label = label,
            uuid = root_uuid,
        )
    } else {
        format!(
            "# Nilix OS Installed System Boot Configuration\n\
             timeout {timeout}\n\
             default 0\n\
             \n\
             entry Nilix OS ({host})\n\
                 kernel \\kernel.elf\n\
                 cmdline console=ttyS0 selftest=0 root=PARTUUID={uuid} init=/mnt/sbin/nilix-init\n\
             \n\
             entry Nilix OS (Recovery Shell)\n\
                 kernel \\kernel.elf\n\
                 cmdline console=ttyS0 selftest=0 root=PARTUUID={uuid} init=/mnt/sbin/nilix-init nilix.mode=recovery\n",
            timeout = boot_timeout,
            host = hostname,
            uuid = root_uuid,
        )
    }
}

fn read_console_line() -> io::Result<Option<String>> {
    let mut stdin = io::stdin();
    let mut bytes = Vec::new();
    let mut buf = [0u8; 1];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) => {
                if bytes.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(_) => {
                let b = buf[0];
                if b == b'\n' {
                    break;
                }
                if b == b'\r' {
                    continue;
                }
                if b == 0x08 || b == 0x7f {
                    bytes.pop();
                    continue;
                }
                bytes.push(b);
                if bytes.len() >= 1024 {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

fn choose_auto_esp_mb(disk_bytes: u64, need_blocks: u64, need_inodes: u64) -> u64 {
    // Larger ESP sizes yield larger FAT32 cluster sizes (264 MiB -> 4 KiB/cluster,
    // 528 MiB -> 8 KiB/cluster vs 36 MiB -> 512 B/cluster), cutting kernel.elf
    // installation I/O by 8x-16x while staying aligned with modern distro ESP sizes.
    for &candidate_mb in &[528u64, 264u64] {
        let esp_bytes = candidate_mb * 1024 * 1024;
        if disk_bytes < esp_bytes.saturating_mul(4) {
            continue;
        }
        let Ok((_, root_bytes)) = gpt::plan_gpt_sizes(disk_bytes, candidate_mb) else {
            continue;
        };
        let Ok((usable_blocks, usable_inodes)) = mkfs_ext2::usable_capacity(root_bytes) else {
            continue;
        };
        if usable_blocks >= need_blocks && usable_inodes >= need_inodes {
            return candidate_mb;
        }
    }
    DEFAULT_ESP_MB
}

pub struct InstallOptions {
    pub auto: bool,
    pub disk: Option<String>,
    pub hostname: String,
    pub esp_mb: Option<u64>,
    pub boot_timeout: u32,
    pub target_boot_script: Option<PathBuf>,
    pub profile: String,
    pub pkgs: Option<Vec<String>>,
    pub mirror: Option<String>,
    pub payload_dir: Option<PathBuf>,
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

fn write_regular_file_confined(
    target: &Path,
    rel: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), String> {
    let mut cur = target.to_path_buf();
    let comps: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if comps.is_empty() || comps.contains(&"..") || comps.contains(&".") {
        return Err(format!("invalid confined config path '{}'", rel));
    }
    for parent in &comps[..comps.len() - 1] {
        cur.push(parent);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing config write through symlink parent '{}'",
                    cur.display()
                ));
            }
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => {
                return Err(format!(
                    "expected directory at '{}' before writing '{}'",
                    cur.display(),
                    rel
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|ce| format!("failed creating '{}': {}", cur.display(), ce))?;
            }
            Err(e) => return Err(format!("failed stat '{}': {}", cur.display(), e)),
        }
    }
    cur.push(comps[comps.len() - 1]);
    if let Ok(meta) = fs::symlink_metadata(&cur) {
        if meta.file_type().is_dir() {
            return Err(format!(
                "refusing to overwrite directory '{}' with file",
                cur.display()
            ));
        }
        fs::remove_file(&cur)
            .map_err(|e| format!("failed removing existing '{}': {}", cur.display(), e))?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&cur)
        .map_err(|e| format!("failed creating '{}': {}", cur.display(), e))?;
    f.write_all(bytes)
        .map_err(|e| format!("failed writing '{}': {}", cur.display(), e))?;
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
    for required in ["/boot/BOOTX64.EFI", "/boot/kernel.elf", "/sbin/nilix-init"] {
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
    let meta =
        fs::symlink_metadata(&canon).map_err(|e| format!("failed to stat {}: {}", canon_str, e))?;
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
    if entries[16..32] != layout.esp_guid || entries[128 + 16..128 + 32] != layout.root_guid {
        return Err(format!(
            "GPT partition GUIDs on {} changed concurrently after BLKRRPART",
            disk_path
        ));
    }
    Ok(())
}

pub fn run_install_with_progress(
    opts: &InstallOptions,
    on_event: &mut dyn FnMut(gui::InstallProgress),
) -> Result<gui::InstallSummary, String> {
    validate_hostname(&opts.hostname)?;
    if !payload::is_valid_profile(&opts.profile) {
        return Err(format!(
            "unsupported --profile '{}' (expected one of: {})",
            opts.profile,
            payload::VALID_PROFILES.join(", ")
        ));
    }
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

    let live_version = read_live_version_id("/etc/os-release");
    let effective_edition = payload::resolve_effective_edition(&opts.profile, opts.pkgs.as_deref());
    let is_glibc = effective_edition != "live";

    // Preflight and resolve hybrid Offline ISO / Online Netinst GNU/glibc payload
    // BEFORE touching a single sector on the target disk.
    let resolved_glibc_payload = if is_glibc {
        Some(payload::resolve_glibc_payload(
            &live_version,
            &opts.profile,
            &effective_edition,
            opts.pkgs.as_deref(),
            opts.payload_dir.as_deref(),
            opts.mirror.as_deref(),
        )?)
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

    // Preflight GPT, FAT32, Ext3 geometry, and ESP + rootfs capacity BEFORE writing any sector.
    let (need_blocks, need_inodes) = if is_glibc {
        payload::estimated_edition_requirements(&effective_edition)
    } else {
        estimate_live_rootfs_usage()?
    };
    let script_blocks = target_script_bytes
        .as_ref()
        .map(|b| (b.len() as u64).div_ceil(4096))
        .unwrap_or(0);
    let esp_mb = opts.esp_mb.unwrap_or_else(|| {
        choose_auto_esp_mb(disk_bytes, need_blocks + script_blocks, need_inodes)
    });

    let (planned_esp_bytes, planned_root_bytes) = gpt::plan_gpt_sizes(disk_bytes, esp_mb)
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
            esp_mb, need_esp_clusters, usable_esp_clusters, esp_cluster_bytes
        ));
    }
    let (usable_blocks, usable_inodes) = mkfs_ext2::usable_capacity(planned_root_bytes)
        .map_err(|e| format!("invalid Root Ext3 geometry: {}", e))?;
    if need_blocks + script_blocks > usable_blocks || need_inodes > usable_inodes {
        return Err(format!(
            "planned root partition ({} MiB) is too small for {} rootfs (need {} blocks / {} inodes, usable {} blocks / {} inodes)",
            planned_root_bytes / (1024 * 1024),
            effective_edition,
            need_blocks + script_blocks,
            need_inodes,
            usable_blocks,
            usable_inodes
        ));
    }

    let pkgs_display = match opts.pkgs.as_deref() {
        None => "(profile defaults)".to_string(),
        Some([]) => "none".to_string(),
        Some(list) => list.join(","),
    };
    let source_display = resolved_glibc_payload
        .as_ref()
        .map(payload::ResolvedPayload::describe)
        .unwrap_or_else(|| "Live ISO rootfs".to_string());

    println!(
        "[nilix-install] Target disk: {} ({} MiB, {}-byte sectors)",
        disk_path,
        disk_bytes / (1024 * 1024),
        sector_size
    );
    println!(
        "[nilix-install] Profile    : {} (edition={}, pkgs={})",
        opts.profile, effective_edition, pkgs_display
    );
    println!("[nilix-install] Source     : {}", source_display);

    // 1. Open target disk with O_EXCL (holding an unbroken exclusive whole-disk
    //    lease across preflight, GPT write, sync_all, and final BLKRRPART).
    on_event(gui::InstallProgress::Stage {
        step: 1,
        total: 6,
        percent: 5,
        label: format!(
            "Writing GPT partition table (p1={} MiB ESP, p2=Root)...",
            esp_mb
        ),
    });
    println!(
        "[nilix-install] [1/6] Writing GPT partition table (p1={} MiB ESP, p2=Root)...",
        esp_mb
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
        let layout = gpt::write_gpt_layout(&mut disk_file, disk_bytes, esp_mb)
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
    on_event(gui::InstallProgress::Stage {
        step: 2,
        total: 6,
        percent: 10,
        label: format!("Formatting {} as FAT32 (NILIX_ESP)...", esp_dev),
    });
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

    on_event(gui::InstallProgress::Stage {
        step: 3,
        total: 6,
        percent: 15,
        label: format!("Formatting {} as Ext3 (NILIX_ROOT)...", root_dev),
    });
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
    fs::create_dir_all("/run").map_err(|e| format!("failed to create /run: {}", e))?;
    fs::create_dir(target).map_err(|e| {
        format!(
            "failed to create unique mount dir {}: {}",
            target.display(),
            e
        )
    })?;
    if let Err(fast_err) = sys::mount_fs(&root_dev, target, "ext2", 0, Some("nojournal,nobarrier"))
    {
        println!(
            "[nilix-install] note: fast install mount options unavailable ({}), falling back to default ext2 mount",
            fast_err
        );
        if let Err(e) = sys::mount_fs(&root_dev, target, "ext2", 0, None) {
            let _ = fs::remove_dir(target);
            return Err(format!(
                "failed to mount {} on {}: {}",
                root_dev,
                target.display(),
                e
            ));
        }
    }

    let mut installed_items = 0usize;
    let mut installed_wants_gui = false;
    let install_result = (|| -> Result<(), String> {
        // 4. Populate rootfs onto `/target` (GNU/glibc payload OR Live rootfs).
        let total_copied = if let Some(ref glibc_payload) = resolved_glibc_payload {
            on_event(gui::InstallProgress::Stage {
                step: 4,
                total: 6,
                percent: 16,
                label: format!(
                    "Extracting & verifying GNU/glibc 2.41 ({})...",
                    effective_edition
                ),
            });
            println!(
                "[nilix-install] [4/6] Installing GNU/glibc 2.41 ({}) rootfs to {}...",
                effective_edition,
                target.display()
            );
            payload::install_glibc_payload_with_progress(
                glibc_payload,
                target,
                &mut |entries, bytes| {
                    on_event(gui::InstallProgress::Extract {
                        entries,
                        bytes,
                        est_bytes: 0,
                    });
                },
            )?
        } else {
            on_event(gui::InstallProgress::Stage {
                step: 4,
                total: 6,
                percent: 25,
                label: "Copying Live Nilix OS rootfs...".to_string(),
            });
            println!(
                "[nilix-install] [4/6] Copying Nilix OS rootfs to {}...",
                target.display()
            );
            let mut copied = 0usize;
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
                copied += n;
            }
            copied
        };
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
            "dev/pts",
            "dev/shm",
            "proc",
            "sys",
            "tmp",
            "run",
            "mnt",
            "boot",
            "boot/efi",
            "etc/nilix",
            "var/log/nilix",
            "var/run",
        ] {
            let p = target.join(dir);
            fs::create_dir_all(&p)
                .map_err(|e| format!("failed creating {}: {}", p.display(), e))?;
        }
        let _ = fs::set_permissions(target.join("tmp"), fs::Permissions::from_mode(0o1777));
        let _ = fs::set_permissions(target.join("dev/shm"), fs::Permissions::from_mode(0o1777));

        installed_items = total_copied;
        // 5. Write installed system configuration (confined strictly inside `target`,
        //    never following symlinks placed by an archive).
        on_event(gui::InstallProgress::Stage {
            step: 5,
            total: 6,
            percent: 90,
            label: format!("Writing system configuration ({} items)...", total_copied),
        });
        println!(
            "[nilix-install] [5/6] Writing installed system configuration ({} items installed)...",
            total_copied
        );
        write_regular_file_confined(
            target,
            "etc/hostname",
            format!("{}\n", opts.hostname).as_bytes(),
            0o644,
        )?;
        let net_conf_is_regular = fs::symlink_metadata(target.join("etc/nilix/network.conf"))
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        if !is_glibc || !net_conf_is_regular {
            write_regular_file_confined(
                target,
                "etc/nilix/network.conf",
                format!(
                    "# Nilix OS Installed Network Configuration\n\
                     interface = eth0\n\
                     address = 10.0.2.15/24\n\
                     gateway = 10.0.2.2\n\
                     dns = 10.0.2.3\n\
                     hostname = {}\n",
                    opts.hostname
                )
                .as_bytes(),
                0o644,
            )?;
        }
        let os_rel_is_regular = fs::symlink_metadata(target.join("etc/os-release"))
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        if !is_glibc || !os_rel_is_regular {
            write_regular_file_confined(
                target,
                "etc/os-release",
                format!(
                    "NAME=\"Nilix OS\"\n\
                     ID=nilix\n\
                     VERSION=\"{v} (Installed)\"\n\
                     VERSION_ID=\"{v}\"\n\
                     PRETTY_NAME=\"Nilix OS {v} Installed x86_64\"\n",
                    v = live_version
                )
                .as_bytes(),
                0o644,
            )?;
        }
        write_regular_file_confined(
            target,
            "etc/fstab",
            format!(
                "# /etc/fstab — generated by nilix-install\n\
                 PARTUUID={}  /          ext3  rw,relatime  0 1\n\
                 PARTUUID={}  /boot/efi  vfat  rw,umask=0077  0 2\n",
                root_uuid, esp_uuid
            )
            .as_bytes(),
            0o644,
        )?;
        // Record exact retention budget derived from the actual installed ESP size.
        let installed_keep_gens: usize = if esp_mb >= 256 {
            5
        } else if esp_mb >= 128 {
            3
        } else {
            2
        };
        write_regular_file_confined(
            target,
            "etc/nilix/kernel.toml",
            format!(
                "# Nilix OS Rolling Kernel Policy (configured by nilix-install for {} MiB ESP)\n\
                 channel = \"rolling\"\n\
                 userspace_channel = \"verified\"\n\
                 keep_generations = {}\n\
                 auto_rollback = true\n\
                 boot_tries = 3\n",
                esp_mb, installed_keep_gens
            )
            .as_bytes(),
            0o644,
        )?;
        let pkgs_record = match opts.pkgs.as_deref() {
            None => "default".to_string(),
            Some([]) => "none".to_string(),
            Some(list) => list.join(","),
        };
        write_regular_file_confined(
            target,
            "etc/nilix-installed",
            format!(
                "disk={}\n\
                 esp_dev={}\n\
                 root_dev={}\n\
                 esp_partuuid={}\n\
                 root_partuuid={}\n\
                 hostname={}\n\
                 profile={}\n\
                 edition={}\n\
                 pkgs={}\n",
                disk_path,
                esp_dev,
                root_dev,
                esp_uuid,
                root_uuid,
                opts.hostname,
                opts.profile,
                effective_edition,
                pkgs_record
            )
            .as_bytes(),
            0o644,
        )?;
        write_regular_file_confined(
            target,
            "etc/nilix/install-profile.conf",
            format!(
                "profile={}\n\
                 edition={}\n\
                 pkgs={}\n\
                 source={}\n",
                opts.profile, effective_edition, pkgs_record, source_display
            )
            .as_bytes(),
            0o644,
        )?;

        // Respect customized CLI-only package selection (when user explicitly disabled
        // both `wayland` and `x11` in the UEFI package selector): if the extracted
        // edition includes a GUI desktop autostart script, back it up and switch to
        // a clean GNU bash interactive CLI session.
        if is_glibc && target_script_bytes.is_none() {
            if let Some(ref pkg_list) = opts.pkgs {
                let wants_gui = pkg_list.iter().any(|p| p == "wayland" || p == "x11");
                if !wants_gui {
                    let desktop_script = target.join("etc/nilix/boot-script.sh");
                    let is_real_file = fs::symlink_metadata(&desktop_script)
                        .map(|m| m.file_type().is_file())
                        .unwrap_or(false);
                    if is_real_file {
                        if let Ok(text) = fs::read_to_string(&desktop_script) {
                            let is_gui_gated = text.contains("nilix.gui=1");
                            if !is_gui_gated
                                && (text.contains("weston")
                                    || text.contains("Xorg")
                                    || text.contains("nilix-glibc-desktop"))
                            {
                                let backup =
                                    target.join("etc/nilix/boot-script.sh.desktop-disabled");
                                let _ = fs::rename(&desktop_script, &backup);
                                let cli_script = "#!/bin/sh\n\
                                    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
                                    export HOME=/root\n\
                                    export TERM=xterm-256color\n\
                                    cd /root 2>/dev/null || cd /\n\
                                    if [ -x /bin/bash ]; then exec /bin/bash -i; fi\n\
                                    exec /usr/bin/nilix-sh\n";
                                write_regular_file_confined(
                                    target,
                                    "etc/nilix/boot-script.sh",
                                    cli_script.as_bytes(),
                                    0o755,
                                )?;
                            }
                        }
                    }
                }
            }
        }

        if let Some(ref script_bytes) = target_script_bytes {
            write_regular_file_confined(target, "etc/nilix/boot-script.sh", script_bytes, 0o755)?;
        }

        // 6. Mount ESP (FAT32) on /target/boot/efi and install bootloader + kernel + nilix.cfg.
        on_event(gui::InstallProgress::Stage {
            step: 6,
            total: 6,
            percent: 94,
            label: format!("Installing UEFI bootloader & kernel to {}...", esp_dev),
        });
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

            let wants_gui = target_script_bytes.is_none()
                && edition_wants_gui_boot(&effective_edition, opts.pkgs.as_deref());
            installed_wants_gui = wants_gui;

            let mut k_hasher = crate::sha256::Sha256::new();
            k_hasher.update(&kern_bytes);
            let installed_kernel_sha256 = k_hasher.finalize_hex();
            seed_installed_declarative_state(
                target,
                &effective_edition,
                opts.pkgs.as_deref(),
                &opts.hostname,
                &installed_kernel_sha256,
                wants_gui,
            )?;

            let cfg_text = build_installed_nilix_cfg(
                opts.boot_timeout,
                &opts.hostname,
                &root_uuid,
                &effective_edition,
                wants_gui,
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

    on_event(gui::InstallProgress::Log(format!(
        "Installed profile={} edition={} to {}",
        opts.profile, effective_edition, disk_path
    )));
    println!(
        "[nilix-install] Installed profile={} edition={} pkgs={}",
        opts.profile,
        effective_edition,
        match opts.pkgs.as_deref() {
            None => "default".to_string(),
            Some([]) => "none".to_string(),
            Some(list) => list.join(","),
        }
    );
    println!(
        "NILIX-INSTALL-COMPLETE disk={} esp={} root={} esp_partuuid={} root_partuuid={} hostname={}",
        disk_path, esp_dev, root_dev, esp_uuid, root_uuid, opts.hostname
    );
    Ok(gui::InstallSummary {
        disk: disk_path,
        hostname: opts.hostname.clone(),
        edition: effective_edition,
        wants_gui: installed_wants_gui,
        items: installed_items,
    })
}

fn run_install(opts: &InstallOptions) -> Result<gui::InstallSummary, String> {
    run_install_with_progress(opts, &mut |_| {})
}

fn run_interactive(opts: &mut InstallOptions) -> Result<(), String> {
    println!("============================================================");
    println!("  Nilix OS Interactive UEFI Disk Installer (GNU/glibc 2.41)");
    println!("============================================================");
    let effective_edition = payload::resolve_effective_edition(&opts.profile, opts.pkgs.as_deref());
    let pkgs_display = match opts.pkgs.as_deref() {
        None => "(profile defaults)".to_string(),
        Some([]) => "none".to_string(),
        Some(list) => list.join(","),
    };
    println!(
        "  Profile  : {} (edition: {})",
        opts.profile, effective_edition
    );
    println!("  Packages : {}", pkgs_display);
    if let Some(ref m) = opts.mirror {
        println!("  Mirror   : {}", m);
    }
    let disks = discover_disks();
    if disks.is_empty() {
        return Err("no eligible target disks (>= 64 MiB) detected".to_string());
    }
    println!("Detected target disks:");
    for (idx, (path, bytes)) in disks.iter().enumerate() {
        println!("  [{}] {} ({} MiB)", idx + 1, path, bytes / (1024 * 1024));
    }

    if opts.disk.is_none() {
        print!("Select target disk path [{}]: ", disks[0].0);
        let _ = io::stdout().flush();
        let line = read_console_line()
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
    if let Some(line) = read_console_line().map_err(|e| format!("stdin error: {}", e))? {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            opts.hostname = trimmed.to_string();
        }
    }

    if effective_edition != "live" && opts.payload_dir.is_none() && opts.mirror.is_none() {
        // Probe once for an offline ISO9660 payload or configured default mirror.
        let has_default_source = payload::resolve_glibc_payload(
            &read_live_version_id("/etc/os-release"),
            &opts.profile,
            &effective_edition,
            opts.pkgs.as_deref(),
            None,
            None,
        )
        .is_ok();
        if !has_default_source {
            println!(
                "No offline payload for '{}' found on ISO (41 MiB Netinst Live ISO).",
                effective_edition
            );
            loop {
                print!("Enter Netinst HTTP mirror URL (e.g. http://10.0.2.2:18080), 'live' for CLI, or 'q' to abort: ");
                let _ = io::stdout().flush();
                let Some(line) = read_console_line().map_err(|e| format!("stdin error: {}", e))?
                else {
                    return Err("installation aborted (EOF on mirror prompt)".to_string());
                };
                let trimmed = line.trim().trim_end_matches('/');
                if trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("quit") {
                    return Err("installation aborted by user".to_string());
                } else if trimmed.eq_ignore_ascii_case("live") {
                    opts.profile = "live".to_string();
                    break;
                } else if trimmed.starts_with("http://") {
                    opts.mirror = Some(trimmed.to_string());
                    break;
                } else {
                    println!(
                        "  Invalid input '{}': enter an http://... mirror URL, 'live', or 'q'.",
                        trimmed
                    );
                }
            }
        }
    }

    print!(
        "WARNING: All data on {} will be erased. Proceed? [y/N]: ",
        opts.disk.as_deref().unwrap_or("")
    );
    let _ = io::stdout().flush();
    let confirm = read_console_line()
        .map_err(|e| format!("stdin error: {}", e))?
        .unwrap_or_default();
    let c = confirm.trim();
    if !c.eq_ignore_ascii_case("y") && !c.eq_ignore_ascii_case("yes") {
        return Err("installation aborted by user".to_string());
    }
    Ok(())
}

fn print_usage() {
    println!("Usage:");
    println!("  nilix-install list");
    println!("  nilix-install [--from-cmdline] [--auto] --disk <dev> [--profile <live|glibc-base|glibc-x11|glibc-wayland|glibc-workstation>]");
    println!("                [--pkgs <csv|none>] [--mirror <http://...>] [--payload-dir <dir>] [--hostname <name>]");
    println!(
        "                [--esp-mb <mb>] [--boot-timeout <secs>] [--target-boot-script <path>]"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("list") {
        let _ = sys::reset_sigpipe();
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
        esp_mb: None,
        boot_timeout: DEFAULT_BOOT_TIMEOUT,
        target_boot_script: None,
        profile: "live".to_string(),
        pkgs: None,
        mirror: None,
        payload_dir: None,
    };

    // If `--from-cmdline` is passed, seed defaults from `/proc/cmdline` first so
    // explicit CLI flags can still override them.
    let from_cmdline = args.iter().any(|a| a == "--from-cmdline");
    if from_cmdline {
        if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
            match payload::parse_cmdline_install_spec(&cmdline) {
                Ok(spec) => {
                    if let Some(p) = spec.profile {
                        opts.profile = p;
                    }
                    if spec.pkgs.is_some() {
                        opts.pkgs = spec.pkgs;
                    }
                    if spec.disk.is_some() {
                        opts.disk = spec.disk;
                    }
                    if spec.auto {
                        opts.auto = true;
                    }
                    if spec.mirror.is_some() {
                        opts.mirror = spec.mirror;
                    }
                    if let Some(h) = spec.hostname {
                        opts.hostname = h;
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[nilix-install] invalid /proc/cmdline install directive: {}",
                        e
                    );
                    std::process::exit(2);
                }
            }
        }
    }

    let mut force_gui = false;
    let mut force_wayland = false;
    let mut force_fb = false;
    let mut force_text = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = sys::reset_sigpipe();
                print_usage();
                return;
            }
            "--from-cmdline" => {}
            "--auto" => opts.auto = true,
            "--gui" => force_gui = true,
            "--wayland" => force_wayland = true,
            "--fb" => force_fb = true,
            "--text" => force_text = true,
            "--disk" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("[nilix-install] --disk requires a device path");
                    print_usage();
                    std::process::exit(2);
                };
                opts.disk = Some(v.clone());
            }
            "--profile" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("[nilix-install] --profile requires a profile name");
                    print_usage();
                    std::process::exit(2);
                };
                opts.profile = v.clone();
            }
            "--pkgs" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("[nilix-install] --pkgs requires a comma-separated list or 'none'");
                    print_usage();
                    std::process::exit(2);
                };
                match payload::parse_pkgs_csv(v) {
                    Ok(list) => opts.pkgs = Some(list),
                    Err(e) => {
                        eprintln!("[nilix-install] {}", e);
                        std::process::exit(2);
                    }
                }
            }
            "--mirror" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("[nilix-install] --mirror requires an http:// URL");
                    print_usage();
                    std::process::exit(2);
                };
                opts.mirror = Some(v.trim_end_matches('/').to_string());
            }
            "--payload-dir" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("[nilix-install] --payload-dir requires a directory path");
                    print_usage();
                    std::process::exit(2);
                };
                opts.payload_dir = Some(PathBuf::from(v));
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
                    Ok(v) => opts.esp_mb = Some(v),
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

    if opts.auto && opts.disk.is_none() {
        let disks = discover_disks();
        if disks.len() == 1 {
            opts.disk = Some(disks[0].0.clone());
        } else {
            eprintln!(
                "[nilix-install] --auto without --disk requires exactly 1 eligible disk (found {})",
                disks.len()
            );
            std::process::exit(1);
        }
    }

    if !opts.auto && !force_text {
        let use_wayland = force_wayland || (!force_fb && gui_wayland::wayland_available());
        let use_fb = !use_wayland
            && (force_fb || force_gui || (from_cmdline && gui_fb::framebuffer_available()));
        if use_wayland {
            match gui_wayland::run_wayland_gui(&opts) {
                Ok(gui::GuiExit::Reboot) => {
                    println!("[nilix-install] Syncing filesystems and rebooting...");
                    sys::sync_all();
                    let _ = sys::sys_reboot(LINUX_REBOOT_CMD_RESTART);
                    return;
                }
                Ok(gui::GuiExit::ExitToShell) => return,
                Err(e) => {
                    eprintln!("[nilix-install] Wayland GUI failed: {}", e);
                    if force_wayland {
                        std::process::exit(1);
                    }
                }
            }
        } else if use_fb {
            match gui_fb::run_fb_gui(&opts) {
                Ok(gui::GuiExit::Reboot) => {
                    println!("[nilix-install] Syncing filesystems and rebooting...");
                    sys::sync_all();
                    let _ = sys::sys_reboot(LINUX_REBOOT_CMD_RESTART);
                    return;
                }
                Ok(gui::GuiExit::ExitToShell) => return,
                Err(e) => {
                    eprintln!("[nilix-install] Framebuffer GUI unavailable ({}), falling back to text installer", e);
                    if force_fb {
                        std::process::exit(1);
                    }
                }
            }
        }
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

    if from_cmdline && !opts.auto {
        println!();
        println!("============================================================");
        println!("  Installation complete! Target disk is ready to boot.");
        println!("============================================================");
        print!("Press Enter to reboot into Nilix OS (or type 'shell' for Live shell): ");
        let _ = io::stdout().flush();
        if let Ok(Some(line)) = read_console_line() {
            if !line.trim().eq_ignore_ascii_case("shell") {
                println!("[nilix-install] Syncing filesystems and rebooting...");
                sys::sync_all();
                let _ = sys::sys_reboot(LINUX_REBOOT_CMD_RESTART);
            }
        }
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

fn push_unique_block(blocks: &mut Vec<&'static str>, bid: &'static str) {
    if !blocks.contains(&bid) {
        blocks.push(bid);
    }
}

fn declarative_blocks_for_install(
    target: &Path,
    effective_edition: &str,
    pkgs: Option<&[String]>,
) -> (&'static str, Vec<&'static str>) {
    if effective_edition == "live" {
        let has_apk = target.join("sbin/apk").is_file() || target.join("usr/bin/apk").is_file();
        let sub = if has_apk {
            "musl-alpine-3.22"
        } else {
            "nilix-minimal-live"
        };
        return (sub, vec!["core.base", "core.nilix-suite"]);
    }
    let mut blocks = vec!["core.base", "core.nilix-suite"];
    if let Some(list) = pkgs {
        blocks.push("toolkit.rescue");
        for cid in list {
            match cid.as_str() {
                "wayland" => {
                    push_unique_block(&mut blocks, "display.wayland");
                    push_unique_block(&mut blocks, "desktop.apps");
                }
                "x11" => push_unique_block(&mut blocks, "display.x11"),
                "gcc" => push_unique_block(&mut blocks, "dev.gcc"),
                "rust" => push_unique_block(&mut blocks, "dev.rust"),
                "python" => push_unique_block(&mut blocks, "dev.python"),
                "node" => push_unique_block(&mut blocks, "dev.node"),
                "go" => push_unique_block(&mut blocks, "dev.go"),
                "java" => push_unique_block(&mut blocks, "dev.java"),
                _ => {}
            }
        }
        return ("glibc-debian-trixie", blocks);
    }
    match effective_edition {
        "glibc-x11" => blocks.push("display.x11"),
        "glibc-wayland" => {
            blocks.extend_from_slice(&["display.wayland", "desktop.apps", "toolkit.rescue"]);
        }
        "glibc-gnome" => {
            blocks.extend_from_slice(&["desktop.apps", "toolkit.rescue", "desktop.gnome"]);
        }
        "glibc-kde" => {
            blocks.extend_from_slice(&["desktop.apps", "toolkit.rescue", "desktop.kde"]);
        }
        "glibc-workstation" => {
            blocks.extend_from_slice(&[
                "display.wayland",
                "desktop.apps",
                "toolkit.rescue",
                "dev.gcc",
                "dev.rust",
                "dev.python",
                "dev.node",
                "dev.go",
                "dev.java",
            ]);
        }
        _ => blocks.push("toolkit.rescue"),
    }
    ("glibc-debian-trixie", blocks)
}

fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn copy_registry_tree_if_present(src: &Path, dst_root: &Path, rel_dst: &str) -> Result<(), String> {
    if !src.is_dir() || dst_root.join(rel_dst).exists() {
        return Ok(());
    }
    fn walk_copy(src_dir: &Path, dst_root: &Path, rel: &str) -> Result<(), String> {
        let entries = fs::read_dir(src_dir)
            .map_err(|e| format!("failed reading {}: {}", src_dir.display(), e))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| format!("failed listing {}: {}", src_dir.display(), e))?;
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let child_rel = format!("{}/{}", rel, name);
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("failed stat {}: {}", path.display(), e))?;
            if meta.file_type().is_dir() {
                walk_copy(&path, dst_root, &child_rel)?;
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&path)
                    .map_err(|e| format!("failed reading {}: {}", path.display(), e))?;
                let mode = meta.permissions().mode() & 0o777;
                write_regular_file_confined(dst_root, &child_rel, &bytes, mode)?;
            }
        }
        Ok(())
    }
    walk_copy(src, dst_root, rel_dst)
}

fn render_installed_system_toml(
    effective_edition: &str,
    substrate: &str,
    blocks: &[&str],
    hostname: &str,
) -> String {
    let mut out = String::new();
    out.push_str("# Nilix OS Declarative System Configuration (seeded by nilix-install)\n");
    out.push_str("schema_version = 1\n\n");
    out.push_str("[meta]\n");
    out.push_str(&format!(
        "name = \"{}\"\n",
        escape_quoted(effective_edition)
    ));
    out.push_str(&format!(
        "display_name = \"Nilix OS ({})\"\n\n",
        escape_quoted(effective_edition)
    ));
    out.push_str("[kernel]\n");
    out.push_str("channel = \"rolling\"\n");
    out.push_str("# keep_generations is derived dynamically from the installed ESP capacity\n");
    out.push_str("auto_rollback = true\n");
    out.push_str("boot_tries = 3\n");
    out.push_str("confirm_mode = \"auto\"\n\n");
    out.push_str("[userspace]\n");
    out.push_str(&format!("substrate = \"{}\"\n", escape_quoted(substrate)));
    out.push_str("channel = \"verified\"\n");
    out.push_str("recommends = false\n\n");
    out.push_str("[blocks]\n");
    out.push_str("enable = [\n");
    for b in blocks {
        out.push_str(&format!("    \"{}\",\n", b));
    }
    out.push_str("]\n");
    out.push_str("disable = []\n\n");
    out.push_str("[system]\n");
    out.push_str(&format!("hostname = \"{}\"\n", escape_quoted(hostname)));
    out
}

#[derive(Clone, Debug)]
enum MiniJson {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<MiniJson>),
    Obj(Vec<(String, MiniJson)>),
}

impl MiniJson {
    fn parse(input: &str) -> Option<Self> {
        let mut idx = 0usize;
        let bytes = input.as_bytes();
        let val = Self::parse_value(bytes, &mut idx)?;
        Self::skip_ws(bytes, &mut idx);
        if idx == bytes.len() {
            Some(val)
        } else {
            None
        }
    }

    fn skip_ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\n' | b'\r' | b'\t') {
            *i += 1;
        }
    }

    fn parse_str(b: &[u8], i: &mut usize) -> Option<String> {
        if *i >= b.len() || b[*i] != b'"' {
            return None;
        }
        *i += 1;
        let mut out = String::new();
        while *i < b.len() {
            let c = b[*i];
            if c == b'"' {
                *i += 1;
                return Some(out);
            }
            if c == b'\\' {
                *i += 1;
                if *i >= b.len() {
                    return None;
                }
                match b[*i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' => {
                        if *i + 4 >= b.len() {
                            return None;
                        }
                        let hex = std::str::from_utf8(&b[*i + 1..*i + 5]).ok()?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        out.push(char::from_u32(code)?);
                        *i += 4;
                    }
                    _ => return None,
                }
                *i += 1;
            } else {
                let start = *i;
                while *i < b.len() && b[*i] != b'"' && b[*i] != b'\\' {
                    *i += 1;
                }
                out.push_str(std::str::from_utf8(&b[start..*i]).ok()?);
            }
        }
        None
    }

    fn parse_value(b: &[u8], i: &mut usize) -> Option<Self> {
        Self::skip_ws(b, i);
        if *i >= b.len() {
            return None;
        }
        match b[*i] {
            b'"' => Self::parse_str(b, i).map(MiniJson::Str),
            b'{' => {
                *i += 1;
                let mut entries = Vec::new();
                Self::skip_ws(b, i);
                if *i < b.len() && b[*i] == b'}' {
                    *i += 1;
                    return Some(MiniJson::Obj(entries));
                }
                loop {
                    Self::skip_ws(b, i);
                    let k = Self::parse_str(b, i)?;
                    Self::skip_ws(b, i);
                    if *i >= b.len() || b[*i] != b':' {
                        return None;
                    }
                    *i += 1;
                    let v = Self::parse_value(b, i)?;
                    entries.push((k, v));
                    Self::skip_ws(b, i);
                    if *i >= b.len() {
                        return None;
                    }
                    if b[*i] == b',' {
                        *i += 1;
                        continue;
                    }
                    if b[*i] == b'}' {
                        *i += 1;
                        return Some(MiniJson::Obj(entries));
                    }
                    return None;
                }
            }
            b'[' => {
                *i += 1;
                let mut items = Vec::new();
                Self::skip_ws(b, i);
                if *i < b.len() && b[*i] == b']' {
                    *i += 1;
                    return Some(MiniJson::Arr(items));
                }
                loop {
                    let v = Self::parse_value(b, i)?;
                    items.push(v);
                    Self::skip_ws(b, i);
                    if *i >= b.len() {
                        return None;
                    }
                    if b[*i] == b',' {
                        *i += 1;
                        continue;
                    }
                    if b[*i] == b']' {
                        *i += 1;
                        return Some(MiniJson::Arr(items));
                    }
                    return None;
                }
            }
            b't' if b[*i..].starts_with(b"true") => {
                *i += 4;
                Some(MiniJson::Bool(true))
            }
            b'f' if b[*i..].starts_with(b"false") => {
                *i += 5;
                Some(MiniJson::Bool(false))
            }
            b'n' if b[*i..].starts_with(b"null") => {
                *i += 4;
                Some(MiniJson::Null)
            }
            b'-' | b'0'..=b'9' => {
                let start = *i;
                while *i < b.len()
                    && matches!(b[*i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                {
                    *i += 1;
                }
                let s = std::str::from_utf8(&b[start..*i]).ok()?;
                Some(MiniJson::Num(s.to_string()))
            }
            _ => None,
        }
    }

    fn obj_get(&self, key: &str) -> Option<&MiniJson> {
        if let MiniJson::Obj(entries) = self {
            entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }

    fn obj_get_mut(&mut self, key: &str) -> Option<&mut MiniJson> {
        if let MiniJson::Obj(entries) = self {
            entries.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }

    fn obj_set(&mut self, key: &str, val: MiniJson) {
        if let MiniJson::Obj(entries) = self {
            if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == key) {
                *existing = val;
            } else {
                entries.push((key.to_string(), val));
            }
        }
    }

    fn as_str(&self) -> Option<&str> {
        if let MiniJson::Str(s) = self {
            Some(s.as_str())
        } else {
            None
        }
    }

    fn to_pretty(&self, indent: usize) -> String {
        let pad = " ".repeat(indent);
        let child_pad = " ".repeat(indent + 2);
        match self {
            MiniJson::Null => "null".to_string(),
            MiniJson::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            MiniJson::Num(n) => n.clone(),
            MiniJson::Str(s) => format!("\"{}\"", escape_quoted(s)),
            MiniJson::Arr(items) => {
                if items.is_empty() {
                    return "[]".to_string();
                }
                let all_scalars = items
                    .iter()
                    .all(|v| matches!(v, MiniJson::Str(_) | MiniJson::Num(_) | MiniJson::Bool(_)));
                if all_scalars && items.len() <= 8 {
                    let parts: Vec<String> = items.iter().map(|v| v.to_pretty(0)).collect();
                    return format!("[{}]", parts.join(", "));
                }
                let mut out = String::from("[\n");
                for (idx, item) in items.iter().enumerate() {
                    out.push_str(&child_pad);
                    out.push_str(&item.to_pretty(indent + 2));
                    if idx + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push(']');
                out
            }
            MiniJson::Obj(entries) => {
                if entries.is_empty() {
                    return "{}".to_string();
                }
                let mut out = String::from("{\n");
                for (idx, (k, v)) in entries.iter().enumerate() {
                    out.push_str(&child_pad);
                    out.push_str(&format!(
                        "\"{}\": {}",
                        escape_quoted(k),
                        v.to_pretty(indent + 2)
                    ));
                    if idx + 1 < entries.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push('}');
                out
            }
        }
    }
}

fn target_managed_file_exists(target_root: &Path, abs_target: &str) -> bool {
    let rel = abs_target.trim_start_matches('/');
    if rel.is_empty() || rel.split('/').any(|s| s == "..") {
        return false;
    }
    let full = target_root.join(rel);
    fs::symlink_metadata(&full)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

fn render_blocks_section(blocks: &[&str]) -> String {
    let mut out = String::from("[blocks]\nenable = [\n");
    for b in blocks {
        out.push_str(&format!("    \"{}\",\n", b));
    }
    out.push_str("]\ndisable = []\n");
    out
}

fn parse_toml_section_header(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') || trimmed.starts_with("[[") {
        return None;
    }
    // Strip trailing comment outside quotes.
    let mut in_str = false;
    let mut escaped = false;
    let mut end = trimmed.len();
    for (idx, ch) in trimmed.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            end = idx;
            break;
        }
    }
    let code = trimmed[..end].trim();
    if code.starts_with('[') && code.ends_with(']') && code.len() >= 2 {
        Some(code[1..code.len() - 1].trim())
    } else {
        None
    }
}

fn update_toml_bracket_depth(line: &str, depth: &mut usize) {
    let mut in_str = false;
    let mut escaped = false;
    for ch in line.chars() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else {
            match ch {
                '"' => in_str = true,
                '#' => break,
                '[' => *depth = depth.saturating_add(1),
                ']' => *depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
}

/// Patch an existing payload `system.toml` while preserving all non-overridden
/// sections (`[packages]`, `[packages.pin]`, `[kernel]`, `[userspace]`, `[meta]`,
/// etc.). When `new_blocks` is `Some`, replaces `[blocks]`; always updates
/// `[system].hostname` to `hostname`.
fn patch_system_toml_blocks_and_hostname(
    orig: &str,
    new_blocks: Option<&[&str]>,
    hostname: &str,
) -> String {
    let mut sections: Vec<(Option<String>, Vec<String>)> = vec![(None, Vec::new())];
    let mut bracket_depth = 0usize;
    for line in orig.lines() {
        if bracket_depth == 0 {
            if let Some(hdr) = parse_toml_section_header(line) {
                sections.push((Some(hdr.to_string()), vec![line.to_string()]));
                continue;
            }
        }
        update_toml_bracket_depth(line, &mut bracket_depth);
        sections.last_mut().unwrap().1.push(line.to_string());
    }

    let mut saw_blocks = false;
    let mut saw_system = false;
    let mut out = String::new();
    for (idx, (hdr, lines)) in sections.into_iter().enumerate() {
        match hdr.as_deref() {
            Some("blocks") if new_blocks.is_some() => {
                saw_blocks = true;
                if !out.is_empty() && !out.ends_with("\n\n") {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push('\n');
                }
                out.push_str(&render_blocks_section(new_blocks.unwrap()));
            }
            Some("system") => {
                saw_system = true;
                let mut replaced_host = false;
                let mut sec_lines: Vec<String> = Vec::with_capacity(lines.len() + 1);
                for l in lines {
                    let trimmed = l.trim_start();
                    if let Some(rest) = trimmed.strip_prefix("hostname") {
                        let rest = rest.trim_start();
                        if rest.starts_with('=') {
                            sec_lines.push(format!("hostname = \"{}\"", escape_quoted(hostname)));
                            replaced_host = true;
                            continue;
                        }
                    }
                    sec_lines.push(l);
                }
                if !replaced_host {
                    let insert_pos = sec_lines
                        .iter()
                        .rposition(|l| !l.trim().is_empty())
                        .map(|p| p + 1)
                        .unwrap_or(sec_lines.len());
                    sec_lines.insert(
                        insert_pos,
                        format!("hostname = \"{}\"", escape_quoted(hostname)),
                    );
                }
                for l in sec_lines {
                    out.push_str(&l);
                    out.push('\n');
                }
            }
            _ => {
                // Skip empty synthetic preamble only if nothing was in it.
                if idx == 0 && lines.is_empty() {
                    continue;
                }
                for l in lines {
                    out.push_str(&l);
                    out.push('\n');
                }
            }
        }
    }

    if let Some(blocks) = new_blocks {
        if !saw_blocks {
            if !out.is_empty() && !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str(&render_blocks_section(blocks));
        }
    }
    if !saw_system {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(&format!(
            "[system]\nhostname = \"{}\"\n",
            escape_quoted(hostname)
        ));
    }
    out
}

fn seed_installed_declarative_state(
    target: &Path,
    effective_edition: &str,
    pkgs: Option<&[String]>,
    hostname: &str,
    kernel_sha256: &str,
    wants_gui: bool,
) -> Result<(), String> {
    copy_registry_tree_if_present(
        Path::new("/usr/share/nilix/registry"),
        target,
        "usr/share/nilix/registry",
    )?;
    let (substrate, blocks) = declarative_blocks_for_install(target, effective_edition, pkgs);
    let sys_toml_path = target.join("etc/nilix/system.toml");
    let lock_path = target.join("var/lib/nilix/profiles/p0001/system.lock.json");
    let orig_sys_toml_bytes = fs::read(&sys_toml_path).ok();

    // Inspect any existing payload lock BEFORE writing `/etc/nilix/system.toml` so
    // we can preserve `[packages]` (e.g. `extra_install`, `exclude`, `[packages.pin]`),
    // `[kernel]`, and `[userspace]` settings from the extracted tarball.
    let existing_lock = fs::read_to_string(&lock_path)
        .ok()
        .and_then(|raw| MiniJson::parse(&raw));
    let existing_blocks: Vec<String> = existing_lock
        .as_ref()
        .and_then(|doc| doc.obj_get("userspace"))
        .and_then(|u| u.obj_get("resolved_blocks"))
        .and_then(|v| match v {
            MiniJson::Arr(arr) => Some(
                arr.iter()
                    .filter_map(MiniJson::as_str)
                    .map(str::to_string)
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    let req_set: std::collections::BTreeSet<&str> = blocks.iter().copied().collect();
    let ext_set: std::collections::BTreeSet<&str> =
        existing_blocks.iter().map(String::as_str).collect();
    let payload_differs = pkgs.is_some() && !existing_blocks.is_empty() && req_set != ext_set;

    let need_write_toml = !sys_toml_path.is_file() || pkgs.is_some();
    if need_write_toml {
        let toml_text = match orig_sys_toml_bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
        {
            Some(orig_str) => {
                let override_blocks = if !existing_blocks.is_empty() && !payload_differs {
                    None
                } else {
                    Some(blocks.as_slice())
                };
                patch_system_toml_blocks_and_hostname(orig_str, override_blocks, hostname)
            }
            None => render_installed_system_toml(effective_edition, substrate, &blocks, hostname),
        };
        write_regular_file_confined(target, "etc/nilix/system.toml", toml_text.as_bytes(), 0o644)?;
    }

    let final_toml_bytes = fs::read(&sys_toml_path)
        .map_err(|e| format!("failed reading {}: {}", sys_toml_path.display(), e))?;
    let live_version = read_live_version_id("/etc/os-release");

    // Preserve any existing tarball lock inventory (`resolved_blocks`, `packages`,
    // `managed_files`, `snapshot`, `enabled_services`) so `p0001` truthfully reflects
    // the extracted payload, while ALWAYS binding `kernel.kernel_sha256` and
    // `kernel.version` to the live kernel written to the ESP. When explicit `pkgs`
    // differ from the extracted payload's blocks, keep `p0001` describing the actual
    // payload and flag `pending_packages_sync = true` so `nilixctl apply` converges.
    let applied_boot_arr = if wants_gui {
        MiniJson::Arr(vec![MiniJson::Str("nilix.gui=1".to_string())])
    } else {
        MiniJson::Arr(Vec::new())
    };

    let (p0001_toml_bytes, final_lock) = if let Some(mut doc @ MiniJson::Obj(_)) = existing_lock {
        let p0001_toml = if payload_differs {
            orig_sys_toml_bytes.unwrap_or_else(|| final_toml_bytes.clone())
        } else {
            final_toml_bytes.clone()
        };
        let mut src_hasher = crate::sha256::Sha256::new();
        src_hasher.update(&p0001_toml);
        let src_sha = src_hasher.finalize_hex();

        doc.obj_set("profile_id", MiniJson::Str("p0001".to_string()));
        doc.obj_set("source_config_sha256", MiniJson::Str(src_sha));
        if let Some(kobj) = doc.obj_get_mut("kernel") {
            kobj.obj_set("generation_id", MiniJson::Str("g0001".to_string()));
            kobj.obj_set("version", MiniJson::Str(live_version.clone()));
            kobj.obj_set("kernel_sha256", MiniJson::Str(kernel_sha256.to_string()));
        } else {
            doc.obj_set(
                "kernel",
                MiniJson::Obj(vec![
                    (
                        "generation_id".to_string(),
                        MiniJson::Str("g0001".to_string()),
                    ),
                    ("channel".to_string(), MiniJson::Str("rolling".to_string())),
                    ("version".to_string(), MiniJson::Str(live_version.clone())),
                    (
                        "kernel_sha256".to_string(),
                        MiniJson::Str(kernel_sha256.to_string()),
                    ),
                    (
                        "kernel_abi_level".to_string(),
                        MiniJson::Num("14".to_string()),
                    ),
                ]),
            );
        }
        if let Some(uobj) = doc.obj_get_mut("userspace") {
            if existing_blocks.is_empty() {
                uobj.obj_set(
                    "resolved_blocks",
                    MiniJson::Arr(
                        blocks
                            .iter()
                            .map(|b| MiniJson::Str((*b).to_string()))
                            .collect(),
                    ),
                );
            }
            if payload_differs {
                uobj.obj_set("pending_packages_sync", MiniJson::Bool(true));
            }
            uobj.obj_set("applied_boot_cmdline_append", applied_boot_arr.clone());
            // Retain only managed files that are actually present on the installed rootfs.
            if let Some(MiniJson::Arr(mfs)) = uobj.obj_get_mut("managed_files") {
                mfs.retain(|entry| {
                    entry
                        .obj_get("target")
                        .and_then(MiniJson::as_str)
                        .is_some_and(|t| target_managed_file_exists(target, t))
                });
            }
        }
        (p0001_toml, doc.to_pretty(0) + "\n")
    } else {
        let mut src_hasher = crate::sha256::Sha256::new();
        src_hasher.update(&final_toml_bytes);
        let src_sha = src_hasher.finalize_hex();
        let blocks_arr = MiniJson::Arr(
            blocks
                .iter()
                .map(|b| MiniJson::Str((*b).to_string()))
                .collect(),
        );
        let doc = MiniJson::Obj(vec![
            ("schema_version".to_string(), MiniJson::Num("1".to_string())),
            ("profile_id".to_string(), MiniJson::Str("p0001".to_string())),
            (
                "created_at".to_string(),
                MiniJson::Str("1970-01-01T00:00:00Z".to_string()),
            ),
            ("source_config_sha256".to_string(), MiniJson::Str(src_sha)),
            (
                "kernel".to_string(),
                MiniJson::Obj(vec![
                    (
                        "generation_id".to_string(),
                        MiniJson::Str("g0001".to_string()),
                    ),
                    ("channel".to_string(), MiniJson::Str("rolling".to_string())),
                    ("version".to_string(), MiniJson::Str(live_version)),
                    (
                        "kernel_sha256".to_string(),
                        MiniJson::Str(kernel_sha256.to_string()),
                    ),
                    (
                        "kernel_abi_level".to_string(),
                        MiniJson::Num("14".to_string()),
                    ),
                ]),
            ),
            (
                "userspace".to_string(),
                MiniJson::Obj(vec![
                    (
                        "substrate".to_string(),
                        MiniJson::Str(substrate.to_string()),
                    ),
                    ("channel".to_string(), MiniJson::Str("verified".to_string())),
                    (
                        "snapshot".to_string(),
                        MiniJson::Str("installed".to_string()),
                    ),
                    ("resolved_blocks".to_string(), blocks_arr),
                    ("packages".to_string(), MiniJson::Arr(Vec::new())),
                    ("managed_files".to_string(), MiniJson::Arr(Vec::new())),
                    (
                        "enabled_services".to_string(),
                        MiniJson::Arr(vec![
                            MiniJson::Str("network".to_string()),
                            MiniJson::Str("firewall".to_string()),
                        ]),
                    ),
                    ("applied_boot_cmdline_append".to_string(), applied_boot_arr),
                ]),
            ),
        ]);
        (final_toml_bytes, doc.to_pretty(0) + "\n")
    };

    write_regular_file_confined(
        target,
        "var/lib/nilix/profiles/p0001/system.toml",
        &p0001_toml_bytes,
        0o644,
    )?;
    write_regular_file_confined(
        target,
        "var/lib/nilix/profiles/p0001/system.lock.json",
        final_lock.as_bytes(),
        0o644,
    )?;

    let cur_link = target.join("var/lib/nilix/profiles/current");
    if cur_link.is_symlink() || cur_link.exists() {
        let _ = fs::remove_file(&cur_link);
    }
    std::os::unix::fs::symlink("p0001", &cur_link)
        .map_err(|e| format!("failed linking {}: {}", cur_link.display(), e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_editions_write_nilix_gui_cmdline_unless_explicitly_cli_only() {
        assert!(edition_wants_gui_boot("glibc-wayland", None));
        assert!(edition_wants_gui_boot("glibc-gnome", None));
        assert!(edition_wants_gui_boot("glibc-kde", None));
        assert!(edition_wants_gui_boot("glibc-x11", None));
        assert!(edition_wants_gui_boot("glibc-workstation", None));
        assert!(!edition_wants_gui_boot("glibc-base", None));
        assert!(!edition_wants_gui_boot("live", None));

        let cli_only = vec!["gcc".to_string(), "rust".to_string()];
        assert!(!edition_wants_gui_boot(
            "glibc-workstation",
            Some(&cli_only)
        ));
        let with_wl = vec!["wayland".to_string(), "gcc".to_string()];
        assert!(edition_wants_gui_boot("glibc-workstation", Some(&with_wl)));

        let gui_cfg = build_installed_nilix_cfg(
            3,
            "nilix",
            "11111111-2222-3333-4444-555555555555",
            "glibc-wayland",
            true,
        );
        assert!(gui_cfg.contains("nilix.gui=1"));
        assert!(gui_cfg.contains("Wayland Desktop"));
        assert!(gui_cfg.contains("Console CLI"));
        assert!(gui_cfg.contains("Recovery Shell"));

        let cli_cfg = build_installed_nilix_cfg(
            3,
            "nilix",
            "11111111-2222-3333-4444-555555555555",
            "glibc-base",
            false,
        );
        assert!(!cli_cfg.contains("nilix.gui=1"));
        assert!(cli_cfg.contains("Recovery Shell"));
    }

    #[test]
    fn auto_esp_mb_scales_cluster_size_with_disk_capacity() {
        // 4 GiB disk installing glibc-wayland -> 528 MiB ESP (spc=16, 8 KiB clusters).
        assert_eq!(
            choose_auto_esp_mb(4 * 1024 * 1024 * 1024, 210_000, 18_000),
            528
        );
        // 1.5 GiB disk installing glibc-base -> 264 MiB ESP (spc=8, 4 KiB clusters).
        assert_eq!(choose_auto_esp_mb(1536 * 1024 * 1024, 45_000, 5_500), 264);
        // 256 MiB small test disk -> 36 MiB minimum ESP.
        assert_eq!(choose_auto_esp_mb(256 * 1024 * 1024, 10_000, 1_000), 36);
    }

    #[test]
    fn seed_installed_declarative_state_translates_uefi_pkgs_and_writes_p0001() {
        let td =
            std::env::temp_dir().join(format!("nilix-install-decl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td).unwrap();

        let pkgs = vec![
            "wayland".to_string(),
            "rust".to_string(),
            "python".to_string(),
        ];
        let ksha = "b".repeat(64);
        seed_installed_declarative_state(
            &td,
            "glibc-workstation",
            Some(&pkgs),
            "dev-box",
            &ksha,
            true,
        )
        .unwrap();

        let sys_toml = fs::read_to_string(td.join("etc/nilix/system.toml")).unwrap();
        assert!(sys_toml.contains("substrate = \"glibc-debian-trixie\""));
        assert!(sys_toml.contains("\"display.wayland\""));
        assert!(sys_toml.contains("\"desktop.apps\""));
        assert!(sys_toml.contains("\"dev.rust\""));
        assert!(sys_toml.contains("\"dev.python\""));
        assert!(!sys_toml.contains("\"dev.java\""));
        assert!(sys_toml.contains("hostname = \"dev-box\""));

        let lock_text =
            fs::read_to_string(td.join("var/lib/nilix/profiles/p0001/system.lock.json")).unwrap();
        assert!(lock_text.contains(&ksha));
        assert!(lock_text.contains("\"dev.rust\""));
        assert_eq!(
            fs::read_link(td.join("var/lib/nilix/profiles/current")).unwrap(),
            PathBuf::from("p0001")
        );
        assert!(td
            .join("var/lib/nilix/profiles/p0001/system.toml")
            .is_file());

        let _ = fs::remove_dir_all(&td);
    }

    #[test]
    fn seed_installed_declarative_state_merges_existing_inventory_and_always_binds_kernel_sha() {
        let td =
            std::env::temp_dir().join(format!("nilix-install-merge-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(td.join("var/lib/nilix/profiles/p0001")).unwrap();
        fs::create_dir_all(td.join("etc/nilix")).unwrap();
        fs::create_dir_all(td.join("usr/bin")).unwrap();
        fs::write(td.join("usr/bin/firefox-nilix"), "#!/bin/sh\n").unwrap();

        let stale_ksha = "1".repeat(64);
        let live_ksha = "f".repeat(64);
        let preseeded_lock = format!(
            r#"{{
  "schema_version": 1,
  "profile_id": "p0001",
  "created_at": "2026-12-01T00:00:00Z",
  "source_config_sha256": "{}",
  "kernel": {{
    "generation_id": "g0001",
    "channel": "rolling",
    "version": "0.9.0",
    "kernel_sha256": "{}",
    "kernel_abi_level": 14
  }},
  "userspace": {{
    "substrate": "glibc-debian-trixie",
    "channel": "verified",
    "snapshot": "unpinned:sha256:abc",
    "resolved_blocks": ["core.base", "core.nilix-suite", "display.wayland", "desktop.apps"],
    "packages": [
      {{"name": "weston", "version": "14.0", "arch": "amd64", "requested_by": ["display.wayland"]}}
    ],
    "managed_files": [
      {{"target": "/usr/bin/firefox-nilix", "source": "overlays/desktop.apps/usr/bin/firefox-nilix", "sha256": "deadbeef", "mode": "0755", "strategy": "if-unmodified", "owner_block": "desktop.apps"}},
      {{"target": "/etc/missing-file", "source": "overlays/foo", "sha256": "0000", "mode": "0644", "strategy": "if-unmodified", "owner_block": "desktop.apps"}}
    ],
    "enabled_services": ["network", "firewall"]
  }}
}}"#,
            "2".repeat(64),
            stale_ksha
        );
        fs::write(
            td.join("var/lib/nilix/profiles/p0001/system.lock.json"),
            &preseeded_lock,
        )
        .unwrap();
        fs::write(
            td.join("etc/nilix/system.toml"),
            "schema_version = 1\n[meta]\nname = \"glibc-wayland\"\n",
        )
        .unwrap();

        // Case 1: No explicit `pkgs` — must still bind `kernel_sha256` to live kernel while keeping packages & existing managed_files.
        seed_installed_declarative_state(&td, "glibc-wayland", None, "host1", &live_ksha, true)
            .unwrap();
        let lock_after_none =
            fs::read_to_string(td.join("var/lib/nilix/profiles/p0001/system.lock.json")).unwrap();
        assert!(lock_after_none.contains(&live_ksha));
        assert!(!lock_after_none.contains(&stale_ksha));
        assert!(lock_after_none.contains("\"weston\""));
        assert!(lock_after_none.contains("/usr/bin/firefox-nilix"));
        assert!(!lock_after_none.contains("/etc/missing-file"));
        assert!(lock_after_none.contains("\"applied_boot_cmdline_append\": [\"nilix.gui=1\"]"));

        // Case 2: Explicit `pkgs = Some(["x11", "gcc"])` on an extracted Wayland payload with
        //         console boot (`wants_gui = false`) — keeps `p0001` truthfully describing the
        //         extracted Wayland payload, flags `pending_packages_sync = true`, and records
        //         empty `applied_boot_cmdline_append` matching the written console menu.
        let pkgs = vec!["x11".to_string(), "gcc".to_string()];
        seed_installed_declarative_state(
            &td,
            "glibc-workstation",
            Some(&pkgs),
            "host2",
            &live_ksha,
            false,
        )
        .unwrap();
        let lock_after_some =
            fs::read_to_string(td.join("var/lib/nilix/profiles/p0001/system.lock.json")).unwrap();
        assert!(lock_after_some.contains(&live_ksha));
        assert!(lock_after_some.contains("\"weston\""));
        assert!(lock_after_some.contains("/usr/bin/firefox-nilix"));
        assert!(lock_after_some.contains("\"display.wayland\""));
        assert!(!lock_after_some.contains("\"display.x11\""));
        assert!(lock_after_some.contains("\"pending_packages_sync\": true"));
        assert!(lock_after_some.contains("\"applied_boot_cmdline_append\": []"));
        assert!(lock_after_some.contains("unpinned:sha256:abc"));
        let desired_toml = fs::read_to_string(td.join("etc/nilix/system.toml")).unwrap();
        assert!(desired_toml.contains("\"display.x11\""));
        assert!(desired_toml.contains("\"dev.gcc\""));

        // Case 3: Default `live` install without `apk` uses `nilix-minimal-live` substrate.
        let td_live =
            std::env::temp_dir().join(format!("nilix-install-live-sub-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td_live);
        fs::create_dir_all(&td_live).unwrap();
        seed_installed_declarative_state(&td_live, "live", None, "live-host", &live_ksha, false)
            .unwrap();
        let live_toml = fs::read_to_string(td_live.join("etc/nilix/system.toml")).unwrap();
        assert!(live_toml.contains("substrate = \"nilix-minimal-live\""));
        let _ = fs::remove_dir_all(&td_live);

        // Case 4: Tarball built with `--extra-pkg jq` installed with `--profile glibc-base --pkgs none`
        //         preserves `[packages].extra_install` & `[packages.pin]` in BOTH `/etc/nilix/system.toml`
        //         and `p0001/system.toml` so `profile rollback p0001` does not remove `jq`.
        let td_extra =
            std::env::temp_dir().join(format!("nilix-install-extra-pkg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td_extra);
        fs::create_dir_all(td_extra.join("etc/nilix")).unwrap();
        fs::create_dir_all(td_extra.join("var/lib/nilix/profiles/p0001")).unwrap();
        let extra_toml = r#"schema_version = 1

[meta]
name = "glibc-base"
display_name = "Nilix OS (glibc-base)"

[kernel]
channel = "rolling"
auto_rollback = true
boot_tries = 3
confirm_mode = "manual"

[userspace]
substrate = "glibc-debian-trixie"
channel = "verified"
recommends = false

[blocks]
enable = [
    "core.base",
    "core.nilix-suite",
    "toolkit.rescue",
]
disable = []

[packages]
extra_install = [
    "jq",
]
exclude = []

[packages.pin]
curl = "8.0.0"

[system]
hostname = "nilix"
"#;
        let extra_lock = format!(
            r#"{{
  "schema_version": 1,
  "profile_id": "p0001",
  "created_at": "2026-12-17T00:00:00Z",
  "source_config_sha256": "{}",
  "kernel": {{
    "generation_id": "g0001",
    "channel": "rolling",
    "version": "1.0.0",
    "kernel_sha256": "{}",
    "kernel_abi_level": 14
  }},
  "userspace": {{
    "substrate": "glibc-debian-trixie",
    "channel": "verified",
    "snapshot": "unpinned:sha256:abc",
    "resolved_blocks": ["core.base", "core.nilix-suite", "toolkit.rescue"],
    "packages": [
      {{"name": "jq", "version": "1.7", "arch": "amd64", "requested_by": ["profile.extra_install"]}}
    ],
    "managed_files": [],
    "enabled_services": ["network", "firewall"]
  }}
}}"#,
            "3".repeat(64),
            stale_ksha
        );
        fs::write(td_extra.join("etc/nilix/system.toml"), extra_toml).unwrap();
        fs::write(
            td_extra.join("var/lib/nilix/profiles/p0001/system.lock.json"),
            &extra_lock,
        )
        .unwrap();
        let empty_pkgs: Vec<String> = Vec::new();
        seed_installed_declarative_state(
            &td_extra,
            "glibc-base",
            Some(&empty_pkgs),
            "custom-host",
            &live_ksha,
            false,
        )
        .unwrap();
        let installed_sys_toml =
            fs::read_to_string(td_extra.join("etc/nilix/system.toml")).unwrap();
        let installed_p1_toml =
            fs::read_to_string(td_extra.join("var/lib/nilix/profiles/p0001/system.toml")).unwrap();
        for (label, text) in [
            ("etc/nilix/system.toml", &installed_sys_toml),
            ("p0001/system.toml", &installed_p1_toml),
        ] {
            assert!(
                text.contains("\"jq\""),
                "{} lost [packages].extra_install:\n{}",
                label,
                text
            );
            assert!(
                text.contains("curl = \"8.0.0\""),
                "{} lost [packages.pin]:\n{}",
                label,
                text
            );
            assert!(
                text.contains("confirm_mode = \"manual\""),
                "{} lost [kernel].confirm_mode:\n{}",
                label,
                text
            );
            assert!(
                text.contains("hostname = \"custom-host\""),
                "{} did not update hostname:\n{}",
                label,
                text
            );
        }
        // Also verify when explicit `--pkgs gcc` differs from the payload, `[packages]`
        // is still preserved in `/etc/nilix/system.toml` while `[blocks]` gets `dev.gcc`.
        let gcc_pkgs = vec!["gcc".to_string()];
        seed_installed_declarative_state(
            &td_extra,
            "glibc-base",
            Some(&gcc_pkgs),
            "gcc-host",
            &live_ksha,
            false,
        )
        .unwrap();
        let gcc_sys_toml = fs::read_to_string(td_extra.join("etc/nilix/system.toml")).unwrap();
        assert!(gcc_sys_toml.contains("\"dev.gcc\""));
        assert!(gcc_sys_toml.contains("\"jq\""));
        assert!(gcc_sys_toml.contains("curl = \"8.0.0\""));
        assert!(gcc_sys_toml.contains("hostname = \"gcc-host\""));
        let _ = fs::remove_dir_all(&td_extra);

        let _ = fs::remove_dir_all(&td);
    }
}
