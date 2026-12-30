//! Hybrid Offline ISO9660 + Online Netinst payload resolver & installer for GNU/glibc 2.41.
//!
//! Resolution order for `glibc-*` profiles:
//!   1. Explicit `--payload-dir <dir>`
//!   2. Offline ISO9660 media (`/dev/sr0`, `/dev/sr1`) containing `/payload/*.tar.gz`
//!   3. Online HTTP Netinst mirror (`--mirror`, `nilix.mirror=`, or `/etc/nilix/mirror.conf`)

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use nilix_ipc::sys::{self, MS_RDONLY};

use crate::gzip::GzipDecoder;
use crate::http::{http_get_stream, http_get_text, http_head_ok};
use crate::sha256::{lookup_sha256sum, Sha256Reader};
use crate::tar::extract_tar_with_progress;

pub const VALID_PROFILES: &[&str] = &[
    "live",
    "glibc-base",
    "glibc-x11",
    "glibc-wayland",
    "glibc-workstation",
    "glibc-gnome",
    "glibc-kde",
];

pub const VALID_COMPONENTS: &[&str] = &[
    "wayland", "x11", "gcc", "rust", "python", "node", "go", "java",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdlineInstallSpec {
    pub profile: Option<String>,
    /// `None` = use profile defaults; `Some(vec![])` = `nilix.pkgs=none`;
    /// `Some(list)` = explicit component IDs selected in the UEFI boot menu.
    pub pkgs: Option<Vec<String>>,
    pub disk: Option<String>,
    pub auto: bool,
    pub mirror: Option<String>,
    pub hostname: Option<String>,
}

pub fn is_valid_profile(profile: &str) -> bool {
    VALID_PROFILES.contains(&profile)
}

pub fn parse_pkgs_csv(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "none" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in trimmed.split(',') {
        let id = item.trim();
        if id.is_empty() {
            continue;
        }
        if !VALID_COMPONENTS.contains(&id) {
            return Err(format!(
                "unknown component '{}' in nilix.pkgs (expected one of: {})",
                id,
                VALID_COMPONENTS.join(",")
            ));
        }
        if !out.iter().any(|existing: &String| existing == id) {
            out.push(id.to_string());
        }
    }
    Ok(out)
}

/// Parse installer directives from `/proc/cmdline` text.
pub fn parse_cmdline_install_spec(cmdline: &str) -> Result<CmdlineInstallSpec, String> {
    let mut spec = CmdlineInstallSpec::default();
    for tok in cmdline.split_ascii_whitespace() {
        if let Some(val) = tok.strip_prefix("nilix.install=") {
            if !is_valid_profile(val) {
                return Err(format!(
                    "unsupported nilix.install='{}' (expected one of: {})",
                    val,
                    VALID_PROFILES.join(", ")
                ));
            }
            spec.profile = Some(val.to_string());
        } else if let Some(val) = tok.strip_prefix("nilix.pkgs=") {
            spec.pkgs = Some(parse_pkgs_csv(val)?);
        } else if let Some(val) = tok.strip_prefix("nilix.disk=") {
            if !val.is_empty() {
                spec.disk = Some(val.to_string());
            }
        } else if let Some(val) = tok.strip_prefix("nilix.auto=") {
            spec.auto = matches!(val, "1" | "true" | "yes");
        } else if let Some(val) = tok.strip_prefix("nilix.mirror=") {
            if !val.is_empty() {
                spec.mirror = Some(val.trim_end_matches('/').to_string());
            }
        } else if let Some(val) = tok.strip_prefix("nilix.hostname=") {
            if !val.is_empty() {
                spec.hostname = Some(val.to_string());
            }
        }
    }
    Ok(spec)
}

/// Choose the target GNU/glibc edition tarball name based on `(profile, pkgs)`.
pub fn resolve_effective_edition(profile: &str, pkgs: Option<&[String]>) -> String {
    if profile == "live" {
        return "live".to_string();
    }
    let Some(list) = pkgs else {
        return profile.to_string();
    };
    if list.is_empty() {
        return "glibc-base".to_string();
    }
    let has_dev = list.iter().any(|p| {
        matches!(
            p.as_str(),
            "gcc" | "rust" | "python" | "go" | "java" | "node"
        )
    });
    let has_wayland = list.iter().any(|p| p == "wayland");
    let has_x11 = list.iter().any(|p| p == "x11");
    if has_dev {
        "glibc-workstation".to_string()
    } else if has_x11 && !has_wayland {
        "glibc-x11".to_string()
    } else if has_wayland {
        "glibc-wayland".to_string()
    } else {
        "glibc-base".to_string()
    }
}

/// Conservative minimum Ext3 `(blocks_4k, inodes)` required for each GNU/glibc edition.
pub fn estimated_edition_requirements(edition: &str) -> (u64, u64) {
    match edition {
        "glibc-base" => (45_000, 5_500),          // ~176 MiB, ~4.5k inodes
        "glibc-x11" => (170_000, 16_000),         // ~664 MiB, ~14k inodes
        "glibc-wayland" => (360_000, 32_000), // ~1.40 GiB (Desktop + Firefox + Rescue), ~28k inodes
        "glibc-gnome" => (560_000, 48_000),   // ~2.19 GiB (GNOME Shell 48 + Apps), ~40k inodes
        "glibc-kde" => (660_000, 56_000),     // ~2.58 GiB (KDE Plasma 6 + Konsole), ~48k inodes
        "glibc-workstation" => (720_000, 52_000), // ~2.81 GiB (Full Dev + Apps), ~45k inodes
        _ => (45_000, 5_500),
    }
}

/// RAII unmount guard for a temporary read-only ISO9660 mount.
pub struct IsoMountGuard {
    mount_dir: PathBuf,
    mounted: bool,
}

impl IsoMountGuard {
    fn mount_cdrom(dev: &str) -> Option<Self> {
        if !Path::new(dev).exists() {
            return None;
        }
        let dir = PathBuf::from(format!(
            "/run/nilix-iso-{}-{}",
            std::process::id(),
            dev.trim_start_matches("/dev/")
        ));
        let _ = fs::create_dir_all(&dir);
        if sys::mount_fs(dev, &dir, "iso9660", MS_RDONLY, None).is_ok() {
            Some(Self {
                mount_dir: dir,
                mounted: true,
            })
        } else {
            let _ = fs::remove_dir(&dir);
            None
        }
    }

    pub fn path(&self) -> &Path {
        &self.mount_dir
    }
}

impl Drop for IsoMountGuard {
    fn drop(&mut self) {
        if self.mounted {
            let _ = sys::umount_fs(&self.mount_dir, 0);
            let _ = fs::remove_dir(&self.mount_dir);
            self.mounted = false;
        }
    }
}

pub enum ResolvedPayload {
    OfflineDir {
        source_label: String,
        tarball_path: PathBuf,
        tarball_name: String,
        expected_sha256: String,
        overlay_paths: Vec<(String, PathBuf, String)>,
        _iso_guard: Option<IsoMountGuard>,
    },
    NetinstHttp {
        tarball_url: String,
        tarball_name: String,
        expected_sha256: String,
        overlay_urls: Vec<(String, String, String)>,
    },
}

impl ResolvedPayload {
    pub fn describe(&self) -> String {
        match self {
            ResolvedPayload::OfflineDir {
                source_label,
                tarball_name,
                overlay_paths,
                ..
            } => {
                if overlay_paths.is_empty() {
                    format!("Offline {} ({})", source_label, tarball_name)
                } else {
                    format!(
                        "Offline {} ({} + {} overlays)",
                        source_label,
                        tarball_name,
                        overlay_paths.len()
                    )
                }
            }
            ResolvedPayload::NetinstHttp {
                tarball_url,
                overlay_urls,
                ..
            } => {
                if overlay_urls.is_empty() {
                    format!("Online Netinst ({})", tarball_url)
                } else {
                    format!(
                        "Online Netinst ({} + {} overlays)",
                        tarball_url,
                        overlay_urls.len()
                    )
                }
            }
        }
    }
}

fn find_tarball_in_dir(dir: &Path, version: &str, edition: &str) -> Option<(PathBuf, String)> {
    // 1. Exact versioned name: `nilix-<ver>-<edition>-x86_64-rootfs.tar.gz`
    let exact_name = format!("nilix-{}-{}-x86_64-rootfs.tar.gz", version, edition);
    let exact = dir.join(&exact_name);
    if exact.is_file() {
        return Some((exact, exact_name));
    }
    // 2. Any versioned tarball matching `nilix-*-<edition>-x86_64-rootfs.tar.gz`
    let suffix = format!("-{}-x86_64-rootfs.tar.gz", edition);
    if let Ok(rd) = fs::read_dir(dir) {
        let mut matches: Vec<(PathBuf, String)> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                if name.starts_with("nilix-") && name.ends_with(&suffix) && e.path().is_file() {
                    Some((e.path(), name))
                } else {
                    None
                }
            })
            .collect();
        matches.sort_by(|a, b| a.1.cmp(&b.1));
        if let Some(found) = matches.into_iter().next() {
            return Some(found);
        }
    }
    // 3. Generic `<edition>-rootfs.tar.gz` or `rootfs.tar.gz`
    for generic in [
        format!("{}-rootfs.tar.gz", edition),
        "rootfs.tar.gz".to_string(),
    ] {
        let p = dir.join(&generic);
        if p.is_file() {
            return Some((p, generic));
        }
    }
    None
}

fn find_offline_in_dir(
    dir: &Path,
    source_label: String,
    version: &str,
    effective_edition: &str,
    requested_profile: &str,
    pkgs: Option<&[String]>,
    iso_guard: Option<IsoMountGuard>,
) -> Result<Option<ResolvedPayload>, String> {
    if !dir.is_dir() {
        return Ok(None);
    }
    let sums_path = dir.join("SHA256SUMS.txt");

    // Check if modular overlays exist (`pkgs/<comp>.tar.gz` + `glibc-base`).
    if let Some(pkg_list) = pkgs {
        let pkgs_dir = dir.join("pkgs");
        if !pkg_list.is_empty() && pkgs_dir.is_dir() {
            if let Some((base_path, base_name)) = find_tarball_in_dir(dir, version, "glibc-base") {
                let mut ov_files = Vec::new();
                let mut all_present = true;
                for comp in pkg_list {
                    let ov_name = format!("{}.tar.gz", comp);
                    let ov_path = pkgs_dir.join(&ov_name);
                    if ov_path.is_file() {
                        ov_files.push((ov_name, ov_path));
                    } else {
                        all_present = false;
                        break;
                    }
                }
                if all_present {
                    let sums = fs::read_to_string(&sums_path).map_err(|e| {
                        format!(
                            "offline payload in {} is missing required SHA256SUMS.txt: {}",
                            source_label, e
                        )
                    })?;
                    let expected_sha256 = lookup_sha256sum(&sums, &base_name).ok_or_else(|| {
                        format!(
                            "SHA256SUMS.txt in {} has no checksum entry for {}",
                            source_label, base_name
                        )
                    })?;
                    let mut overlays = Vec::with_capacity(ov_files.len());
                    for (ov_name, ov_path) in ov_files {
                        let sha = lookup_sha256sum(&sums, &format!("pkgs/{}", ov_name))
                            .or_else(|| lookup_sha256sum(&sums, &ov_name))
                            .ok_or_else(|| {
                                format!(
                                    "SHA256SUMS.txt in {} has no checksum entry for pkgs/{}",
                                    source_label, ov_name
                                )
                            })?;
                        overlays.push((ov_name, ov_path, sha));
                    }
                    return Ok(Some(ResolvedPayload::OfflineDir {
                        source_label,
                        tarball_path: base_path,
                        tarball_name: base_name,
                        expected_sha256,
                        overlay_paths: overlays,
                        _iso_guard: iso_guard,
                    }));
                }
            }
        }
    }

    // Look for the exact effective edition tarball. Do NOT silently downgrade
    // to a smaller `requested_profile` when explicit `pkgs` require a larger edition.
    let found = find_tarball_in_dir(dir, version, effective_edition).or_else(|| {
        if pkgs.is_none() && requested_profile != effective_edition {
            find_tarball_in_dir(dir, version, requested_profile)
        } else {
            None
        }
    });
    let Some((tarball_path, tarball_name)) = found else {
        return Ok(None);
    };
    let sums = fs::read_to_string(&sums_path).map_err(|e| {
        format!(
            "offline payload {} in {} is missing required SHA256SUMS.txt: {}",
            tarball_name, source_label, e
        )
    })?;
    let expected_sha256 = lookup_sha256sum(&sums, &tarball_name).ok_or_else(|| {
        format!(
            "SHA256SUMS.txt in {} has no checksum entry for {}",
            source_label, tarball_name
        )
    })?;
    Ok(Some(ResolvedPayload::OfflineDir {
        source_label,
        tarball_path,
        tarball_name,
        expected_sha256,
        overlay_paths: Vec::new(),
        _iso_guard: iso_guard,
    }))
}

pub(crate) fn read_default_mirror_conf() -> Option<String> {
    let text = fs::read_to_string("/etc/nilix/mirror.conf").ok()?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(val) = line.strip_prefix("mirror") {
            if let Some((_, url)) = val.split_once('=') {
                let u = url.trim().trim_end_matches('/');
                if !u.is_empty() {
                    return Some(u.to_string());
                }
            }
        }
    }
    None
}

/// Probe local media only. GUI selection changes must not trigger HTTP preflights.
pub(crate) fn resolve_offline_payload(
    version: &str,
    requested_profile: &str,
    effective_edition: &str,
    pkgs: Option<&[String]>,
    explicit_payload_dir: Option<&Path>,
) -> Result<Option<ResolvedPayload>, String> {
    // 1. Explicit `--payload-dir`
    if let Some(dir) = explicit_payload_dir {
        if let Some(p) = find_offline_in_dir(
            dir,
            dir.display().to_string(),
            version,
            effective_edition,
            requested_profile,
            pkgs,
            None,
        )? {
            return Ok(Some(p));
        }
        return Err(format!(
            "no matching '{}' rootfs tarball found in --payload-dir {}",
            effective_edition,
            dir.display()
        ));
    }

    // 1.5 Pre-mounted Live ISO directory (e.g. Live Weston Desktop ISO mounts
    // `/dev/sr0` at `/run/live-iso` before launching the graphical desktop).
    for pre_dir in ["/run/live-iso/payload", "/cdrom/payload"] {
        let pdir = Path::new(pre_dir);
        if pdir.is_dir() {
            if let Some(p) = find_offline_in_dir(
                pdir,
                format!("ISO9660 {}", pre_dir),
                version,
                effective_edition,
                requested_profile,
                pkgs,
                None,
            )? {
                return Ok(Some(p));
            }
        }
    }

    // 2. Offline ISO9660 media (`/dev/sr0`, `/dev/sr1`) -> `/payload/`
    for dev in ["/dev/sr0", "/dev/sr1"] {
        if let Some(guard) = IsoMountGuard::mount_cdrom(dev) {
            let payload_dir = guard.path().join("payload");
            if let Some(p) = find_offline_in_dir(
                &payload_dir,
                format!("ISO9660 {}:/payload", dev),
                version,
                effective_edition,
                requested_profile,
                pkgs,
                Some(guard),
            )? {
                return Ok(Some(p));
            }
        }
    }

    Ok(None)
}

/// Resolve the GNU/glibc payload using hybrid Offline ISO -> Online Netinst discovery.
pub fn resolve_glibc_payload(
    version: &str,
    requested_profile: &str,
    effective_edition: &str,
    pkgs: Option<&[String]>,
    explicit_payload_dir: Option<&Path>,
    explicit_mirror: Option<&str>,
) -> Result<ResolvedPayload, String> {
    if let Some(payload) = resolve_offline_payload(
        version,
        requested_profile,
        effective_edition,
        pkgs,
        explicit_payload_dir,
    )? {
        return Ok(payload);
    }

    // 3. Online HTTP Netinst mirror (`--mirror` / `nilix.mirror=` / `/etc/nilix/mirror.conf`)
    // Fail closed: require valid `SHA256SUMS.txt` and matching digests + HEAD preflight
    // for every tarball and overlay BEFORE touching the target disk.
    let mirror = explicit_mirror
        .map(|s| s.trim_end_matches('/').to_string())
        .or_else(read_default_mirror_conf);
    if let Some(mirror_base) = mirror {
        let sums_url = format!("{}/SHA256SUMS.txt", mirror_base);
        let sums_txt = http_get_text(&sums_url, 1024 * 1024).map_err(|e| {
            format!(
                "Netinst mirror preflight failed fetching required {}: {}",
                sums_url, e
            )
        })?;
        // If the mirror advertises modular `pkgs/<comp>.tar.gz` overlays in
        // `SHA256SUMS.txt`, assemble `glibc-base` + selected component overlays.
        if let Some(pkg_list) = pkgs {
            let base_name = format!("nilix-{}-glibc-base-x86_64-rootfs.tar.gz", version);
            if let Some(base_sha) = lookup_sha256sum(&sums_txt, &base_name) {
                if !pkg_list.is_empty() {
                    let mut ov_urls = Vec::new();
                    let mut all_listed = true;
                    for comp in pkg_list {
                        let key = format!("pkgs/{}.tar.gz", comp);
                        if let Some(sha) = lookup_sha256sum(&sums_txt, &key) {
                            ov_urls.push((
                                format!("{}.tar.gz", comp),
                                format!("{}/{}", mirror_base, key),
                                sha,
                            ));
                        } else {
                            all_listed = false;
                            break;
                        }
                    }
                    if all_listed {
                        let base_url = format!("{}/{}", mirror_base, base_name);
                        http_head_ok(&base_url).map_err(|e| {
                            format!("Netinst mirror preflight failed for {}: {}", base_url, e)
                        })?;
                        for (_, ov_url, _) in &ov_urls {
                            http_head_ok(ov_url).map_err(|e| {
                                format!("Netinst overlay preflight failed for {}: {}", ov_url, e)
                            })?;
                        }
                        return Ok(ResolvedPayload::NetinstHttp {
                            tarball_url: base_url,
                            expected_sha256: base_sha,
                            tarball_name: base_name,
                            overlay_urls: ov_urls,
                        });
                    }
                }
            }
        }
        let tarball_name = format!(
            "nilix-{}-{}-x86_64-rootfs.tar.gz",
            version, effective_edition
        );
        let expected_sha256 = lookup_sha256sum(&sums_txt, &tarball_name).ok_or_else(|| {
            format!(
                "Netinst {} does not list a SHA-256 entry for {}",
                sums_url, tarball_name
            )
        })?;
        let tarball_url = format!("{}/{}", mirror_base, tarball_name);
        http_head_ok(&tarball_url)
            .map_err(|e| format!("Netinst mirror preflight failed for {}: {}", tarball_url, e))?;
        return Ok(ResolvedPayload::NetinstHttp {
            tarball_url,
            tarball_name,
            expected_sha256,
            overlay_urls: Vec::new(),
        });
    }

    Err(format!(
        "no offline GNU/glibc payload found on /dev/sr0:/payload and no Netinst mirror configured for '{}'. \
         Boot a Full Offline Installer ISO, pass nilix.mirror=http://<host>:<port>, or run `nilix-install --profile live --disk <dev>`.",
        effective_edition
    ))
}

fn extract_gz_tar_verified<R: Read>(
    source: R,
    label: &str,
    expected_sha256: &str,
    target: &Path,
    on_progress: &mut dyn FnMut(usize, u64),
) -> Result<usize, String> {
    let sha_reader = Sha256Reader::new(source);
    let mut gz = GzipDecoder::new(sha_reader);
    let stats = extract_tar_with_progress(&mut gz, target, on_progress)
        .map_err(|e| format!("failed extracting {}: {}", label, e))?;
    // Drain any trailing bytes (e.g. gzip trailer / EOF padding) so SHA-256 covers the whole file.
    let mut tail = [0u8; 4096];
    while gz
        .read(&mut tail)
        .map_err(|e| format!("gzip trailer verification failed for {}: {}", label, e))?
        > 0
    {}
    let mut sha_reader = gz.into_inner();
    let mut raw_tail = [0u8; 4096];
    while sha_reader
        .read(&mut raw_tail)
        .map_err(|e| format!("failed draining {} stream: {}", label, e))?
        > 0
    {}
    let (actual_sha, compressed_bytes) = sha_reader.finalize_hex();
    if actual_sha != expected_sha256 {
        return Err(format!(
            "SHA-256 mismatch for {} (expected {}, got {})",
            label, expected_sha256, actual_sha
        ));
    }
    println!(
        "[nilix-install]       verified {} ({} MiB compressed, {} entries, sha256={}...)",
        label,
        compressed_bytes / (1024 * 1024),
        stats.entries,
        &actual_sha[..16]
    );
    Ok(stats.entries)
}

/// Extract the resolved GNU/glibc payload (and optional overlays) into `target`,
/// streaming SHA-256 verification on the fly (fail-closed before ESP/bootloader
/// installation if any digest mismatches).
pub fn install_glibc_payload_with_progress(
    payload: &ResolvedPayload,
    target: &Path,
    on_progress: &mut dyn FnMut(usize, u64),
) -> Result<usize, String> {
    let mut total_entries = 0usize;
    match payload {
        ResolvedPayload::OfflineDir {
            tarball_path,
            tarball_name,
            expected_sha256,
            overlay_paths,
            ..
        } => {
            println!(
                "[nilix-install]       streaming & verifying offline {}...",
                tarball_name
            );
            let f = File::open(tarball_path)
                .map_err(|e| format!("failed opening {}: {}", tarball_path.display(), e))?;
            total_entries +=
                extract_gz_tar_verified(f, tarball_name, expected_sha256, target, on_progress)?;
            for (ov_name, ov_path, ov_sha) in overlay_paths {
                println!(
                    "[nilix-install]       streaming & verifying offline overlay {}...",
                    ov_name
                );
                let of = File::open(ov_path)
                    .map_err(|e| format!("failed opening overlay {}: {}", ov_path.display(), e))?;
                total_entries += extract_gz_tar_verified(of, ov_name, ov_sha, target, on_progress)?;
            }
        }
        ResolvedPayload::NetinstHttp {
            tarball_url,
            tarball_name,
            expected_sha256,
            overlay_urls,
            ..
        } => {
            println!(
                "[nilix-install]       streaming Netinst download {}...",
                tarball_url
            );
            let stream = http_get_stream(tarball_url)
                .map_err(|e| format!("Netinst download failed for {}: {}", tarball_url, e))?;
            if let Some(cl) = stream.content_length {
                println!(
                    "[nilix-install]       remote payload size: {} MiB",
                    cl / (1024 * 1024)
                );
            }
            total_entries += extract_gz_tar_verified(
                stream,
                tarball_name,
                expected_sha256,
                target,
                on_progress,
            )?;
            for (ov_name, ov_url, ov_sha) in overlay_urls {
                let ov_stream = http_get_stream(ov_url)
                    .map_err(|e| format!("Netinst overlay failed for {}: {}", ov_url, e))?;
                total_entries +=
                    extract_gz_tar_verified(ov_stream, ov_name, ov_sha, target, on_progress)?;
            }
        }
    }
    Ok(total_entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cmdline_install_spec() {
        let cmd = "console=ttyS0 selftest=0 root=live init=/sbin/nilix-init nilix.install=glibc-workstation nilix.pkgs=gcc,rust,python nilix.disk=/dev/vda nilix.auto=1 nilix.mirror=http://10.0.2.2:8080/ nilix.hostname=devbox";
        let spec = parse_cmdline_install_spec(cmd).unwrap();
        assert_eq!(spec.profile.as_deref(), Some("glibc-workstation"));
        assert_eq!(
            spec.pkgs.as_deref(),
            Some(&["gcc".to_string(), "rust".to_string(), "python".to_string()][..])
        );
        assert_eq!(spec.disk.as_deref(), Some("/dev/vda"));
        assert!(spec.auto);
        assert_eq!(spec.mirror.as_deref(), Some("http://10.0.2.2:8080"));
        assert_eq!(spec.hostname.as_deref(), Some("devbox"));
    }

    #[test]
    fn test_parse_pkgs_none_and_resolution() {
        let none = parse_pkgs_csv("none").unwrap();
        assert!(none.is_empty());
        assert_eq!(
            resolve_effective_edition("glibc-workstation", Some(&none)),
            "glibc-base"
        );
        assert_eq!(
            resolve_effective_edition("glibc-workstation", None),
            "glibc-workstation"
        );
        assert_eq!(
            resolve_effective_edition("glibc-base", Some(&["x11".to_string()])),
            "glibc-x11"
        );
        assert_eq!(
            resolve_effective_edition(
                "glibc-base",
                Some(&["wayland".to_string(), "go".to_string()])
            ),
            "glibc-workstation"
        );
    }

    #[test]
    fn test_invalid_profile_and_component_rejected() {
        assert!(parse_cmdline_install_spec("nilix.install=unknown").is_err());
        assert!(parse_cmdline_install_spec("nilix.pkgs=gcc,invalidpkg").is_err());
    }
}
