//! Streaming POSIX USTAR / GNU TAR extractor with strict root-confinement.
//!
//! Supports regular files, directories, symlinks, hardlinks, GNU LongName (`L`),
//! GNU LongLink (`K`), and PAX extended headers (`x`/`g`) for `path`/`linkpath`/`size`.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

fn invalid_tar(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn parse_octal_or_base256(field: &[u8]) -> io::Result<u64> {
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        // GNU base-256 encoding: bit 6 is the sign bit (reject negative values).
        if (field[0] & 0x40) != 0 {
            return Err(invalid_tar("negative GNU base-256 tar numeric field"));
        }
        let mut val = (field[0] & 0x7F) as u64;
        for &b in &field[1..] {
            if (val >> 56) != 0 {
                return Err(invalid_tar("GNU base-256 tar numeric field exceeds u64"));
            }
            val = (val << 8) | (b as u64);
        }
        return Ok(val);
    }
    let s = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let text = std::str::from_utf8(&s)
        .map_err(|_| invalid_tar("non-UTF-8 numeric tar field"))?
        .trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8).map_err(|_| invalid_tar(format!("invalid octal '{}'", text)))
}

fn parse_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn verify_header_checksum(hdr: &[u8; 512]) -> io::Result<()> {
    let expected = parse_octal_or_base256(&hdr[148..156])?;
    let mut sum = 0u64;
    for (i, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&i) {
            sum += b' ' as u64;
        } else {
            sum += b as u64;
        }
    }
    if sum != expected {
        return Err(invalid_tar(format!(
            "tar header checksum mismatch (expected {}, got {})",
            expected, sum
        )));
    }
    Ok(())
}

/// Normalize a relative archive entry path and guarantee it cannot escape `dst_root`.
fn safe_join_rel(dst_root: &Path, raw_name: &str) -> io::Result<Option<PathBuf>> {
    let trimmed = raw_name.trim_start_matches('/');
    let mut rel = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => rel.push(part),
            Component::ParentDir => {
                return Err(invalid_tar(format!(
                    "refusing tar path traversal entry '{}'",
                    raw_name
                )));
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    if rel.as_os_str().is_empty() {
        return Ok(None);
    }
    // Verify no intermediate directory component under `dst_root` is a symlink
    // that could redirect extraction outside `dst_root`.
    let mut cur = dst_root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for comp in &comps[..comps.len().saturating_sub(1)] {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(invalid_tar(format!(
                    "refusing extraction through symlink parent '{}'",
                    cur.display()
                )));
            }
        }
    }
    Ok(Some(dst_root.join(rel)))
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<String>, Option<u64>) {
    let mut path = None;
    let mut linkpath = None;
    let mut size = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = match std::str::from_utf8(&data[pos..pos + sp]) {
            Ok(s) => s,
            Err(_) => break,
        };
        let rec_len: usize = match len_str.parse::<usize>() {
            Ok(v) if v > sp + 1 && pos.checked_add(v).is_some_and(|end| end <= data.len()) => v,
            _ => break,
        };
        let rec = &data[pos + sp + 1..pos + rec_len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            let k = &rec[..eq];
            let v = &rec[eq + 1..];
            if k == b"path" {
                path = Some(String::from_utf8_lossy(v).into_owned());
            } else if k == b"linkpath" {
                linkpath = Some(String::from_utf8_lossy(v).into_owned());
            } else if k == b"size" {
                if let Ok(s) = std::str::from_utf8(v) {
                    if let Ok(n) = s.parse::<u64>() {
                        size = Some(n);
                    }
                }
            }
        }
        pos += rec_len;
    }
    (path, linkpath, size)
}

fn read_retry<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut off = 0usize;
    while off < buf.len() {
        let n = read_retry(reader, &mut buf[off..])?;
        if n == 0 {
            if off == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated tar archive",
            ));
        }
        off += n;
    }
    Ok(true)
}

fn skip_exact<R: Read>(reader: &mut R, mut remaining: u64, scratch: &mut [u8]) -> io::Result<()> {
    while remaining > 0 {
        let want = (remaining as usize).min(scratch.len());
        let n = read_retry(reader, &mut scratch[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF skipping tar payload/padding",
            ));
        }
        remaining -= n as u64;
    }
    Ok(())
}

fn remove_existing_non_dir_or_all(dst: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                fs::remove_dir_all(dst)?;
            } else {
                fs::remove_file(dst)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub struct ExtractStats {
    pub entries: usize,
    pub bytes: u64,
}

/// Extract a streaming TAR archive into `dst_root`, reporting progress every
/// 500 entries.
#[cfg(test)]
pub fn extract_tar<R: Read>(reader: &mut R, dst_root: &Path) -> io::Result<ExtractStats> {
    extract_tar_with_progress(reader, dst_root, &mut |_, _| {})
}

/// Extract a streaming TAR archive into `dst_root`, invoking `on_progress`
/// periodically with `(entries, uncompressed_bytes)`.
pub fn extract_tar_with_progress<R: Read>(
    reader: &mut R,
    dst_root: &Path,
    on_progress: &mut dyn FnMut(usize, u64),
) -> io::Result<ExtractStats> {
    let mut hdr = [0u8; 512];
    let mut scratch = vec![0u8; 262_144];
    let mut next_long_name: Option<String> = None;
    let mut next_long_link: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut stats = ExtractStats {
        entries: 0,
        bytes: 0,
    };
    let mut last_progress_bytes = 0u64;
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    let mut last_parent: Option<PathBuf> = None;

    loop {
        if !read_exact_or_eof(reader, &mut hdr)? {
            break;
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        verify_header_checksum(&hdr)?;

        let typeflag = hdr[156];
        let mode = (parse_octal_or_base256(&hdr[100..108])? as u32) & 0o7777;
        let hdr_size = parse_octal_or_base256(&hdr[124..136])?;

        // GNU long name / long link / PAX extended headers always use their own
        // header size (never consuming a pending PAX `next_pax_size`).
        if typeflag == b'L' || typeflag == b'K' || typeflag == b'x' || typeflag == b'g' {
            if hdr_size > 1024 * 1024 {
                return Err(invalid_tar("oversized tar metadata header"));
            }
            let pad = (512 - (hdr_size % 512)) % 512;
            let mut meta_buf = vec![0u8; hdr_size as usize];
            if !meta_buf.is_empty() && !read_exact_or_eof(reader, &mut meta_buf)? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated tar metadata payload",
                ));
            }
            skip_exact(reader, pad, &mut scratch)?;
            match typeflag {
                b'L' => {
                    next_long_name = Some(parse_cstr(&meta_buf));
                }
                b'K' => {
                    next_long_link = Some(parse_cstr(&meta_buf));
                }
                b'x' => {
                    let (p, lp, sz) = parse_pax_records(&meta_buf);
                    if p.is_some() {
                        next_long_name = p;
                    }
                    if lp.is_some() {
                        next_long_link = lp;
                    }
                    if sz.is_some() {
                        next_pax_size = sz;
                    }
                }
                _ => {}
            }
            continue;
        }

        let size = next_pax_size.take().unwrap_or(hdr_size);
        let pad = (512 - (size % 512)) % 512;
        let total_skip = size
            .checked_add(pad)
            .ok_or_else(|| invalid_tar("tar entry size + padding overflow"))?;

        let name = if let Some(long) = next_long_name.take() {
            long
        } else {
            let prefix = parse_cstr(&hdr[345..500]);
            let base = parse_cstr(&hdr[0..100]);
            if !prefix.is_empty() {
                format!("{}/{}", prefix, base)
            } else {
                base
            }
        };
        let linkname = next_long_link
            .take()
            .unwrap_or_else(|| parse_cstr(&hdr[157..257]));

        let Some(dst) = safe_join_rel(dst_root, &name)? else {
            skip_exact(reader, total_skip, &mut scratch)?;
            continue;
        };

        match typeflag {
            b'5' => {
                // Directory: keep owner-writable during extraction, restore final mode at end.
                match fs::symlink_metadata(&dst) {
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(_) => fs::remove_file(&dst)?,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                fs::create_dir_all(&dst)?;
                let final_mode = if mode == 0 { 0o755 } else { mode };
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(final_mode | 0o700));
                dir_modes.push((dst, final_mode));
                skip_exact(reader, total_skip, &mut scratch)?;
            }
            b'0' | 0 => {
                // Regular file: remove any pre-existing entry and open with O_CREAT|O_EXCL
                // (`create_new`) so a trailing symlink can never be followed outside `dst_root`.
                if let Some(parent) = dst.parent() {
                    if last_parent.as_deref() != Some(parent) {
                        fs::create_dir_all(parent)?;
                        last_parent = Some(parent.to_path_buf());
                    }
                }
                remove_existing_non_dir_or_all(&dst)?;
                let file_mode = if mode == 0 { 0o644 } else { mode };
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(file_mode)
                    .open(&dst)?;
                let mut rem = size;
                while rem > 0 {
                    let want = (rem as usize).min(scratch.len());
                    let n = read_retry(reader, &mut scratch[..want])?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("truncated file payload for '{}'", name),
                        ));
                    }
                    out.write_all(&scratch[..n])?;
                    rem -= n as u64;
                }
                drop(out);
                if (file_mode & 0o7022) != 0 {
                    // Preserve setuid/setgid/sticky or group/other write bits masked by umask.
                    let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(file_mode));
                }
                skip_exact(reader, pad, &mut scratch)?;
                stats.bytes += size;
            }
            b'2' => {
                // Symlink
                if let Some(parent) = dst.parent() {
                    if last_parent.as_deref() != Some(parent) {
                        fs::create_dir_all(parent)?;
                        last_parent = Some(parent.to_path_buf());
                    }
                }
                remove_existing_non_dir_or_all(&dst)?;
                symlink(&linkname, &dst)?;
                skip_exact(reader, total_skip, &mut scratch)?;
            }
            b'1' => {
                // Hardlink (target must be a non-symlink regular file confined inside `dst_root`).
                let Some(target_path) = safe_join_rel(dst_root, &linkname)? else {
                    return Err(invalid_tar(format!(
                        "invalid empty hardlink target for '{}'",
                        name
                    )));
                };
                let target_meta = fs::symlink_metadata(&target_path).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "hardlink target '{}' missing for '{}': {}",
                            linkname, name, e
                        ),
                    )
                })?;
                if target_meta.file_type().is_symlink() || !target_meta.file_type().is_file() {
                    return Err(invalid_tar(format!(
                        "refusing hardlink '{}' to non-regular/symlink target '{}'",
                        name, linkname
                    )));
                }
                if let Some(parent) = dst.parent() {
                    if last_parent.as_deref() != Some(parent) {
                        fs::create_dir_all(parent)?;
                        last_parent = Some(parent.to_path_buf());
                    }
                }
                remove_existing_non_dir_or_all(&dst)?;
                if let Err(link_err) = fs::hard_link(&target_path, &dst) {
                    // Verified regular-file fallback copy (target already confirmed non-symlink).
                    let mut src_f = fs::File::open(&target_path)?;
                    let mut dst_f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(target_meta.permissions().mode() & 0o7777)
                        .open(&dst)
                        .map_err(|copy_err| {
                            io::Error::new(
                                copy_err.kind(),
                                format!(
                                    "hardlink failed ({}) and copy fallback failed ({}) for '{}'",
                                    link_err, copy_err, name
                                ),
                            )
                        })?;
                    io::copy(&mut src_f, &mut dst_f)?;
                }
                skip_exact(reader, total_skip, &mut scratch)?;
            }
            _ => {
                // Skip device nodes, FIFOs, or unknown extension types safely.
                skip_exact(reader, total_skip, &mut scratch)?;
            }
        }

        stats.entries += 1;
        if stats.entries.is_multiple_of(25)
            || stats.bytes.saturating_sub(last_progress_bytes) >= 4 * 1024 * 1024
        {
            last_progress_bytes = stats.bytes;
            on_progress(stats.entries, stats.bytes);
        }
        if stats.entries.is_multiple_of(500) {
            println!(
                "[nilix-install]       extracted {} entries ({} MiB)...",
                stats.entries,
                stats.bytes / (1024 * 1024)
            );
            let _ = io::stdout().flush();
        }
    }
    on_progress(stats.entries, stats.bytes);

    // Apply exact directory permissions in reverse (deepest-first) order.
    // Walk EVERY path component from `dst_root` through the target directory via
    // `symlink_metadata` so neither an intermediate parent nor the final entry
    // replaced by a later symlink can ever redirect `chmod(2)` outside `dst_root`.
    for (dir, mode) in dir_modes.into_iter().rev() {
        if mode != 0o755 {
            if let Ok(rel) = dir.strip_prefix(dst_root) {
                let mut cur = dst_root.to_path_buf();
                let mut all_real_dirs = true;
                for comp in rel.components() {
                    cur.push(comp);
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {
                        }
                        _ => {
                            all_real_dirs = false;
                            break;
                        }
                    }
                }
                if all_real_dirs {
                    let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(mode));
                }
            }
        }
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::process::Command;

    #[test]
    fn test_extract_tar_files_symlinks_longnames_and_reject_traversal() {
        let base = std::env::temp_dir().join(format!("nilix-tar-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        fs::create_dir_all(src.join("usr/bin")).unwrap();
        fs::create_dir_all(&dst).unwrap();

        fs::write(src.join("usr/bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(src.join("usr/bin/hello"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("hello", src.join("usr/bin/hello-link")).unwrap();

        // Long filename > 100 chars to exercise GNU LongName (`L`).
        let long_dir = format!("a/{}/{}", "x".repeat(60), "y".repeat(60));
        fs::create_dir_all(src.join(&long_dir)).unwrap();
        fs::write(src.join(&long_dir).join("deep.txt"), b"deep-ok").unwrap();

        let tar_path = base.join("test.tar");
        let st = Command::new("tar")
            .args([
                "-cf",
                tar_path.to_str().unwrap(),
                "-C",
                src.to_str().unwrap(),
                ".",
            ])
            .status()
            .expect("run tar");
        assert!(st.success());

        let mut f = File::open(&tar_path).unwrap();
        let stats = extract_tar(&mut f, &dst).unwrap();
        assert!(stats.entries >= 4);
        assert_eq!(
            fs::read(dst.join("usr/bin/hello")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );
        assert_eq!(
            fs::read_link(dst.join("usr/bin/hello-link")).unwrap(),
            PathBuf::from("hello")
        );
        assert_eq!(
            fs::read(dst.join(&long_dir).join("deep.txt")).unwrap(),
            b"deep-ok"
        );

        // Path traversal must be rejected.
        assert!(safe_join_rel(&dst, "../etc/passwd").is_err());

        // Base-256 negative & overflow values must be rejected.
        assert!(parse_octal_or_base256(&[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(parse_octal_or_base256(&[0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert_eq!(
            parse_octal_or_base256(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00]).unwrap(),
            256
        );

        let _ = fs::remove_dir_all(&base);
    }
}
