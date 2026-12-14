//! Pure-Rust Protective MBR + Primary/Backup UEFI GPT writer.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

const SECTOR_SIZE: u64 = 512;
const GPT_NUM_ENTRIES: u32 = 128;
const GPT_ENTRY_SIZE: u32 = 128;
const GPT_TABLE_SECTORS: u64 = (GPT_NUM_ENTRIES as u64 * GPT_ENTRY_SIZE as u64) / SECTOR_SIZE; // 32

/// EFI System Partition Type GUID: C12A7328-F81F-11D2-BA4B-00A0C93EC93B (mixed-endian).
const GUID_TYPE_ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Linux x86-64 Root Partition Type GUID: 4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709 (mixed-endian).
const GUID_TYPE_LINUX_ROOT_X86_64: [u8; 16] = [
    0xE3, 0xBC, 0x68, 0x4F, 0xCD, 0xE8, 0xB1, 0x4D, 0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84, 0xB7, 0x09,
];

#[derive(Debug, Clone)]
pub struct GptLayout {
    pub esp_start_lba: u64,
    pub esp_sectors: u64,
    pub esp_guid: [u8; 16],
    pub root_start_lba: u64,
    pub root_sectors: u64,
    pub root_guid: [u8; 16],
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// Generate a random RFC 4122 v4 GUID encoded in UEFI/GPT mixed-endian layout.
pub fn generate_guid_v4() -> io::Result<[u8; 16]> {
    let mut raw = [0u8; 16];
    let mut rng = File::open("/dev/urandom")?;
    rng.read_exact(&mut raw)?;
    // Set RFC 4122 version 4 and variant bits in mixed-endian fields:
    // time_hi_and_version is bytes [6..8] LE -> high nibble of byte 7 is version.
    raw[7] = (raw[7] & 0x0F) | 0x40;
    // clock_seq_hi_and_reserved is byte 8 -> top two bits 10b.
    raw[8] = (raw[8] & 0x3F) | 0x80;
    Ok(raw)
}

/// Format a raw 16-byte UEFI/GPT mixed-endian GUID into lowercase RFC 4122 string.
pub fn format_guid(raw: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let order: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut out = String::with_capacity(36);
    for (pos, &idx) in order.iter().enumerate() {
        if matches!(pos, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let b = raw[idx];
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn write_utf16le_name(dst: &mut [u8], name: &str) {
    for (i, unit) in name.encode_utf16().enumerate() {
        let off = i * 2;
        if off + 2 > dst.len() {
            break;
        }
        dst[off..off + 2].copy_from_slice(&unit.to_le_bytes());
    }
}

fn build_gpt_header(
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: &[u8; 16],
    entries_lba: u64,
    entries_crc: u32,
) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // Revision 1.0
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes()); // Header size
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&GPT_NUM_ENTRIES.to_le_bytes());
    hdr[84..88].copy_from_slice(&GPT_ENTRY_SIZE.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&hdr[..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    hdr
}

/// Compute planned `(esp_bytes, root_bytes)` without writing to disk so the
/// installer can validate both filesystems before touching LBA 0.
pub fn plan_gpt_sizes(total_bytes: u64, esp_mb: u64) -> io::Result<(u64, u64)> {
    if !total_bytes.is_multiple_of(SECTOR_SIZE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "disk size is not a multiple of 512 bytes",
        ));
    }
    let total_sectors = total_bytes / SECTOR_SIZE;
    let esp_sectors = esp_mb
        .checked_mul(1024 * 1024 / SECTOR_SIZE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ESP size overflow"))?;
    // Minimum 36 MiB ESP (for valid FAT32) + >= 16 MiB root + GPT headers/alignment.
    if esp_mb < 36 || total_sectors < 2048 + esp_sectors + 32768 + 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target disk too small (need >= 64 MiB with >= 36 MiB ESP)",
        ));
    }
    let backup_entries_lba: u64 = total_sectors - 1 - GPT_TABLE_SECTORS;
    let last_usable_lba: u64 = backup_entries_lba - 1;
    let esp_start_lba: u64 = 2048;
    let esp_end_lba: u64 = esp_start_lba + esp_sectors - 1;
    let root_start_lba: u64 = esp_end_lba + 1;
    if last_usable_lba <= root_start_lba {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no usable sectors left for root partition",
        ));
    }
    let root_sectors = last_usable_lba - root_start_lba + 1;
    Ok((esp_sectors * SECTOR_SIZE, root_sectors * SECTOR_SIZE))
}

/// Write Protective MBR + Primary/Backup GPT with:
/// - Partition 1: `esp_mb` MiB EFI System Partition (1 MiB aligned)
/// - Partition 2: remaining space Linux x86-64 Root Partition (1 MiB aligned)
pub fn write_gpt_layout(disk: &mut File, total_bytes: u64, esp_mb: u64) -> io::Result<GptLayout> {
    if !total_bytes.is_multiple_of(SECTOR_SIZE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "disk size is not a multiple of 512 bytes",
        ));
    }
    let total_sectors = total_bytes / SECTOR_SIZE;
    let esp_sectors = esp_mb
        .checked_mul(1024 * 1024 / SECTOR_SIZE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ESP size overflow"))?;
    // Minimum 36 MiB ESP (for valid FAT32) + >= 16 MiB root + GPT headers/alignment.
    if esp_mb < 36 || total_sectors < 2048 + esp_sectors + 32768 + 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target disk too small (need >= 64 MiB with >= 36 MiB ESP)",
        ));
    }

    let first_usable_lba: u64 = 2 + GPT_TABLE_SECTORS; // 34
    let backup_entries_lba: u64 = total_sectors - 1 - GPT_TABLE_SECTORS;
    let last_usable_lba: u64 = backup_entries_lba - 1;

    let esp_start_lba: u64 = 2048; // 1 MiB aligned
    let esp_end_lba: u64 = esp_start_lba + esp_sectors - 1;
    let root_start_lba: u64 = esp_end_lba + 1;
    let root_end_lba: u64 = last_usable_lba;
    if root_end_lba <= root_start_lba {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no usable sectors left for root partition",
        ));
    }
    let root_sectors = root_end_lba - root_start_lba + 1;

    let disk_guid = generate_guid_v4()?;
    let esp_guid = generate_guid_v4()?;
    let root_guid = generate_guid_v4()?;

    // 1. Protective MBR (LBA 0)
    let mut mbr = [0u8; 512];
    let p0 = &mut mbr[446..462];
    p0[0] = 0x00;
    p0[1] = 0x00;
    p0[2] = 0x02;
    p0[3] = 0x00;
    p0[4] = 0xEE; // GPT Protective MBR
    p0[5] = 0xFF;
    p0[6] = 0xFF;
    p0[7] = 0xFF;
    p0[8..12].copy_from_slice(&1u32.to_le_bytes());
    let pmbr_sectors = (total_sectors - 1).min(u32::MAX as u64) as u32;
    p0[12..16].copy_from_slice(&pmbr_sectors.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    // 2. Partition Entry Array (128 * 128 B = 16 KiB)
    let mut entries = vec![0u8; (GPT_NUM_ENTRIES * GPT_ENTRY_SIZE) as usize];
    // Entry 0: EFI System Partition
    {
        let e = &mut entries[0..128];
        e[0..16].copy_from_slice(&GUID_TYPE_ESP);
        e[16..32].copy_from_slice(&esp_guid);
        e[32..40].copy_from_slice(&esp_start_lba.to_le_bytes());
        e[40..48].copy_from_slice(&esp_end_lba.to_le_bytes());
        e[48..56].copy_from_slice(&0u64.to_le_bytes());
        write_utf16le_name(&mut e[56..128], "Nilix EFI System");
    }
    // Entry 1: Linux Root Partition
    {
        let e = &mut entries[128..256];
        e[0..16].copy_from_slice(&GUID_TYPE_LINUX_ROOT_X86_64);
        e[16..32].copy_from_slice(&root_guid);
        e[32..40].copy_from_slice(&root_start_lba.to_le_bytes());
        e[40..48].copy_from_slice(&root_end_lba.to_le_bytes());
        e[48..56].copy_from_slice(&0u64.to_le_bytes());
        write_utf16le_name(&mut e[56..128], "Nilix Root");
    }

    let entries_crc = crc32_ieee(&entries);
    let primary_hdr = build_gpt_header(
        1,
        total_sectors - 1,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        2,
        entries_crc,
    );
    let backup_hdr = build_gpt_header(
        total_sectors - 1,
        1,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        backup_entries_lba,
        entries_crc,
    );

    // Write Protective MBR + Primary Header + Primary Entries
    disk.seek(SeekFrom::Start(0))?;
    disk.write_all(&mbr)?;
    disk.write_all(&primary_hdr)?;
    disk.write_all(&entries)?;

    // Write Backup Entries + Backup Header
    disk.seek(SeekFrom::Start(backup_entries_lba * SECTOR_SIZE))?;
    disk.write_all(&entries)?;
    disk.write_all(&backup_hdr)?;
    disk.sync_all()?;

    Ok(GptLayout {
        esp_start_lba,
        esp_sectors,
        esp_guid,
        root_start_lba,
        root_sectors,
        root_guid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpt_format_guid_matches_esp_uuid() {
        assert_eq!(
            format_guid(&GUID_TYPE_ESP),
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        );
    }

    #[test]
    fn gpt_write_produces_valid_primary_and_backup_crc() {
        let mut f = tempfile_for_test(96 * 1024 * 1024);
        let layout = write_gpt_layout(&mut f, 96 * 1024 * 1024, 36).expect("write gpt");
        assert_eq!(layout.esp_start_lba, 2048);
        assert_eq!(layout.esp_sectors, 36 * 2048);
        assert!(layout.root_sectors > 32768);

        let mut hdr = [0u8; 512];
        f.seek(SeekFrom::Start(512)).unwrap();
        f.read_exact(&mut hdr).unwrap();
        assert_eq!(&hdr[0..8], b"EFI PART");
        let saved_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        hdr[16..20].fill(0);
        assert_eq!(crc32_ieee(&hdr[..92]), saved_crc);
    }

    fn tempfile_for_test(size: u64) -> File {
        let path =
            std::env::temp_dir().join(format!("nilix-install-gpt-test-{}.img", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let _ = std::fs::remove_file(&path);
        f.set_len(size).unwrap();
        f
    }
}
