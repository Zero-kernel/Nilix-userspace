//! Pure-Rust FAT32 formatter compatible with OVMF `FatDxe` and Nilix `Fat32Fs`.

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};

const SECTOR_SIZE: u32 = 512;
const RESERVED_SECTORS: u16 = 32;
const NUM_FATS: u8 = 2;
const FSINFO_SECTOR: u16 = 1;
const BACKUP_BOOT_SECTOR: u16 = 6;
const ROOT_CLUSTER: u32 = 2;

/// Choose the largest power-of-two sectors-per-cluster (up to 64 = 32 KiB)
/// that still yields `>= 65,525` data clusters (FAT32 spec), minimizing FAT
/// metadata overhead and maximizing sequential I/O throughput.
fn choose_sectors_per_cluster(total_sectors: u32) -> io::Result<u8> {
    let usable = total_sectors.saturating_sub(RESERVED_SECTORS as u32);
    for &spc in &[64u8, 32, 16, 8, 4, 2, 1] {
        // Account conservatively for both FAT copies (~1% overhead).
        let est_clusters = (usable as u64 * 98 / 100) / spc as u64;
        if (65_525..=0x0FFF_FFF0).contains(&est_clusters) {
            return Ok(spc);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "partition too small for spec-compliant FAT32 (need >= 33 MiB)",
    ))
}

/// Validate FAT32 partition geometry before writing anything to disk and
/// return `(usable_data_clusters, cluster_size_bytes)` (excluding the root cluster).
pub fn usable_data_clusters(part_bytes: u64) -> io::Result<(u64, u64)> {
    if !part_bytes.is_multiple_of(SECTOR_SIZE as u64) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FAT32 partition size not sector-aligned",
        ));
    }
    let total_sectors_u64 = part_bytes / SECTOR_SIZE as u64;
    let total_sectors = u32::try_from(total_sectors_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "FAT32 volume exceeds 2 TiB"))?;
    let spc = choose_sectors_per_cluster(total_sectors)?;
    let tmp1 = (total_sectors - RESERVED_SECTORS as u32) as u64;
    let tmp2 = (256u64 * spc as u64 + NUM_FATS as u64) / 2;
    let fat_size_sectors = tmp1.div_ceil(tmp2) as u32;
    let first_data_sector = RESERVED_SECTORS as u32 + NUM_FATS as u32 * fat_size_sectors;
    if first_data_sector >= total_sectors {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FAT32 geometry underflow",
        ));
    }
    let data_clusters = (total_sectors - first_data_sector) / spc as u32;
    if data_clusters < 65_525 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FAT32 cluster count below 65,525",
        ));
    }
    let cluster_bytes = u64::from(spc) * u64::from(SECTOR_SIZE);
    Ok((u64::from(data_clusters).saturating_sub(1), cluster_bytes))
}

/// Format a partition (or image file) of length `part_bytes` as FAT32.
pub fn format_fat32(part: &mut File, part_bytes: u64, label: &str) -> io::Result<()> {
    if !part_bytes.is_multiple_of(SECTOR_SIZE as u64) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FAT32 partition size not sector-aligned",
        ));
    }
    let total_sectors_u64 = part_bytes / SECTOR_SIZE as u64;
    let total_sectors = u32::try_from(total_sectors_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "FAT32 volume exceeds 2 TiB"))?;
    let spc = choose_sectors_per_cluster(total_sectors)?;

    // Exact FAT32 FAT size calculation (Microsoft FAT32 Spec):
    // tmp_val1 = total_sectors - reserved
    // tmp_val2 = (256 * spc + num_fats) / 2
    // fat_size = ceil(tmp_val1 / tmp_val2)
    let tmp1 = (total_sectors - RESERVED_SECTORS as u32) as u64;
    let tmp2 = (256u64 * spc as u64 + NUM_FATS as u64) / 2;
    let fat_size_sectors = tmp1.div_ceil(tmp2) as u32;

    let first_data_sector = RESERVED_SECTORS as u32 + NUM_FATS as u32 * fat_size_sectors;
    if first_data_sector >= total_sectors {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FAT32 geometry underflow",
        ));
    }
    let data_clusters = (total_sectors - first_data_sector) / spc as u32;
    if data_clusters < 65_525 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FAT32 cluster count below 65,525",
        ));
    }

    // Volume label padded to 11 uppercase ASCII chars
    let mut vol_label = [b' '; 11];
    for (i, b) in label.bytes().take(11).enumerate() {
        vol_label[i] = b.to_ascii_uppercase();
    }

    // 1. Boot Sector (BPB + Extended BPB)
    let mut boot = [0u8; 512];
    boot[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]); // jmp short + nop
    boot[3..11].copy_from_slice(b"NILIXFAT");
    boot[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    boot[13] = spc;
    boot[14..16].copy_from_slice(&RESERVED_SECTORS.to_le_bytes());
    boot[16] = NUM_FATS;
    boot[17..19].copy_from_slice(&0u16.to_le_bytes()); // RootEntCnt = 0 for FAT32
    boot[19..21].copy_from_slice(&0u16.to_le_bytes()); // TotSec16 = 0
    boot[21] = 0xF8; // Fixed disk media
    boot[22..24].copy_from_slice(&0u16.to_le_bytes()); // FATSz16 = 0
    boot[24..26].copy_from_slice(&63u16.to_le_bytes()); // SecPerTrk
    boot[26..28].copy_from_slice(&255u16.to_le_bytes()); // NumHeads
    boot[28..32].copy_from_slice(&0u32.to_le_bytes()); // HiddSec
    boot[32..36].copy_from_slice(&total_sectors.to_le_bytes());
    boot[36..40].copy_from_slice(&fat_size_sectors.to_le_bytes());
    boot[40..42].copy_from_slice(&0u16.to_le_bytes()); // ExtFlags
    boot[42..44].copy_from_slice(&0u16.to_le_bytes()); // FSVer = 0.0
    boot[44..48].copy_from_slice(&ROOT_CLUSTER.to_le_bytes());
    boot[48..50].copy_from_slice(&FSINFO_SECTOR.to_le_bytes());
    boot[50..52].copy_from_slice(&BACKUP_BOOT_SECTOR.to_le_bytes());
    boot[64] = 0x80; // DrvNum
    boot[66] = 0x29; // BootSig
    boot[67..71].copy_from_slice(&0x4E69_6C78u32.to_le_bytes()); // VolID
    boot[71..82].copy_from_slice(&vol_label);
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[510] = 0x55;
    boot[511] = 0xAA;

    // 2. FSInfo sector (sector 1 & backup sector 7)
    let mut fsinfo = [0u8; 512];
    fsinfo[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes()); // LeadSig
    fsinfo[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes()); // StrucSig
    let free_clusters = data_clusters.saturating_sub(1); // cluster 2 used by root dir
    fsinfo[488..492].copy_from_slice(&free_clusters.to_le_bytes());
    fsinfo[492..496].copy_from_slice(&3u32.to_le_bytes()); // Nxt_Free = 3
    fsinfo[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes()); // TrailSig

    // Zero reserved region (32 sectors = 16 KiB) and write primary + backup boot/fsinfo.
    let mut reserved_area = vec![0u8; RESERVED_SECTORS as usize * SECTOR_SIZE as usize];
    reserved_area[0..512].copy_from_slice(&boot);
    reserved_area[512..1024].copy_from_slice(&fsinfo);
    let b_off = BACKUP_BOOT_SECTOR as usize * SECTOR_SIZE as usize;
    reserved_area[b_off..b_off + 512].copy_from_slice(&boot);
    reserved_area[b_off + 512..b_off + 1024].copy_from_slice(&fsinfo);

    part.seek(SeekFrom::Start(0))?;
    part.write_all(&reserved_area)?;

    // 3. Write both FAT tables (zeroed except entries 0, 1, 2).
    let zero_chunk = vec![0u8; 64 * 1024];
    let mut first_fat_sector = [0u8; 512];
    first_fat_sector[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes()); // Media byte 0xF8
    first_fat_sector[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes()); // EOC
    first_fat_sector[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes()); // Root cluster 2 EOC

    let fat_bytes = fat_size_sectors as usize * SECTOR_SIZE as usize;
    for fat_idx in 0..NUM_FATS as u64 {
        let fat_off =
            (RESERVED_SECTORS as u64 + fat_idx * fat_size_sectors as u64) * SECTOR_SIZE as u64;
        part.seek(SeekFrom::Start(fat_off))?;
        part.write_all(&first_fat_sector)?;
        let mut rem = fat_bytes - 512;
        while rem > 0 {
            let n = rem.min(zero_chunk.len());
            part.write_all(&zero_chunk[..n])?;
            rem -= n;
        }
    }

    // 4. Write empty root directory cluster (cluster 2) with Volume Label entry.
    let mut root_cluster = vec![0u8; spc as usize * SECTOR_SIZE as usize];
    root_cluster[0..11].copy_from_slice(&vol_label);
    root_cluster[11] = 0x08; // ATTR_VOLUME_ID
    part.seek(SeekFrom::Start(
        first_data_sector as u64 * SECTOR_SIZE as u64,
    ))?;
    part.write_all(&root_cluster)?;
    part.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn format_fat32_36mb_creates_valid_bpb_and_fsinfo() {
        let path = std::env::temp_dir().join(format!(
            "nilix-install-fat32-test-{}.img",
            std::process::id()
        ));
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let _ = std::fs::remove_file(&path);
        let sz = 36 * 1024 * 1024u64;
        f.set_len(sz).unwrap();

        format_fat32(&mut f, sz, "NILIX_ESP").expect("format fat32");

        let mut bpb = [0u8; 512];
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut bpb).unwrap();
        assert_eq!(&bpb[82..90], b"FAT32   ");
        assert_eq!(bpb[510], 0x55);
        assert_eq!(bpb[511], 0xAA);
        assert_eq!(u32::from_le_bytes(bpb[44..48].try_into().unwrap()), 2);
    }
}
