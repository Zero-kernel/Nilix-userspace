//! Pure-Rust Ext2 (rev 1, 4 KiB blocks, FILETYPE) formatter verified by `e2fsck -fn`
//! and mountable directly by Nilix `Ext2Fs`.

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::gpt::generate_guid_v4;

const BLOCK_SIZE: u32 = 4096;
const INODE_SIZE: u16 = 128;
const BLOCKS_PER_GROUP: u32 = 32_768; // 8 * 4096 bits = 128 MiB per group
const DEFAULT_INODES_PER_GROUP: u32 = 2_048; // 64 blocks of 128-byte inodes per group
const LARGE_INODES_PER_GROUP: u32 = 4_096; // 128 blocks/group for >= 256 MiB GNU/glibc rootfs
const FIRST_NON_RESERVED_INO: u32 = 11;

fn choose_inodes_per_group(num_groups: u32) -> (u32, u32) {
    // Use 4,096 inodes/group (128 table blocks = 512 KiB/group) for 256 MiB..16 GiB
    // partitions so multi-language GNU/glibc workstation installs (34k+ inodes) fit
    // with ample headroom while staying within the 64 MiB kernel inode-table ceiling.
    let ipg = if (2..=128).contains(&num_groups) {
        LARGE_INODES_PER_GROUP
    } else {
        DEFAULT_INODES_PER_GROUP
    };
    let table_blocks = (ipg * INODE_SIZE as u32) / BLOCK_SIZE;
    (ipg, table_blocks)
}

const EXT2_SUPER_MAGIC: u16 = 0xEF53;
const EXT2_VALID_FS: u16 = 1;
const EXT2_ERRORS_CONTINUE: u16 = 1;
const EXT2_DYNAMIC_REV: u32 = 1;
const EXT3_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
const EXT2_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
const EXT2_FT_DIR: u8 = 2;

const EXT3_JOURNAL_INO: u32 = 8;
const JOURNAL_DATA_BLOCKS: u32 = 1024; // 4 MiB JBD2 internal journal (12 direct + 1012 single-indirect)
const JOURNAL_TOTAL_BLOCKS: u32 = JOURNAL_DATA_BLOCKS + 1; // +1 single-indirect block
const JBD2_MAGIC: u32 = 0xC03B_3998;
const JBD2_SUPERBLOCK_V2: u32 = 4;

fn set_bit(bitmap: &mut [u8], bit: usize) {
    bitmap[bit / 8] |= 1u8 << (bit % 8);
}

fn write_dir_entry(buf: &mut [u8], offset: usize, ino: u32, rec_len: u16, ft: u8, name: &[u8]) {
    buf[offset..offset + 4].copy_from_slice(&ino.to_le_bytes());
    buf[offset + 4..offset + 6].copy_from_slice(&rec_len.to_le_bytes());
    buf[offset + 6] = name.len() as u8;
    buf[offset + 7] = ft;
    buf[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
}

fn write_dir_inode(buf: &mut [u8], mode: u16, links: u16, now: u32, data_block: u32) {
    buf[0..2].copy_from_slice(&mode.to_le_bytes()); // i_mode
    buf[2..4].copy_from_slice(&0u16.to_le_bytes()); // i_uid
    buf[4..8].copy_from_slice(&BLOCK_SIZE.to_le_bytes()); // i_size
    buf[8..12].copy_from_slice(&now.to_le_bytes()); // i_atime
    buf[12..16].copy_from_slice(&now.to_le_bytes()); // i_ctime
    buf[16..20].copy_from_slice(&now.to_le_bytes()); // i_mtime
    buf[20..24].copy_from_slice(&0u32.to_le_bytes()); // i_dtime
    buf[24..26].copy_from_slice(&0u16.to_le_bytes()); // i_gid
    buf[26..28].copy_from_slice(&links.to_le_bytes()); // i_links_count
    buf[28..32].copy_from_slice(&(BLOCK_SIZE / 512).to_le_bytes()); // i_blocks (512B units)
    buf[40..44].copy_from_slice(&data_block.to_le_bytes()); // i_block[0]
}

fn write_group_desc(
    buf: &mut [u8],
    block_bitmap: u32,
    inode_bitmap: u32,
    inode_table: u32,
    free_blocks: u16,
    free_inodes: u16,
    used_dirs: u16,
) {
    buf[0..4].copy_from_slice(&block_bitmap.to_le_bytes());
    buf[4..8].copy_from_slice(&inode_bitmap.to_le_bytes());
    buf[8..12].copy_from_slice(&inode_table.to_le_bytes());
    buf[12..14].copy_from_slice(&free_blocks.to_le_bytes());
    buf[14..16].copy_from_slice(&free_inodes.to_le_bytes());
    buf[16..18].copy_from_slice(&used_dirs.to_le_bytes());
}

/// Maximum aggregate inode table size accepted by Nilix `Ext2Fs::read_super` (64 MiB).
const MAX_KERNEL_INODE_TABLE_BYTES: u64 = 64 * 1024 * 1024;

/// Validate Ext3 partition geometry against formatter and Nilix kernel limits
/// before writing GPT or touching any sector on disk.
fn validate_ext3_geometry_full(part_bytes: u64) -> io::Result<(u32, u32, u32, u32)> {
    let mut total_blocks = u32::try_from(part_bytes / BLOCK_SIZE as u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Ext3 volume exceeds 16 TiB"))?;
    if total_blocks < 2048 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Ext3 partition too small (need >= 8 MiB for metadata + 4 MiB JBD2 journal)",
        ));
    }

    let mut num_groups = total_blocks.div_ceil(BLOCKS_PER_GROUP);
    let (mut inodes_per_group, mut inode_table_blocks) = choose_inodes_per_group(num_groups);
    let bgdt_blocks = (num_groups * 32).div_ceil(BLOCK_SIZE);
    let min_group_blocks = 1 + bgdt_blocks + 2 + inode_table_blocks + 16;

    // Drop any runt trailing block group that cannot hold its metadata + minimum data blocks.
    let tail_blocks = total_blocks - (num_groups - 1) * BLOCKS_PER_GROUP;
    if num_groups > 1 && tail_blocks < min_group_blocks {
        num_groups -= 1;
        total_blocks = num_groups * BLOCKS_PER_GROUP;
        let pair = choose_inodes_per_group(num_groups);
        inodes_per_group = pair.0;
        inode_table_blocks = pair.1;
    }

    let inode_table_bytes = (num_groups as u64)
        .saturating_mul(inode_table_blocks as u64)
        .saturating_mul(BLOCK_SIZE as u64);
    if inode_table_bytes > MAX_KERNEL_INODE_TABLE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Ext3 root partition requires {} MiB of inode tables (exceeds Nilix kernel 64 MiB limit; max root size is 32 GiB)",
                inode_table_bytes / (1024 * 1024)
            ),
        ));
    }

    Ok((
        total_blocks,
        num_groups,
        inodes_per_group,
        inode_table_blocks,
    ))
}

/// Return conservative `(usable_4k_blocks, usable_inodes)` available on an
/// Ext3 filesystem formatted by [`format_ext2`] (after superblock, BGDT, bitmaps,
/// inode tables, root/lost+found, and the 4 MiB internal JBD2 journal).
pub fn usable_capacity(part_bytes: u64) -> io::Result<(u64, u64)> {
    let (total_blocks, num_groups, inodes_per_group, inode_table_blocks) =
        validate_ext3_geometry_full(part_bytes)?;
    let bgdt_blocks = (num_groups * 32).div_ceil(BLOCK_SIZE);
    let per_group_overhead = 1u64 + bgdt_blocks as u64 + 2 + inode_table_blocks as u64;
    let total_overhead = (num_groups as u64)
        .saturating_mul(per_group_overhead)
        .saturating_add(1024 + 1 + 2); // 4 MiB journal (1024) + indirect (1) + root/lost+found (2)
    let usable_blocks = (total_blocks as u64).saturating_sub(total_overhead);
    let usable_inodes = (num_groups as u64)
        .saturating_mul(inodes_per_group as u64)
        .saturating_sub(11);
    Ok((usable_blocks, usable_inodes))
}

/// Format a partition (or image file) of length `part_bytes` as Ext3 (4 KiB blocks,
/// 4 MiB internal JBD2 journal on inode 8).
pub fn format_ext2(part: &mut File, part_bytes: u64, label: &str) -> io::Result<()> {
    let (total_blocks, num_groups, inodes_per_group, inode_table_blocks) =
        validate_ext3_geometry_full(part_bytes)?;
    let bgdt_blocks = (num_groups * 32).div_ceil(BLOCK_SIZE);
    let total_inodes = num_groups * inodes_per_group;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(1_700_000_000);
    let fs_uuid = generate_guid_v4()?;

    // Precompute per-group layout and aggregate free counts.
    struct GroupInfo {
        start_blk: u32,
        blocks: u32,
        bb_blk: u32,
        ib_blk: u32,
        it_blk: u32,
        used_blocks: u32,
        free_blocks: u16,
        free_inodes: u16,
        used_dirs: u16,
    }

    let mut groups: Vec<GroupInfo> = Vec::with_capacity(num_groups as usize);
    let mut total_free_blocks: u32 = 0;
    let mut total_free_inodes: u32 = 0;

    for g in 0..num_groups {
        let start_blk = g * BLOCKS_PER_GROUP;
        let blocks = (total_blocks - start_blk).min(BLOCKS_PER_GROUP);
        let bb_blk = start_blk + 1 + bgdt_blocks;
        let ib_blk = bb_blk + 1;
        let it_blk = ib_blk + 1;
        let meta_blocks = 1 + bgdt_blocks + 2 + inode_table_blocks;
        let extra_data_blocks = if g == 0 { 2 + JOURNAL_TOTAL_BLOCKS } else { 0 }; // root dir + lost+found + JBD2 journal (1024 data + 1 indirect)
        let used_blocks = meta_blocks + extra_data_blocks;
        if used_blocks >= blocks {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Ext2 block group too small for metadata",
            ));
        }
        let free_blocks = (blocks - used_blocks) as u16;
        let (free_inodes, used_dirs) = if g == 0 {
            // Inodes 1..=10 reserved + inode 11 (/lost+found) allocated => 11 used.
            ((inodes_per_group - 11) as u16, 2u16)
        } else {
            (inodes_per_group as u16, 0u16)
        };
        total_free_blocks += free_blocks as u32;
        total_free_inodes += free_inodes as u32;
        groups.push(GroupInfo {
            start_blk,
            blocks,
            bb_blk,
            ib_blk,
            it_blk,
            used_blocks,
            free_blocks,
            free_inodes,
            used_dirs,
        });
    }

    // Build 1024-byte Ext2 superblock.
    let mut sb = [0u8; 1024];
    sb[0..4].copy_from_slice(&total_inodes.to_le_bytes()); // s_inodes_count
    sb[4..8].copy_from_slice(&total_blocks.to_le_bytes()); // s_blocks_count
    sb[8..12].copy_from_slice(&0u32.to_le_bytes()); // s_r_blocks_count
    sb[12..16].copy_from_slice(&total_free_blocks.to_le_bytes()); // s_free_blocks_count
    sb[16..20].copy_from_slice(&total_free_inodes.to_le_bytes()); // s_free_inodes_count
    sb[20..24].copy_from_slice(&0u32.to_le_bytes()); // s_first_data_block = 0 (4 KiB blocks)
    sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size = 2 (4096 B)
    sb[28..32].copy_from_slice(&2u32.to_le_bytes()); // s_log_frag_size = 2
    sb[32..36].copy_from_slice(&BLOCKS_PER_GROUP.to_le_bytes()); // s_blocks_per_group
    sb[36..40].copy_from_slice(&BLOCKS_PER_GROUP.to_le_bytes()); // s_frags_per_group
    sb[40..44].copy_from_slice(&inodes_per_group.to_le_bytes()); // s_inodes_per_group
    sb[44..48].copy_from_slice(&0u32.to_le_bytes()); // s_mtime
    sb[48..52].copy_from_slice(&now.to_le_bytes()); // s_wtime
    sb[52..54].copy_from_slice(&0u16.to_le_bytes()); // s_mnt_count
    sb[54..56].copy_from_slice(&0xFFFFu16.to_le_bytes()); // s_max_mnt_count (-1)
    sb[56..58].copy_from_slice(&EXT2_SUPER_MAGIC.to_le_bytes()); // s_magic
    sb[58..60].copy_from_slice(&EXT2_VALID_FS.to_le_bytes()); // s_state
    sb[60..62].copy_from_slice(&EXT2_ERRORS_CONTINUE.to_le_bytes()); // s_errors
    sb[62..64].copy_from_slice(&0u16.to_le_bytes()); // s_minor_rev_level
    sb[64..68].copy_from_slice(&now.to_le_bytes()); // s_lastcheck
    sb[68..72].copy_from_slice(&0u32.to_le_bytes()); // s_checkinterval
    sb[72..76].copy_from_slice(&0u32.to_le_bytes()); // s_creator_os (Linux)
    sb[76..80].copy_from_slice(&EXT2_DYNAMIC_REV.to_le_bytes()); // s_rev_level
    sb[80..82].copy_from_slice(&0u16.to_le_bytes()); // s_def_resuid
    sb[82..84].copy_from_slice(&0u16.to_le_bytes()); // s_def_resgid
    sb[84..88].copy_from_slice(&FIRST_NON_RESERVED_INO.to_le_bytes()); // s_first_ino
    sb[88..90].copy_from_slice(&INODE_SIZE.to_le_bytes()); // s_inode_size
    sb[92..96].copy_from_slice(&EXT3_FEATURE_COMPAT_HAS_JOURNAL.to_le_bytes()); // s_feature_compat
    sb[96..100].copy_from_slice(&EXT2_FEATURE_INCOMPAT_FILETYPE.to_le_bytes()); // s_feature_incompat
    sb[100..104].copy_from_slice(&0u32.to_le_bytes()); // s_feature_ro_compat
    sb[104..120].copy_from_slice(&fs_uuid); // s_uuid
    let label_bytes = label.as_bytes();
    let copy_len = label_bytes.len().min(16);
    sb[120..120 + copy_len].copy_from_slice(&label_bytes[..copy_len]); // s_volume_name
                                                                       // s_journal_uuid (208..224) stays zero for standard internal journal bound to s_uuid.
    sb[224..228].copy_from_slice(&EXT3_JOURNAL_INO.to_le_bytes()); // s_journal_inum = 8

    // Build Block Group Descriptor Table.
    let mut bgdt = vec![0u8; (bgdt_blocks * BLOCK_SIZE) as usize];
    for (idx, g) in groups.iter().enumerate() {
        let off = idx * 32;
        write_group_desc(
            &mut bgdt[off..off + 32],
            g.bb_blk,
            g.ib_blk,
            g.it_blk,
            g.free_blocks,
            g.free_inodes,
            g.used_dirs,
        );
    }

    let zero_block = [0u8; BLOCK_SIZE as usize];

    for (g_idx, g) in groups.iter().enumerate() {
        // 1. Superblock (group 0 at +1024 inside block 0; backup groups at +0 of start_blk).
        let mut sb_block = [0u8; BLOCK_SIZE as usize];
        let mut group_sb = sb;
        group_sb[90..92].copy_from_slice(&(g_idx as u16).to_le_bytes()); // s_block_group_nr
        if g_idx == 0 {
            sb_block[1024..2048].copy_from_slice(&group_sb);
        } else {
            sb_block[0..1024].copy_from_slice(&group_sb);
        }
        part.seek(SeekFrom::Start(g.start_blk as u64 * BLOCK_SIZE as u64))?;
        part.write_all(&sb_block)?;

        // 2. BGDT
        part.write_all(&bgdt)?;

        // 3. Block bitmap
        let mut bmap = [0u8; BLOCK_SIZE as usize];
        for b in 0..g.used_blocks as usize {
            set_bit(&mut bmap, b);
        }
        // Mark out-of-range bits beyond group's actual block count as used (e2fsck requirement).
        for b in (g.blocks as usize)..(BLOCKS_PER_GROUP as usize) {
            set_bit(&mut bmap, b);
        }
        part.write_all(&bmap)?;

        // 4. Inode bitmap
        let mut imap = [0u8; BLOCK_SIZE as usize];
        if g_idx == 0 {
            for bit in 0..11usize {
                set_bit(&mut imap, bit);
            }
        }
        for bit in (inodes_per_group as usize)..(BLOCK_SIZE as usize * 8) {
            set_bit(&mut imap, bit);
        }
        part.write_all(&imap)?;

        // 5. Inode table (zeroed; group 0 populates inode 2 `/`, inode 8 `.journal`, inode 11 `/lost+found`).
        if g_idx == 0 {
            let root_data_blk = g.it_blk + inode_table_blocks;
            let lf_data_blk = root_data_blk + 1;
            let journal_first_blk = lf_data_blk + 1;
            let journal_indirect_blk = journal_first_blk + JOURNAL_DATA_BLOCKS;

            let mut first_it_block = [0u8; BLOCK_SIZE as usize];
            // Inode 2 (index 1 => offset 128): `/`
            write_dir_inode(
                &mut first_it_block[128..256],
                0o040755,
                3,
                now,
                root_data_blk,
            );
            // Inode 8 (index 7 => offset 896): JBD2 internal journal
            {
                let j = &mut first_it_block[7 * 128..8 * 128];
                let journal_bytes = JOURNAL_DATA_BLOCKS * BLOCK_SIZE;
                j[0..2].copy_from_slice(&(0o100600u16).to_le_bytes()); // S_IFREG | 0600
                j[4..8].copy_from_slice(&journal_bytes.to_le_bytes()); // i_size
                j[8..12].copy_from_slice(&now.to_le_bytes()); // i_atime
                j[12..16].copy_from_slice(&now.to_le_bytes()); // i_ctime
                j[16..20].copy_from_slice(&now.to_le_bytes()); // i_mtime
                j[26..28].copy_from_slice(&1u16.to_le_bytes()); // i_links_count = 1
                j[28..32]
                    .copy_from_slice(&(JOURNAL_TOTAL_BLOCKS * (BLOCK_SIZE / 512)).to_le_bytes()); // i_blocks (512B units)
                for k in 0..12u32 {
                    let blk = journal_first_blk + k;
                    let off = 40 + (k as usize) * 4;
                    j[off..off + 4].copy_from_slice(&blk.to_le_bytes());
                }
                // i_block[12]: single-indirect block
                j[40 + 12 * 4..40 + 13 * 4].copy_from_slice(&journal_indirect_blk.to_le_bytes());
            }
            // Inode 11 (index 10 => offset 1280): `/lost+found`
            write_dir_inode(
                &mut first_it_block[10 * 128..11 * 128],
                0o040700,
                2,
                now,
                lf_data_blk,
            );
            part.write_all(&first_it_block)?;
            for _ in 1..inode_table_blocks {
                part.write_all(&zero_block)?;
            }

            // 6. Root directory data block (`.`, `..`, `lost+found`)
            let mut root_dir = [0u8; BLOCK_SIZE as usize];
            write_dir_entry(&mut root_dir, 0, 2, 12, EXT2_FT_DIR, b".");
            write_dir_entry(&mut root_dir, 12, 2, 12, EXT2_FT_DIR, b"..");
            write_dir_entry(
                &mut root_dir,
                24,
                11,
                (BLOCK_SIZE - 24) as u16,
                EXT2_FT_DIR,
                b"lost+found",
            );
            part.write_all(&root_dir)?;

            // 7. `/lost+found` data block (`.`, `..`)
            let mut lf_dir = [0u8; BLOCK_SIZE as usize];
            write_dir_entry(&mut lf_dir, 0, 11, 12, EXT2_FT_DIR, b".");
            write_dir_entry(
                &mut lf_dir,
                12,
                2,
                (BLOCK_SIZE - 12) as u16,
                EXT2_FT_DIR,
                b"..",
            );
            part.write_all(&lf_dir)?;

            // 8. JBD2 journal superblock (logical block 0) + 1023 zeroed log blocks
            let mut jsb = [0u8; BLOCK_SIZE as usize];
            jsb[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
            jsb[4..8].copy_from_slice(&JBD2_SUPERBLOCK_V2.to_be_bytes());
            jsb[8..12].copy_from_slice(&0u32.to_be_bytes()); // h_sequence
            jsb[12..16].copy_from_slice(&BLOCK_SIZE.to_be_bytes()); // s_blocksize
            jsb[16..20].copy_from_slice(&JOURNAL_DATA_BLOCKS.to_be_bytes()); // s_maxlen
            jsb[20..24].copy_from_slice(&1u32.to_be_bytes()); // s_first
            jsb[24..28].copy_from_slice(&1u32.to_be_bytes()); // s_sequence
            jsb[28..32].copy_from_slice(&0u32.to_be_bytes()); // s_start (clean)
            jsb[32..36].copy_from_slice(&0u32.to_be_bytes()); // s_errno
            jsb[36..40].copy_from_slice(&0u32.to_be_bytes()); // s_feature_compat
            jsb[40..44].copy_from_slice(&0u32.to_be_bytes()); // s_feature_incompat
            jsb[44..48].copy_from_slice(&0u32.to_be_bytes()); // s_feature_ro_compat
            jsb[48..64].copy_from_slice(&fs_uuid); // s_uuid (matches Ext3 s_uuid)
            jsb[64..68].copy_from_slice(&1u32.to_be_bytes()); // s_nr_users
            part.write_all(&jsb)?;

            let zero_64k = vec![0u8; 64 * 1024];
            let mut rem = (JOURNAL_DATA_BLOCKS as usize - 1) * BLOCK_SIZE as usize;
            while rem > 0 {
                let n = rem.min(zero_64k.len());
                part.write_all(&zero_64k[..n])?;
                rem -= n;
            }

            // 9. Journal single-indirect block (entries for logical blocks 12..1024)
            let mut ind = [0u8; BLOCK_SIZE as usize];
            for k in 12..JOURNAL_DATA_BLOCKS {
                let blk = journal_first_blk + k;
                let off = ((k - 12) as usize) * 4;
                ind[off..off + 4].copy_from_slice(&blk.to_le_bytes());
            }
            part.write_all(&ind)?;
        } else {
            for _ in 0..inode_table_blocks {
                part.write_all(&zero_block)?;
            }
        }
    }

    part.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn format_ext2_passes_host_e2fsck_single_and_multi_group() {
        for (tag, mb) in [("single", 64u64), ("multi", 160u64)] {
            let path = std::env::temp_dir().join(format!(
                "nilix-install-ext2-{}-{}.img",
                tag,
                std::process::id()
            ));
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            let sz = mb * 1024 * 1024;
            f.set_len(sz).unwrap();
            format_ext2(&mut f, sz, "NILIX_ROOT").expect("format_ext2");
            drop(f);

            if let Ok(status) = Command::new("e2fsck")
                .args(["-fn", path.to_str().unwrap()])
                .status()
            {
                assert!(
                    status.success(),
                    "e2fsck -fn failed for {} MiB ext2 image",
                    mb
                );
            }
            let _ = std::fs::remove_file(&path);
        }
    }
}
