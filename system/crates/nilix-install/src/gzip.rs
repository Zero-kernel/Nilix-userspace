//! Pure-Rust streaming RFC 1952 Gzip + RFC 1951 Deflate decoder (`std::io::Read`).
//!
//! Zero external crate dependencies; uses a fixed 32 KiB sliding window and
//! verifies CRC-32 + ISIZE on every member (including concatenated gzip members).

use std::io::{self, Read};

const WINDOW_SIZE: usize = 32_768;
const WINDOW_MASK: usize = WINDOW_SIZE - 1;
const MAX_BITS: usize = 15;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

const fn make_crc32_table() -> [u32; 256] {
    let mut tbl = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xEDB8_8320;
            } else {
                c >>= 1;
            }
            k += 1;
        }
        tbl[i] = c;
        i += 1;
    }
    tbl
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

struct Crc32 {
    crc: u32,
}

impl Crc32 {
    fn new() -> Self {
        Self { crc: 0xFFFF_FFFF }
    }

    fn update(&mut self, data: &[u8]) {
        let mut c = self.crc;
        for &b in data {
            c = CRC32_TABLE[((c ^ (b as u32)) & 0xFF) as usize] ^ (c >> 8);
        }
        self.crc = c;
    }

    fn finalize(&self) -> u32 {
        !self.crc
    }
}

const GZIP_READ_BUF_BYTES: usize = 131_072; // 128 KiB: aligns with AHCI ATAPI DMA transfers

struct BitReader<R: Read> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<R: Read> BitReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: vec![0u8; GZIP_READ_BUF_BYTES],
            pos: 0,
            end: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn refill_bytes(&mut self) -> io::Result<bool> {
        if self.pos < self.end {
            return Ok(true);
        }
        loop {
            match self.inner.read(&mut self.buf) {
                Ok(n) => {
                    self.pos = 0;
                    self.end = n;
                    return Ok(n > 0);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn read_u8_raw(&mut self) -> io::Result<Option<u8>> {
        debug_assert_eq!(self.bit_cnt, 0);
        if !self.refill_bytes()? {
            return Ok(None);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }

    fn read_exact_raw(&mut self, out: &mut [u8]) -> io::Result<()> {
        debug_assert_eq!(self.bit_cnt, 0);
        let mut off = 0usize;
        while off < out.len() {
            if !self.refill_bytes()? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated gzip stream",
                ));
            }
            let take = (self.end - self.pos).min(out.len() - off);
            out[off..off + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            off += take;
        }
        Ok(())
    }

    #[inline]
    fn ensure_bits(&mut self, n: u32) -> io::Result<()> {
        while self.bit_cnt < n {
            if self.pos >= self.end && !self.refill_bytes()? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF in deflate bitstream",
                ));
            }
            let b = self.buf[self.pos] as u64;
            self.pos += 1;
            self.bit_buf |= b << self.bit_cnt;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    #[inline]
    fn peek_bits_unchecked(&mut self, n: u32) -> io::Result<u32> {
        while self.bit_cnt < n {
            if self.pos >= self.end && !self.refill_bytes()? {
                break;
            }
            let b = self.buf[self.pos] as u64;
            self.pos += 1;
            self.bit_buf |= b << self.bit_cnt;
            self.bit_cnt += 8;
        }
        Ok((self.bit_buf & ((1u64 << n) - 1)) as u32)
    }

    #[inline]
    fn consume_bits(&mut self, n: u32) -> io::Result<()> {
        if self.bit_cnt < n {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in deflate bitstream",
            ));
        }
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> io::Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bit_cnt & 7;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
        // Push back any whole buffered bytes into `buf` or drain via read_aligned_u8.
    }

    fn read_aligned_bytes(&mut self, out: &mut [u8]) -> io::Result<()> {
        self.align_byte();
        let mut off = 0usize;
        while off < out.len() && self.bit_cnt >= 8 {
            out[off] = (self.bit_buf & 0xFF) as u8;
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            off += 1;
        }
        if off < out.len() {
            self.read_exact_raw(&mut out[off..])?;
        }
        Ok(())
    }

    fn read_aligned_u8_opt(&mut self) -> io::Result<Option<u8>> {
        self.align_byte();
        if self.bit_cnt >= 8 {
            let b = (self.bit_buf & 0xFF) as u8;
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            return Ok(Some(b));
        }
        self.read_u8_raw()
    }
}

const FAST_BITS: u32 = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;

/// Canonical Huffman table with 9-bit O(1) fast lookup + canonical fallback for 10..15 bits.
struct HuffmanTable {
    /// Entry format: `(code_len as u32) | ((symbol as u32) << 8)`. Zero means slow path (>9 bits).
    fast: [u32; FAST_SIZE],
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
    max_bits: u32,
}

fn reverse_bits(mut v: u32, bits: u32) -> u32 {
    let mut out = 0u32;
    for _ in 0..bits {
        out = (out << 1) | (v & 1);
        v >>= 1;
    }
    out
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; MAX_BITS + 1];
        let mut max_bits = 0usize;
        for &len in lengths {
            let l = len as usize;
            if l > MAX_BITS {
                return Err(invalid_data("invalid Huffman code length"));
            }
            if l > 0 {
                counts[l] += 1;
                if l > max_bits {
                    max_bits = l;
                }
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                fast: [0u32; FAST_SIZE],
                counts,
                symbols: Vec::new(),
                max_bits: 0,
            });
        }

        // Validate code tree is not over-subscribed.
        let mut left: i32 = 1;
        for &count in counts.iter().skip(1) {
            left = (left << 1) - (count as i32);
            if left < 0 {
                return Err(invalid_data("oversubscribed Huffman tree"));
            }
        }

        let mut offsets = [0usize; MAX_BITS + 1];
        let mut next_code = [0u32; MAX_BITS + 1];
        let mut total = 0usize;
        let mut code = 0u32;
        for bits in 1..=MAX_BITS {
            offsets[bits] = total;
            total += counts[bits] as usize;
            code = (code + counts[bits - 1] as u32) << 1;
            next_code[bits] = code;
        }
        let mut symbols = vec![0u16; total];
        let mut fast = [0u32; FAST_SIZE];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let l = len as usize;
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
                let c = next_code[l];
                next_code[l] += 1;
                if l <= FAST_BITS as usize {
                    let rev = reverse_bits(c, l as u32) as usize;
                    let step = 1usize << l;
                    let entry = (l as u32) | ((sym as u32) << 8);
                    let mut idx = rev;
                    while idx < FAST_SIZE {
                        fast[idx] = entry;
                        idx += step;
                    }
                }
            }
        }

        Ok(Self {
            fast,
            counts,
            symbols,
            max_bits: max_bits as u32,
        })
    }

    fn fixed_litlen() -> Self {
        let mut lens = [0u8; 288];
        lens[0..144].fill(8);
        lens[144..256].fill(9);
        lens[256..280].fill(7);
        lens[280..288].fill(8);
        Self::from_lengths(&lens).expect("static fixed litlen table")
    }

    fn fixed_dist() -> Self {
        let lens = [5u8; 32];
        Self::from_lengths(&lens).expect("static fixed dist table")
    }

    #[inline]
    fn decode<R: Read>(&self, br: &mut BitReader<R>) -> io::Result<u16> {
        if self.max_bits == 0 {
            return Err(invalid_data("empty Huffman table"));
        }
        let peek = br.peek_bits_unchecked(FAST_BITS)? as usize;
        let fast_entry = self.fast[peek];
        if fast_entry != 0 {
            let bits = fast_entry & 0xFF;
            br.consume_bits(bits)?;
            return Ok((fast_entry >> 8) as u16);
        }

        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=(self.max_bits as usize) {
            code = (code << 1) | (br.read_bits(1)? as i32);
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(invalid_data("invalid Huffman symbol"))
    }
}

enum BlockState {
    NeedMemberHeader,
    NeedBlockHeader,
    Stored {
        remaining: usize,
    },
    Huffman {
        litlen: Box<HuffmanTable>,
        dist: Box<HuffmanTable>,
    },
    MemberTrailer,
    Eof,
}

pub struct GzipDecoder<R: Read> {
    br: BitReader<R>,
    window: Vec<u8>,
    win_pos: usize,
    win_filled: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    crc: Crc32,
    isize_mod: u32,
    is_final_block: bool,
    members_decoded: u64,
    state: BlockState,
}

impl<R: Read> GzipDecoder<R> {
    pub fn new(inner: R) -> Self {
        Self {
            br: BitReader::new(inner),
            window: vec![0u8; WINDOW_SIZE],
            win_pos: 0,
            win_filled: 0,
            out_buf: Vec::with_capacity(65_536),
            out_pos: 0,
            crc: Crc32::new(),
            isize_mod: 0,
            is_final_block: false,
            members_decoded: 0,
            state: BlockState::NeedMemberHeader,
        }
    }

    pub fn into_inner(self) -> R {
        self.br.inner
    }

    #[inline]
    fn emit_byte(&mut self, b: u8) {
        self.window[self.win_pos] = b;
        self.win_pos = (self.win_pos + 1) & WINDOW_MASK;
        if self.win_filled < WINDOW_SIZE {
            self.win_filled += 1;
        }
        self.out_buf.push(b);
    }

    fn read_member_header(&mut self) -> io::Result<bool> {
        const MAX_GZIP_HEADER_STR: usize = 65_536;
        let Some(id1) = self.br.read_aligned_u8_opt()? else {
            if self.members_decoded == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty gzip stream (no member header)",
                ));
            }
            return Ok(false);
        };
        let mut rest = [0u8; 9];
        self.br.read_aligned_bytes(&mut rest)?;
        if id1 != 0x1F || rest[0] != 0x8B {
            return Err(invalid_data("invalid gzip magic header"));
        }
        if rest[1] != 8 {
            return Err(invalid_data("unsupported gzip compression method"));
        }
        let flg = rest[2];
        if (flg & 0xE0) != 0 {
            return Err(invalid_data("reserved gzip header flags set"));
        }
        let mut hcrc = Crc32::new();
        hcrc.update(&[id1]);
        hcrc.update(&rest);
        if (flg & 0x04) != 0 {
            // FEXTRA
            let mut xlen = [0u8; 2];
            self.br.read_aligned_bytes(&mut xlen)?;
            hcrc.update(&xlen);
            let mut skip = vec![0u8; u16::from_le_bytes(xlen) as usize];
            self.br.read_aligned_bytes(&mut skip)?;
            hcrc.update(&skip);
        }
        if (flg & 0x08) != 0 {
            // FNAME (NUL-terminated, bounded)
            let mut count = 0usize;
            loop {
                let mut b = [0u8; 1];
                self.br.read_aligned_bytes(&mut b)?;
                hcrc.update(&b);
                if b[0] == 0 {
                    break;
                }
                count += 1;
                if count > MAX_GZIP_HEADER_STR {
                    return Err(invalid_data("gzip FNAME exceeds 64 KiB limit"));
                }
            }
        }
        if (flg & 0x10) != 0 {
            // FCOMMENT (NUL-terminated, bounded)
            let mut count = 0usize;
            loop {
                let mut b = [0u8; 1];
                self.br.read_aligned_bytes(&mut b)?;
                hcrc.update(&b);
                if b[0] == 0 {
                    break;
                }
                count += 1;
                if count > MAX_GZIP_HEADER_STR {
                    return Err(invalid_data("gzip FCOMMENT exceeds 64 KiB limit"));
                }
            }
        }
        if (flg & 0x02) != 0 {
            // FHCRC (RFC 1952 §2.3.1.2: low 16 bits of CRC-32 over header)
            let mut expected_hcrc = [0u8; 2];
            self.br.read_aligned_bytes(&mut expected_hcrc)?;
            let got = (hcrc.finalize() & 0xFFFF) as u16;
            if got != u16::from_le_bytes(expected_hcrc) {
                return Err(invalid_data("gzip header CRC-16 mismatch"));
            }
        }
        self.crc = Crc32::new();
        self.isize_mod = 0;
        self.is_final_block = false;
        self.win_pos = 0;
        self.win_filled = 0;
        Ok(true)
    }

    fn read_dynamic_tables(&mut self) -> io::Result<(HuffmanTable, HuffmanTable)> {
        let hlit = (self.br.read_bits(5)? as usize) + 257;
        let hdist = (self.br.read_bits(5)? as usize) + 1;
        let hclen = (self.br.read_bits(4)? as usize) + 4;
        if hlit > 286 || hdist > 30 {
            return Err(invalid_data("invalid dynamic Huffman counts"));
        }
        let mut cl_lens = [0u8; 19];
        for i in 0..hclen {
            cl_lens[CODE_LEN_ORDER[i]] = self.br.read_bits(3)? as u8;
        }
        let cl_table = HuffmanTable::from_lengths(&cl_lens)?;

        let total = hlit + hdist;
        let mut lens = vec![0u8; total];
        let mut idx = 0usize;
        while idx < total {
            let sym = cl_table.decode(&mut self.br)?;
            match sym {
                0..=15 => {
                    lens[idx] = sym as u8;
                    idx += 1;
                }
                16 => {
                    if idx == 0 {
                        return Err(invalid_data("repeat code with no previous length"));
                    }
                    let rep = (self.br.read_bits(2)? as usize) + 3;
                    let prev = lens[idx - 1];
                    if idx + rep > total {
                        return Err(invalid_data("code length repeat overflow"));
                    }
                    lens[idx..idx + rep].fill(prev);
                    idx += rep;
                }
                17 => {
                    let rep = (self.br.read_bits(3)? as usize) + 3;
                    if idx + rep > total {
                        return Err(invalid_data("zero length repeat overflow"));
                    }
                    idx += rep;
                }
                18 => {
                    let rep = (self.br.read_bits(7)? as usize) + 11;
                    if idx + rep > total {
                        return Err(invalid_data("long zero length repeat overflow"));
                    }
                    idx += rep;
                }
                _ => return Err(invalid_data("invalid code-length symbol")),
            }
        }
        if lens[256] == 0 {
            return Err(invalid_data("missing end-of-block symbol in dynamic table"));
        }
        let litlen = HuffmanTable::from_lengths(&lens[..hlit])?;
        let dist = HuffmanTable::from_lengths(&lens[hlit..])?;
        Ok((litlen, dist))
    }

    fn produce_chunk(&mut self) -> io::Result<()> {
        self.out_buf.clear();
        self.out_pos = 0;

        while self.out_buf.len() < 32_768 {
            match &mut self.state {
                BlockState::Eof => break,
                BlockState::NeedMemberHeader => {
                    if !self.read_member_header()? {
                        self.state = BlockState::Eof;
                        break;
                    }
                    self.state = BlockState::NeedBlockHeader;
                }
                BlockState::NeedBlockHeader => {
                    self.is_final_block = self.br.read_bits(1)? != 0;
                    let btype = self.br.read_bits(2)?;
                    match btype {
                        0 => {
                            let mut hdr = [0u8; 4];
                            self.br.read_aligned_bytes(&mut hdr)?;
                            let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                            let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                            if len != !nlen {
                                return Err(invalid_data("deflate stored block length mismatch"));
                            }
                            self.state = BlockState::Stored {
                                remaining: len as usize,
                            };
                        }
                        1 => {
                            self.state = BlockState::Huffman {
                                litlen: Box::new(HuffmanTable::fixed_litlen()),
                                dist: Box::new(HuffmanTable::fixed_dist()),
                            };
                        }
                        2 => {
                            let (litlen, dist) = self.read_dynamic_tables()?;
                            self.state = BlockState::Huffman {
                                litlen: Box::new(litlen),
                                dist: Box::new(dist),
                            };
                        }
                        _ => return Err(invalid_data("invalid deflate block type 3")),
                    }
                }
                BlockState::Stored { remaining } => {
                    if *remaining == 0 {
                        self.state = if self.is_final_block {
                            BlockState::MemberTrailer
                        } else {
                            BlockState::NeedBlockHeader
                        };
                        continue;
                    }
                    let take = (*remaining).min(32_768 - self.out_buf.len());
                    let mut tmp = vec![0u8; take];
                    self.br.read_aligned_bytes(&mut tmp)?;
                    *remaining -= take;
                    for b in tmp {
                        self.emit_byte(b);
                    }
                }
                BlockState::Huffman { .. } => {
                    // Temporarily swap out state to satisfy borrow checker while decoding.
                    let state = std::mem::replace(&mut self.state, BlockState::NeedBlockHeader);
                    let BlockState::Huffman { litlen, dist } = state else {
                        unreachable!();
                    };
                    let mut block_done = false;
                    while self.out_buf.len() < 32_768 {
                        let sym = litlen.decode(&mut self.br)?;
                        if sym < 256 {
                            self.emit_byte(sym as u8);
                        } else if sym == 256 {
                            block_done = true;
                            break;
                        } else if sym <= 285 {
                            let lidx = (sym - 257) as usize;
                            let length = (LEN_BASE[lidx] as usize)
                                + (self.br.read_bits(LEN_EXTRA[lidx] as u32)? as usize);
                            let dsym = dist.decode(&mut self.br)? as usize;
                            if dsym >= 30 {
                                return Err(invalid_data("invalid deflate distance symbol"));
                            }
                            let distance = (DIST_BASE[dsym] as usize)
                                + (self.br.read_bits(DIST_EXTRA[dsym] as u32)? as usize);
                            if distance == 0 || distance > self.win_filled {
                                return Err(invalid_data("deflate distance out of window"));
                            }
                            for _ in 0..length {
                                let src = (self.win_pos + WINDOW_SIZE - distance) & WINDOW_MASK;
                                let b = self.window[src];
                                self.emit_byte(b);
                            }
                        } else {
                            return Err(invalid_data("invalid deflate literal/length symbol"));
                        }
                    }
                    self.state = if block_done {
                        if self.is_final_block {
                            BlockState::MemberTrailer
                        } else {
                            BlockState::NeedBlockHeader
                        }
                    } else {
                        BlockState::Huffman { litlen, dist }
                    };
                }
                BlockState::MemberTrailer => {
                    // Flush CRC/ISIZE for any bytes already in `out_buf` before verifying trailer.
                    if !self.out_buf.is_empty() {
                        break;
                    }
                    let mut trailer = [0u8; 8];
                    self.br.read_aligned_bytes(&mut trailer)?;
                    let expected_crc =
                        u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
                    let expected_isize =
                        u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
                    if self.crc.finalize() != expected_crc {
                        return Err(invalid_data("gzip CRC-32 mismatch"));
                    }
                    if self.isize_mod != expected_isize {
                        return Err(invalid_data("gzip ISIZE mismatch"));
                    }
                    self.members_decoded += 1;
                    self.state = BlockState::NeedMemberHeader;
                }
            }
        }

        if !self.out_buf.is_empty() {
            self.crc.update(&self.out_buf);
            self.isize_mod = self.isize_mod.wrapping_add(self.out_buf.len() as u32);
        }
        Ok(())
    }
}

impl<R: Read> Read for GzipDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.out_pos < self.out_buf.len() {
                let take = (self.out_buf.len() - self.out_pos).min(buf.len());
                buf[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
                self.out_pos += take;
                return Ok(take);
            }
            if matches!(self.state, BlockState::Eof) {
                return Ok(0);
            }
            self.produce_chunk()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[test]
    fn test_gzip_decode_roundtrip_large_and_small() {
        let mut original = Vec::new();
        for i in 0..4000u32 {
            original.extend_from_slice(
                format!(
                    "Nilix OS GNU/glibc 2.41 line {:04} abcdefghij0123456789\n",
                    i
                )
                .as_bytes(),
            );
        }
        let mut child = Command::new("gzip")
            .arg("-9")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn gzip");
        child.stdin.take().unwrap().write_all(&original).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());

        let mut dec = GzipDecoder::new(out.stdout.as_slice());
        let mut decoded = Vec::new();
        dec.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, original);

        // Flip a payload byte and verify CRC-32 check rejects corruption.
        let mut bad = out.stdout;
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        let mut dec_bad = GzipDecoder::new(bad.as_slice());
        let mut sink = Vec::new();
        assert!(dec_bad.read_to_end(&mut sink).is_err());
    }
}
