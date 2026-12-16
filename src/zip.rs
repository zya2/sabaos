//! Minimal ZIP reader/writer, from scratch (std only).
//!
//! Reading: central-directory based, stored + DEFLATE entries (inflate
//! adapted from rust-os's image decoder). Writing: stored entries with
//! CRC-32 and UTF-8 filename flag — a backup of a small site does not
//! need compression, and stored keeps the writer trivially correct.
//! No external unzip binary is shipped, so the image does not grow.
//!
//! Safety: callers validate entry paths; this module additionally
//! refuses encrypted entries, unsupported methods, zip64 archives and
//! anything beyond the caller's size/entry limits. Symlink entries are
//! reported so the caller can refuse them (FAT www has no symlinks).

use std::io::{self, Write};
use std::path::Path;

// ------------------------------------------------------------------ CRC ----

fn crc_table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *slot = c;
        }
        table
    })
}

pub fn crc32(data: &[u8]) -> u32 {
    let table = crc_table();
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

// -------------------------------------------------------------- inflate ----
// Raw DEFLATE (RFC 1951) inflate, adapted from ~/workspace/rust-os
// src/image.rs (our own code), with an output-size limit.

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bit_buf: 0, bit_count: 0 }
    }
    fn bits(&mut self, count: u32) -> Option<u32> {
        while self.bit_count < count {
            let byte = *self.data.get(self.pos)?;
            self.pos += 1;
            self.bit_buf |= (byte as u32) << self.bit_count;
            self.bit_count += 8;
        }
        let value = self.bit_buf & ((1u32 << count) - 1);
        self.bit_buf >>= count;
        self.bit_count -= count;
        Some(value)
    }
    fn align_byte(&mut self) {
        let drop = self.bit_count % 8;
        self.bit_buf >>= drop;
        self.bit_count -= drop;
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return None;
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        let mut offsets = [0u16; 16];
        for len in 1..16 {
            offsets[len] = offsets[len - 1] + counts[len - 1];
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader) -> Option<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= reader.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return self.symbols.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_block(
    reader: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    limit: usize,
) -> Option<()> {
    loop {
        let symbol = lit.decode(reader)?;
        match symbol {
            0..=255 => {
                out.push(symbol as u8);
                if out.len() > limit {
                    return None;
                }
            }
            256 => return Some(()),
            257..=285 => {
                let index = (symbol - 257) as usize;
                let length = LENGTH_BASE[index] + reader.bits(LENGTH_EXTRA[index])? as usize;
                let dist_symbol = dist.decode(reader)? as usize;
                if dist_symbol >= 30 {
                    return None;
                }
                let distance =
                    DIST_BASE[dist_symbol] + reader.bits(DIST_EXTRA[dist_symbol])? as usize;
                if distance > out.len() || out.len() + length > limit {
                    return None;
                }
                let start = out.len() - distance;
                for offset in 0..length {
                    let byte = out[start + offset];
                    out.push(byte);
                }
            }
            _ => return None,
        }
    }
}

pub fn inflate(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut reader = BitReader::new(data);
    let mut out = Vec::new();
    loop {
        let last = reader.bits(1)?;
        let block_type = reader.bits(2)?;
        match block_type {
            0 => {
                reader.align_byte();
                let mut header = [0u8; 4];
                for slot in header.iter_mut() {
                    *slot = reader.bits(8)? as u8;
                }
                let len = u16::from_le_bytes([header[0], header[1]]) as usize;
                let nlen = u16::from_le_bytes([header[2], header[3]]) as usize;
                if len != (!nlen & 0xffff) || out.len() + len > limit {
                    return None;
                }
                for _ in 0..len {
                    out.push(reader.bits(8)? as u8);
                }
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                for (i, len) in lit_lengths.iter_mut().enumerate() {
                    *len = match i {
                        0..=143 => 8,
                        144..=255 => 9,
                        256..=279 => 7,
                        _ => 8,
                    };
                }
                let lit = Huffman::new(&lit_lengths)?;
                let dist = Huffman::new(&[5u8; 30])?;
                inflate_block(&mut reader, &lit, &dist, &mut out, limit)?;
            }
            2 => {
                let hlit = reader.bits(5)? as usize + 257;
                let hdist = reader.bits(5)? as usize + 1;
                let hclen = reader.bits(4)? as usize + 4;
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut code_lengths = [0u8; 19];
                for &slot in ORDER.iter().take(hclen) {
                    code_lengths[slot] = reader.bits(3)? as u8;
                }
                let code_huffman = Huffman::new(&code_lengths)?;
                let total = hlit + hdist;
                let mut lengths = vec![0u8; total];
                let mut index = 0usize;
                while index < total {
                    let symbol = code_huffman.decode(&mut reader)?;
                    match symbol {
                        0..=15 => {
                            lengths[index] = symbol as u8;
                            index += 1;
                        }
                        16 => {
                            if index == 0 {
                                return None;
                            }
                            let repeat = 3 + reader.bits(2)? as usize;
                            let previous = lengths[index - 1];
                            for _ in 0..repeat {
                                if index >= total {
                                    return None;
                                }
                                lengths[index] = previous;
                                index += 1;
                            }
                        }
                        17 => {
                            let repeat = 3 + reader.bits(3)? as usize;
                            index += repeat;
                            if index > total {
                                return None;
                            }
                        }
                        18 => {
                            let repeat = 11 + reader.bits(7)? as usize;
                            index += repeat;
                            if index > total {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new(&lengths[hlit..])?;
                inflate_block(&mut reader, &lit, &dist, &mut out, limit)?;
            }
            _ => return None,
        }
        if last == 1 {
            break;
        }
    }
    Some(out)
}

// ----------------------------------------------------------------- read ----

pub struct ZipEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub data: Vec<u8>,
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}
fn u32le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

/// Parse and decompress a whole ZIP archive in memory. Limits are
/// enforced before any decompression (entry count, total uncompressed
/// size) and again during inflate (zip-bomb guard). Path safety is the
/// caller's job; names are returned exactly as stored.
pub fn read_zip(
    data: &[u8],
    max_entries: usize,
    max_total: usize,
    max_entry: usize,
) -> Result<Vec<ZipEntry>, String> {
    // Find End Of Central Directory (scan the last 64 KiB + 22).
    if data.len() < 22 {
        return Err("zipファイルが小さすぎます".into());
    }
    let scan_start = data.len().saturating_sub(65_557);
    let mut eocd = None;
    for i in (scan_start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16le(data, i + 20).unwrap_or(0) as usize;
            if i + 22 + comment_len == data.len() {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or("zipの終端レコードが見つかりません (壊れたzip?)")?;
    let total_entries = u16le(data, eocd + 10).unwrap() as usize;
    let cd_size = u32le(data, eocd + 12).unwrap() as usize;
    let cd_offset = u32le(data, eocd + 16).unwrap() as usize;
    if total_entries == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        return Err("zip64形式は未対応です (通常のzipで作り直してください)".into());
    }
    if total_entries > max_entries {
        return Err(format!("zip内のファイルが多すぎます ({} > {max_entries})", total_entries));
    }
    if cd_offset.checked_add(cd_size).map_or(true, |end| end > data.len()) {
        return Err("zipの中央ディレクトリが壊れています".into());
    }

    struct Central {
        name: String,
        method: u16,
        crc: u32,
        comp_size: usize,
        raw_size: usize,
        local_offset: usize,
        ext_attrs: u32,
        version_made_by: u16,
    }
    let mut centrals = Vec::new();
    let mut pos = cd_offset;
    let mut total_raw: usize = 0;
    for _ in 0..total_entries {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice()) {
            return Err("zipの中央ディレクトリが壊れています".into());
        }
        let version_made_by = u16le(data, pos + 4).ok_or("zipが壊れています")?;
        let flags = u16le(data, pos + 8).ok_or("zipが壊れています")?;
        let method = u16le(data, pos + 10).ok_or("zipが壊れています")?;
        let crc = u32le(data, pos + 16).ok_or("zipが壊れています")?;
        let comp_size = u32le(data, pos + 20).ok_or("zipが壊れています")? as usize;
        let raw_size = u32le(data, pos + 24).ok_or("zipが壊れています")? as usize;
        let name_len = u16le(data, pos + 28).ok_or("zipが壊れています")? as usize;
        let extra_len = u16le(data, pos + 30).ok_or("zipが壊れています")? as usize;
        let comment_len = u16le(data, pos + 32).ok_or("zipが壊れています")? as usize;
        let ext_attrs = u32le(data, pos + 38).ok_or("zipが壊れています")?;
        let local_offset = u32le(data, pos + 42).ok_or("zipが壊れています")? as usize;
        if flags & 0x0001 != 0 {
            return Err("暗号化されたzipは未対応です".into());
        }
        if comp_size == 0xffff_ffff || raw_size == 0xffff_ffff || local_offset == 0xffff_ffff {
            return Err("zip64形式は未対応です (通常のzipで作り直してください)".into());
        }
        if !matches!(method, 0 | 8) {
            return Err(format!("未対応の圧縮方式です (method {method})"));
        }
        if raw_size > max_entry {
            return Err(format!("zip内のファイルが大きすぎます ({} bytes)", raw_size));
        }
        total_raw = total_raw.saturating_add(raw_size);
        if total_raw > max_total {
            return Err("zipを展開すると大きくなりすぎます".into());
        }
        let name_bytes = data
            .get(pos + 46..pos + 46 + name_len)
            .ok_or("zipが壊れています")?;
        // UTF-8 flag (bit 11) or plain ASCII; legacy Shift_JIS names are
        // decoded lossily, which is acceptable for a site deploy.
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        centrals.push(Central {
            name,
            method,
            crc,
            comp_size,
            raw_size,
            local_offset,
            ext_attrs,
            version_made_by,
        });
        pos += 46 + name_len + extra_len + comment_len;
    }

    let mut entries = Vec::new();
    for c in centrals {
        let is_dir = c.name.ends_with('/');
        // Unix symlink: creator system 3 (Unix) + file type 0o120000.
        let is_symlink =
            (c.version_made_by >> 8) == 3 && (c.ext_attrs >> 16) & 0o170000 == 0o120000;
        if is_dir {
            entries.push(ZipEntry { name: c.name, is_dir, is_symlink, data: Vec::new() });
            continue;
        }
        let lo = c.local_offset;
        if data.get(lo..lo + 4) != Some(b"PK\x03\x04".as_slice()) {
            return Err("zipのローカルヘッダが壊れています".into());
        }
        let lname_len = u16le(data, lo + 26).ok_or("zipが壊れています")? as usize;
        let lextra_len = u16le(data, lo + 28).ok_or("zipが壊れています")? as usize;
        let data_start = lo + 30 + lname_len + lextra_len;
        let comp = data
            .get(data_start..data_start + c.comp_size)
            .ok_or("zipのデータが途中で終わっています")?;
        let raw = match c.method {
            0 => comp.to_vec(),
            8 => inflate(comp, max_entry).ok_or("zipの展開に失敗しました (壊れたzip?)")?,
            _ => unreachable!(),
        };
        if raw.len() != c.raw_size {
            return Err("zipの展開サイズが一致しません".into());
        }
        if crc32(&raw) != c.crc {
            return Err(format!("zipのCRCが一致しません: {}", c.name));
        }
        entries.push(ZipEntry { name: c.name, is_dir, is_symlink, data: raw });
    }
    Ok(entries)
}

// ---------------------------------------------------------------- write ----

/// DOS date/time fields for a ZIP header (1980..2107, 2-second steps).
pub fn dos_datetime(y: i64, mo: u32, d: u32, h: u32, mi: u32, sec: u32) -> (u16, u16) {
    let year = y.clamp(1980, 2107) as u16;
    let date = ((year - 1980) << 9) | ((mo as u16) << 5) | d as u16;
    let time = ((h as u16) << 11) | ((mi as u16) << 5) | (sec as u16 / 2);
    (date, time)
}

/// Collect every regular file under `root` as (relative name, full path),
/// sorted. Symlinks are skipped (www on FAT has none).
pub fn collect_files(root: &Path) -> Vec<(String, std::path::PathBuf)> {
    collect_files_excluding(root, None)
}

/// Like collect_files, but skips one top-level directory (the
/// default site's backup/download must not swallow www/sites/).
pub fn collect_files_excluding(
    root: &Path,
    exclude_top: Option<&str>,
) -> Vec<(String, std::path::PathBuf)> {
    fn walk(
        dir: &Path,
        prefix: &str,
        exclude_top: Option<&str>,
        out: &mut Vec<(String, std::path::PathBuf)>,
    ) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let mut items: Vec<_> = entries.flatten().collect();
        items.sort_by_key(|e| e.file_name());
        for entry in items {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".sabaos-tmp-") {
                continue;
            }
            if prefix.is_empty() && exclude_top == Some(name.as_str()) {
                continue;
            }
            let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                walk(&entry.path(), &rel, exclude_top, out);
            } else if ft.is_file() {
                out.push((rel, entry.path()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, "", exclude_top, &mut out);
    out
}

/// Stream a stored ZIP of files on disk (name, path) to `out`, reading
/// one file at a time so a full www backup never sits in RAM at once.
/// Returns total bytes written.
pub fn write_zip_files<W: Write>(
    out: &mut W,
    files: &[(String, std::path::PathBuf)],
    dos_date: u16,
    dos_time: u16,
) -> io::Result<u64> {
    let mut offset: u64 = 0;
    let mut central: Vec<u8> = Vec::new();
    for (name, path) in files {
        let data = std::fs::read(path)?;
        let name_b = name.as_bytes();
        let crc = crc32(&data);
        let size = data.len() as u32;
        let mut local = Vec::with_capacity(30 + name_b.len());
        local.extend_from_slice(b"PK\x03\x04");
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0x0800u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&dos_time.to_le_bytes());
        local.extend_from_slice(&dos_date.to_le_bytes());
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&size.to_le_bytes());
        local.extend_from_slice(&size.to_le_bytes());
        local.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name_b);
        out.write_all(&local)?;
        out.write_all(&data)?;
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&dos_time.to_le_bytes());
        central.extend_from_slice(&dos_date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        central.extend_from_slice(&(offset as u32).to_le_bytes());
        central.extend_from_slice(name_b);
        offset += (local.len() + data.len()) as u64;
    }
    let cd_offset = offset;
    out.write_all(&central)?;
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(b"PK\x05\x06");
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&(files.len() as u16).to_le_bytes());
    eocd.extend_from_slice(&(files.len() as u16).to_le_bytes());
    eocd.extend_from_slice(&(central.len() as u32).to_le_bytes());
    eocd.extend_from_slice(&(cd_offset as u32).to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    out.write_all(&eocd)?;
    out.flush()?;
    Ok(cd_offset + central.len() as u64 + 22)
}
