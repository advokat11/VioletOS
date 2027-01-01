//! OnePlus 12 (SM8650 / "waffle") strictly READ-ONLY UFSHCI 4.0 + apps-smmu CB=0
//! probe driver (Milestone 3).
//!
//! Safety invariants:
//! - Uses ONLY legacy single-doorbell READ commands (`INQUIRY` 0x12,
//!   `TEST UNIT READY` 0x00, `READ CAPACITY(10)` 0x25, `READ(10)` 0x28,
//!   and `REQUEST SENSE` 0x03 to clear power-on UNIT ATTENTION).
//! - Contains ZERO `WRITE(10)` (0x2a), ZERO `SYNCHRONIZE CACHE` (0x35),
//!   ZERO Query Attribute writes, and ZERO `set_boot_lun_en`.
//! - Restricts `apps-smmu@15000000` `CB=0` (`sid=0x60`) to the single 2 MiB DMA
//!   block `0xb200_0000..0xb220_0000` inside `WAFFLE_DMA_PA`, preserving
//!   `0xb000_0000..0xb200_0000` exclusively for PCIe0/WCN7850 (`CB=40`).
#![allow(dead_code)]

#[path = "../../services/storage/sha256.rs"]
pub mod sha256;

#[cfg(target_os = "none")]
use core::ptr::{read_volatile, write_volatile};

pub const DIAG_MAGIC: u32 = 0x5546_5333; // "UFS3"

// Virtual addresses mapped by system/supervisor/supervisor.c under WAFFLE_UFS.
const UFSHC_VA: usize = 0x0c10_0000; // PA 0x01d8_4000 (4 KiB RW)
const SMMU_GR0_VA: usize = 0x0c10_1000; // PA 0x1500_0000 (4 KiB RW: IDR, CR, SMR, S2CR)
const SMMU_GR1_VA: usize = 0x0c10_2000; // PA 0x1500_1000 (4 KiB RW: CBAR, CBA2R)
const SMMU_CB0_VA: usize = 0x0c10_3000; // PA 0x1508_0000 (4 KiB RW: CB=0)
const SMMU_CB41_VA: usize = 0x0c10_8000; // PA 0x150a_9000 (4 KiB RW: CB=41, FastRPC sensorspd)
const SMMU_CB42_VA: usize = 0x0c10_9000; // PA 0x150a_a000 (4 KiB RW: CB=42, audio-ion)
const DIAG_VA: usize = 0x0c10_4000; // shared RW to STORAGE, RO to USB_DIAG @ 0x4912_6000
const DMA_VA: usize = 0x0c20_0000; // PA 0xb200_0000 (2 MiB RW, cacheable + dc civac)
const DMA_PA: u32 = 0xb200_0000;
const FW_STAGE_VA: usize = 0x0c40_0000; // PA 0xb220_0000..0xb2a0_0000 (8 MiB RW, shared RO to RADIO)
const FW_STAGE_BYTES: usize = 0x0080_0000;
const FW_STAGE_MAGIC: u32 = 0x3157_4657; // "WFW1"

// Layout inside DMA_VA / DMA_PA (2 MiB = 0x20_0000 bytes).
const UTRL_OFF: usize = 0x0000;
const UCD_OFF: usize = 0x0400;
const RSP_OFF: usize = 0x0600;
const PRDT_OFF: usize = 0x0800;
const BUF_OFF: usize = 0x1000; // 4 KiB single-block buffer
const L1_OFF: usize = 0x2000; // 4 KiB SMMU stage-1 L1 table
const L2_OFF: usize = 0x3000; // 4 KiB SMMU stage-1 L2 table
const RUN_OFF: usize = 0x1_0000; // 64 KiB streaming read buffer
const RUN_BLOCKS: usize = 16;
const BLOCK: usize = 4096;

// SHA-256 of build/oneplus-12/wlan/amss20.bin extracted via extract_fw.py.
pub const EXPECTED_AMSS20_SHA256: [u8; 32] = [
    0x4d, 0x8b, 0x34, 0xc2, 0x1c, 0xee, 0xf0, 0x89,
    0x24, 0x98, 0x9b, 0x07, 0x22, 0x7a, 0x73, 0xe3,
    0x45, 0xbe, 0xfc, 0xae, 0x87, 0x1f, 0x87, 0x6e,
    0x49, 0x2a, 0x56, 0x76, 0x48, 0x1e, 0xcd, 0xbf,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartEntry {
    pub first_lba: u64,
    pub last_lba: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptInfo {
    pub num_entries: u32,
    pub entry_size: u32,
    pub entry_lba: u64,
    pub last_usable_lba: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpInfo {
    pub geom_magic: u32,
    pub hdr_magic: u32,
    pub hdr_ver: u32,
    pub num_parts: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatBpb {
    pub fat_type: u8, // 16 or 32
    pub bytes_per_sector: u32,
    pub sec_per_clus: u32,
    pub reserved_sectors: u32,
    pub num_fats: u32,
    pub root_entry_count: u32,
    pub fat_size_sectors: u32,
    pub total_sectors: u32,
    pub root_cluster: u32,
    pub first_data_sector: u32,
    pub data_clusters: u32,
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

pub fn parse_gpt_header(lba1: &[u8]) -> Option<GptInfo> {
    if lba1.len() < 92 || &lba1[0..8] != b"EFI PART" {
        return None;
    }
    let entry_lba = le64(lba1, 72);
    let num_entries = le32(lba1, 80);
    let entry_size = le32(lba1, 84);
    let last_usable_lba = le64(lba1, 48);
    if entry_size < 128 || entry_size > 1024 || num_entries == 0 || num_entries > 256 {
        return None;
    }
    Some(GptInfo { num_entries, entry_size, entry_lba, last_usable_lba })
}

pub fn gpt_entry_name_eq(entry: &[u8], name: &[u8]) -> bool {
    if entry.len() < 128 || name.len() > 36 {
        return false;
    }
    for i in 0..36 {
        let ch = le16(entry, 56 + 2 * i);
        if i < name.len() {
            if ch != name[i] as u16 {
                return false;
            }
        } else {
            return ch == 0;
        }
    }
    true
}

pub fn parse_gpt_entry(entry: &[u8]) -> Option<PartEntry> {
    if entry.len() < 128 {
        return None;
    }
    // Empty entry if type GUID is all zeroes.
    if entry[0..16].iter().all(|&x| x == 0) {
        return None;
    }
    let first_lba = le64(entry, 32);
    let last_lba = le64(entry, 40);
    if last_lba < first_lba {
        return None;
    }
    Some(PartEntry { first_lba, last_lba })
}

pub fn parse_lp_info(geom_block: &[u8], hdr_block: &[u8]) -> LpInfo {
    let geom_magic = if geom_block.len() >= 4 { le32(geom_block, 0) } else { 0 };
    let hdr_magic = if hdr_block.len() >= 4 { le32(hdr_block, 0) } else { 0 };
    let mut hdr_ver = 0u32;
    let mut num_parts = 0u32;
    // Android LpMetadataHeader: magic(0), major(4), minor(6), header_size(8),
    // header_checksum(12..44), tables_size(44), tables_checksum(48..80),
    // partitions: offset(80), num_entries(84), entry_size(88)
    if hdr_magic == 0x414c_5030 && hdr_block.len() >= 92 {
        hdr_ver = (u32::from(le16(hdr_block, 4)) << 16) | u32::from(le16(hdr_block, 6));
        num_parts = le32(hdr_block, 84);
    }
    LpInfo { geom_magic, hdr_magic, hdr_ver, num_parts }
}

pub fn parse_fat_bpb(boot: &[u8]) -> Option<FatBpb> {
    if boot.len() < 512 || boot[510] != 0x55 || boot[511] != 0xaa {
        return None;
    }
    let bytes_per_sector = u32::from(le16(boot, 11));
    let sec_per_clus = u32::from(boot[13]);
    let reserved_sectors = u32::from(le16(boot, 14));
    let num_fats = u32::from(boot[16]);
    let root_entry_count = u32::from(le16(boot, 17));
    let tot16 = u32::from(le16(boot, 19));
    let fat16_sz = u32::from(le16(boot, 22));
    let tot32 = le32(boot, 32);
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
        || sec_per_clus == 0
        || !sec_per_clus.is_power_of_two()
        || reserved_sectors == 0
        || num_fats == 0
    {
        return None;
    }
    let fat_size_sectors = if fat16_sz != 0 { fat16_sz } else { le32(boot, 36) };
    let total_sectors = if tot16 != 0 { tot16 } else { tot32 };
    if fat_size_sectors == 0 || total_sectors == 0 {
        return None;
    }
    let root_dir_sectors = (root_entry_count * 32 + (bytes_per_sector - 1)) / bytes_per_sector;
    let first_data_sector = reserved_sectors
        .checked_add(num_fats.checked_mul(fat_size_sectors)?)?
        .checked_add(root_dir_sectors)?;
    if total_sectors <= first_data_sector {
        return None;
    }
    let data_clusters = (total_sectors - first_data_sector) / sec_per_clus;
    let fat_type = if data_clusters < 4085 {
        return None; // FAT12 not expected on modem_b
    } else if data_clusters < 65525 {
        16
    } else {
        32
    };
    let root_cluster = if fat_type == 32 { le32(boot, 44) } else { 0 };
    Some(FatBpb {
        fat_type,
        bytes_per_sector,
        sec_per_clus,
        reserved_sectors,
        num_fats,
        root_entry_count,
        fat_size_sectors,
        total_sectors,
        root_cluster,
        first_data_sector,
        data_clusters,
    })
}

fn ascii_lower(b: u8) -> u8 {
    if (b'A'..=b'Z').contains(&b) { b + 32 } else { b }
}

fn short_name_eq(entry: &[u8], target: &[u8]) -> bool {
    let mut name = [0u8; 13];
    let mut n = 0usize;
    let mut base_end = 8usize;
    while base_end > 0 && entry[base_end - 1] == b' ' {
        base_end -= 1;
    }
    for i in 0..base_end {
        name[n] = ascii_lower(entry[i]);
        n += 1;
    }
    let mut ext_end = 3usize;
    while ext_end > 0 && entry[8 + ext_end - 1] == b' ' {
        ext_end -= 1;
    }
    if ext_end > 0 {
        name[n] = b'.';
        n += 1;
        for i in 0..ext_end {
            name[n] = ascii_lower(entry[8 + i]);
            n += 1;
        }
    }
    if n != target.len() {
        return false;
    }
    for i in 0..n {
        if name[i] != ascii_lower(target[i]) {
            return false;
        }
    }
    true
}

fn lfn_eq(lfn_buf: &[u8; 256], lfn_len: usize, target: &[u8]) -> bool {
    if lfn_len != target.len() {
        return false;
    }
    for i in 0..lfn_len {
        if ascii_lower(lfn_buf[i]) != ascii_lower(target[i]) {
            return false;
        }
    }
    true
}

fn lfn_append(ent: &[u8], buf: &mut [u8; 256]) -> usize {
    let seq = (ent[0] & 0x1f) as usize;
    if seq == 0 || seq > 20 {
        return 0;
    }
    let base = (seq - 1) * 13;
    const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    let mut len = 0usize;
    for (k, &off) in OFFSETS.iter().enumerate() {
        let ch = le16(ent, off);
        if base + k >= 256 {
            break;
        }
        if ch == 0 || ch == 0xffff {
            return base + k;
        }
        buf[base + k] = if ch < 128 { ch as u8 } else { b'?' };
        len = base + k + 1;
    }
    len
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatEntry {
    pub first_cluster: u32,
    pub size: u32,
    pub is_dir: bool,
}

/// Abstract read-only byte reader over a partition (512-byte or 4096-byte backed).
pub trait PartReader {
    fn read_bytes(&mut self, offset: u64, out: &mut [u8]) -> Result<(), ()>;
}

fn fat_next_cluster<R: PartReader>(r: &mut R, bpb: &FatBpb, clus: u32) -> Result<Option<u32>, ()> {
    if clus < 2 || clus >= bpb.data_clusters + 2 {
        return Ok(None);
    }
    let fat_base = u64::from(bpb.reserved_sectors) * u64::from(bpb.bytes_per_sector);
    if bpb.fat_type == 16 {
        let mut buf = [0u8; 2];
        r.read_bytes(fat_base + u64::from(clus) * 2, &mut buf)?;
        let v = u32::from(u16::from_le_bytes(buf));
        if v >= 0xfff8 || v < 2 { Ok(None) } else { Ok(Some(v)) }
    } else {
        let mut buf = [0u8; 4];
        r.read_bytes(fat_base + u64::from(clus) * 4, &mut buf)?;
        let v = u32::from_le_bytes(buf) & 0x0fff_ffff;
        if v >= 0x0fff_fff8 || v < 2 { Ok(None) } else { Ok(Some(v)) }
    }
}

fn cluster_offset(bpb: &FatBpb, clus: u32) -> u64 {
    let sec = u64::from(bpb.first_data_sector)
        + u64::from(clus - 2) * u64::from(bpb.sec_per_clus);
    sec * u64::from(bpb.bytes_per_sector)
}

fn fat_find_in_dir<R: PartReader>(
    r: &mut R,
    bpb: &FatBpb,
    dir_cluster: u32,
    target: &[u8],
) -> Result<Option<FatEntry>, ()> {
    let mut sector = [0u8; 512];
    let mut lfn_buf = [0u8; 256];
    let mut lfn_len = 0usize;
    let mut lfn_valid = false;
    let mut lfn_max = 0usize;

    let mut scan_offset = |r: &mut R, off: u64, len: u64| -> Result<Option<FatEntry>, ()> {
        let mut pos = 0u64;
        while pos < len {
            let chunk = (len - pos).min(512) as usize;
            r.read_bytes(off + pos, &mut sector[..chunk])?;
            for ent in sector[..chunk].chunks_exact(32) {
                if ent[0] == 0x00 {
                    return Ok(None); // End of directory marker
                }
                if ent[0] == 0xe5 {
                    lfn_valid = false;
                    lfn_len = 0;
                    lfn_max = 0;
                    continue;
                }
                let attr = ent[11];
                if attr == 0x0f {
                    if ent[0] & 0x40 != 0 {
                        lfn_buf = [0u8; 256];
                        lfn_valid = true;
                        lfn_max = 0;
                    }
                    if lfn_valid {
                        let end = lfn_append(ent, &mut lfn_buf);
                        if end > lfn_max {
                            lfn_max = end;
                        }
                        lfn_len = lfn_max;
                    }
                    continue;
                }
                if attr & 0x08 != 0 {
                    // Volume label
                    lfn_valid = false;
                    lfn_len = 0;
                    lfn_max = 0;
                    continue;
                }
                let matched = short_name_eq(ent, target)
                    || (lfn_valid && lfn_eq(&lfn_buf, lfn_len, target));
                lfn_valid = false;
                lfn_len = 0;
                lfn_max = 0;
                if matched {
                    let hi = if bpb.fat_type == 32 { u32::from(le16(ent, 20)) } else { 0 };
                    let lo = u32::from(le16(ent, 26));
                    let size = le32(ent, 28);
                    return Ok(Some(FatEntry {
                        first_cluster: (hi << 16) | lo,
                        size,
                        is_dir: (attr & 0x10) != 0,
                    }));
                }
            }
            pos += chunk as u64;
        }
        Ok(None)
    };

    if dir_cluster == 0 && bpb.fat_type == 16 {
        let root_off = u64::from(bpb.reserved_sectors + bpb.num_fats * bpb.fat_size_sectors)
            * u64::from(bpb.bytes_per_sector);
        let root_bytes = u64::from(bpb.root_entry_count) * 32;
        return scan_offset(r, root_off, root_bytes);
    }

    let clus_bytes = u64::from(bpb.sec_per_clus) * u64::from(bpb.bytes_per_sector);
    let mut clus = dir_cluster;
    for _ in 0..4096 {
        let off = cluster_offset(bpb, clus);
        if let Some(found) = scan_offset(r, off, clus_bytes)? {
            return Ok(Some(found));
        }
        match fat_next_cluster(r, bpb, clus)? {
            Some(next) => clus = next,
            None => return Ok(None),
        }
    }
    Err(())
}

pub fn fat_lookup_path<R: PartReader>(
    r: &mut R,
    bpb: &FatBpb,
    path: &[&[u8]],
) -> Result<FatEntry, ()> {
    let mut cur = if bpb.fat_type == 32 { bpb.root_cluster } else { 0 };
    let mut last = FatEntry { first_cluster: cur, size: 0, is_dir: true };
    for (i, comp) in path.iter().enumerate() {
        let ent = fat_find_in_dir(r, bpb, cur, comp)?.ok_or(())?;
        let is_last = i + 1 == path.len();
        if !is_last && !ent.is_dir {
            return Err(());
        }
        last = ent;
        cur = ent.first_cluster;
    }
    Ok(last)
}

pub fn fat_hash_file_into<R: PartReader>(
    r: &mut R,
    bpb: &FatBpb,
    entry: &FatEntry,
    scratch: &mut [u8],
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<([u8; 32], u32), ()> {
    let mut hasher = sha256::Sha256::new();
    let clus_bytes = u64::from(bpb.sec_per_clus) * u64::from(bpb.bytes_per_sector);
    let mut rem = u64::from(entry.size);
    let mut clus = entry.first_cluster;
    let mut clusters_read = 0u32;
    let max_clusters = (rem + clus_bytes - 1) / clus_bytes + 4;
    while rem > 0 {
        if u64::from(clusters_read) >= max_clusters {
            return Err(());
        }
        let base = cluster_offset(bpb, clus);
        let mut pos = 0u64;
        while pos < clus_bytes && rem > 0 {
            let want = (clus_bytes - pos).min(rem).min(scratch.len() as u64) as usize;
            r.read_bytes(base + pos, &mut scratch[..want])?;
            hasher.update(&scratch[..want]);
            on_chunk(&scratch[..want]);
            pos += want as u64;
            rem -= want as u64;
        }
        clusters_read += 1;
        if rem > 0 {
            clus = fat_next_cluster(r, bpb, clus)?.ok_or(())?;
        }
    }
    Ok((hasher.finish(), clusters_read))
}

/// Pure ELF32 Qualcomm split-MDT parser used for ADSP DTB and ADSP PAS loading.
pub mod elf32_mdt {
    pub const PT_LOAD: u32 = 1;
    pub const QCOM_MDT_TYPE_HASH: u32 = 2;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Phdr {
        pub index: u8,
        pub p_type: u32,
        pub p_offset: u32,
        pub p_paddr: u32,
        pub p_filesz: u32,
        pub p_memsz: u32,
        pub p_flags: u32,
    }

    impl Phdr {
        pub const fn empty() -> Self {
            Self {
                index: 0,
                p_type: 0,
                p_offset: 0,
                p_paddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_flags: 0,
            }
        }

        pub const fn is_loadable_non_hash(&self) -> bool {
            self.p_type == PT_LOAD
                && ((self.p_flags >> 24) & 7) != QCOM_MDT_TYPE_HASH
                && self.p_memsz > 0
        }
    }

    pub struct ParsedMdt {
        pub phdrs: [Phdr; 64],
        pub count: usize,
        pub min_pa: u32,
        pub max_pa: u32,
        pub span: u32,
        pub load_count: usize,
    }

    #[inline]
    fn rd32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    #[inline]
    fn rd16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([b[off], b[off + 1]])
    }

    pub fn parse(mdt: &[u8], region_size: u32) -> Result<ParsedMdt, u32> {
        if mdt.len() < 52 || &mdt[0..4] != b"\x7fELF" || mdt[4] != 1 {
            return Err(0x401);
        }
        let phoff = rd32(mdt, 28) as usize;
        let phentsize = rd16(mdt, 42) as usize;
        let phnum = rd16(mdt, 44) as usize;
        if phentsize < 32 || phnum == 0 || phnum > 64 {
            return Err(0x402);
        }
        let table_end = phoff
            .checked_add(phnum.checked_mul(phentsize).ok_or(0x403u32)?)
            .ok_or(0x403u32)?;
        if table_end > mdt.len() {
            return Err(0x404);
        }
        let mut phdrs = [Phdr::empty(); 64];
        let mut min_pa = u32::MAX;
        let mut max_pa = 0u32;
        let mut load_count = 0usize;

        for i in 0..phnum {
            let o = phoff + i * phentsize;
            let p = Phdr {
                index: i as u8,
                p_type: rd32(mdt, o),
                p_offset: rd32(mdt, o + 4),
                p_paddr: rd32(mdt, o + 12),
                p_filesz: rd32(mdt, o + 16),
                p_memsz: rd32(mdt, o + 20),
                p_flags: rd32(mdt, o + 24),
            };
            phdrs[i] = p;
            if p.is_loadable_non_hash() {
                if p.p_filesz > p.p_memsz {
                    return Err(0x405);
                }
                let end = p
                    .p_paddr
                    .checked_add(p.p_memsz)
                    .ok_or(0x406u32)?;
                let aligned_end = (end.checked_add(0xfff).ok_or(0x406u32)?) & !0xfff;
                if p.p_paddr < min_pa {
                    min_pa = p.p_paddr;
                }
                if aligned_end > max_pa {
                    max_pa = aligned_end;
                }
                load_count += 1;
            }
        }
        if load_count == 0 || max_pa < min_pa {
            return Err(0x407);
        }
        let span = max_pa - min_pa;
        if span == 0 || span > region_size {
            return Err(0x408);
        }
        Ok(ParsedMdt {
            phdrs,
            count: phnum,
            min_pa,
            max_pa,
            span,
            load_count,
        })
    }
}

/// Pure `qcom_scm_assign_mem` (`0x4200_0c16`, `arginfo = 0x1117`) descriptor builder.
/// Layout matches YAAP `drivers/firmware/qcom_scm.c` and `targets/moto-g-play-2024/wlan/modem_boot.c`:
///   words [0..2]:   `qcom_scm_mem_map_info { u64 mem_addr, u64 mem_size }` (16 B)
///   word  [8]:      `u32 src_vmid` (4 B, zero-extended in u64 slot)
///   words [16..25]: `qcom_scm_current_perm_info[N]` (24 B each: `{ u32 vmid, u32 perm, u64 ctx=0, u32 ctx_sz=0, u32 pad=0 }`)
///   words [32..39]: `ext_args[7]` (`[src_sz=4, dest_pa, dest_sz=24*N, 0, 0, 0, 0]`)
pub mod scm_assign {
    pub const SMC_ID: u64 = 0x4200_0c16;
    pub const ARGINFO: u64 = 0x1117;
    pub const VMID_HLOS: u32 = 3;
    pub const VMID_MSS_MSA: u32 = 15;
    pub const PERM_RW: u32 = 6;

    pub const MEM_OFF: usize = 0;
    pub const SRC_OFF: usize = 8 * 8;
    pub const DST_OFF: usize = 16 * 8;
    pub const EXT_OFF: usize = 32 * 8;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Desc {
        pub words: [u64; 40],
        pub mem_pa: u64,
        pub mem_sz: u64,
        pub src_pa: u64,
        pub ext_pa: u64,
    }

    pub fn build(
        base_pa: u64,
        mem_addr: u64,
        mem_size: u64,
        src_vmid: u32,
        dsts: &[(u32, u32)],
    ) -> Option<Desc> {
        if mem_size == 0 || dsts.is_empty() || dsts.len() > 3 {
            return None;
        }
        let mut w = [0u64; 40];
        w[0] = mem_addr;
        w[1] = mem_size;
        w[8] = u64::from(src_vmid);
        for (i, &(vmid, perm)) in dsts.iter().enumerate() {
            let slot = 16 + i * 3;
            w[slot] = u64::from(vmid) | (u64::from(perm) << 32);
            w[slot + 1] = 0;
            w[slot + 2] = 0;
        }
        w[32] = 4; // src_sz (1 * sizeof(u32))
        w[33] = base_pa + DST_OFF as u64;
        w[34] = (dsts.len() as u64) * 24;
        Some(Desc {
            words: w,
            mem_pa: base_pa + MEM_OFF as u64,
            mem_sz: 16,
            src_pa: base_pa + SRC_OFF as u64,
            ext_pa: base_pa + EXT_OFF as u64,
        })
    }
}

pub fn fat_read_file_into<R: PartReader>(
    r: &mut R,
    bpb: &FatBpb,
    entry: &FatEntry,
    scratch: &mut [u8],
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<u32, ()> {
    let clus_bytes = u64::from(bpb.sec_per_clus) * u64::from(bpb.bytes_per_sector);
    let mut rem = u64::from(entry.size);
    let mut clus = entry.first_cluster;
    let mut clusters_read = 0u32;
    let max_clusters = (rem + clus_bytes - 1) / clus_bytes + 4;
    while rem > 0 {
        if u64::from(clusters_read) >= max_clusters {
            return Err(());
        }
        let base = cluster_offset(bpb, clus);
        let mut pos = 0u64;
        while pos < clus_bytes && rem > 0 {
            let want = (clus_bytes - pos).min(rem).min(scratch.len() as u64) as usize;
            r.read_bytes(base + pos, &mut scratch[..want])?;
            on_chunk(&scratch[..want]);
            pos += want as u64;
            rem -= want as u64;
        }
        clusters_read += 1;
        if rem > 0 {
            clus = fat_next_cluster(r, bpb, clus)?.ok_or(())?;
        }
    }
    Ok(clusters_read)
}

pub fn fat_hash_file<R: PartReader>(
    r: &mut R,
    bpb: &FatBpb,
    entry: &FatEntry,
    scratch: &mut [u8],
) -> Result<([u8; 32], u32), ()> {
    fat_hash_file_into(r, bpb, entry, scratch, |_| {})
}

#[cfg(target_os = "none")]
mod hw {
    use super::*;

    fn rd(a: usize) -> u32 {
        unsafe { read_volatile(a as *const u32) }
    }
    fn wr(a: usize, v: u32) {
        unsafe { write_volatile(a as *mut u32, v) }
    }
    fn dsb() {
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) }
    }
    fn counter() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) v, options(nostack, preserves_flags)) }
        v
    }
    fn freq() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nostack, preserves_flags)) }
        v
    }
    fn civac(va: usize, len: usize) {
        let mut a = va & !63;
        let end = va + len;
        while a < end {
            unsafe { core::arch::asm!("dc civac, {}", in(reg) a, options(nostack, preserves_flags)) }
            a += 64;
        }
        dsb();
    }
    fn diag(idx: usize, val: u32) {
        unsafe { write_volatile((DIAG_VA + idx * 4) as *mut u32, val) }
    }

    struct UfsHost {
        lun: u8,
        capacity: u32,
        scsi_reads: u32,
        bytes_read: u64,
        last_ocs_resp: u32,
        last_sense: u32,
        usable: bool,
    }

    impl UfsHost {
        fn command_at(&mut self, cdb: &[u8; 16], bytes: usize, buf_off: usize, allow_residual: bool) -> Result<u8, ()> {
            if !self.usable || rd(UFSHC_VA + 0x58) != 0 {
                return Err(());
            }
            let dir: u32 = if bytes == 0 { 0 } else { 2 }; // STRICTLY 0 (none) or 2 (device->host)!
            let flags: u8 = if bytes == 0 { 0 } else { 0x40 };
            for off in (0..32).step_by(4) {
                wr(DMA_VA + UTRL_OFF + off, 0);
                wr(DMA_VA + UCD_OFF + off, 0);
            }
            wr(DMA_VA + RSP_OFF, 0);
            wr(DMA_VA + RSP_OFF + 4, 0);
            wr(DMA_VA + RSP_OFF + 12, 0);
            wr(DMA_VA + UTRL_OFF, (1 << 28) | (dir << 25) | (1 << 24));
            wr(DMA_VA + UTRL_OFF + 8, 15);
            wr(DMA_VA + UTRL_OFF + 16, DMA_PA + UCD_OFF as u32);
            wr(DMA_VA + UTRL_OFF + 24, (128 << 16) | 128);
            wr(DMA_VA + UTRL_OFF + 28, (256 << 16) | u32::from(bytes != 0));
            let req = (DMA_VA + UCD_OFF) as *mut u8;
            unsafe {
                req.write_volatile(1); // COMMAND UPIU
                req.add(1).write_volatile(flags);
                req.add(2).write_volatile(self.lun);
                for (i, &b) in cdb.iter().enumerate() {
                    req.add(16 + i).write_volatile(b);
                }
            }
            wr(DMA_VA + UCD_OFF + 12, (bytes as u32).to_be());
            if bytes != 0 {
                wr(DMA_VA + PRDT_OFF, DMA_PA + buf_off as u32);
                wr(DMA_VA + PRDT_OFF + 4, 0);
                wr(DMA_VA + PRDT_OFF + 8, 0);
                wr(DMA_VA + PRDT_OFF + 12, bytes as u32 - 1);
                civac(DMA_VA + buf_off, bytes);
            }
            civac(DMA_VA + UTRL_OFF, 0x1000);
            dsb();
            wr(UFSHC_VA + 0x58, 1);
            let t0 = counter();
            let timeout = freq() * 2;
            while rd(UFSHC_VA + 0x58) & 1 != 0 {
                if counter().wrapping_sub(t0) > timeout {
                    self.usable = false;
                    self.last_ocs_resp = 0xdead_0001;
                    return Err(());
                }
            }
            civac(DMA_VA + UTRL_OFF, 0x1000);
            if bytes != 0 {
                civac(DMA_VA + buf_off, bytes);
            }
            let ocs = rd(DMA_VA + UTRL_OFF + 8) & 15;
            let rsp0 = rd(DMA_VA + RSP_OFF);
            let rsp4 = rd(DMA_VA + RSP_OFF + 4);
            let resid = rd(DMA_VA + RSP_OFF + 12);
            self.last_ocs_resp = (ocs << 24) | ((rsp0 & 0xff) << 16) | ((rsp4 >> 16) & 0xffff);
            if self.lun == 0 && cdb[0] == 0x12 {
                // Save first LUN 0 INQUIRY RESPONSE UPIU (64 bytes, incl. autosense) & UTRL (32 bytes).
                for w in 0..16 {
                    diag(92 + w, rd(DMA_VA + RSP_OFF + 4 * w));
                }
                for w in 0..8 {
                    diag(108 + w, rd(DMA_VA + UTRL_OFF + 4 * w));
                }
            }
            if ocs != 0 || (rsp0 & 0xff) != 0x21 {
                return Err(());
            }
            let rsp_code = ((rsp4 >> 16) & 0xff) as u8;
            let scsi_st = ((rsp4 >> 24) & 0xff) as u8;
            if rsp_code != 0 {
                if scsi_st == 0x02 {
                    return Ok(0x02);
                }
                return Err(());
            }
            if scsi_st == 0 && !allow_residual && resid != 0 {
                return Err(());
            }
            self.scsi_reads += 1;
            self.bytes_read += bytes as u64;
            Ok(scsi_st)
        }

        fn request_sense(&mut self) {
            let mut cdb = [0u8; 16];
            cdb[0] = 0x03;
            cdb[4] = 18;
            if self.command_at(&cdb, 18, BUF_OFF + 2048, true).is_ok() {
                let p = (DMA_VA + BUF_OFF + 2048) as *const u8;
                unsafe {
                    let sk = p.add(2).read_volatile() as u32 & 0xf;
                    let asc = p.add(12).read_volatile() as u32;
                    let ascq = p.add(13).read_volatile() as u32;
                    self.last_sense = (sk << 16) | (asc << 8) | ascq;
                }
            }
        }

        fn cmd_retry(&mut self, cdb: &[u8; 16], bytes: usize, buf_off: usize, allow_res: bool) -> Result<(), ()> {
            match self.command_at(cdb, bytes, buf_off, allow_res)? {
                0x00 => Ok(()),
                0x02 => {
                    self.request_sense();
                    match self.command_at(cdb, bytes, buf_off, allow_res)? {
                        0x00 => Ok(()),
                        _ => Err(()),
                    }
                }
                _ => Err(()),
            }
        }

        fn inquiry(&mut self) -> Result<[u8; 36], ()> {
            let mut cdb = [0u8; 16];
            cdb[0] = 0x12;
            cdb[4] = 36;
            self.cmd_retry(&cdb, 36, BUF_OFF, true)?;
            let mut out = [0u8; 36];
            let p = (DMA_VA + BUF_OFF) as *const u8;
            for i in 0..36 {
                out[i] = unsafe { p.add(i).read_volatile() };
            }
            Ok(out)
        }

        fn read_capacity(&mut self) -> Result<(u32, u32), ()> {
            let mut cdb = [0u8; 16];
            cdb[0] = 0x25;
            self.cmd_retry(&cdb, 8, BUF_OFF, false)?;
            let last_lba = rd(DMA_VA + BUF_OFF).swap_bytes();
            let blk_sz = rd(DMA_VA + BUF_OFF + 4).swap_bytes();
            Ok((blk_sz, last_lba.saturating_add(1)))
        }

        fn test_unit_ready(&mut self) -> Result<(), ()> {
            let cdb = [0u8; 16]; // TEST UNIT READY (0x00)
            self.cmd_retry(&cdb, 0, BUF_OFF, true)
        }

        /// Transition the UFS device back to ACTIVE power mode (UFS_ACTIVE_PWR_MODE = 1)
        /// via SCSI START STOP UNIT (0x1B) on W-LUN 0xD0 (no flash writes).
        fn start_active_power_mode(&mut self) -> Result<(), ()> {
            let saved = self.lun;
            self.lun = 0xd0; // UFS_UPIU_UFS_DEVICE_WLUN
            let mut cdb = [0u8; 16];
            cdb[0] = 0x1b; // START STOP UNIT
            cdb[4] = 0x10; // power condition = ACTIVE (1 << 4)
            let r = self.cmd_retry(&cdb, 0, BUF_OFF, true);
            diag(116, self.last_ocs_resp);
            diag(117, self.last_sense);
            self.lun = saved;
            r
        }

        /// Strictly READ-ONLY JEDEC UFS Query Flag read (`OP_READ_FLAG = 0x05`).
        fn query_read_flag(&mut self, idn: u8) -> Result<u32, ()> {
            if !self.usable || rd(UFSHC_VA + 0x58) != 0 {
                return Err(());
            }
            for off in (0..32).step_by(4) {
                wr(DMA_VA + UTRL_OFF + off, 0);
                wr(DMA_VA + UCD_OFF + off, 0);
                wr(DMA_VA + RSP_OFF + off, 0);
            }
            wr(DMA_VA + UTRL_OFF, (1 << 28) | (1 << 24)); // CT=1 (UFS), DD=0, INT=1
            wr(DMA_VA + UTRL_OFF + 8, 15);
            wr(DMA_VA + UTRL_OFF + 16, DMA_PA + UCD_OFF as u32);
            wr(DMA_VA + UTRL_OFF + 24, (128 << 16) | 128);
            wr(DMA_VA + UTRL_OFF + 28, 256 << 16);
            let req = (DMA_VA + UCD_OFF) as *mut u8;
            unsafe {
                req.write_volatile(0x16); // QUERY REQ
                req.add(5).write_volatile(0x01); // STD_READ
                req.add(12).write_volatile(0x05); // OP_READ_FLAG
                req.add(13).write_volatile(idn);
            }
            civac(DMA_VA + UTRL_OFF, 0x1000);
            dsb();
            wr(UFSHC_VA + 0x58, 1);
            let t0 = counter();
            while rd(UFSHC_VA + 0x58) & 1 != 0 {
                if counter().wrapping_sub(t0) > freq() * 2 {
                    self.usable = false;
                    return Err(());
                }
            }
            civac(DMA_VA + UTRL_OFF, 0x1000);
            if (rd(DMA_VA + UTRL_OFF + 8) & 15) != 0
                || (rd(DMA_VA + RSP_OFF) & 0xff) != 0x36
                || ((rd(DMA_VA + RSP_OFF + 4) >> 16) & 0xff) != 0
            {
                return Err(());
            }
            Ok(rd(DMA_VA + RSP_OFF + 20).swap_bytes())
        }

        fn read_blocks(&mut self, lba: u32, count: u16, out: &mut [u8]) -> Result<(), ()> {
            let n = usize::from(count);
            if n == 0 || n > RUN_BLOCKS || out.len() < n * BLOCK {
                return Err(());
            }
            let mut cdb = [0u8; 16];
            cdb[0] = 0x28; // READ(10) — strictly read-only
            cdb[2..6].copy_from_slice(&lba.to_be_bytes());
            cdb[7..9].copy_from_slice(&count.to_be_bytes());
            self.cmd_retry(&cdb, n * BLOCK, RUN_OFF, false)?;
            let src = unsafe { core::slice::from_raw_parts((DMA_VA + RUN_OFF) as *const u8, n * BLOCK) };
            out[..n * BLOCK].copy_from_slice(src);
            Ok(())
        }

        fn read_block(&mut self, lba: u32, out: &mut [u8; BLOCK]) -> Result<(), ()> {
            let mut cdb = [0u8; 16];
            cdb[0] = 0x28;
            cdb[2..6].copy_from_slice(&lba.to_be_bytes());
            cdb[8] = 1;
            self.cmd_retry(&cdb, BLOCK, BUF_OFF, false)?;
            let src = unsafe { core::slice::from_raw_parts((DMA_VA + BUF_OFF) as *const u8, BLOCK) };
            out.copy_from_slice(src);
            Ok(())
        }
    }

    struct UfsPartReader<'a> {
        host: &'a mut UfsHost,
        part_base_bytes: u64,
        cached_lba: u32,
        cache_valid: bool,
        cache: [u8; BLOCK],
    }

    impl<'a> PartReader for UfsPartReader<'a> {
        fn read_bytes(&mut self, offset: u64, out: &mut [u8]) -> Result<(), ()> {
            let mut done = 0usize;
            while done < out.len() {
                let abs = self.part_base_bytes + offset + done as u64;
                let lba = u32::try_from(abs / BLOCK as u64).map_err(|_| ())?;
                let in_blk = (abs % BLOCK as u64) as usize;
                // Fast path: aligned multi-block reads straight into out!
                if in_blk == 0 && (out.len() - done) >= BLOCK {
                    let blocks = ((out.len() - done) / BLOCK).min(RUN_BLOCKS);
                    self.host.read_blocks(lba, blocks as u16, &mut out[done..done + blocks * BLOCK])?;
                    done += blocks * BLOCK;
                    continue;
                }
                if !self.cache_valid || self.cached_lba != lba {
                    self.host.read_block(lba, &mut self.cache)?;
                    self.cached_lba = lba;
                    self.cache_valid = true;
                }
                let take = (BLOCK - in_blk).min(out.len() - done);
                out[done..done + take].copy_from_slice(&self.cache[in_blk..in_blk + take]);
                done += take;
            }
            Ok(())
        }
    }

    fn setup_smmu_cb0() -> Result<(), u32> {
        let smr0 = rd(SMMU_GR0_VA + 0x800);
        let s2cr0 = rd(SMMU_GR0_VA + 0xc00);
        let cbar0 = rd(SMMU_GR1_VA + 0x000);
        let cba2r0 = rd(SMMU_GR1_VA + 0x800);
        let sctlr0 = rd(SMMU_CB0_VA + 0x000);
        let tcr0 = rd(SMMU_CB0_VA + 0x030);
        let ttbr0_lo = rd(SMMU_CB0_VA + 0x020);
        let ttbr0_hi = rd(SMMU_CB0_VA + 0x024);
        diag(9, smr0);
        diag(10, s2cr0);
        diag(11, cbar0);
        diag(12, cba2r0);
        diag(13, sctlr0);
        diag(14, tcr0);
        diag(15, ttbr0_lo);
        diag(16, ttbr0_hi);

        // Verify SMR[0] is UFS SID 0x60 -> CB=0, and NO other valid SMR shares CB=0.
        if smr0 != 0x8000_0060 || (s2cr0 & 0x3_00ff) != 0 {
            return Err(0x101);
        }
        let nsmr = (rd(SMMU_GR0_VA + 0x020) & 0xff).min(128);
        for i in 1..nsmr {
            let smr = rd(SMMU_GR0_VA + 0x800 + (i as usize) * 4);
            if smr & (1 << 31) != 0 {
                let s2cr = rd(SMMU_GR0_VA + 0xc00 + (i as usize) * 4);
                if (s2cr >> 16) & 3 == 0 && (s2cr & 0xff) == 0 {
                    diag(20, i);
                    return Err(0x102);
                }
            }
        }
        diag(20, 0xffff_ffff);

        // Build stage-1 2 MiB identity page table mapping ONLY DMA_PA (0xb200_0000..0xb220_0000).
        unsafe {
            core::ptr::write_bytes((DMA_VA + L1_OFF) as *mut u8, 0, 8192);
            let l1 = (DMA_VA + L1_OFF) as *mut u64;
            let l2 = (DMA_VA + L2_OFF) as *mut u64;
            let l2_pa = u64::from(DMA_PA) + L2_OFF as u64;
            let l1_idx = (DMA_PA as usize) >> 30;
            let l2_idx = ((DMA_PA as usize) >> 21) & 511;
            write_volatile(l1.add(l1_idx), l2_pa | 3);
            // Block descriptor: AF(10), SH=IS(9:8=3), AP=RW(7:6=1), AttrIdx=0(4:2=0), ValidBlock(1:0=1)
            write_volatile(l2.add(l2_idx), u64::from(DMA_PA) | (1 << 10) | (3 << 8) | (1 << 6) | 1);
        }
        civac(DMA_VA + L1_OFF, 8192);

        // Configure CB=0 identically to proven SM8650 apps-smmu setup in violet_pcie.py.
        wr(SMMU_CB0_VA + 0x000, 0); // SCTLR off
        dsb();
        wr(SMMU_GR1_VA + 0x800, 1); // CBA2R[0]: VA64
        wr(SMMU_GR1_VA + 0x000, 0x1f000); // CBAR[0]: S1 with S2 bypass
        wr(SMMU_CB0_VA + 0x010, (7 << 15) | 2); // TCR2
        wr(SMMU_CB0_VA + 0x030, (1 << 23) | (3 << 12) | 32); // TCR: 32-bit VA, SH=IS, EPD1=1
        wr(SMMU_CB0_VA + 0x020, DMA_PA + L1_OFF as u32); // TTBR0_LO
        wr(SMMU_CB0_VA + 0x024, 0); // TTBR0_HI
        wr(SMMU_CB0_VA + 0x028, 0);
        wr(SMMU_CB0_VA + 0x02c, 0);
        wr(SMMU_CB0_VA + 0x038, 0x44); // MAIR0: AttrIdx 0 = Normal Non-Cacheable
        wr(SMMU_CB0_VA + 0x03c, 0);
        wr(SMMU_CB0_VA + 0x058, 0xffff_ffff); // Clear FSR
        wr(SMMU_CB0_VA + 0x618, 0); // TLBIALL
        wr(SMMU_CB0_VA + 0x7f0, 0); // TLBSYNC
        let t0 = counter();
        let timeout = freq() / 10;
        while rd(SMMU_CB0_VA + 0x7f4) & 1 != 0 {
            if counter().wrapping_sub(t0) > timeout {
                break;
            }
        }
        dsb();
        wr(SMMU_CB0_VA + 0x000, (1 << 12) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 1) | 1);
        dsb();
        diag(91, rd(SMMU_CB0_VA + 0x000));
        Ok(())
    }

    fn snapshot_smmu_faults() {
        diag(17, rd(SMMU_CB0_VA + 0x058)); // FSR
        diag(18, rd(SMMU_CB0_VA + 0x068)); // FSYNR0
        diag(19, rd(SMMU_GR0_VA + 0x048)); // GFSR
        diag(82, rd(SMMU_CB0_VA + 0x060)); // FAR_LO
        diag(83, rd(SMMU_CB0_VA + 0x064)); // FAR_HI
    }

    fn parse_gpt_lun(host: &mut UfsHost, lun: u8, targets: &[&[u8]]) -> Result<(GptInfo, [Option<PartEntry>; 4]), u32> {
        host.lun = lun;
        let mut blk = [0u8; BLOCK];
        host.read_block(1, &mut blk).map_err(|_| 0x210u32)?;
        let hdr = parse_gpt_header(&blk).ok_or(0x211u32)?;
        let mut found = [None; 4];
        let entries_per_block = BLOCK / (hdr.entry_size as usize);
        let total_blocks = (hdr.num_entries as usize + entries_per_block - 1) / entries_per_block;
        for bi in 0..total_blocks {
            host.read_block((hdr.entry_lba as u32) + bi as u32, &mut blk).map_err(|_| 0x212u32)?;
            for ei in 0..entries_per_block {
                let off = ei * (hdr.entry_size as usize);
                if off + 128 > BLOCK {
                    break;
                }
                let ent = &blk[off..off + 128];
                if let Some(p) = parse_gpt_entry(ent) {
                    for (ti, &tname) in targets.iter().enumerate() {
                        if ti < 4 && gpt_entry_name_eq(ent, tname) {
                            found[ti] = Some(p);
                        }
                    }
                }
            }
        }
        Ok((hdr, found))
    }

    pub fn probe_to_diag() {
        let t_start = counter();
        for i in 0..128 {
            diag(i, 0);
        }
        diag(0, DIAG_MAGIC);
        diag(1, 0); // stage: start
        diag(3, 0); // disk_wr_sect ALWAYS 0

        let cap = rd(UFSHC_VA + 0x00);
        let ver = rd(UFSHC_VA + 0x08);
        let hcs = rd(UFSHC_VA + 0x30);
        let hce = rd(UFSHC_VA + 0x34);
        let utrlba_orig = rd(UFSHC_VA + 0x50);
        let dbr = rd(UFSHC_VA + 0x58);
        diag(5, cap);
        diag(6, ver);
        diag(7, hcs);
        diag(8, utrlba_orig);

        if hce & 1 == 0 || hcs & 3 != 3 || dbr != 0 {
            diag(2, 0x001);
            return;
        }

        if let Err(e) = setup_smmu_cb0() {
            diag(1, 1);
            diag(2, e);
            return;
        }
        diag(1, 2); // smmu_ok

        // Switch legacy UTRLBA cleanly to DMA_PA inside CB=0's mapped 2 MiB window.
        wr(UFSHC_VA + 0x60, 0);
        dsb();
        let t0 = counter();
        while rd(UFSHC_VA + 0x60) & 1 != 0 {
            if counter().wrapping_sub(t0) > freq() / 2 {
                diag(2, 0x002);
                snapshot_smmu_faults();
                return;
            }
        }
        wr(UFSHC_VA + 0x50, DMA_PA + UTRL_OFF as u32);
        wr(UFSHC_VA + 0x54, 0);
        dsb();
        wr(UFSHC_VA + 0x60, 1);
        dsb();
        diag(1, 3); // ufs_init_ok

        let mut host = UfsHost {
            lun: 0,
            capacity: 0,
            scsi_reads: 0,
            bytes_read: 0,
            last_ocs_resp: 0,
            last_sense: 0,
            usable: true,
        };

        // Read fDeviceInit flag (idn=0x01) and wake UFS device to ACTIVE power mode (no flash writes).
        diag(118, host.query_read_flag(0x01).unwrap_or(0xffff_ffff));
        diag(119, host.query_read_flag(0x02).unwrap_or(0xffff_ffff)); // fPermanentWPEn
        let _ = host.start_active_power_mode();
        // Wait briefly for LU initialization after SSU.
        let t_wait = counter();
        while counter().wrapping_sub(t_wait) < freq() / 50 {}

        let mut lun_mask = 0u32;
        for lun in 0u8..6 {
            host.lun = lun;
            let _ = host.test_unit_ready();
            if let Ok(inq) = host.inquiry() {
                if lun == 0 {
                    for w in 0..4 {
                        diag(87 + w, le32(&inq, 8 + 4 * w));
                    }
                }
                if let Ok((bs, cap_blocks)) = host.read_capacity() {
                    lun_mask |= 1 << lun;
                    diag(22 + 2 * (lun as usize), bs);
                    diag(23 + 2 * (lun as usize), cap_blocks);
                } else {
                    diag(86, ((lun as u32) << 16) | 2);
                }
            } else {
                diag(86, ((lun as u32) << 16) | 1);
            }
            diag(4, host.scsi_reads);
            diag(81, (host.bytes_read / 1024) as u32);
            diag(84, host.last_ocs_resp);
            diag(85, host.last_sense);
        }
        diag(21, lun_mask);
        snapshot_smmu_faults();
        if lun_mask & (1 | (1 << 4)) != (1 | (1 << 4)) {
            diag(2, 0x003);
            return;
        }
        diag(1, 4); // luns_ok

        // Parse GPT on LUN 0 (sda: super, userdata).
        let (super_p, _) = match parse_gpt_lun(&mut host, 0, &[b"super", b"userdata"]) {
            Ok((hdr, found)) => {
                let mut mask = 0u32;
                diag(34, 1);
                diag(35, hdr.num_entries);
                diag(36, hdr.entry_size);
                if let Some(p) = found[0] {
                    mask |= 1;
                    diag(38, p.first_lba as u32);
                    diag(39, (p.first_lba >> 32) as u32);
                    diag(40, p.last_lba as u32);
                    diag(41, (p.last_lba >> 32) as u32);
                }
                if let Some(p) = found[1] {
                    mask |= 2;
                    diag(42, p.first_lba as u32);
                    diag(43, (p.first_lba >> 32) as u32);
                    diag(44, p.last_lba as u32);
                    diag(45, (p.last_lba >> 32) as u32);
                }
                diag(37, mask);
                (found[0], found[1])
            }
            Err(e) => {
                diag(2, e);
                diag(84, host.last_ocs_resp);
                diag(85, host.last_sense);
                snapshot_smmu_faults();
                return;
            }
        };

        // Parse GPT on LUN 4 (sde: modem_b, dsp_b, boot_b, bluetooth_b).
        let (modem_b, bt_b) = match parse_gpt_lun(&mut host, 4, &[b"modem_b", b"dsp_b", b"boot_b", b"bluetooth_b"]) {
            Ok((hdr, found)) => {
                let mut mask = 0u32;
                diag(50, 1);
                diag(51, hdr.num_entries);
                diag(52, hdr.entry_size);
                for &(k, base) in [(0usize, 54usize), (1, 58), (2, 62)].iter() {
                    if let Some(p) = found[k] {
                        mask |= 1 << k;
                        diag(base, p.first_lba as u32);
                        diag(base + 1, (p.first_lba >> 32) as u32);
                        diag(base + 2, p.last_lba as u32);
                        diag(base + 3, (p.last_lba >> 32) as u32);
                    }
                }
                if found[3].is_some() {
                    mask |= 1 << 3;
                }
                diag(53, mask);
                (found[0], found[3])
            }
            Err(e) => {
                diag(2, e + 0x10);
                diag(84, host.last_ocs_resp);
                diag(85, host.last_sense);
                snapshot_smmu_faults();
                return;
            }
        };
        diag(1, 5); // gpt_ok

        // Read Android LP metadata on `super` (geom at +4096, primary hdr at +12288).
        if let Some(sp) = super_p {
            host.lun = 0;
            let mut geom = [0u8; BLOCK];
            let mut hdr = [0u8; BLOCK];
            if host.read_block((sp.first_lba as u32) + 1, &mut geom).is_ok()
                && host.read_block((sp.first_lba as u32) + 3, &mut hdr).is_ok()
            {
                let lp = parse_lp_info(&geom, &hdr);
                diag(46, lp.geom_magic);
                diag(47, lp.hdr_magic);
                diag(48, lp.hdr_ver);
                diag(49, lp.num_parts);
            }
        }
        diag(1, 6); // super_ok

        // Read-only FAT lookup + SHA-256 of modem_b:image/kiwi/amss20.bin.
        let mut adsp_bpb: Option<FatBpb> = None;
        if let Some(mb) = modem_b {
            host.lun = 4;
            let mut reader = UfsPartReader {
                host: &mut host,
                part_base_bytes: mb.first_lba * BLOCK as u64,
                cached_lba: 0,
                cache_valid: false,
                cache: [0u8; BLOCK],
            };
            let mut boot = [0u8; 512];
            if reader.read_bytes(0, &mut boot).is_ok() {
                if let Some(bpb) = parse_fat_bpb(&boot) {
                    diag(66, u32::from(bpb.fat_type));
                    diag(67, bpb.bytes_per_sector);
                    diag(68, bpb.sec_per_clus);
                    if let Ok(ent) = fat_lookup_path(&mut reader, &bpb, &[b"image", b"kiwi", b"amss20.bin"]) {
                        diag(69, ent.size);
                        let mut scratch = [0u8; 16384];
                        let amss_off = 0x1000usize;
                        let mut staged_amss = 0usize;
                        let amss_fits = amss_off + (ent.size as usize) <= FW_STAGE_BYTES;
                        let res = fat_hash_file_into(&mut reader, &bpb, &ent, &mut scratch, |chunk| {
                            if amss_fits && staged_amss + chunk.len() <= ent.size as usize {
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        chunk.as_ptr(),
                                        (FW_STAGE_VA + amss_off + staged_amss) as *mut u8,
                                        chunk.len(),
                                    );
                                }
                                staged_amss += chunk.len();
                            }
                        });
                        if let Ok((digest, clusters)) = res {
                            diag(70, clusters);
                            for w in 0..8 {
                                diag(72 + w, u32::from_be_bytes([
                                    digest[4 * w], digest[4 * w + 1], digest[4 * w + 2], digest[4 * w + 3],
                                ]));
                            }
                            let sha_ok = digest == EXPECTED_AMSS20_SHA256;
                            diag(71, u32::from(sha_ok));
                            // Also stage phy_ucode20.elf right after amss20.bin in WAFFLE_FW_STAGE.
                            let phy_off = (amss_off + staged_amss + 0xfff) & !0xfff;
                            let mut phy_len = 0usize;
                            if amss_fits && staged_amss == ent.size as usize {
                                if let Ok(pent) = fat_lookup_path(&mut reader, &bpb, &[b"image", b"kiwi", b"phy_ucode20.elf"]) {
                                    if phy_off + (pent.size as usize) <= FW_STAGE_BYTES {
                                        let pres = fat_hash_file_into(&mut reader, &bpb, &pent, &mut scratch, |chunk| {
                                            if phy_len + chunk.len() <= pent.size as usize {
                                                unsafe {
                                                    core::ptr::copy_nonoverlapping(
                                                        chunk.as_ptr(),
                                                        (FW_STAGE_VA + phy_off + phy_len) as *mut u8,
                                                        chunk.len(),
                                                    );
                                                }
                                                phy_len += chunk.len();
                                            }
                                        });
                                        if pres.is_err() || phy_len != pent.size as usize {
                                            phy_len = 0;
                                        }
                                    }
                                }
                            }
                            if sha_ok && phy_len > 0 {
                                // Best-effort strictly read-only staging of bluetooth_b:image/{hmtbtfw20.tlv, hmtnv20.bin}.
                                let mut bt_fw_off = 0usize;
                                let mut bt_fw_len = 0usize;
                                let mut bt_nvm_off = 0usize;
                                let mut bt_nvm_len = 0usize;
                                let mut next_off = (phy_off + phy_len + 0xfff) & !0xfff;
                                if let Some(btp) = bt_b {
                                    let mut bt_reader = UfsPartReader {
                                        host: &mut host,
                                        part_base_bytes: btp.first_lba * BLOCK as u64,
                                        cached_lba: 0,
                                        cache_valid: false,
                                        cache: [0u8; BLOCK],
                                    };
                                    let mut bt_boot = [0u8; 512];
                                    if bt_reader.read_bytes(0, &mut bt_boot).is_ok() {
                                        if let Some(bt_bpb) = parse_fat_bpb(&bt_boot) {
                                            if let Ok(fent) = fat_lookup_path(&mut bt_reader, &bt_bpb, &[b"image", b"hmtbtfw20.tlv"]) {
                                                if next_off + (fent.size as usize) <= FW_STAGE_BYTES {
                                                    let mut copied = 0usize;
                                                    let fres = fat_hash_file_into(&mut bt_reader, &bt_bpb, &fent, &mut scratch, |chunk| {
                                                        if copied + chunk.len() <= fent.size as usize {
                                                            unsafe {
                                                                core::ptr::copy_nonoverlapping(
                                                                    chunk.as_ptr(),
                                                                    (FW_STAGE_VA + next_off + copied) as *mut u8,
                                                                    chunk.len(),
                                                                );
                                                            }
                                                            copied += chunk.len();
                                                        }
                                                    });
                                                    if fres.is_ok() && copied == fent.size as usize {
                                                        bt_fw_off = next_off;
                                                        bt_fw_len = copied;
                                                        next_off = (next_off + copied + 0xfff) & !0xfff;
                                                    }
                                                }
                                            }
                                            if let Ok(nent) = fat_lookup_path(&mut bt_reader, &bt_bpb, &[b"image", b"hmtnv20.bin"]) {
                                                if next_off + (nent.size as usize) <= FW_STAGE_BYTES {
                                                    let mut copied = 0usize;
                                                    let nres = fat_hash_file_into(&mut bt_reader, &bt_bpb, &nent, &mut scratch, |chunk| {
                                                        if copied + chunk.len() <= nent.size as usize {
                                                            unsafe {
                                                                core::ptr::copy_nonoverlapping(
                                                                    chunk.as_ptr(),
                                                                    (FW_STAGE_VA + next_off + copied) as *mut u8,
                                                                    chunk.len(),
                                                                );
                                                            }
                                                            copied += chunk.len();
                                                        }
                                                    });
                                                    if nres.is_ok() && copied == nent.size as usize {
                                                        bt_nvm_off = next_off;
                                                        bt_nvm_len = copied;
                                                        next_off = (next_off + copied + 0xfff) & !0xfff;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                civac(FW_STAGE_VA + amss_off, staged_amss);
                                civac(FW_STAGE_VA + phy_off, phy_len);
                                if bt_fw_len > 0 {
                                    civac(FW_STAGE_VA + bt_fw_off, bt_fw_len);
                                }
                                if bt_nvm_len > 0 {
                                    civac(FW_STAGE_VA + bt_nvm_off, bt_nvm_len);
                                }
                                unsafe {
                                    let hdr = FW_STAGE_VA as *mut u32;
                                    hdr.add(0).write_volatile(FW_STAGE_MAGIC);
                                    hdr.add(2).write_volatile(amss_off as u32);
                                    hdr.add(3).write_volatile(staged_amss as u32);
                                    hdr.add(4).write_volatile(phy_off as u32);
                                    hdr.add(5).write_volatile(phy_len as u32);
                                    hdr.add(6).write_volatile(1);
                                    hdr.add(7).write_volatile(next_off as u32);
                                    for w in 0..8 {
                                        hdr.add(8 + w).write_volatile(u32::from_be_bytes([
                                            digest[4 * w], digest[4 * w + 1], digest[4 * w + 2], digest[4 * w + 3],
                                        ]));
                                    }
                                    hdr.add(16).write_volatile(bt_fw_off as u32);
                                    hdr.add(17).write_volatile(bt_fw_len as u32);
                                    hdr.add(18).write_volatile(bt_nvm_off as u32);
                                    hdr.add(19).write_volatile(bt_nvm_len as u32);
                                    dsb();
                                    hdr.add(1).write_volatile(1); // ready = 1 LAST
                                }
                                civac(FW_STAGE_VA, 128);
                                diag(120, FW_STAGE_MAGIC);
                                diag(121, 1);
                                diag(122, staged_amss as u32);
                                diag(123, phy_len as u32);
                                diag(124, bt_fw_len as u32);
                                diag(125, bt_nvm_len as u32);
                            }
                            diag(1, 8); // DONE!
                            adsp_bpb = Some(bpb);
                        } else {
                            diag(2, 0x303);
                        }
                    } else {
                        diag(2, 0x302);
                    }
                } else {
                    diag(2, 0x301);
                }
            } else {
                diag(2, 0x300);
            }
        } else {
            diag(2, 0x304);
        }

        if let (Some(mb), Some(bpb)) = (modem_b, adsp_bpb) {
            {
                host.lun = 4;
                let mut adsp_reader = UfsPartReader {
                    host: &mut host,
                    part_base_bytes: mb.first_lba * BLOCK as u64,
                    cached_lba: 0,
                    cache_valid: false,
                    cache: [0u8; BLOCK],
                };
                adsp_pas_boot(&mut adsp_reader, &bpb);
            }
            let efs_info = stage_mpss_efs_ro(&mut host);
            {
                host.lun = 4;
                let mut mpss_reader = UfsPartReader {
                    host: &mut host,
                    part_base_bytes: mb.first_lba * BLOCK as u64,
                    cached_lba: 0,
                    cache_valid: false,
                    cache: [0u8; BLOCK],
                };
                mpss_pas_boot(&mut mpss_reader, &bpb, efs_info);
            }
        }

        diag(4, host.scsi_reads);
        diag(81, (host.bytes_read / 1024) as u32);
        let f = freq();
        diag(80, if f > 0 { ((counter().wrapping_sub(t_start)) * 1000 / f) as u32 } else { 0 });
        diag(84, host.last_ocs_resp);
        diag(85, host.last_sense);
        snapshot_smmu_faults();
    }

    // ========================================================================
    // M8A: Strictly read-only ADSP PAS boot (adsp_dtb PID 0x24 + adsp PID 1)
    // ========================================================================
    extern "C" {
        fn waffle_pas_smc(
            slot: u32,
            cont_slot: u32,
            x0: u64,
            x1: u64,
            x2: u64,
            x3: u64,
            x4: u64,
            x5: u64,
            out_x1: *mut u64,
            out_x2: *mut u64,
            out_x3: *mut u64,
        ) -> u64;
    }

    const ADSP_DIAG_VA: usize = 0x0c10_7000;
    const MPSS_DIAG_VA: usize = 0x0c10_a000;
    const IPCC_VA: usize = 0x0c10_5000;
    const QMP_VA: usize = 0x0c10_6000;
    const SMEM_VA: usize = 0x0cc0_0000;
    const PAS_META_VA: usize = 0x0ce0_0000; // PA 0xb2a0_0000..0xb2b0_0000 (1 MiB uncached AP RAM)
    const FASTRPC_PT_OFF: usize = 0x0002_0000; // L1/L2/L3 (12 KiB) at PA 0xb2a2_0000
    const FASTRPC_PT_PA: u64 = 0xb2a2_0000;
    const FASTRPC_DMA_OFF: usize = 0x0004_0000; // 256 KiB DMA + VFS arena at PA 0xb2a4_0000
    const FASTRPC_DMA_PA: u64 = 0xb2a4_0000;
    const FASTRPC_DMA_BYTES: usize = 0x0004_0000;
    const FASTRPC_CB: usize = 41;
    const PCIE_RESERVED_SMR_SLOT: usize = 100;
    const FASTRPC_SMR_VAL_A: u32 = 0x8080_1004; // SID 0x1004, mask 0x80
    const FASTRPC_SMR_VAL_B: u32 = 0x8020_1044; // SID 0x1044, mask 0x20

    const AUDIO_PT_OFF: usize = 0x0002_4000; // L1/L2/L3 (12 KiB) at PA 0xb2a2_4000
    const AUDIO_PT_PA: u64 = 0xb2a2_4000;
    const SCM_ASSIGN_OFF: usize = 0x0002_8000; // 4 KiB scratch for qcom_scm_assign_mem at PA 0xb2a2_8000
    const SCM_ASSIGN_PA: u64 = 0xb2a2_8000;
    const AUDIO_DMA_OFF: usize = 0x0008_0000; // 512 KiB audio DMA pool at PA 0xb2a8_0000
    const AUDIO_DMA_PA: u64 = 0xb2a8_0000;
    const AUDIO_DMA_BYTES: usize = 0x0008_0000;
    const AUDIO_IOVA_BASE: u64 = 0x1000_0000;
    const AUDIO_CB: usize = 42;
    const AUDIO_SMR_VAL_A: u32 = 0x8080_1001; // SID 0x1001, mask 0x80
    const AUDIO_SMR_VAL_B: u32 = 0x8000_1061; // SID 0x1061, mask 0x00

    const DTB_META_OFF: usize = 0x0000_0000;
    const DTB_META_PA: u64 = 0xb2a0_0000;
    const MPSS_DTB_META_OFF: usize = 0x0000_8000;
    const MPSS_DTB_META_PA: u64 = 0xb2a0_8000;
    const ADSP_META_OFF: usize = 0x0001_0000;
    const ADSP_META_PA: u64 = 0xb2a1_0000;
    const MPSS_META_OFF: usize = 0x0001_8000;
    const MPSS_META_PA: u64 = 0xb2a1_8000;
    const DTB_LOAD_VA: usize = 0x1008_0000; // PA 0x9de8_0000..0x9df0_0000 (512 KiB uncached)
    const DTB_LOAD_PA: u64 = 0x9de8_0000;
    const DTB_MAX_SPAN: u32 = 0x0008_0000;
    const ADSP_LOAD_VA: usize = 0x1010_0000; // PA 0x9df0_0000..0xa318_0000 (82.5 MiB uncached)
    const ADSP_LOAD_PA: u64 = 0x9df0_0000;
    const ADSP_MAX_SPAN: u32 = 0x0528_0000;
    const MPSS_LOAD_VA: usize = 0x2000_0000; // PA 0x8bc0_0000..0x99e0_0000 (226 MiB uncached)
    const MPSS_LOAD_PA: u64 = 0x8bc0_0000;
    const MPSS_MAX_SPAN: u32 = 0x0e20_0000;
    const MPSS_DTB_LOAD_VA: usize = 0x2f00_0000; // PA 0x9b00_0000..0x9b08_0000 (512 KiB uncached)
    const MPSS_DTB_LOAD_PA: u64 = 0x9b00_0000;
    const MPSS_DTB_MAX_SPAN: u32 = 0x0008_0000;
    const MPSS_RMTFS_DMA_PA: u64 = 0xb800_0000;
    const MPSS_RMTFS_DMA_SIZE: u64 = 0x0040_0000; // 4 MiB shared (HLOS + MSS_MSA)
    const MPSS_MEMSHARE_C1_PA: u64 = 0xb840_0000;
    const MPSS_MEMSHARE_C1_SIZE: u64 = 0x0050_0000; // 5 MiB (MSS_MSA)
    const MPSS_MEMSHARE_C6_PA: u64 = 0xb8a0_0000;
    const MPSS_MEMSHARE_C6_SIZE: u64 = 0x0040_0000; // 4 MiB shared (HLOS + MSS_MSA)
    const MPSS_EFS_STAGE_VA: usize = 0x3000_0000; // PA 0xb900_0000..0xba00_0000 (16 MiB cacheable)
    const MPSS_EFS_HDR_OFF: usize = 0x00fe_0000;
    const MPSS_EFS_MAGIC: u32 = 0x3153_4645; // "EFS1"

    const SMC_SLOT_INFO: u32 = 20;
    const SMC_SLOT_INIT: u32 = 21;
    const SMC_SLOT_MEM: u32 = 22;
    const SMC_SLOT_AUTH: u32 = 23;
    const SMC_SLOT_CONT: u32 = 24;
    const SMC_SLOT_ASSIGN: u32 = 26;

    const ADSP_DIAG_MAGIC: u32 = 0x3153_4441; // "ADS1"
    const MPSS_DIAG_MAGIC: u32 = 0x3153_504d; // "MPS1"

    #[inline(always)]
    fn adiag(w: usize, v: u32) {
        unsafe { ((ADSP_DIAG_VA + w * 4) as *mut u32).write_volatile(v) };
    }

    #[inline(always)]
    fn mdiag(w: usize, v: u32) {
        unsafe { ((MPSS_DIAG_VA + w * 4) as *mut u32).write_volatile(v) };
    }

    #[inline(always)]
    fn now_ms() -> u32 {
        let f = freq();
        if f > 0 { (counter() * 1000 / f) as u32 } else { 0 }
    }

    fn delay_ms(ms: u32) {
        let f = freq();
        if f == 0 {
            return;
        }
        let ticks = (f * u64::from(ms)) / 1000;
        let t0 = counter();
        while counter().wrapping_sub(t0) < ticks {
            unsafe { core::arch::asm!("yield", options(nostack, nomem, preserves_flags)) };
        }
    }

    fn write_uncached(mut dst: usize, src: &[u8]) {
        let mut i = 0usize;
        while i < src.len() && (dst & 7) != 0 {
            unsafe { (dst as *mut u8).write_volatile(src[i]) };
            dst += 1;
            i += 1;
        }
        while src.len() - i >= 8 {
            let q = u64::from_le_bytes([
                src[i], src[i + 1], src[i + 2], src[i + 3],
                src[i + 4], src[i + 5], src[i + 6], src[i + 7],
            ]);
            unsafe { (dst as *mut u64).write_volatile(q) };
            dst += 8;
            i += 8;
        }
        while src.len() - i >= 4 {
            let w = u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]]);
            unsafe { (dst as *mut u32).write_volatile(w) };
            dst += 4;
            i += 4;
        }
        while i < src.len() {
            unsafe { (dst as *mut u8).write_volatile(src[i]) };
            dst += 1;
            i += 1;
        }
    }

    fn zero_uncached(mut dst: usize, mut len: usize) {
        while len > 0 && (dst & 7) != 0 {
            unsafe { (dst as *mut u8).write_volatile(0) };
            dst += 1;
            len -= 1;
        }
        while len >= 8 {
            unsafe { (dst as *mut u64).write_volatile(0) };
            dst += 8;
            len -= 8;
        }
        while len >= 4 {
            unsafe { (dst as *mut u32).write_volatile(0) };
            dst += 4;
            len -= 4;
        }
        while len > 0 {
            unsafe { (dst as *mut u8).write_volatile(0) };
            dst += 1;
            len -= 1;
        }
    }

    fn qmp_kick_aop() {
        dsb();
        unsafe { ((IPCC_VA + 0x0c) as *mut u32).write_volatile(0) }; // client=0 (AOP), sig=0
        dsb();
    }

    /// Send `{class: image, res: load_state, name: <name>, val: on}` over AOSS QMP.
    /// Reuses an already-open QMP channel (`QMP_VA + 0x30 == 0xffff`) on subsequent subsystems.
    fn qmp_send_load_state(name: &[u8], record_adsp_diag: bool) -> (u32, u32) {
        let magic = rd(QMP_VA + 0x00);
        if record_adsp_diag { adiag(6, magic); }
        if magic != 0x4d41_494c {
            return (1, magic);
        }
        let ver = rd(QMP_VA + 0x04);
        if ver != 1 {
            return (2, ver);
        }
        if rd(QMP_VA + 0x30) != 0x0000_ffff || rd(QMP_VA + 0x14) != 0x0000_ffff {
            let ulink = rd(QMP_VA + 0x0c);
            if record_adsp_diag { adiag(7, ulink); }
            wr(QMP_VA + 0x10, ulink); // ack ucore link
            wr(QMP_VA + 0x24, 0x0000_ffff); // mcore link up
            qmp_kick_aop();
            let mut ok = false;
            for _ in 0..200 {
                if rd(QMP_VA + 0x28) == 0x0000_ffff {
                    ok = true;
                    break;
                }
                delay_ms(1);
            }
            if !ok {
                return (3, rd(QMP_VA + 0x28));
            }
            wr(QMP_VA + 0x2c, 0x0000_ffff); // mcore ch up
            qmp_kick_aop();
            ok = false;
            for _ in 0..200 {
                let uch = rd(QMP_VA + 0x14);
                if record_adsp_diag { adiag(8, uch); }
                if uch == 0x0000_ffff {
                    ok = true;
                    break;
                }
                delay_ms(1);
            }
            if !ok {
                return (4, rd(QMP_VA + 0x14));
            }
            wr(QMP_VA + 0x18, 0x0000_ffff); // ack ucore ch
            qmp_kick_aop();
            ok = false;
            for _ in 0..200 {
                if rd(QMP_VA + 0x30) == 0x0000_ffff {
                    ok = true;
                    break;
                }
                delay_ms(1);
            }
            if !ok {
                return (5, rd(QMP_VA + 0x30));
            }
        }
        let mbox_sz = rd(QMP_VA + 0x34) as usize;
        let mbox_off = rd(QMP_VA + 0x38) as usize;
        if mbox_sz < 68 || mbox_off + 68 > 0x400 {
            return (6, mbox_sz as u32);
        }
        for _ in 0..200 {
            if rd(QMP_VA + mbox_off) == 0 {
                break;
            }
            delay_ms(1);
        }
        let mut msg = [0u8; 64];
        let pre = b"{class: image, res: load_state, name: ";
        let suf = b", val: on}";
        if pre.len() + name.len() + suf.len() > msg.len() {
            return (8, 0);
        }
        msg[..pre.len()].copy_from_slice(pre);
        msg[pre.len()..pre.len() + name.len()].copy_from_slice(name);
        msg[pre.len() + name.len()..pre.len() + name.len() + suf.len()].copy_from_slice(suf);
        for w in 0..16 {
            let word = u32::from_le_bytes([msg[4 * w], msg[4 * w + 1], msg[4 * w + 2], msg[4 * w + 3]]);
            wr(QMP_VA + mbox_off + 4 + 4 * w, word);
        }
        wr(QMP_VA + mbox_off, 64);
        let _ = rd(QMP_VA + mbox_off);
        qmp_kick_aop();
        let mut rem = 64u32;
        for _ in 0..200 {
            rem = rd(QMP_VA + mbox_off);
            if record_adsp_diag { adiag(9, rem); }
            if rem == 0 {
                return (0, 0);
            }
            delay_ms(1);
        }
        (7, rem)
    }

    fn qmp_toggle_adsp_load_state() -> u32 {
        qmp_send_load_state(b"adsp", true).0
    }

    fn smem_find_partition(remote_host: u16) -> Result<(usize, usize), u32> {
        const SMEM_SIZE: usize = 0x0020_0000;
        const PTABLE: usize = SMEM_SIZE - 4096;
        if rd(SMEM_VA + PTABLE) != 0x434f_5424 {
            return Err(0x501);
        }
        let num = rd(SMEM_VA + PTABLE + 8) as usize;
        if num > 64 {
            return Err(0x502);
        }
        for i in 0..num {
            let e = SMEM_VA + PTABLE + 32 + i * 48;
            let off = rd(e) as usize;
            let size = rd(e + 4) as usize;
            let h0 = unsafe { ((e + 12) as *const u16).read_volatile() };
            let h1 = unsafe { ((e + 14) as *const u16).read_volatile() };
            if ((h0 == 0 && h1 == remote_host) || (h0 == remote_host && h1 == 0))
                && off + size <= SMEM_SIZE
                && size >= 32
                && rd(SMEM_VA + off) == 0x5452_5024
            {
                return Ok((off, size));
            }
        }
        Err(0x503)
    }

    fn smem_prealloc() -> Result<(), u32> {
        let (poff, psize) = smem_find_partition(2)?;
        adiag(19, 1);
        adiag(20, poff as u32);
        adiag(21, psize as u32);

        let desc_off = smem_alloc_item(poff, psize, 478, 32)?;
        let tx_off = smem_alloc_item(poff, psize, 479, 16384)?;
        let smp_off = smem_publish_smp2p(poff, psize)?;
        adiag(22, desc_off as u32);
        adiag(23, tx_off as u32);
        adiag(24, smp_off as u32);
        Ok(())
    }

    fn smem_find_item(poff: usize, psize: usize, item: u16) -> Option<(usize, usize)> {
        let base = SMEM_VA + poff;
        let free_u = rd(base + 12) as usize;
        if free_u < 32 || free_u > psize {
            return None;
        }
        let mut cur = 32usize;
        while cur + 16 <= free_u {
            let canary = unsafe { ((base + cur) as *const u16).read_volatile() };
            if canary != 0xa5a5 {
                break;
            }
            let it = unsafe { ((base + cur + 2) as *const u16).read_volatile() };
            let sz = rd(base + cur + 4) as usize;
            let pad_d = unsafe { ((base + cur + 8) as *const u16).read_volatile() } as usize;
            let pad_h = unsafe { ((base + cur + 10) as *const u16).read_volatile() } as usize;
            let data_off = cur.checked_add(16)?.checked_add(pad_h)?;
            let next = data_off.checked_add(sz)?;
            if next <= cur || next > free_u {
                break;
            }
            if it == item {
                return Some((poff + data_off, sz.saturating_sub(pad_d)));
            }
            cur = next;
        }
        None
    }

    fn smem_alloc_item(poff: usize, psize: usize, item: u16, size: usize) -> Result<usize, u32> {
        if let Some((off, _)) = smem_find_item(poff, psize, item) {
            return Ok(off);
        }
        let base = SMEM_VA + poff;
        let free_u = rd(base + 12) as usize;
        let free_c = rd(base + 16) as usize;
        let aligned = (size + 7) & !7;
        let alloc_sz = 16 + aligned;
        if free_u < 32 || free_u > free_c || free_c > psize || free_u + alloc_sz > free_c {
            return Err(0x504);
        }
        let h = base + free_u;
        zero_uncached(h + 16, aligned);
        unsafe {
            (h as *mut u16).write_volatile(0xa5a5);
            ((h + 2) as *mut u16).write_volatile(item);
            ((h + 4) as *mut u32).write_volatile(aligned as u32);
            ((h + 8) as *mut u16).write_volatile((aligned - size) as u16);
            ((h + 10) as *mut u16).write_volatile(0);
            ((h + 12) as *mut u32).write_volatile(0);
        }
        dsb();
        wr(base + 12, (free_u + alloc_sz) as u32);
        Ok(poff + free_u + 16)
    }

    fn smem_publish_smp2p_for(
        poff: usize,
        psize: usize,
        item: u16,
        remote_pid: u32,
        ipcc_client: u32,
        include_sleepstate: bool,
    ) -> Result<usize, u32> {
        let smp_off = smem_alloc_item(poff, psize, item, 340)?;
        let base = SMEM_VA + smp_off;
        wr(base + 0 * 4, 0);
        wr(base + 1 * 4, 0);
        wr(base + 2 * 4, remote_pid << 16); // local_pid=0 (APPS)
        let valid_entries = if include_sleepstate { 2u32 } else { 1u32 };
        wr(base + 3 * 4, (valid_entries << 16) | 16u32);
        wr(base + 4 * 4, 0);
        // Entry 0: "master-kernel" = 0
        wr(base + 5 * 4, 0x7473_616d);
        wr(base + 6 * 4, 0x6b2d_7265);
        wr(base + 7 * 4, 0x656e_7265);
        wr(base + 8 * 4, 0x0000_006c);
        wr(base + 9 * 4, 0);
        if include_sleepstate {
            // Entry 1: "sleepstate" = BIT(12) PROC_AWAKE
            wr(base + 10 * 4, 0x6565_6c73);
            wr(base + 11 * 4, 0x6174_7370);
            wr(base + 12 * 4, 0x0000_6574);
            wr(base + 13 * 4, 0);
            wr(base + 14 * 4, 1u32 << 12);
        }
        dsb();
        wr(base + 0 * 4, 0x504d_5324); // "$SMP"
        dsb();
        wr(base + 1 * 4, (1u32 << 8) | 1u32); // version=1, features=SMP2P_FEATURE_SSR_ACK(1)
        dsb();
        wr(IPCC_VA + 0x0c, (ipcc_client << 16) | 2u32); // sig=2 (SMP2P)
        dsb();
        Ok(smp_off)
    }

    fn smem_publish_smp2p(poff: usize, psize: usize) -> Result<usize, u32> {
        smem_publish_smp2p_for(poff, psize, 429, 2, 3, true)
    }

    fn scm_assign_mem_multi(pa: u64, size: u64, src_vmid: u32, dsts: &[(u32, u32)]) -> (u64, u64) {
        let Some(desc) = scm_assign::build(SCM_ASSIGN_PA, pa, size, src_vmid, dsts) else {
            return (0xdead_0001, 0);
        };
        let dst = (PAS_META_VA + SCM_ASSIGN_OFF) as *mut u64;
        for (i, &w) in desc.words.iter().enumerate() {
            unsafe { write_volatile(dst.add(i), w) };
        }
        dsb();
        let (mut r1, mut r2, mut r3) = (0u64, 0u64, 0u64);
        let rc = unsafe {
            waffle_pas_smc(
                SMC_SLOT_ASSIGN, SMC_SLOT_CONT,
                scm_assign::SMC_ID, scm_assign::ARGINFO,
                desc.mem_pa, desc.mem_sz, desc.src_pa, desc.ext_pa,
                &mut r1, &mut r2, &mut r3,
            )
        };
        (rc, r1)
    }

    fn scm_assign_mem_single(pa: u64, size: u64, src_vmid: u32, dst_vmid: u32, dst_perm: u32) -> (u64, u64) {
        scm_assign_mem_multi(pa, size, src_vmid, &[(dst_vmid, dst_perm)])
    }

    /// Strictly READ-ONLY snapshot of LUN 5 (`sdf`) modem EFS partitions into volatile RAM
    /// (`MPSS_EFS_STAGE_VA`, 16 MiB). Contains ZERO UFS writes; all modem writes stay in DRAM.
    fn stage_mpss_efs_ro(host: &mut UfsHost) -> (u32, u32, u32, u32) {
        let t0 = now_ms();
        let hdr = (MPSS_EFS_STAGE_VA + MPSS_EFS_HDR_OFF) as *mut u32;
        civac(MPSS_EFS_STAGE_VA + MPSS_EFS_HDR_OFF, 64);
        if unsafe { hdr.add(0).read_volatile() == MPSS_EFS_MAGIC && hdr.add(1).read_volatile() == 1 } {
            return (
                MPSS_EFS_MAGIC,
                unsafe { hdr.add(6).read_volatile() },
                unsafe { hdr.add(7).read_volatile() },
                0,
            );
        }
        let Ok((_, found)) = parse_gpt_lun(host, 5, &[b"modemst1", b"modemst2", b"fsg", b"fsc"]) else {
            return (0, 0, 0, now_ms().wrapping_sub(t0));
        };
        const LAYOUT: [(usize, usize); 4] = [
            (0x0000_0000, 0x0040_0000), // modemst1 (4 MiB)
            (0x0040_0000, 0x0040_0000), // modemst2 (4 MiB)
            (0x0080_0000, 0x0040_0000), // fsg (4 MiB)
            (0x00c0_0000, 0x0002_0000), // fsc (128 KiB)
        ];
        let scratch: &mut [u8; 65536] = unsafe { &mut *core::ptr::addr_of_mut!(PAS_SCRATCH) };
        let mut mask = 0u32;
        let mut sizes = [0u32; 4];
        let mut total = 0u32;
        host.lun = 5;
        for idx in 0..4usize {
            let (dst_off, cap) = LAYOUT[idx];
            if let Some(p) = found[idx] {
                let blocks = p.last_lba.saturating_sub(p.first_lba).saturating_add(1);
                let want_bytes = (blocks.saturating_mul(BLOCK as u64)).min(cap as u64) as usize;
                let mut done = 0usize;
                let mut ok = true;
                while done < want_bytes {
                    let lba = (p.first_lba as u32).wrapping_add((done / BLOCK) as u32);
                    let rem_blks = (want_bytes - done) / BLOCK;
                    let cnt = rem_blks.min(RUN_BLOCKS);
                    if cnt == 0 {
                        break;
                    }
                    if host.read_blocks(lba, cnt as u16, &mut scratch[..cnt * BLOCK]).is_err() {
                        ok = false;
                        break;
                    }
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            scratch.as_ptr(),
                            (MPSS_EFS_STAGE_VA + dst_off + done) as *mut u8,
                            cnt * BLOCK,
                        );
                    }
                    done += cnt * BLOCK;
                }
                if ok && done == want_bytes {
                    civac(MPSS_EFS_STAGE_VA + dst_off, done);
                    mask |= 1u32 << idx;
                    sizes[idx] = done as u32;
                    total = total.wrapping_add(done as u32);
                }
            }
        }
        let elapsed = now_ms().wrapping_sub(t0);
        unsafe {
            hdr.add(0).write_volatile(MPSS_EFS_MAGIC);
            hdr.add(2).write_volatile(sizes[0]);
            hdr.add(3).write_volatile(sizes[1]);
            hdr.add(4).write_volatile(sizes[2]);
            hdr.add(5).write_volatile(sizes[3]);
            hdr.add(6).write_volatile(mask);
            hdr.add(7).write_volatile(total);
            dsb();
            hdr.add(1).write_volatile(u32::from(mask == 0x0f));
        }
        civac(MPSS_EFS_STAGE_VA + MPSS_EFS_HDR_OFF, 64);
        (MPSS_EFS_MAGIC, mask, total, elapsed)
    }

    fn format_seg_name(prefix: &[u8], idx: u8, out: &mut [u8; 16]) -> usize {
        let mut n = 0usize;
        for &c in prefix {
            out[n] = c;
            n += 1;
        }
        out[n] = b'.';
        out[n + 1] = b'b';
        out[n + 2] = b'0' + (idx / 10);
        out[n + 3] = b'0' + (idx % 10);
        n + 4
    }

    fn setup_fastrpc_smmu_cb41(zero_dma: bool) {
        let idr0 = rd(SMMU_GR0_VA + 0x020);
        let idr1 = rd(SMMU_GR0_VA + 0x024);
        adiag(156, idr1);
        adiag(159, idr0);
        let nsmr = (idr0 & 0xff).min(128) as usize;
        if nsmr < 4 {
            adiag(160, 0x4101);
            return;
        }
        let mut slot_a: Option<usize> = None;
        let mut slot_b: Option<usize> = None;
        for i in 0..nsmr {
            let smr = rd(SMMU_GR0_VA + 0x800 + 4 * i);
            if smr == FASTRPC_SMR_VAL_A {
                slot_a = Some(i);
            } else if smr == FASTRPC_SMR_VAL_B {
                slot_b = Some(i);
            } else if smr & (1 << 31) != 0 {
                let mask = (smr >> 16) & 0x7fff;
                let id = smr & 0x7fff;
                if ((id ^ 0x1004) & !mask & 0x7fff) == 0 || ((id ^ 0x1044) & !mask & 0x7fff) == 0 {
                    adiag(160, 0x4103);
                    adiag(161, i as u32);
                    adiag(162, smr);
                    return;
                }
            }
        }
        if slot_a.is_none() || slot_b.is_none() {
            for i in (1..nsmr).rev() {
                if i == PCIE_RESERVED_SMR_SLOT || slot_a == Some(i) || slot_b == Some(i) {
                    continue;
                }
                if rd(SMMU_GR0_VA + 0x800 + 4 * i) & (1 << 31) == 0 {
                    if slot_a.is_none() {
                        slot_a = Some(i);
                    } else if slot_b.is_none() {
                        slot_b = Some(i);
                    }
                    if slot_a.is_some() && slot_b.is_some() {
                        break;
                    }
                }
            }
        }
        let (Some(slot_a), Some(slot_b)) = (slot_a, slot_b) else {
            adiag(160, 0x4102);
            adiag(161, nsmr as u32);
            return;
        };

        // Build 3-level Stage-1 tables mapping IOVA 0x8000_0000..0x8004_0000 -> PA 0xb2a4_0000..0xb2a8_0000.
        let l1_va = PAS_META_VA + FASTRPC_PT_OFF;
        let l2_va = l1_va + 4096;
        let l3_va = l2_va + 4096;
        civac(l1_va, 12288);
        if zero_dma {
            civac(PAS_META_VA + FASTRPC_DMA_OFF, FASTRPC_DMA_BYTES);
        }
        zero_uncached(l1_va, 12288);
        unsafe {
            let l1 = l1_va as *mut u64;
            let l2 = l2_va as *mut u64;
            let l3 = l3_va as *mut u64;
            write_volatile(l1.add(2), (FASTRPC_PT_PA + 4096) | 3); // (0x8000_0000 >> 30) & 3 == 2
            write_volatile(l2.add(0), (FASTRPC_PT_PA + 8192) | 3); // (0x8000_0000 >> 21) & 511 == 0
            for p in 0..64usize {
                let pa = FASTRPC_DMA_PA + (p as u64) * 4096;
                // UXN|PXN (3<<53), AF(10), SH=IS(9:8=3), AP=RW(7:6=1), AttrIdx=0 (NC), Valid L3 page (1:0=3)
                write_volatile(l3.add(p), pa | (3u64 << 53) | 0x743);
            }
        }
        if zero_dma {
            zero_uncached(PAS_META_VA + FASTRPC_DMA_OFF, FASTRPC_DMA_BYTES);
        }
        dsb();

        wr(SMMU_CB41_VA + 0x000, 0);
        dsb();
        wr(SMMU_GR1_VA + 0x800 + 4 * FASTRPC_CB, 1); // CBA2R[41]: VA64
        wr(SMMU_GR1_VA + 4 * FASTRPC_CB, 0x1f000); // CBAR[41]: S1 with S2 bypass
        wr(SMMU_CB41_VA + 0x010, (7 << 15) | 2); // TCR2
        wr(SMMU_CB41_VA + 0x030, (1 << 23) | (3 << 12) | 32); // TCR: T0SZ=32, SH0=IS, EPD1=1
        wr(SMMU_CB41_VA + 0x020, FASTRPC_PT_PA as u32); // TTBR0_LO
        wr(SMMU_CB41_VA + 0x024, (FASTRPC_PT_PA >> 32) as u32); // TTBR0_HI
        wr(SMMU_CB41_VA + 0x028, 0);
        wr(SMMU_CB41_VA + 0x02c, 0);
        wr(SMMU_CB41_VA + 0x038, 0x44); // MAIR0: AttrIdx 0 = Normal Non-Cacheable
        wr(SMMU_CB41_VA + 0x03c, 0);
        wr(SMMU_CB41_VA + 0x058, 0xffff_ffff); // Clear FSR
        wr(SMMU_CB41_VA + 0x618, 0); // TLBIALL
        wr(SMMU_CB41_VA + 0x7f0, 0); // TLBSYNC
        let t0 = counter();
        let timeout = freq() / 10;
        while rd(SMMU_CB41_VA + 0x7f4) & 1 != 0 {
            if counter().wrapping_sub(t0) > timeout {
                break;
            }
        }
        dsb();
        wr(SMMU_CB41_VA + 0x000, (1 << 12) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 1) | 1);
        dsb();
        wr(SMMU_GR0_VA + 0xc00 + 4 * slot_a, FASTRPC_CB as u32);
        wr(SMMU_GR0_VA + 0x800 + 4 * slot_a, FASTRPC_SMR_VAL_A);
        wr(SMMU_GR0_VA + 0xc00 + 4 * slot_b, FASTRPC_CB as u32);
        wr(SMMU_GR0_VA + 0x800 + 4 * slot_b, FASTRPC_SMR_VAL_B);
        dsb();
        adiag(158, (slot_a as u32) | ((slot_b as u32) << 16));
        adiag(160, 1);
        adiag(161, rd(SMMU_CB41_VA + 0x000));
        adiag(162, rd(SMMU_GR0_VA + 0x800 + 4 * slot_a));
        adiag(163, rd(SMMU_GR0_VA + 0x800 + 4 * slot_b));
    }

    fn setup_audio_smmu_cb42(zero_dma: bool) {
        let old_sctlr = rd(SMMU_CB42_VA + 0x000);
        let old_cbar = rd(SMMU_GR1_VA + 4 * AUDIO_CB);
        adiag(175, old_sctlr);
        adiag(176, old_cbar);
        let idr0 = rd(SMMU_GR0_VA + 0x020);
        let nsmr = (idr0 & 0xff).min(128) as usize;
        if nsmr < 6 {
            adiag(171, 0x4201);
            return;
        }
        let mut slot_a: Option<usize> = None;
        let mut slot_b: Option<usize> = None;
        for i in 0..nsmr {
            let smr = rd(SMMU_GR0_VA + 0x800 + 4 * i);
            if smr == AUDIO_SMR_VAL_A {
                slot_a = Some(i);
            } else if smr == AUDIO_SMR_VAL_B {
                slot_b = Some(i);
            } else if smr & (1 << 31) != 0 {
                let s2cr = rd(SMMU_GR0_VA + 0xc00 + 4 * i);
                if ((s2cr >> 16) & 3) == 0 && (s2cr & 0xff) == AUDIO_CB as u32 {
                    adiag(171, 0x4204);
                    adiag(172, i as u32);
                    adiag(173, smr);
                    return;
                }
                let mask = (smr >> 16) & 0x7fff;
                let id = smr & 0x7fff;
                if ((id ^ 0x1001) & !mask & 0x7fff) == 0 || ((id ^ 0x1061) & !mask & 0x7fff) == 0 {
                    adiag(171, 0x4203);
                    adiag(172, i as u32);
                    adiag(173, smr);
                    return;
                }
            }
        }
        if zero_dma && (old_sctlr & 1) != 0 && slot_a.is_none() && slot_b.is_none() {
            adiag(171, 0x4205);
            return;
        }
        if slot_a.is_none() || slot_b.is_none() {
            for i in (1..nsmr).rev() {
                if i == PCIE_RESERVED_SMR_SLOT || slot_a == Some(i) || slot_b == Some(i) {
                    continue;
                }
                if rd(SMMU_GR0_VA + 0x800 + 4 * i) & (1 << 31) == 0 {
                    if slot_a.is_none() {
                        slot_a = Some(i);
                    } else if slot_b.is_none() {
                        slot_b = Some(i);
                    }
                    if slot_a.is_some() && slot_b.is_some() {
                        break;
                    }
                }
            }
        }
        let (Some(slot_a), Some(slot_b)) = (slot_a, slot_b) else {
            adiag(171, 0x4202);
            adiag(172, nsmr as u32);
            return;
        };

        // 3-level Stage-1 tables mapping IOVA 0x1000_0000..0x1008_0000 -> PA 0xb2a8_0000..0xb2b0_0000.
        let l1_idx = ((AUDIO_IOVA_BASE >> 30) & 3) as usize;
        let l2_idx = ((AUDIO_IOVA_BASE >> 21) & 511) as usize;
        let pages = AUDIO_DMA_BYTES / 4096;
        let l1_va = PAS_META_VA + AUDIO_PT_OFF;
        let l2_va = l1_va + 4096;
        let l3_va = l2_va + 4096;
        civac(l1_va, 12288);
        if zero_dma {
            civac(PAS_META_VA + AUDIO_DMA_OFF, AUDIO_DMA_BYTES);
        }
        zero_uncached(l1_va, 12288);
        unsafe {
            let l1 = l1_va as *mut u64;
            let l2 = l2_va as *mut u64;
            let l3 = l3_va as *mut u64;
            write_volatile(l1.add(l1_idx), (AUDIO_PT_PA + 4096) | 3);
            write_volatile(l2.add(l2_idx), (AUDIO_PT_PA + 8192) | 3);
            for p in 0..pages {
                let pa = AUDIO_DMA_PA + (p as u64) * 4096;
                write_volatile(l3.add(p), pa | (3u64 << 53) | 0x743);
            }
        }
        if zero_dma {
            zero_uncached(PAS_META_VA + AUDIO_DMA_OFF, AUDIO_DMA_BYTES);
        }
        dsb();

        wr(SMMU_CB42_VA + 0x000, 0);
        dsb();
        wr(SMMU_GR1_VA + 0x800 + 4 * AUDIO_CB, 1); // CBA2R[42]: VA64
        wr(SMMU_GR1_VA + 4 * AUDIO_CB, 0x1f000 | (AUDIO_CB as u32)); // CBAR[42]: S1 with S2 bypass, unique VMID
        wr(SMMU_CB42_VA + 0x010, (7 << 15) | 2); // TCR2
        wr(SMMU_CB42_VA + 0x030, (1 << 23) | (3 << 12) | 32); // TCR: T0SZ=32, SH0=IS, EPD1=1
        let ttbr0 = ((0x100u64 + AUDIO_CB as u64) << 48) | AUDIO_PT_PA;
        wr(SMMU_CB42_VA + 0x020, ttbr0 as u32);
        wr(SMMU_CB42_VA + 0x024, (ttbr0 >> 32) as u32);
        wr(SMMU_CB42_VA + 0x028, 0);
        wr(SMMU_CB42_VA + 0x02c, 0);
        wr(SMMU_CB42_VA + 0x038, 0x44); // MAIR0: Normal Non-Cacheable
        wr(SMMU_CB42_VA + 0x03c, 0);
        wr(SMMU_CB42_VA + 0x058, 0xffff_ffff); // Clear FSR
        wr(SMMU_CB42_VA + 0x618, 0); // TLBIALL
        wr(SMMU_CB42_VA + 0x7f0, 0); // TLBSYNC
        let t0 = counter();
        let timeout = freq() / 10;
        while rd(SMMU_CB42_VA + 0x7f4) & 1 != 0 {
            if counter().wrapping_sub(t0) > timeout {
                break;
            }
        }
        dsb();
        wr(SMMU_CB42_VA + 0x000, (1 << 12) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 1) | 1);
        dsb();
        wr(SMMU_GR0_VA + 0xc00 + 4 * slot_a, AUDIO_CB as u32);
        wr(SMMU_GR0_VA + 0x800 + 4 * slot_a, AUDIO_SMR_VAL_A);
        wr(SMMU_GR0_VA + 0xc00 + 4 * slot_b, AUDIO_CB as u32);
        wr(SMMU_GR0_VA + 0x800 + 4 * slot_b, AUDIO_SMR_VAL_B);
        dsb();
        adiag(170, (slot_a as u32) | ((slot_b as u32) << 16));
        adiag(171, 1);
        adiag(172, rd(SMMU_CB42_VA + 0x000));
        adiag(173, rd(SMMU_GR0_VA + 0x800 + 4 * slot_a));
        adiag(174, rd(SMMU_GR0_VA + 0x800 + 4 * slot_b));
    }

    static mut PAS_MDT_BUF: [u8; 16384] = [0u8; 16384];
    static mut PAS_SCRATCH: [u8; 65536] = [0u8; 65536];

    fn adsp_pas_boot(reader: &mut UfsPartReader, bpb: &FatBpb) {
        let t0 = now_ms();
        for i in 0..32 {
            adiag(i, 0);
        }
        adiag(0, ADSP_DIAG_MAGIC);
        adiag(1, 1);

        // Warm-restart guard: if ADSP already brought up SMEM RX FIFO (item 480) in gen 1,
        // NEVER touch DTB_LOAD_VA / ADSP_LOAD_VA or re-invoke PAS SMCs.
        {
            const SMEM_SIZE: usize = 0x0020_0000;
            const PTABLE: usize = SMEM_SIZE - 4096;
            if rd(SMEM_VA + PTABLE) == 0x434f_5424 {
                let num = rd(SMEM_VA + PTABLE + 8) as usize;
                if num <= 64 {
                    for i in 0..num {
                        let e = SMEM_VA + PTABLE + 32 + i * 48;
                        let poff = rd(e) as usize;
                        let psize = rd(e + 4) as usize;
                        let h0 = unsafe { ((e + 12) as *const u16).read_volatile() };
                        let h1 = unsafe { ((e + 14) as *const u16).read_volatile() };
                        if ((h0 == 0 && h1 == 2) || (h0 == 2 && h1 == 0))
                            && poff + psize <= SMEM_SIZE
                            && psize >= 32
                            && rd(SMEM_VA + poff) == 0x5452_5024
                        {
                            if let Some((_, rx_sz)) = smem_find_item(poff, psize, 480) {
                                if rx_sz >= 4096 {
                                    setup_fastrpc_smmu_cb41(false);
                                    setup_audio_smmu_cb42(false);
                                    if let Ok(smp_off) = smem_publish_smp2p(poff, psize) {
                                        adiag(24, smp_off as u32);
                                    }
                                    adiag(19, 1);
                                    adiag(20, poff as u32);
                                    adiag(21, psize as u32);
                                    if let Some((doff, _)) = smem_find_item(poff, psize, 478) {
                                        adiag(22, doff as u32);
                                    }
                                    if let Some((toff, _)) = smem_find_item(poff, psize, 479) {
                                        adiag(23, toff as u32);
                                    }
                                    adiag(29, rx_sz as u32);
                                    adiag(30, now_ms().wrapping_sub(t0));
                                    adiag(1, 10);
                                    return;
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }

        // Cold boot: program FastRPC SMMU CB=41 before releasing ADSP.
        // Audio SMMU CB=42 is deferred until after ADSP finishes cold boot (item 480 appears).
        setup_fastrpc_smmu_cb41(true);

        // 1. Check PAS availability.
        let (mut r1, mut r2, mut r3) = (0u64, 0u64, 0u64);
        let rc = unsafe {
            waffle_pas_smc(
                SMC_SLOT_INFO, SMC_SLOT_CONT,
                0xc200_0601, 1, 0x0200_0201, 0, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        adiag(4, r1 as u32);
        if rc != 0 || r1 != 1 {
            adiag(2, 0x100);
            adiag(3, if rc != 0 { rc as u32 } else { r1 as u32 });
            return;
        }
        adiag(1, 2);

        // 2. AOSS QMP load_state=on (best-effort diagnostic + power vote).
        let qmp_rc = qmp_toggle_adsp_load_state();
        adiag(5, qmp_rc);
        adiag(1, 3);

        // 3. Load & authenticate adsp_dtb.mdt (PAS ID 0x24).
        // Keep large transfer buffers in .bss instead of STORAGE's 128 KiB stack.
        let mdt_buf: &mut [u8; 16384] = unsafe { &mut *core::ptr::addr_of_mut!(PAS_MDT_BUF) };
        let scratch: &mut [u8; 65536] = unsafe { &mut *core::ptr::addr_of_mut!(PAS_SCRATCH) };

        let dtb_ent = match fat_lookup_path(reader, bpb, &[b"image", b"adsp_dtb.mdt"]) {
            Ok(e) if (e.size as usize) <= mdt_buf.len() => e,
            _ => { adiag(2, 0x201); return; }
        };
        let mut dtb_mdt_len = 0usize;
        if fat_read_file_into(reader, bpb, &dtb_ent, scratch, |chunk| {
            let n = chunk.len().min(mdt_buf.len() - dtb_mdt_len);
            mdt_buf[dtb_mdt_len..dtb_mdt_len + n].copy_from_slice(&chunk[..n]);
            dtb_mdt_len += n;
        }).is_err() {
            adiag(2, 0x202);
            return;
        }
        let dtb_parsed = match elf32_mdt::parse(&mdt_buf[..dtb_mdt_len], DTB_MAX_SPAN) {
            Ok(p) => p,
            Err(e) => { adiag(2, e); return; }
        };
        write_uncached(PAS_META_VA + DTB_META_OFF, &mdt_buf[..dtb_mdt_len]);
        dsb();
        adiag(13, dtb_parsed.span);

        let dtb_init = unsafe {
            waffle_pas_smc(
                SMC_SLOT_INIT, SMC_SLOT_CONT,
                0x4200_0201, 0x82, 0x24, DTB_META_PA, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        adiag(10, if dtb_init != 0 { dtb_init as u32 } else { r1 as u32 });
        if dtb_init != 0 || r1 != 0 {
            adiag(2, 0x203);
            adiag(3, if dtb_init != 0 { dtb_init as u32 } else { r1 as u32 });
            return;
        }
        let dtb_mem = unsafe {
            waffle_pas_smc(
                SMC_SLOT_MEM, SMC_SLOT_CONT,
                0x4200_0202, 0x3, 0x24, DTB_LOAD_PA, u64::from(dtb_parsed.span), 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        adiag(11, if dtb_mem != 0 { dtb_mem as u32 } else { r1 as u32 });
        if dtb_mem != 0 || r1 != 0 {
            adiag(2, 0x204);
            adiag(3, if dtb_mem != 0 { dtb_mem as u32 } else { r1 as u32 });
            return;
        }
        let mut dtb_bytes = 0u32;
        for i in 0..dtb_parsed.count {
            let ph = dtb_parsed.phdrs[i];
            if !ph.is_loadable_non_hash() {
                continue;
            }
            let off = (ph.p_paddr - dtb_parsed.min_pa) as usize;
            if ph.p_filesz > 0 {
                let mut name = [0u8; 16];
                let nlen = format_seg_name(b"adsp_dtb", ph.index, &mut name);
                let sent = match fat_lookup_path(reader, bpb, &[b"image", &name[..nlen]]) {
                    Ok(e) => e,
                    Err(()) => { adiag(2, 0x205); return; }
                };
                let mut pos = 0usize;
                if fat_read_file_into(reader, bpb, &sent, scratch, |chunk| {
                    let take = chunk.len().min((ph.p_filesz as usize).saturating_sub(pos));
                    write_uncached(DTB_LOAD_VA + off + pos, &chunk[..take]);
                    pos += take;
                }).is_err() {
                    adiag(2, 0x206);
                    return;
                }
                dtb_bytes = dtb_bytes.wrapping_add(pos as u32);
            }
            if ph.p_memsz > ph.p_filesz {
                zero_uncached(DTB_LOAD_VA + off + ph.p_filesz as usize, (ph.p_memsz - ph.p_filesz) as usize);
            }
        }
        adiag(14, dtb_bytes);
        adiag(1, 4);
        dsb();
        let dtb_auth = unsafe {
            waffle_pas_smc(
                SMC_SLOT_AUTH, SMC_SLOT_CONT,
                0x4200_0205, 0x1, 0x24, 0, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        adiag(12, if dtb_auth != 0 { dtb_auth as u32 } else { r1 as u32 });
        if dtb_auth != 0 || r1 != 0 {
            adiag(2, 0x207);
            adiag(3, if dtb_auth != 0 { dtb_auth as u32 } else { r1 as u32 });
            return;
        }
        adiag(1, 5);

        // 4. Load adsp.mdt + all PT_LOAD non-hash segments (PAS ID 1).
        let t_load = now_ms();
        let adsp_ent = match fat_lookup_path(reader, bpb, &[b"image", b"adsp.mdt"]) {
            Ok(e) if (e.size as usize) <= mdt_buf.len() => e,
            _ => { adiag(2, 0x301); return; }
        };
        let mut adsp_mdt_len = 0usize;
        if fat_read_file_into(reader, bpb, &adsp_ent, scratch, |chunk| {
            let n = chunk.len().min(mdt_buf.len() - adsp_mdt_len);
            mdt_buf[adsp_mdt_len..adsp_mdt_len + n].copy_from_slice(&chunk[..n]);
            adsp_mdt_len += n;
        }).is_err() {
            adiag(2, 0x302);
            return;
        }
        let adsp_parsed = match elf32_mdt::parse(&mdt_buf[..adsp_mdt_len], ADSP_MAX_SPAN) {
            Ok(p) => p,
            Err(e) => { adiag(2, e); return; }
        };
        write_uncached(PAS_META_VA + ADSP_META_OFF, &mdt_buf[..adsp_mdt_len]);
        dsb();
        adiag(18, adsp_parsed.span);

        let a_init = unsafe {
            waffle_pas_smc(
                SMC_SLOT_INIT, SMC_SLOT_CONT,
                0x4200_0201, 0x82, 1, ADSP_META_PA, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        adiag(24, if a_init != 0 { a_init as u32 } else { r1 as u32 });
        if a_init != 0 || r1 != 0 {
            adiag(2, 0x303);
            adiag(3, if a_init != 0 { a_init as u32 } else { r1 as u32 });
            return;
        }
        let a_mem = unsafe {
            waffle_pas_smc(
                SMC_SLOT_MEM, SMC_SLOT_CONT,
                0x4200_0202, 0x3, 1, ADSP_LOAD_PA, u64::from(adsp_parsed.span), 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        adiag(25, if a_mem != 0 { a_mem as u32 } else { r1 as u32 });
        if a_mem != 0 || r1 != 0 {
            adiag(2, 0x304);
            adiag(3, if a_mem != 0 { a_mem as u32 } else { r1 as u32 });
            return;
        }

        let mut total_bytes = 0u32;
        let mut loaded_segs = 0u32;
        for i in 0..adsp_parsed.count {
            let ph = adsp_parsed.phdrs[i];
            if !ph.is_loadable_non_hash() {
                continue;
            }
            let off = (ph.p_paddr - adsp_parsed.min_pa) as usize;
            if ph.p_filesz > 0 {
                let mut name = [0u8; 16];
                let nlen = format_seg_name(b"adsp", ph.index, &mut name);
                let sent = match fat_lookup_path(reader, bpb, &[b"image", &name[..nlen]]) {
                    Ok(e) => e,
                    Err(()) => { adiag(2, 0x305); adiag(3, u32::from(ph.index)); return; }
                };
                let mut pos = 0usize;
                let r = fat_read_file_into(reader, bpb, &sent, scratch, |chunk| {
                    let take = chunk.len().min((ph.p_filesz as usize).saturating_sub(pos));
                    write_uncached(ADSP_LOAD_VA + off + pos, &chunk[..take]);
                    pos += take;
                });
                if r.is_err() {
                    adiag(2, 0x306);
                    adiag(3, u32::from(ph.index));
                    return;
                }
                total_bytes = total_bytes.wrapping_add(pos as u32);
            }
            if ph.p_memsz > ph.p_filesz {
                zero_uncached(
                    ADSP_LOAD_VA + off + ph.p_filesz as usize,
                    (ph.p_memsz - ph.p_filesz) as usize,
                );
            }
            loaded_segs += 1;
        }
        adiag(15, loaded_segs);
        adiag(16, total_bytes);
        adiag(17, now_ms().wrapping_sub(t_load));
        adiag(1, 6);

        // 5. Pre-allocate SMEM GLINK descriptor (478) & TX FIFO (479) in partition (0, 2).
        if let Err(e) = smem_prealloc() {
            adiag(2, e);
            return;
        }
        adiag(1, 7);

        // 6. Authenticate and release ADSP (PAS ID 1). NEVER touch ADSP_WIN_VA afterwards!
        dsb();
        let a_auth = unsafe {
            waffle_pas_smc(
                SMC_SLOT_AUTH, SMC_SLOT_CONT,
                0x4200_0205, 0x1, 1, 0, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        adiag(26, if a_auth != 0 { a_auth as u32 } else { r1 as u32 });
        if a_auth != 0 || r1 != 0 {
            adiag(2, 0x307);
            adiag(3, if a_auth != 0 { a_auth as u32 } else { r1 as u32 });
            return;
        }
        adiag(1, 8);

        // 7. Poll SMEM for ADSP boot sign-of-life (FIFO_1 item 480 / SMP2P item 429).
        let t_wait = now_ms();
        let poff = unsafe { ((ADSP_DIAG_VA + 20 * 4) as *const u32).read_volatile() } as usize;
        let psize = unsafe { ((ADSP_DIAG_VA + 21 * 4) as *const u32).read_volatile() } as usize;
        let mut rx_len = 0u32;
        let mut smp2p = 0u32;
        for _ in 0..300 {
            if let Some((_, sz)) = smem_find_item(poff, psize, 480) {
                rx_len = sz as u32;
                break;
            }
            if let Some((soff, ssz)) = smem_find_item(poff, psize, 429) {
                if ssz >= 4 {
                    smp2p = rd(SMEM_VA + soff);
                }
            }
            delay_ms(10);
        }
        adiag(27, now_ms().wrapping_sub(t_wait));
        adiag(28, smp2p);
        adiag(29, rx_len);
        if rx_len >= 4096 {
            delay_ms(250);
            setup_audio_smmu_cb42(true);
        }
        adiag(177, rd(SMMU_GR0_VA + 0x048)); // GFSR
        adiag(178, rd(SMMU_GR0_VA + 0x050)); // GFSYNR0
        adiag(179, rd(SMMU_CB42_VA + 0x058)); // CB42 FSR
        adiag(30, now_ms().wrapping_sub(t0));
        adiag(1, 10); // ADSP UP!
    }

    // ========================================================================
    // M10A/M10B: Strictly read-only Modem MPSS PAS boot + RMTFS/MEMSHARE assign
    // ========================================================================
    fn mpss_pas_boot(reader: &mut UfsPartReader, bpb: &FatBpb, efs_info: (u32, u32, u32, u32)) {
        let t0 = now_ms();
        for i in 0..48 {
            mdiag(i, 0);
        }
        mdiag(0, MPSS_DIAG_MAGIC);
        mdiag(1, 1);
        mdiag(43, efs_info.0);
        mdiag(44, efs_info.1);
        mdiag(45, efs_info.2);
        mdiag(46, efs_info.3);

        // Warm-restart guard: if MPSS already populated SMEM host (0, 1) RX FIFO 480,
        // NEVER write to MPSS_LOAD_VA / MPSS_DTB_LOAD_VA or re-invoke assign/PAS SMCs.
        if let Ok((poff, psize)) = smem_find_partition(1) {
            if let Some((_, rx_sz)) = smem_find_item(poff, psize, 480) {
                if rx_sz >= 4096 {
                    if let Ok(smp_off) = smem_publish_smp2p_for(poff, psize, 428, 1, 2, false) {
                        mdiag(31, smp_off as u32);
                    }
                    mdiag(19, 1);
                    mdiag(20, poff as u32);
                    mdiag(21, psize as u32);
                    if let Some((doff, _)) = smem_find_item(poff, psize, 478) {
                        mdiag(22, doff as u32);
                    }
                    if let Some((toff, _)) = smem_find_item(poff, psize, 479) {
                        mdiag(23, toff as u32);
                    }
                    if let Some((soff, ssz)) = smem_find_item(poff, psize, 435) {
                        if ssz >= 40 {
                            mdiag(28, rd(SMEM_VA + soff));
                            mdiag(32, rd(SMEM_VA + soff + 12));
                            mdiag(33, rd(SMEM_VA + soff + 36));
                        }
                    }
                    mdiag(29, rx_sz as u32);
                    mdiag(30, now_ms().wrapping_sub(t0));
                    mdiag(1, 10);
                    return;
                }
            }
        }

        // 1. Assign 3 mpss_dsm_mem_reg regions from HLOS (3) to MSS_MSA (15) RW (6).
        const DSM_REGIONS: [(u64, u64); 3] = [
            (0x86b0_0000, 0x0490_0000), // mpss_dsm_region@86b00000 (73 MiB)
            (0x8b40_0000, 0x0080_0000), // mpss_dsm_region_2@8b400000 (8 MiB)
            (0x8480_0000, 0x0020_0000), // qlink_logging_region@84800000 (2 MiB)
        ];
        let mut dsm_mask = 0u32;
        for (idx, &(pa, sz)) in DSM_REGIONS.iter().enumerate() {
            let (rc, r1) = scm_assign_mem_single(
                pa, sz,
                scm_assign::VMID_HLOS,
                scm_assign::VMID_MSS_MSA,
                scm_assign::PERM_RW,
            );
            let combined = if rc != 0 { rc as u32 } else { r1 as u32 };
            mdiag(6 + idx, combined);
            if rc != 0 || r1 != 0 {
                mdiag(4, dsm_mask);
                mdiag(2, 0x110 + idx as u32);
                mdiag(3, combined);
                return;
            }
            dsm_mask |= 1u32 << idx;
        }
        mdiag(4, dsm_mask);
        // 1b. Assign RMTFS shared DMA (4 MiB: HLOS+MSS_MSA) and MEMSHARE C1 (5 MiB: MSS_MSA) / C6 (4 MiB: HLOS+MSS_MSA).
        let mut extra_mask = 0u32;
        let (rm_rc, rm_r1) = scm_assign_mem_multi(
            MPSS_RMTFS_DMA_PA,
            MPSS_RMTFS_DMA_SIZE,
            scm_assign::VMID_HLOS,
            &[
                (scm_assign::VMID_HLOS, scm_assign::PERM_RW),
                (scm_assign::VMID_MSS_MSA, scm_assign::PERM_RW),
            ],
        );
        mdiag(40, if rm_rc != 0 { rm_rc as u32 } else { rm_r1 as u32 });
        if rm_rc == 0 && rm_r1 == 0 { extra_mask |= 1 << 0; }

        let (m1_rc, m1_r1) = scm_assign_mem_single(
            MPSS_MEMSHARE_C1_PA,
            MPSS_MEMSHARE_C1_SIZE,
            scm_assign::VMID_HLOS,
            scm_assign::VMID_MSS_MSA,
            scm_assign::PERM_RW,
        );
        mdiag(41, if m1_rc != 0 { m1_rc as u32 } else { m1_r1 as u32 });
        if m1_rc == 0 && m1_r1 == 0 { extra_mask |= 1 << 1; }

        let (m6_rc, m6_r1) = scm_assign_mem_multi(
            MPSS_MEMSHARE_C6_PA,
            MPSS_MEMSHARE_C6_SIZE,
            scm_assign::VMID_HLOS,
            &[
                (scm_assign::VMID_HLOS, scm_assign::PERM_RW),
                (scm_assign::VMID_MSS_MSA, scm_assign::PERM_RW),
            ],
        );
        mdiag(42, if m6_rc != 0 { m6_rc as u32 } else { m6_r1 as u32 });
        if m6_rc == 0 && m6_r1 == 0 { extra_mask |= 1 << 2; }
        mdiag(39, extra_mask);
        mdiag(1, 2);

        // 2. AOSS QMP load_state=on for "modem".
        let (qmp_rc, qmp_rem) = qmp_send_load_state(b"modem", false);
        mdiag(5, qmp_rc);
        mdiag(9, qmp_rem);
        mdiag(1, 3);

        // Reuse STORAGE's .bss transfer buffers (never placed on stack).
        let mdt_buf: &mut [u8; 16384] = unsafe { &mut *core::ptr::addr_of_mut!(PAS_MDT_BUF) };
        let scratch: &mut [u8; 65536] = unsafe { &mut *core::ptr::addr_of_mut!(PAS_SCRATCH) };
        let (mut r1, mut r2, mut r3) = (0u64, 0u64, 0u64);

        // 3. Load & authenticate modem_dtb.mdt (PAS ID 0x26 -> PA 0x9b00_0000).
        let dtb_ent = match fat_lookup_path(reader, bpb, &[b"image", b"modem_dtb.mdt"]) {
            Ok(e) if (e.size as usize) <= mdt_buf.len() => e,
            _ => { mdiag(2, 0x201); return; }
        };
        let mut dtb_mdt_len = 0usize;
        if fat_read_file_into(reader, bpb, &dtb_ent, scratch, |chunk| {
            let n = chunk.len().min(mdt_buf.len() - dtb_mdt_len);
            mdt_buf[dtb_mdt_len..dtb_mdt_len + n].copy_from_slice(&chunk[..n]);
            dtb_mdt_len += n;
        }).is_err() {
            mdiag(2, 0x202);
            return;
        }
        let dtb_parsed = match elf32_mdt::parse(&mdt_buf[..dtb_mdt_len], MPSS_DTB_MAX_SPAN) {
            Ok(p) => p,
            Err(e) => { mdiag(2, e); return; }
        };
        write_uncached(PAS_META_VA + MPSS_DTB_META_OFF, &mdt_buf[..dtb_mdt_len]);
        dsb();
        mdiag(13, dtb_parsed.span);

        let dtb_init = unsafe {
            waffle_pas_smc(
                SMC_SLOT_INIT, SMC_SLOT_CONT,
                0x4200_0201, 0x82, 0x26, MPSS_DTB_META_PA, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        mdiag(10, if dtb_init != 0 { dtb_init as u32 } else { r1 as u32 });
        if dtb_init != 0 || r1 != 0 {
            mdiag(2, 0x203);
            mdiag(3, if dtb_init != 0 { dtb_init as u32 } else { r1 as u32 });
            return;
        }
        let dtb_mem = unsafe {
            waffle_pas_smc(
                SMC_SLOT_MEM, SMC_SLOT_CONT,
                0x4200_0202, 0x3, 0x26, MPSS_DTB_LOAD_PA, u64::from(dtb_parsed.span), 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        mdiag(11, if dtb_mem != 0 { dtb_mem as u32 } else { r1 as u32 });
        if dtb_mem != 0 || r1 != 0 {
            mdiag(2, 0x204);
            mdiag(3, if dtb_mem != 0 { dtb_mem as u32 } else { r1 as u32 });
            return;
        }
        let mut dtb_bytes = 0u32;
        for i in 0..dtb_parsed.count {
            let ph = dtb_parsed.phdrs[i];
            if !ph.is_loadable_non_hash() {
                continue;
            }
            let off = (ph.p_paddr - dtb_parsed.min_pa) as usize;
            if ph.p_filesz > 0 {
                let mut name = [0u8; 16];
                let nlen = format_seg_name(b"modem_dtb", ph.index, &mut name);
                let sent = match fat_lookup_path(reader, bpb, &[b"image", &name[..nlen]]) {
                    Ok(e) => e,
                    Err(()) => { mdiag(2, 0x205); return; }
                };
                let mut pos = 0usize;
                if fat_read_file_into(reader, bpb, &sent, scratch, |chunk| {
                    let take = chunk.len().min((ph.p_filesz as usize).saturating_sub(pos));
                    write_uncached(MPSS_DTB_LOAD_VA + off + pos, &chunk[..take]);
                    pos += take;
                }).is_err() {
                    mdiag(2, 0x206);
                    return;
                }
                dtb_bytes = dtb_bytes.wrapping_add(pos as u32);
            }
            if ph.p_memsz > ph.p_filesz {
                zero_uncached(MPSS_DTB_LOAD_VA + off + ph.p_filesz as usize, (ph.p_memsz - ph.p_filesz) as usize);
            }
        }
        mdiag(14, dtb_bytes);
        mdiag(1, 4);
        dsb();
        let dtb_auth = unsafe {
            waffle_pas_smc(
                SMC_SLOT_AUTH, SMC_SLOT_CONT,
                0x4200_0205, 0x1, 0x26, 0, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        mdiag(12, if dtb_auth != 0 { dtb_auth as u32 } else { r1 as u32 });
        if dtb_auth != 0 || r1 != 0 {
            mdiag(2, 0x207);
            mdiag(3, if dtb_auth != 0 { dtb_auth as u32 } else { r1 as u32 });
            return;
        }
        mdiag(1, 5);

        // 4. Load modem.mdt + all 45 PT_LOAD non-hash segments (PAS ID 4 -> PA 0x8bc0_0000).
        let t_load = now_ms();
        let m_ent = match fat_lookup_path(reader, bpb, &[b"image", b"modem.mdt"]) {
            Ok(e) if (e.size as usize) <= mdt_buf.len() => e,
            _ => { mdiag(2, 0x301); return; }
        };
        let mut m_mdt_len = 0usize;
        if fat_read_file_into(reader, bpb, &m_ent, scratch, |chunk| {
            let n = chunk.len().min(mdt_buf.len() - m_mdt_len);
            mdt_buf[m_mdt_len..m_mdt_len + n].copy_from_slice(&chunk[..n]);
            m_mdt_len += n;
        }).is_err() {
            mdiag(2, 0x302);
            return;
        }
        let m_parsed = match elf32_mdt::parse(&mdt_buf[..m_mdt_len], MPSS_MAX_SPAN) {
            Ok(p) => p,
            Err(e) => { mdiag(2, e); return; }
        };
        write_uncached(PAS_META_VA + MPSS_META_OFF, &mdt_buf[..m_mdt_len]);
        dsb();
        mdiag(18, m_parsed.span);

        let m_init = unsafe {
            waffle_pas_smc(
                SMC_SLOT_INIT, SMC_SLOT_CONT,
                0x4200_0201, 0x82, 4, MPSS_META_PA, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        mdiag(24, if m_init != 0 { m_init as u32 } else { r1 as u32 });
        if m_init != 0 || r1 != 0 {
            mdiag(2, 0x303);
            mdiag(3, if m_init != 0 { m_init as u32 } else { r1 as u32 });
            return;
        }
        let m_mem = unsafe {
            waffle_pas_smc(
                SMC_SLOT_MEM, SMC_SLOT_CONT,
                0x4200_0202, 0x3, 4, MPSS_LOAD_PA, u64::from(m_parsed.span), 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        mdiag(25, if m_mem != 0 { m_mem as u32 } else { r1 as u32 });
        if m_mem != 0 || r1 != 0 {
            mdiag(2, 0x304);
            mdiag(3, if m_mem != 0 { m_mem as u32 } else { r1 as u32 });
            return;
        }

        let mut total_bytes = 0u32;
        let mut loaded_segs = 0u32;
        for i in 0..m_parsed.count {
            let ph = m_parsed.phdrs[i];
            if !ph.is_loadable_non_hash() {
                continue;
            }
            let off = (ph.p_paddr - m_parsed.min_pa) as usize;
            if ph.p_filesz > 0 {
                let mut name = [0u8; 16];
                let nlen = format_seg_name(b"modem", ph.index, &mut name);
                let sent = match fat_lookup_path(reader, bpb, &[b"image", &name[..nlen]]) {
                    Ok(e) => e,
                    Err(()) => { mdiag(2, 0x305); mdiag(3, u32::from(ph.index)); return; }
                };
                let mut pos = 0usize;
                let r = fat_read_file_into(reader, bpb, &sent, scratch, |chunk| {
                    let take = chunk.len().min((ph.p_filesz as usize).saturating_sub(pos));
                    write_uncached(MPSS_LOAD_VA + off + pos, &chunk[..take]);
                    pos += take;
                });
                if r.is_err() {
                    mdiag(2, 0x306);
                    mdiag(3, u32::from(ph.index));
                    return;
                }
                total_bytes = total_bytes.wrapping_add(pos as u32);
            }
            if ph.p_memsz > ph.p_filesz {
                zero_uncached(
                    MPSS_LOAD_VA + off + ph.p_filesz as usize,
                    (ph.p_memsz - ph.p_filesz) as usize,
                );
            }
            loaded_segs += 1;
        }
        mdiag(15, loaded_segs);
        mdiag(16, total_bytes);
        mdiag(17, now_ms().wrapping_sub(t_load));
        mdiag(1, 6);

        // 5. Pre-allocate SMEM partition (0, 1) items 478 (desc), 479 (TX FIFO), 428 (SMP2P).
        let (poff, psize) = match smem_find_partition(1) {
            Ok(v) => v,
            Err(e) => { mdiag(2, e); return; }
        };
        mdiag(19, 1);
        mdiag(20, poff as u32);
        mdiag(21, psize as u32);
        let desc_off = match smem_alloc_item(poff, psize, 478, 32) {
            Ok(o) => o,
            Err(e) => { mdiag(2, e); return; }
        };
        let tx_off = match smem_alloc_item(poff, psize, 479, 16384) {
            Ok(o) => o,
            Err(e) => { mdiag(2, e); return; }
        };
        let smp_off = match smem_publish_smp2p_for(poff, psize, 428, 1, 2, false) {
            Ok(o) => o,
            Err(e) => { mdiag(2, e); return; }
        };
        mdiag(22, desc_off as u32);
        mdiag(23, tx_off as u32);
        mdiag(31, smp_off as u32);
        mdiag(1, 7);

        // 6. Authenticate and release MPSS (PAS ID 4). NEVER touch MPSS_LOAD_VA afterwards!
        dsb();
        let m_auth = unsafe {
            waffle_pas_smc(
                SMC_SLOT_AUTH, SMC_SLOT_CONT,
                0x4200_0205, 0x1, 4, 0, 0, 0,
                &mut r1, &mut r2, &mut r3,
            )
        };
        mdiag(26, if m_auth != 0 { m_auth as u32 } else { r1 as u32 });
        if m_auth != 0 || r1 != 0 {
            mdiag(2, 0x307);
            mdiag(3, if m_auth != 0 { m_auth as u32 } else { r1 as u32 });
            return;
        }
        mdiag(1, 8);

        // 7. Poll SMEM partition (0, 1) up to 4000 ms for MPSS RX FIFO 480 & SMP2P 435.
        let t_wait = now_ms();
        let mut rx_len = 0u32;
        let mut smp_magic = 0u32;
        let mut smp_entries = 0u32;
        let mut smp_val0 = 0u32;
        for _ in 0..400 {
            if let Some((soff, ssz)) = smem_find_item(poff, psize, 435) {
                if ssz >= 40 {
                    smp_magic = rd(SMEM_VA + soff);
                    smp_entries = rd(SMEM_VA + soff + 12);
                    smp_val0 = rd(SMEM_VA + soff + 36);
                }
            }
            if let Some((_, sz)) = smem_find_item(poff, psize, 480) {
                rx_len = sz as u32;
                if rx_len >= 4096 {
                    break;
                }
            }
            delay_ms(10);
        }
        mdiag(27, now_ms().wrapping_sub(t_wait));
        mdiag(28, smp_magic);
        mdiag(29, rx_len);
        mdiag(32, smp_entries);
        mdiag(33, smp_val0);
        if let Some((coff, csz)) = smem_find_item(poff, psize, 421) {
            mdiag(34, csz as u32);
            for w in 0..4 {
                if (w + 1) * 4 <= csz {
                    mdiag(35 + w, rd(SMEM_VA + coff + w * 4));
                }
            }
        }
        mdiag(30, now_ms().wrapping_sub(t0));
        mdiag(1, if rx_len >= 4096 { 10 } else { 9 });
    }
}

#[cfg(target_os = "none")]
pub use hw::probe_to_diag;

#[cfg(test)]
mod tests {
    use super::*;

    struct MemReader<'a>(&'a [u8]);
    impl<'a> PartReader for MemReader<'a> {
        fn read_bytes(&mut self, offset: u64, out: &mut [u8]) -> Result<(), ()> {
            let start = offset as usize;
            let end = start + out.len();
            if end > self.0.len() {
                return Err(());
            }
            out.copy_from_slice(&self.0[start..end]);
            Ok(())
        }
    }

    #[test]
    fn gpt_and_lp_parsing() {
        let mut lba1 = [0u8; 4096];
        lba1[0..8].copy_from_slice(b"EFI PART");
        lba1[48..56].copy_from_slice(&1000u64.to_le_bytes());
        lba1[72..80].copy_from_slice(&2u64.to_le_bytes());
        lba1[80..84].copy_from_slice(&64u32.to_le_bytes());
        lba1[84..88].copy_from_slice(&128u32.to_le_bytes());
        let hdr = parse_gpt_header(&lba1).unwrap();
        assert_eq!(hdr.num_entries, 64);
        assert_eq!(hdr.entry_size, 128);

        let mut ent = [0u8; 128];
        ent[0] = 1; // non-zero type GUID
        ent[32..40].copy_from_slice(&100u64.to_le_bytes());
        ent[40..48].copy_from_slice(&299u64.to_le_bytes());
        for (i, &c) in b"modem_b".iter().enumerate() {
            ent[56 + 2 * i] = c;
        }
        assert!(gpt_entry_name_eq(&ent, b"modem_b"));
        assert!(!gpt_entry_name_eq(&ent, b"modem_a"));
        assert_eq!(parse_gpt_entry(&ent), Some(PartEntry { first_lba: 100, last_lba: 299 }));

        let mut geom = [0u8; 16];
        geom[0..4].copy_from_slice(&0x616c_4467u32.to_le_bytes());
        let mut lp_hdr = [0u8; 96];
        lp_hdr[0..4].copy_from_slice(&0x414c_5030u32.to_le_bytes());
        lp_hdr[4..6].copy_from_slice(&10u16.to_le_bytes());
        lp_hdr[6..8].copy_from_slice(&2u16.to_le_bytes());
        lp_hdr[84..88].copy_from_slice(&14u32.to_le_bytes());
        let lp = parse_lp_info(&geom, &lp_hdr);
        assert_eq!(lp, LpInfo { geom_magic: 0x616c_4467, hdr_magic: 0x414c_5030, hdr_ver: 0x000a_0002, num_parts: 14 });
    }

    fn write_short_ent(buf: &mut [u8], name83: &[u8; 11], attr: u8, clus: u32, size: u32) {
        buf[0..11].copy_from_slice(name83);
        buf[11] = attr;
        buf[20..22].copy_from_slice(&((clus >> 16) as u16).to_le_bytes());
        buf[26..28].copy_from_slice(&(clus as u16).to_le_bytes());
        buf[28..32].copy_from_slice(&size.to_le_bytes());
    }

    #[test]
    fn fat16_lookup_and_sha256_noncontiguous() {
        // Synthetic FAT16 image: 512B/sec, 1 sec/clus, 1 reserved, 1 FAT of 32 secs, 512 root entries (32 secs), 4100 data clusters.
        let bps = 512usize;
        let reserved = 1usize;
        let fat_secs = 32usize;
        let root_secs = 32usize;
        let first_data = reserved + fat_secs + root_secs;
        let total_secs = first_data + 4100;
        let mut img = vec![0u8; total_secs * bps];
        img[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        img[13] = 1;
        img[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
        img[16] = 1;
        img[17..19].copy_from_slice(&512u16.to_le_bytes());
        img[22..24].copy_from_slice(&(fat_secs as u16).to_le_bytes());
        img[32..36].copy_from_slice(&(total_secs as u32).to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;

        let bpb = parse_fat_bpb(&img[..512]).unwrap();
        assert_eq!(bpb.fat_type, 16);

        let fat_off = reserved * bps;
        let root_off = (reserved + fat_secs) * bps;
        let data_off = first_data * bps;
        // Root dir -> IMAGE (dir at cluster 2)
        write_short_ent(&mut img[root_off..root_off + 32], b"IMAGE      ", 0x10, 2, 0);
        // IMAGE dir -> KIWI (dir at cluster 3)
        let c2 = data_off;
        write_short_ent(&mut img[c2..c2 + 32], b"KIWI       ", 0x10, 3, 0);
        // KIWI dir -> AMSS20.BIN (file at cluster 4 -> 6 -> EOC, 700 bytes)
        let c3 = data_off + bps;
        write_short_ent(&mut img[c3..c3 + 32], b"AMSS20  BIN", 0x20, 4, 700);
        // FAT entries
        img[fat_off + 4 * 2..fat_off + 4 * 2 + 2].copy_from_slice(&6u16.to_le_bytes());
        img[fat_off + 6 * 2..fat_off + 6 * 2 + 2].copy_from_slice(&0xffffu16.to_le_bytes());

        let payload: Vec<u8> = (0..700).map(|i| ((i * 37) & 0xff) as u8).collect();
        img[data_off + 2 * bps..data_off + 3 * bps].copy_from_slice(&payload[..512]);
        img[data_off + 4 * bps..data_off + 4 * bps + 188].copy_from_slice(&payload[512..]);

        let mut reader = MemReader(&img);
        let ent = fat_lookup_path(&mut reader, &bpb, &[b"image", b"kiwi", b"amss20.bin"]).unwrap();
        assert_eq!(ent.size, 700);
        let mut scratch = [0u8; 256];
        let (digest, clusters) = fat_hash_file(&mut reader, &bpb, &ent, &mut scratch).unwrap();
        assert_eq!(clusters, 2);
        let mut expected = sha256::Sha256::new();
        expected.update(&payload);
        assert_eq!(digest, expected.finish());
    }

    #[test]
    fn fat32_lfn_lookup() {
        let bps = 512usize;
        let reserved = 1usize;
        let fat_secs = 520usize;
        let first_data = reserved + fat_secs;
        let total_secs = first_data + 66000;
        let mut img = vec![0u8; first_data * bps + 8 * bps];
        img[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        img[13] = 1;
        img[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
        img[16] = 1;
        img[17..19].copy_from_slice(&0u16.to_le_bytes());
        img[32..36].copy_from_slice(&(total_secs as u32).to_le_bytes());
        img[36..40].copy_from_slice(&(fat_secs as u32).to_le_bytes());
        img[44..48].copy_from_slice(&2u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;

        let bpb = parse_fat_bpb(&img[..512]).unwrap();
        assert_eq!(bpb.fat_type, 32);
        let data_off = first_data * bps;
        // LFN entry for "amss20.bin" followed by mangled short name
        let lfn = &mut img[data_off..data_off + 32];
        lfn[0] = 0x41; // last, seq 1
        lfn[11] = 0x0f;
        let offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (i, &ch) in b"amss20.bin\0".iter().enumerate() {
            lfn[offs[i]..offs[i] + 2].copy_from_slice(&(ch as u16).to_le_bytes());
        }
        write_short_ent(&mut img[data_off + 32..data_off + 64], b"AMSS20~1BIN", 0x20, 3, 4);
        img[data_off + bps..data_off + bps + 4].copy_from_slice(b"test");

        let mut reader = MemReader(&img);
        let ent = fat_lookup_path(&mut reader, &bpb, &[b"amss20.bin"]).unwrap();
        assert_eq!(ent.size, 4);
        let mut scratch = [0u8; 64];
        let (digest, clusters) = fat_hash_file(&mut reader, &bpb, &ent, &mut scratch).unwrap();
        assert_eq!(clusters, 1);
        let mut expected = sha256::Sha256::new();
        expected.update(b"test");
        assert_eq!(digest, expected.finish());
    }

    #[test]
    fn elf32_mdt_dtb_and_adsp_segments() {
        // Synthetic 4-phdr ELF32: ph0=null, ph1=load, ph2=load(bss only), ph3=hash
        let mut mdt = vec![0u8; 52 + 4 * 32];
        mdt[0..4].copy_from_slice(b"\x7fELF");
        mdt[4] = 1; // ELF32
        mdt[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
        mdt[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        mdt[44..46].copy_from_slice(&4u16.to_le_bytes());  // e_phnum

        let put_ph = |b: &mut [u8], idx: usize, ty: u32, off: u32, pa: u32, fsz: u32, msz: u32, fl: u32| {
            let o = 52 + idx * 32;
            b[o..o + 4].copy_from_slice(&ty.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&off.to_le_bytes());
            b[o + 12..o + 16].copy_from_slice(&pa.to_le_bytes());
            b[o + 16..o + 20].copy_from_slice(&fsz.to_le_bytes());
            b[o + 20..o + 24].copy_from_slice(&msz.to_le_bytes());
            b[o + 24..o + 28].copy_from_slice(&fl.to_le_bytes());
        };
        put_ph(&mut mdt, 0, 0, 0, 0, 0x94, 0, 0x700_0000);
        put_ph(&mut mdt, 1, 1, 0x1000, 0x9df0_0000, 0x5228, 0x6000, 0x800_0005);
        put_ph(&mut mdt, 2, 1, 0x6000, 0x9df0_6000, 0, 0x10000, 0x800_0006);
        put_ph(&mut mdt, 3, 0, 0, 0, 0xf38, 0xf38, 0x200_0000);

        let parsed = elf32_mdt::parse(&mdt, 0x0528_0000).unwrap();
        assert_eq!(parsed.load_count, 2);
        assert_eq!(parsed.min_pa, 0x9df0_0000);
        assert_eq!(parsed.span, 0x1_6000);
        assert!(parsed.phdrs[1].is_loadable_non_hash());
        assert!(parsed.phdrs[2].is_loadable_non_hash());
        assert!(!parsed.phdrs[3].is_loadable_non_hash());
        // Region too small fails cleanly.
        assert!(elf32_mdt::parse(&mdt, 0x1000).is_err());
    }

    #[test]
    fn audio_cb42_iova_and_smr_math() {
        let iova: u64 = 0x1000_0000;
        let l1_idx = (iova >> 30) & 3;
        let l2_idx = (iova >> 21) & 511;
        let l3_idx = (iova >> 12) & 511;
        assert_eq!((l1_idx, l2_idx, l3_idx), (0, 128, 0));
        let pages = 0x0008_0000 / 4096;
        assert_eq!(pages, 128);
        assert!(l3_idx + pages <= 512);
        // Verify CB=41 (0x1004/0x1044) and CB=42 (0x1001/0x1061) SMRs do not collide.
        let collides = |smr: u32, sid: u32| -> bool {
            let mask = (smr >> 16) & 0x7fff;
            let id = smr & 0x7fff;
            ((id ^ sid) & !mask & 0x7fff) == 0
        };
        assert!(collides(0x8080_1001, 0x1001));
        assert!(collides(0x8000_1061, 0x1061));
        assert!(!collides(0x8080_1001, 0x1004));
        assert!(!collides(0x8080_1001, 0x1044));
        assert!(!collides(0x8000_1061, 0x1004));
        assert!(!collides(0x8000_1061, 0x1044));
        assert!(!collides(0x8080_1004, 0x1001));
        assert!(!collides(0x8020_1044, 0x1001));
        assert!(!collides(0x8080_1004, 0x1061));
        assert!(!collides(0x8020_1044, 0x1061));
    }

    #[test]
    fn scm_assign_and_mpss_47_phdrs() {
        // Verify qcom_scm_assign_mem descriptor matches YAAP qcom_scm.c / Moto modem_boot.c.
        let d = scm_assign::build(
            0xb2a2_8000,
            0x86b0_0000,
            0x0490_0000,
            scm_assign::VMID_HLOS,
            &[(scm_assign::VMID_MSS_MSA, scm_assign::PERM_RW)],
        )
        .unwrap();
        assert_eq!(d.mem_pa, 0xb2a2_8000);
        assert_eq!(d.mem_sz, 16);
        assert_eq!(d.src_pa, 0xb2a2_8040);
        assert_eq!(d.ext_pa, 0xb2a2_8100);
        assert_eq!(d.words[0], 0x86b0_0000);
        assert_eq!(d.words[1], 0x0490_0000);
        assert_eq!(d.words[8], 3);
        assert_eq!(d.words[16], (6u64 << 32) | 15u64);
        assert_eq!(d.words[32], 4);
        assert_eq!(d.words[33], 0xb2a2_8080);
        assert_eq!(d.words[34], 24);
        assert!(scm_assign::build(0xb2a2_8000, 0x86b0_0000, 0, 3, &[(15, 6)]).is_none());

        // Verify 47-phdr ELF32 MDT parsing (matches live PJD110 modem.mdt span 0x0e20_0000).
        let mut mdt = vec![0u8; 52 + 47 * 32];
        mdt[0..4].copy_from_slice(b"\x7fELF");
        mdt[4] = 1;
        mdt[28..32].copy_from_slice(&52u32.to_le_bytes());
        mdt[42..44].copy_from_slice(&32u16.to_le_bytes());
        mdt[44..46].copy_from_slice(&47u16.to_le_bytes());
        let put_ph = |b: &mut [u8], idx: usize, ty: u32, pa: u32, fsz: u32, msz: u32, fl: u32| {
            let o = 52 + idx * 32;
            b[o..o + 4].copy_from_slice(&ty.to_le_bytes());
            b[o + 12..o + 16].copy_from_slice(&pa.to_le_bytes());
            b[o + 16..o + 20].copy_from_slice(&fsz.to_le_bytes());
            b[o + 20..o + 24].copy_from_slice(&msz.to_le_bytes());
            b[o + 24..o + 28].copy_from_slice(&fl.to_le_bytes());
        };
        put_ph(&mut mdt, 0, 0, 0, 0x614, 0, 0x0700_0000);
        for i in 1..45usize {
            put_ph(&mut mdt, i, 1, 0x8bc0_0000 + ((i - 1) as u32) * 0x1000, 0x800, 0x1000, 0x0800_0005);
        }
        put_ph(&mut mdt, 45, 1, 0x9888_9000, 0, 0x0157_7000, 0x0800_0004);
        put_ph(&mut mdt, 46, 0, 0, 0x1e80, 0x1e80, 0x0200_0000);
        let parsed = elf32_mdt::parse(&mdt, 0x0e20_0000).unwrap();
        assert_eq!(parsed.count, 47);
        assert_eq!(parsed.load_count, 45);
        assert_eq!(parsed.min_pa, 0x8bc0_0000);
        assert_eq!(parsed.max_pa, 0x99e0_0000);
        assert_eq!(parsed.span, 0x0e20_0000);
    }
}
