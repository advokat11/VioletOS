//! SM8650 Command DB parser, RPMh rail bring-up, PCIe0 Gen2/3 QMP PHY init,
//! ATU setup, and apps-smmu CB=40 isolation (32 MiB: 0xb000_0000..0xb200_0000).
//! Ported from targets/oneplus-12/violet_pcie.py (Linux v6.12 SM8650 / dt).

#[cfg(target_os = "none")]
use super::hw::*;

pub const CMDDB_MAGIC: [u8; 4] = [0xdb, 0x30, 0x03, 0x0c];

/// Find a Command DB resource by its 8-byte NUL-padded ASCII name.
pub fn cmddb_find(db: &[u8], name: &[u8]) -> Option<u32> {
    if db.len() < 8 + 8 * 16 + 8 || db[4..8] != CMDDB_MAGIC {
        return None;
    }
    let data_base = 8 + 8 * 16 + 8;
    for i in 0..8 {
        let e = 8 + 16 * i;
        let slave = u16::from_le_bytes([db[e], db[e + 1]]);
        let heads = u16::from_le_bytes([db[e + 2], db[e + 3]]) as usize;
        let count = u16::from_le_bytes([db[e + 6], db[e + 7]]) as usize;
        if slave == 0 {
            continue;
        }
        for j in 0..count {
            let at = data_base + heads + 24 * j;
            if at + 24 > db.len() {
                return None;
            }
            let raw = &db[at..at + 8];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
            if &raw[..end] == name {
                return Some(u32::from_le_bytes([db[at + 16], db[at + 17], db[at + 18], db[at + 19]]));
            }
        }
    }
    None
}

// qcom,cnss-kiwi supply voltages (name, mV).
#[cfg(target_os = "none")]
const RAILS: [(&[u8], u32); 7] = [
    (b"ldob15", 1800),
    (b"ldoc3", 1200),
    (b"smpc2", 976),
    (b"smpc3", 916),
    (b"smpi4", 940),
    (b"smpc6", 1864),
    (b"smpc1", 1316),
];

// qcom,phy-sequence from SM8650 live device tree (offset, value).
#[cfg(target_os = "none")]
const PHY_SEQUENCE: [(usize, u32); 115] = [
    (0x240, 0x3), (0xc0, 0x1), (0xcc, 0x62), (0xd0, 0x2), (0x60, 0xf8), (0x64, 0x1),
    (0x0, 0x93), (0x4, 0x1), (0xe0, 0x90), (0xe4, 0x82), (0xf4, 0x7), (0x70, 0x2),
    (0x10, 0x2), (0x74, 0x16), (0x14, 0x16), (0x78, 0x36), (0x18, 0x36), (0x110, 0x8),
    (0xbc, 0xa), (0x120, 0x42), (0x80, 0x4), (0x84, 0xd), (0x20, 0xa), (0x24, 0x1a),
    (0x88, 0x41), (0x28, 0x34), (0x90, 0xab), (0x94, 0xaa), (0x98, 0x1), (0x30, 0x55),
    (0x34, 0x55), (0x38, 0x1), (0x140, 0x14), (0x164, 0x34), (0x3c, 0x1), (0x1c, 0x4),
    (0x174, 0x16), (0x1bc, 0xf), (0x170, 0xa0), (0x11a4, 0x38), (0x10dc, 0x11), (0x1160, 0xbf),
    (0x1164, 0xbf), (0x1168, 0xb7), (0x116c, 0xea), (0x115c, 0x3f), (0x1174, 0x5c), (0x1178, 0x9c),
    (0x117c, 0x1a), (0x1180, 0x89), (0x1170, 0xdc), (0x1188, 0x94), (0x118c, 0x5b), (0x1190, 0x1a),
    (0x1194, 0x89), (0x10cc, 0x0), (0x1008, 0x9), (0x1014, 0x5), (0x104c, 0x8), (0x1050, 0x8),
    (0x10d8, 0xf), (0x1118, 0x1c), (0x10f8, 0x7), (0x11f8, 0x8), (0x1600, 0x0), (0xe84, 0x15),
    (0xe90, 0x3f), (0xee4, 0x2), (0xe40, 0x9), (0xe3c, 0x15), (0x19a4, 0x38), (0x18dc, 0x11),
    (0x1960, 0xbf), (0x1964, 0xbf), (0x1968, 0xb7), (0x196c, 0xea), (0x195c, 0x3f), (0x1974, 0x5c),
    (0x1978, 0x9c), (0x197c, 0x1a), (0x1980, 0x89), (0x1970, 0xdc), (0x1988, 0x94), (0x198c, 0x5b),
    (0x1990, 0x1a), (0x1994, 0x89), (0x18cc, 0x0), (0x1808, 0x9), (0x1814, 0x5), (0x184c, 0x8),
    (0x1850, 0x8), (0x18d8, 0xf), (0x1918, 0x1c), (0x18f8, 0x7), (0x19f8, 0x8), (0x1684, 0x15),
    (0x1690, 0x3f), (0x16e4, 0x2), (0x1640, 0x9), (0x163c, 0x15), (0x2dc, 0x5), (0x388, 0x77),
    (0x398, 0xb), (0x6a4, 0x1e), (0x6f4, 0x27), (0x3e0, 0xf), (0x60c, 0x1d), (0x614, 0x7),
    (0x620, 0xc1), (0x694, 0x0), (0x3d0, 0x8c), (0x368, 0x17), (0x370, 0x2e), (0x200, 0x0),
    (0x244, 0x3),
];

#[cfg(target_os = "none")]
fn rpmh_write(addr: u32, val: u32) -> Result<u32, u32> {
    let tcs = RSC_VA + 0xd00;
    let v3 = ((rd32(RSC_VA) >> 16) & 0xff) == 3;
    let ctrl = tcs + if v3 { 0x24 } else { 0x14 };
    let en = tcs + if v3 { 0x2c } else { 0x1c };
    let cmd = tcs + if v3 { 0x34 } else { 0x30 };
    wr32(tcs + 8, 1);
    set32(tcs, 0, 1);
    let c = rd32(ctrl) & !(1 << 24);
    wr32(ctrl, c);
    wr32(ctrl, c & !(1 << 16));
    wr32(cmd, 8 | (1 << 8) | (1 << 16));
    wr32(cmd + 4, addr);
    wr32(cmd + 8, val);
    wr32(en, 1);
    wr32(ctrl, 1 << 16);
    wr32(ctrl, (1 << 16) | (1 << 24));
    let ok = until(tcs + 4, 1, 1, 200).is_ok();
    let got = rd32(cmd + 16);
    wr32(ctrl, 1 << 16);
    wr32(ctrl, 0);
    wr32(en, 0);
    set32(tcs, 1, 0);
    wr32(tcs + 8, 1);
    if ok { Ok(got) } else { Err(addr) }
}

#[cfg(target_os = "none")]
fn cmddb_slice() -> &'static [u8] {
    unsafe { core::slice::from_raw_parts(CMDDB_VA as *const u8, 0x8000) }
}

#[cfg(target_os = "none")]
fn pin(va_base: usize, ctl: u32, high: u32) {
    wr32(va_base + 4, high << 1);
    wr32(va_base, ctl);
    let _ = rd32(va_base);
}

#[cfg(target_os = "none")]
fn atu(idx: usize, kind: u32, base: u32, size: u32, to: u32) {
    let a = ATU_VA + 0x200 * idx;
    wr32(a + 8, base);
    wr32(a + 12, 0);
    wr32(a + 16, base.wrapping_add(size - 1));
    wr32(a + 20, to);
    wr32(a + 24, 0);
    wr32(a, kind);
    wr32(a + 4, 1 << 31);
}

/// Power up WCN7850, bring up SM8650 PCIe0 + QMP PHY, train link, enumerate 01:00.0,
/// and configure apps-smmu CB=40 to isolate DMA strictly to 0xb000_0000..0xb200_0000.
#[cfg(target_os = "none")]
pub fn bring_up() -> Result<u32, u32> {
    const OUT: u32 = 1 << 9;
    const UP: u32 = 3;
    const MA16: u32 = 7 << 6;
    let db = cmddb_slice();
    let p_wlan_en = TLMM_16_VA;
    let p_bt_en = TLMM_16_VA + 0x1000;
    let p_perst = TLMM_94_VA;
    let p_clkreq = TLMM_94_VA + 0x1000;
    let p_wake = TLMM_94_VA + 0x2000;

    // 1. Chip rails + WLAN_EN
    pin(p_perst, OUT, 0);
    pin(p_wlan_en, OUT, 0);
    pin(p_bt_en, OUT, 0);
    delay_ms(50);
    pin(p_clkreq, (1 << 2) | UP, 0);
    pin(p_wake, UP, 0);
    for &(name, mv) in &RAILS {
        let a = cmddb_find(db, name).ok_or(0x101u32)?;
        rpmh_write(a, mv).map_err(|_| 0x102u32)?;
        rpmh_write(a + 8, 7).map_err(|_| 0x103u32)?;
        rpmh_write(a + 4, 1).map_err(|_| 0x104u32)?;
    }
    let clka1 = cmddb_find(db, b"clka1").ok_or(0x105u32)?;
    rpmh_write(clka1 + 4, 1).map_err(|_| 0x106u32)?;
    delay_ms(50);
    pin(p_wlan_en, OUT | UP | MA16, 1);
    delay_ms(100);

    // 2. Host power domains, clocks, PARF, and QMP PHY
    let sn4 = cmddb_find(db, b"SN4").ok_or(0x107u32)?;
    rpmh_write(sn4, (1 << 30) | (1 << 29) | (0x200 << 14) | 0x200).map_err(|_| 0x108u32)?;
    set32(gcc_va(0x5214c), 1 | 8, 0);
    until(gcc_va(0x6b008), 1 << 16, 1 << 16, 500).map_err(|_| 0x110u32)?;
    until(gcc_va(0x6c004), 1 << 16, 1 << 16, 500).map_err(|_| 0x111u32)?;
    set32(TCSR_1FF1_VA + 0x100, 0, 1);
    set32(gcc_va(0x6b000), 0, 1);
    set32(gcc_va(0x6c01c), 0, 1);
    delay_ms(2);
    set32(gcc_va(0x6c01c), 1, 0);
    set32(gcc_va(0x6b000), 1, 0);
    delay_ms(2);
    wr32(gcc_va(0x6b05c), (6 << 8) | 5); // 100 MHz rchng
    set32(gcc_va(0x6b058), 0, 1);
    until(gcc_va(0x6b058), 1, 0, 200).map_err(|_| 0x112u32)?;
    set32(gcc_va(0x52000), 0, (1 << 12) | (1 << 19) | (1 << 22));
    set32(gcc_va(0x52008), 0, 0x7f);
    for &off in &[0x6b038usize, 0x6b020, 0x6b01c, 0x6b03c, 0x6b054] {
        let va = gcc_va(off);
        if rd32(va) & 2 == 0 {
            until(va, 1 << 31, 0, 200).map_err(|_| 0x113u32)?;
        }
    }
    wr32(PARF_VA + 0x1000, 4); // Root Port
    set32(PARF_VA + 0x40, 1, 0);
    wr32(PARF_VA + 0x350, 0x6000_0000);
    wr32(PARF_VA + 0x354, 0);
    wr32(PARF_VA + 0x634, 0x6000_1000);
    wr32(PARF_VA + 0x638, 0);
    wr32(PARF_VA + 0x358, 0);
    wr32(PARF_VA + 0x35c, 0x8000_0000);
    set32(PARF_VA, 1 << 29, 0);
    set32(PARF_VA + 0x174, 0, 1 << 4);
    set32(PARF_VA + 0x20, 1 << 5, 0);
    set32(PARF_VA + 0x1a8, 0, 1 << 31);
    for &(off, val) in &PHY_SEQUENCE {
        wr32(PHY_VA + off, val);
    }
    wr32(gcc_va(0x6b070), 0); // pipe clk from PHY
    until(PHY_VA + 0x214, 1 << 6, 0, 500).map_err(|_| 0x114u32)?;

    // 3. Link training & ATU
    pin(p_perst, OUT, 1);
    delay_ms(20);
    set32(PARF_VA + 0x1b0, 0, 1 << 8);
    until(DBI_VA + 0x80, 1 << 29, 1 << 29, 1000).map_err(|_| 0x120u32)?;
    wr32(DBI_VA + 0x18, 0x0001_0100);
    atu(0, 4, 0x6010_0000, 0x0010_0000, 1 << 24);
    atu(1, 0, 0x6030_0000, 0x03d0_0000, 0x6030_0000);
    delay_ms(100);
    let ids = rd32(CONF_VA);
    diag(3, ids);
    if ids != 0x1107_17cb {
        return Err(0x121);
    }

    // 4. apps-smmu CB=40 isolation for PCIe0 SIDs 0x1400/0x1401 -> ONLY 0xb000_0000..0xb200_0000
    const SMR: usize = 100;
    const CB: usize = 40;
    let existing = rd32(SMMU_GR0_VA + 0x800 + 4 * SMR);
    if existing != 0 && existing != 0x8001_1400 {
        return Err(0x130);
    }
    // Evict any stale dirty cache lines left in 0xb000_0000..0xb200_0000 by ABL
    // before SMMU CB=40 and WCN7850 access DMA RAM directly.
    civac(DMA_VA, DMA_BYTES);
    dma_zero(OFF_L1, 0x2000);
    let l1_idx = (DMA_PA as usize) >> 30;
    let l2_idx = ((DMA_PA as usize) >> 21) & 511;
    dma_wr64(OFF_L1 + 8 * l1_idx, dma_pa(OFF_L2) | 3);
    for i in 0..16 {
        let block = (DMA_PA + (i as u64) * 0x20_0000) | (1 << 10) | (3 << 8) | (1 << 6) | 1;
        dma_wr64(OFF_L2 + 8 * (l2_idx + i), block);
    }
    wr32(SMMU_CB40_VA, 0);
    dsb();
    wr32(SMMU_GR1_VA + 0x800 + 4 * CB, 1);
    wr32(SMMU_GR1_VA + 4 * CB, 0x1f000);
    wr32(SMMU_CB40_VA + 0x10, (7 << 15) | 2);
    wr32(SMMU_CB40_VA + 0x30, (1 << 23) | (3 << 12) | 32);
    wr32(SMMU_CB40_VA + 0x20, dma_pa(OFF_L1) as u32);
    wr32(SMMU_CB40_VA + 0x24, 0);
    wr32(SMMU_CB40_VA + 0x28, 0);
    wr32(SMMU_CB40_VA + 0x2c, 0);
    wr32(SMMU_CB40_VA + 0x38, 0x44);
    wr32(SMMU_CB40_VA + 0x3c, 0);
    wr32(SMMU_CB40_VA + 0x58, 0xffff_ffff);
    wr32(SMMU_CB40_VA + 0x618, 0);
    wr32(SMMU_CB40_VA + 0x7f0, 0);
    dsb();
    wr32(SMMU_CB40_VA, (1 << 12) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 1) | 1);
    wr32(SMMU_GR0_VA + 0xc00 + 4 * SMR, CB as u32);
    wr32(SMMU_GR0_VA + 0x800 + 4 * SMR, (1 << 31) | (1 << 16) | 0x1400);
    dsb();

    // 5. Assign BAR0 = 0x6040_0000 and enable Bus Master + Memory Space
    wr32(CONF_VA + 0x10, 0x6040_0000);
    wr32(CONF_VA + 0x14, 0);
    wr32(DBI_VA + 0x20, 0x6050_6040);
    set32(DBI_VA + 4, 0, 6);
    set32(CONF_VA + 4, 0, 6);
    Ok(ids)
}

#[cfg(target_os = "none")]
pub fn snapshot_smmu_faults() {
    diag(14, rd32(SMMU_CB40_VA + 0x58)); // CB40 FSR
    diag(15, rd32(SMMU_CB40_VA + 0x68)); // CB40 FSYNR0
    diag(16, rd32(SMMU_GR0_VA + 0x48)); // GR0 GFSR
    diag(28, rd32(SMMU_CB40_VA + 0x60)); // CB40 FAR_LO
    diag(29, rd32(SMMU_CB40_VA + 0x64)); // CB40 FAR_HI
}
