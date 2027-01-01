//! Shared virtual/physical memory map and low-level MMIO/cache helpers for
//! OnePlus 12 (SM8650 / "waffle") WCN7850 Wi-Fi inside `services/radio`.

#[cfg(target_os = "none")]
use core::ptr::{read_volatile, write_volatile};

// Virtual addresses mapped into RADIO by system/supervisor/supervisor.c under WAFFLE_WLAN.
pub const GCC_VA: usize = 0x0c00_0000; // sparse 4 KiB pages mapped at GCC_VA + page_index * 0x1000
pub const GCC_110_VA: usize = 0x0c00_0000; // PA 0x0011_0000
pub const GCC_152_VA: usize = 0x0c00_1000; // PA 0x0015_2000
pub const GCC_16B_VA: usize = 0x0c00_2000; // PA 0x0016_b000
pub const GCC_16C_VA: usize = 0x0c00_3000; // PA 0x0016_c000
pub const PARF_VA: usize = 0x0c00_4000; // PA 0x01c0_0000 (2 pages: 0x01c0_0000..0x01c0_2000)
pub const PHY_VA: usize = 0x0c00_6000; // PA 0x01c0_6000 (2 pages: 0x01c0_6000..0x01c0_8000)
pub const TCSR_1FF1_VA: usize = 0x0c00_8000; // PA 0x01ff_1000 (TCSR + 0x31100 -> +0x100)
pub const TLMM_16_VA: usize = 0x0c00_9000; // PA 0x0f11_0000 (pins 16..19 = 4 contiguous pages)
pub const TLMM_94_VA: usize = 0x0c00_d000; // PA 0x0f15_e000 (pins 94..96 = 3 contiguous pages)
pub const SMMU_GR0_VA: usize = 0x0c01_0000; // PA 0x1500_0000 (shared cap with STORAGE)
pub const SMMU_GR1_VA: usize = 0x0c01_1000; // PA 0x1500_1000 (shared cap with STORAGE)
pub const SMMU_CB40_VA: usize = 0x0c01_2000; // PA 0x150a_8000 (CB=40, RADIO exclusive)
pub const RSC_VA: usize = 0x0c01_3000; // PA 0x17a2_0000 (covers +0xd00..+0xd50)
pub const DBI_VA: usize = 0x0c01_4000; // PA 0x6000_0000 (DBI + ELBI + ATU = 2 pages)
pub const ATU_VA: usize = 0x0c01_5000; // PA 0x6000_1000
pub const CONF_VA: usize = 0x0c01_6000; // PA 0x6010_0000 (1 page)
pub const CMDDB_VA: usize = 0x0c02_0000; // PA 0x81c6_0000 (32 KiB RO = 8 pages)
pub const DIAG_VA: usize = 0x0c02_8000; // 4 KiB RW to RADIO, RO to USB_DIAG @ 0x4912_7000
pub const BT_DIAG_VA: usize = 0x0c02_9000; // 4 KiB RW to RADIO, RO to USB_DIAG @ 0x4912_5000
pub const POWER_DIAG_RO_VA: usize = 0x0c02_a000; // 4 KiB RO from POWER (RTC epoch at word 10)
pub const MPSS_DIAG_VA: usize = 0x0c02_b000; // 4 KiB RW shared with STORAGE & USB_DIAG @ 0x4919_2000
pub const MPSS_IPCC_VA: usize = 0x0c02_c000; // 4 KiB uncached RW (PA 0x0040_6000, send doorbell ONLY!)
pub const MPSS_SMEM_VA: usize = 0x0cc0_0000; // 2 MiB uncached RW (PA 0x81d0_0000..0x81f0_0000)
pub const MPSS_RMTFS_DMA_VA: usize = 0x1000_0000; // 4 MiB uncached RW (PA 0xb800_0000..0xb840_0000)
pub const MPSS_RMTFS_DMA_PA: u64 = 0xb800_0000;
pub const MPSS_RMTFS_DMA_BYTES: usize = 0x0040_0000;
pub const MPSS_MEMSHARE_C1_PA: u64 = 0xb840_0000;
pub const MPSS_MEMSHARE_C1_BYTES: u32 = 0x0050_0000;
pub const MPSS_MEMSHARE_C6_PA: u64 = 0xb8a0_0000;
pub const MPSS_MEMSHARE_C6_BYTES: u32 = 0x0040_0000;
pub const MPSS_EFS_STAGE_VA: usize = 0x1100_0000; // 16 MiB cacheable RW (PA 0xb900_0000..0xba00_0000)
pub const MPSS_EFS_STAGE_BYTES: usize = 0x0100_0000;
pub const MPSS_EFS_STAGE_MAGIC: u32 = 0x3153_4645; // "EFS1"
pub const MPSS_DIAG_MAGIC: u32 = 0x3153_504d; // "MPS1"
pub const GCC_11E_VA: usize = 0x0c03_0000; // PA 0x0011_e000 (gcc_qupv3_wrap2_s6)
pub const GCC_123_VA: usize = 0x0c03_1000; // PA 0x0012_3000 (gcc_qupv3_wrap2_core/m_ahb/s_ahb)
pub const BT_UART_VA: usize = 0x0c03_2000; // PA 0x0089_8000 (QUPv3 SE14 GENI HS-UART)
pub const TLMM_24_VA: usize = 0x0c03_4000; // PA 0x0f11_8000 (pins 24..27: CTS, RTS, TX, RX)
pub const NET2_VA: usize = 0x0b00_0000; // NET2 shared socket pages with services/net (0x0940_0000)
pub const NET2_EXTENT: u32 = 0x000d_0000;
pub const BT_HCI_VA: usize = 0x0b04_0000; // 2 shared HCI1 pages with services/bluetooth (0x0944_0000)

// 2 MiB-aligned large windows mapped into RADIO.
pub const BAR_VA: usize = 0x0c20_0000; // PA 0x6040_0000 (2 MiB, WCN7850 BAR0)
pub const FW_STAGE_VA: usize = 0x0c40_0000; // PA 0xb220_0000 (8 MiB RO, shared with STORAGE)
pub const DMA_VA: usize = 0x0d40_0000; // PA 0xb000_0000 (32 MiB RW, uncached DEVICE_nGnRnE)

// Physical addresses visible to WCN7850 (SMMU CB=40 identity-maps 0xb000_0000..0xb200_0000).
pub const DMA_PA: u64 = 0xb000_0000;
pub const DMA_BYTES: usize = 0x0200_0000; // 32 MiB
pub const FW_STAGE_MAGIC: u32 = 0x3157_4657; // "WFW1"
pub const WLAN_DIAG_MAGIC: u32 = 0x344e_4c57; // "WLN4"
pub const BT_DIAG_MAGIC: u32 = 0x3654_4257; // "WBT6"

// Shared DMA sub-region offsets from DMA_PA / DMA_VA.
pub const OFF_CTX: usize = 0x0000_0000;
pub const OFF_EV0: usize = 0x0000_4000;
pub const OFF_EV1: usize = 0x0000_8000;
pub const OFF_CMD: usize = 0x0000_c000;
pub const OFF_IPCR_UP: usize = 0x0000_c800;
pub const OFF_IPCR_DOWN: usize = 0x0000_cc00;
pub const OFF_L1: usize = 0x0000_d000;
pub const OFF_L2: usize = 0x0000_e000;
pub const OFF_MSI: usize = 0x0000_f000;
pub const OFF_VEC: usize = 0x0001_0000;
pub const OFF_IPCR_RX: usize = 0x0002_0000;
pub const OFF_IPCR_TX: usize = 0x000a_0000;
pub const OFF_FW: usize = 0x0010_0000; // amss20.bin upload / RDDM crash dump (7.5 MiB)
pub const OFF_QMI_MEM: usize = 0x00a0_0000; // 18 MiB up to 0x01c0_0000
pub const OFF_QMI_LIMIT: usize = 0x01c0_0000;
pub const OFF_CE_MEM: usize = 0x01c0_0000;
pub const OFF_HTT_PTRS: usize = 0x01c0_8000;
pub const OFF_WBM_LINKS: usize = 0x01d0_0000;
pub const OFF_WBM_RING: usize = 0x01d8_0000;
pub const OFF_HTT_RINGS: usize = 0x01dc_0000;
pub const OFF_HTT_BUFS: usize = 0x01e0_0000; // 512 * 2048 = 0x0010_0000 (ends at 0x01f0_0000)

// M7 Data Path SRNG rings & TX/MGMT buffers (0x01f0_0000..0x01f4_0000).
pub const OFF_DP_PTRS: usize = 0x01f0_0000; // 8 shadow pointer slots x 64 B
pub const OFF_DP_TCL1: usize = 0x01f0_1000; // 256 x 32 B = 8 KiB (SW2TCL1 ring 0)
pub const OFF_DP_WBM0: usize = 0x01f0_5000; // 256 x 32 B = 8 KiB (WBM2SW0 TX completion)
pub const OFF_DP_REO1: usize = 0x01f0_9000; // 256 x 32 B = 8 KiB (REO2SW1 RX dest)
pub const OFF_DP_REO0: usize = 0x01f0_d000; // 128 x 32 B = 4 KiB (REO2SW0 RX exception)
pub const OFF_DP_WBM3: usize = 0x01f0_f000; // 128 x 32 B = 4 KiB (WBM2SW3 RX err release)
pub const OFF_DP_SW2WBM: usize = 0x01f1_1000; // 128 x 32 B = 4 KiB (SW2WBM release)
pub const OFF_DP_REO_Q: usize = 0x01f1_4000; // 17 x 512 B = 8.5 KiB (128B-aligned REO queues)
pub const OFF_MGMT_TX: usize = 0x01f1_8000; // 16 x 512 B = 8 KiB (mgmt TX DMA frames)
pub const OFF_DP_TX_BUFS: usize = 0x01f2_0000; // 64 x 2048 B = 128 KiB (TX data buffers)
pub const DP_TX_BUF_COUNT: usize = 64;
pub const DP_TX_BUF_SIZE: usize = 2048;

const _: () = assert!(OFF_DP_TX_BUFS + DP_TX_BUF_COUNT * DP_TX_BUF_SIZE <= DMA_BYTES);

pub const BAR_WIN_UMAC: u32 = 0x00a0_0000;
pub const BAR_WIN_CE: u32 = 0x01b8_0000;

#[cfg(target_os = "none")]
static mut CUR_BAR_WINDOW: u32 = u32::MAX;

#[cfg(target_os = "none")]
pub fn ensure_window(at: u32) {
    unsafe {
        if CUR_BAR_WINDOW != at {
            wr32(BAR_VA + 0x310c, 0x4000_0000 | (at >> 19));
            let _ = rd32(BAR_VA + 0x310c);
            CUR_BAR_WINDOW = at;
        }
    }
}

#[cfg(target_os = "none")]
pub fn reset_window_cache() {
    unsafe { CUR_BAR_WINDOW = u32::MAX };
}

#[inline]
pub fn dma_pa(off: usize) -> u64 {
    DMA_PA + off as u64
}

#[inline]
pub fn dma_va(off: usize) -> usize {
    DMA_VA + off
}

#[cfg(target_os = "none")]
#[inline]
pub fn rd32(va: usize) -> u32 {
    unsafe { read_volatile(va as *const u32) }
}

#[cfg(target_os = "none")]
#[inline]
pub fn wr32(va: usize, v: u32) {
    unsafe { write_volatile(va as *mut u32, v) }
}

#[cfg(target_os = "none")]
#[inline]
pub fn set32(va: usize, mask: u32, val: u32) -> u32 {
    let n = (rd32(va) & !mask) | val;
    wr32(va, n);
    rd32(va)
}

#[cfg(target_os = "none")]
#[inline]
pub fn dsb() {
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) }
}

#[cfg(target_os = "none")]
#[inline]
pub fn counter() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) v, options(nostack, preserves_flags)) }
    v
}

#[cfg(target_os = "none")]
#[inline]
pub fn freq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nostack, preserves_flags)) }
    v
}

#[cfg(target_os = "none")]
pub fn delay_us(us: u64) {
    let wait = freq() * us / 1_000_000;
    let start = counter();
    while counter().wrapping_sub(start) < wait {}
}

#[cfg(target_os = "none")]
pub fn delay_ms(ms: u64) {
    delay_us(ms * 1000);
}

#[cfg(target_os = "none")]
pub fn civac(va: usize, len: usize) {
    if len == 0 {
        return;
    }
    let mut a = va & !63;
    let end = va + len;
    while a < end {
        unsafe { core::arch::asm!("dc civac, {}", in(reg) a, options(nostack, preserves_flags)) }
        a += 64;
    }
    dsb();
}

#[cfg(target_os = "none")]
pub fn dma_zero(off: usize, len: usize) {
    let mut cur = dma_va(off);
    let end = cur + len;
    unsafe {
        while cur < end && (cur & 7) != 0 {
            if (cur & 3) == 0 && cur + 4 <= end {
                write_volatile(cur as *mut u32, 0);
                cur += 4;
            } else {
                write_volatile(cur as *mut u8, 0);
                cur += 1;
            }
        }
        while cur + 8 <= end {
            write_volatile(cur as *mut u64, 0);
            cur += 8;
        }
        while cur + 4 <= end {
            write_volatile(cur as *mut u32, 0);
            cur += 4;
        }
        while cur < end {
            write_volatile(cur as *mut u8, 0);
            cur += 1;
        }
    }
    dsb();
}

#[cfg(target_os = "none")]
pub fn dma_write(off: usize, src: &[u8]) {
    let mut cur = dma_va(off);
    let mut i = 0usize;
    let n = src.len();
    unsafe {
        while i < n && (cur & 7) != 0 {
            if (cur & 3) == 0 && i + 4 <= n {
                let v = u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]]);
                write_volatile(cur as *mut u32, v);
                cur += 4;
                i += 4;
            } else {
                write_volatile(cur as *mut u8, src[i]);
                cur += 1;
                i += 1;
            }
        }
        while i + 8 <= n {
            let v = u64::from_le_bytes([
                src[i], src[i + 1], src[i + 2], src[i + 3],
                src[i + 4], src[i + 5], src[i + 6], src[i + 7],
            ]);
            write_volatile(cur as *mut u64, v);
            cur += 8;
            i += 8;
        }
        while i + 4 <= n {
            let v = u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]]);
            write_volatile(cur as *mut u32, v);
            cur += 4;
            i += 4;
        }
        while i < n {
            write_volatile(cur as *mut u8, src[i]);
            cur += 1;
            i += 1;
        }
    }
    dsb();
}

#[cfg(target_os = "none")]
pub fn dma_read(off: usize, dst: &mut [u8]) {
    dsb();
    let mut cur = dma_va(off);
    let mut i = 0usize;
    let n = dst.len();
    unsafe {
        while i < n && (cur & 7) != 0 {
            if (cur & 3) == 0 && i + 4 <= n {
                let b = read_volatile(cur as *const u32).to_le_bytes();
                dst[i..i + 4].copy_from_slice(&b);
                cur += 4;
                i += 4;
            } else {
                dst[i] = read_volatile(cur as *const u8);
                cur += 1;
                i += 1;
            }
        }
        while i + 8 <= n {
            let b = read_volatile(cur as *const u64).to_le_bytes();
            dst[i..i + 8].copy_from_slice(&b);
            cur += 8;
            i += 8;
        }
        while i + 4 <= n {
            let b = read_volatile(cur as *const u32).to_le_bytes();
            dst[i..i + 4].copy_from_slice(&b);
            cur += 4;
            i += 4;
        }
        while i < n {
            dst[i] = read_volatile(cur as *const u8);
            cur += 1;
            i += 1;
        }
    }
}

#[cfg(target_os = "none")]
pub fn dma_rd32(off: usize) -> u32 {
    dsb();
    rd32(dma_va(off))
}

#[cfg(target_os = "none")]
pub fn dma_wr32(off: usize, v: u32) {
    wr32(dma_va(off), v);
    dsb();
}

#[cfg(target_os = "none")]
pub fn dma_rd64(off: usize) -> u64 {
    dsb();
    let va = dma_va(off);
    if (va & 7) == 0 {
        unsafe { read_volatile(va as *const u64) }
    } else {
        (rd32(va) as u64) | ((rd32(va + 4) as u64) << 32)
    }
}

#[cfg(target_os = "none")]
pub fn dma_wr64(off: usize, v: u64) {
    let va = dma_va(off);
    if (va & 7) == 0 {
        unsafe { write_volatile(va as *mut u64, v) };
    } else {
        wr32(va, v as u32);
        wr32(va + 4, (v >> 32) as u32);
    }
    dsb();
}

#[cfg(target_os = "none")]
#[inline]
pub fn diag(idx: usize, val: u32) {
    wr32(DIAG_VA + idx * 4, val);
}

#[cfg(target_os = "none")]
pub fn diag_rd(idx: usize) -> u32 {
    rd32(DIAG_VA + idx * 4)
}

#[cfg(target_os = "none")]
pub fn until(va: usize, mask: u32, want: u32, ms: u64) -> Result<u32, u32> {
    let t0 = counter();
    let timeout = freq() * ms / 1000;
    loop {
        let got = rd32(va);
        if got & mask == want {
            return Ok(got);
        }
        if counter().wrapping_sub(t0) > timeout {
            return Err(got);
        }
    }
}

#[cfg(target_os = "none")]
pub fn gcc_va(off: usize) -> usize {
    let page = off & !0xfff;
    let in_page = off & 0xfff;
    match page {
        0x10_000 => GCC_110_VA + in_page,
        0x52_000 => GCC_152_VA + in_page,
        0x6b_000 => GCC_16B_VA + in_page,
        0x6c_000 => GCC_16C_VA + in_page,
        _ => panic!("unmapped GCC page"),
    }
}
