//! WCN7850 MHI boot (PBL -> SBL -> AMSS) and IPCR channels 20/21 transport.
//! Ported from targets/oneplus-12/violet_pcie.py & violet_wlan.py.

#[cfg(target_os = "none")]
use super::hw::*;

pub const EE_PBL: u32 = 0;
pub const EE_SBL: u32 = 1;
pub const EE_AMSS: u32 = 2;
pub const EE_RDDM: u32 = 3;

#[cfg(target_os = "none")]
pub struct Mhi {
    pub bhi: usize,
    pub bhie: usize,
    pub chdb: usize,
    pub erdb: usize,
    seen: [usize; 2],
    sent: usize,
    fed: usize,
    commands: usize,
    last_done_ptr: u64,
    last_done_code: u8,
}

#[cfg(target_os = "none")]
static mut IPCR_RX_SCRATCH: [u8; 8192] = [0u8; 8192];
#[cfg(target_os = "none")]
static mut RDDM_SCAN_BUF: [u8; 4096] = [0u8; 4096];

#[cfg(target_os = "none")]
impl Mhi {
    pub fn new() -> Self {
        let bhi = BAR_VA + rd32(BAR_VA + 0x28) as usize;
        let bhie = BAR_VA + rd32(BAR_VA + 0x2c) as usize;
        let chdb = BAR_VA + rd32(BAR_VA + 0x18) as usize;
        let erdb = BAR_VA + rd32(BAR_VA + 0x20) as usize;
        Self {
            bhi,
            bhie,
            chdb,
            erdb,
            seen: [0; 2],
            sent: 0,
            fed: 0,
            commands: 0,
            last_done_ptr: 0,
            last_done_code: 0,
        }
    }

    #[inline]
    pub fn ee(&self) -> u32 {
        rd32(self.bhi + 0x28)
    }

    fn wait_ee(&self, want_a: u32, want_b: u32, ms: u64) -> Result<u32, u32> {
        let t0 = counter();
        let timeout = freq() * ms / 1000;
        loop {
            let e = self.ee();
            if e == want_a || e == want_b {
                return Ok(e);
            }
            if e == EE_RDDM {
                diag(17, 1);
                return Err(0x20f);
            }
            if counter().wrapping_sub(t0) > timeout {
                return Err(0x200 | (e & 0xff));
            }
        }
    }

    fn db(a: usize, v: u64) {
        wr32(a + 4, (v >> 32) as u32);
        wr32(a, v as u32);
    }

    fn write_ring_hdr(ctx_off: usize, hdr: [u32; 3], base: u64, bytes: u64, rp: u64, wp: u64) {
        dma_wr32(ctx_off, hdr[0]);
        dma_wr32(ctx_off + 4, hdr[1]);
        dma_wr32(ctx_off + 8, hdr[2]);
        dma_wr64(ctx_off + 12, base);
        dma_wr64(ctx_off + 20, bytes);
        dma_wr64(ctx_off + 28, rp);
        dma_wr64(ctx_off + 36, wp);
    }

    /// Load `amss20.bin` from `fw` (mapped RO from UFS FW_STAGE window) to reach AMSS.
    pub fn boot_amss(&mut self, fw: &[u8]) -> Result<(), u32> {
        if self.ee() != EE_PBL {
            return Err(0x201);
        }
        if fw.len() < 0x80000 || fw.len() > 0x800000 {
            return Err(0x202);
        }
        // Do NOT zero OFF_L1 (0xd000..0xf000) — pcie::bring_up() placed CB=40 page tables there!
        dma_zero(OFF_CTX, OFF_L1);
        dma_zero(OFF_MSI, 0x1000);
        dma_write(OFF_FW, fw);

        // MSI address points to DMA RAM (polling mode, no GIC interrupts needed).
        wr32(CONF_VA + 0x54, dma_pa(OFF_MSI) as u32);
        wr32(CONF_VA + 0x58, 0);
        wr32(CONF_VA + 0x5c, 0);
        set32(CONF_VA + 0x50, 7 << 20, (1 << 16) | (4 << 20));

        // 1. SBL (first 512 KiB via BHI)
        wr32(self.bhi + 0x20, 0);
        wr32(self.bhi + 0x2c, 0);
        wr32(self.bhi + 0x0c, 0);
        wr32(self.bhi + 0x08, dma_pa(OFF_FW) as u32);
        wr32(self.bhi + 0x10, 0x80000);
        wr32(self.bhi + 0x18, 0x0123_4567);
        let t0 = counter();
        let timeout = freq() * 3;
        let mut s;
        loop {
            s = rd32(self.bhi + 0x2c);
            if s >> 30 != 0 || counter().wrapping_sub(t0) > timeout {
                break;
            }
        }
        if s >> 30 != 2 {
            return Err(0x210);
        }

        // 2. READY + event/cmd rings + M0
        until(BAR_VA + 0x38, 2, 0, 5000).map_err(|_| 0x211u32)?;
        until(BAR_VA + 0x48, 1, 1, 5000).map_err(|_| 0x212u32)?;
        Self::write_ring_hdr(OFF_CTX + 0x2000, [0, 1, 1], dma_pa(OFF_EV0), 16 * 32, dma_pa(OFF_EV0), dma_pa(OFF_EV0) + 16 * 31);
        Self::write_ring_hdr(OFF_CTX + 0x2000 + 44, [0, 1, 2], dma_pa(OFF_EV1), 16 * 256, dma_pa(OFF_EV1), dma_pa(OFF_EV1) + 16 * 255);
        Self::write_ring_hdr(OFF_CTX + 0x3000, [0, 0, 0], dma_pa(OFF_CMD), 16 * 128, dma_pa(OFF_CMD), dma_pa(OFF_CMD));

        for &(off, val) in &[
            (0x58usize, dma_pa(OFF_CTX)),
            (0x60, dma_pa(OFF_CTX + 0x2000)),
            (0x68, dma_pa(OFF_CTX + 0x3000)),
            (0x80, 0),
            (0x98, 0),
            (0x88, 0xffff_ffff),
            (0xa0, 0xffff_ffff),
        ] {
            wr32(BAR_VA + off + 4, (val >> 32) as u32);
            wr32(BAR_VA + off, val as u32);
        }
        set32(BAR_VA + 0x10, 0xffff << 16, 2 << 16);
        Self::db(self.erdb, dma_pa(OFF_EV0) + 16 * 31);
        Self::db(self.erdb + 8, dma_pa(OFF_EV1) + 16 * 255);
        set32(BAR_VA + 0x38, 0xff00, 2 << 8);
        until(BAR_VA + 0x48, 0xff00, 2 << 8, 5000).map_err(|_| 0x213u32)?;
        self.wait_ee(EE_SBL, EE_AMSS, 5000)?;

        // 3. Full amss20.bin via BHIE (512 KiB vectors)
        let mut nvec = 0usize;
        let mut o = 0usize;
        while o < fw.len() {
            let chunk = (fw.len() - o).min(0x80000);
            dma_wr64(OFF_VEC + 16 * nvec, dma_pa(OFF_FW + o));
            dma_wr64(OFF_VEC + 16 * nvec + 8, chunk as u64);
            o += chunk;
            nvec += 1;
        }
        wr32(self.bhie + 0x30, 0);
        wr32(self.bhie + 0x2c, dma_pa(OFF_VEC) as u32);
        wr32(self.bhie + 0x34, (16 * nvec) as u32);
        wr32(self.bhie + 0x3c, 0x0234_5678);
        let t1 = counter();
        let timeout2 = freq() * 5;
        let mut s2;
        loop {
            s2 = rd32(self.bhie + 0x44);
            if s2 >> 30 != 0 || counter().wrapping_sub(t1) > timeout2 {
                break;
            }
        }
        if s2 >> 30 != 2 {
            return Err(0x214);
        }
        self.wait_ee(EE_AMSS, 4 /* WFW */, 10000)?;
        self.crash_prepare(0x780000);
        Ok(())
    }

    fn crash_prepare(&self, size: usize) {
        let mut nvec = 0usize;
        let mut o = 0usize;
        while o < size {
            let chunk = (size - o).min(0x80000);
            dma_wr64(OFF_VEC + 16 * nvec, dma_pa(OFF_FW + o));
            dma_wr64(OFF_VEC + 16 * nvec + 8, chunk as u64);
            o += chunk;
            nvec += 1;
        }
        wr32(self.bhie + 0x64, 0);
        wr32(self.bhie + 0x60, dma_pa(OFF_VEC) as u32);
        wr32(self.bhie + 0x68, (16 * nvec) as u32);
        wr32(self.bhie + 0x70, 0x0345_6789);
    }

    /// Wait for the WCN7850 RDDM crash dump and extract up to 4 ASCII assert snippets
    /// into `WLAN_DIAG` words `128..256` (status in `120..123`).
    pub fn harvest_rddm(&self) {
        if self.ee() != EE_RDDM {
            return;
        }
        let t0 = counter();
        let timeout = freq() * 4;
        let mut s;
        loop {
            s = rd32(self.bhie + 0x78);
            if (s >> 30) != 0 || counter().wrapping_sub(t0) > timeout {
                break;
            }
        }
        diag(120, s);
        diag(121, rd32(self.bhie + 0x7c));
        if (s >> 30) != 2 {
            return;
        }
        const NEEDLES: [&[u8]; 5] = [b"ASSERT", b"assert", b"FATAL", b"fatal", b".c:"];
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(RDDM_SCAN_BUF) };
        dma_read(OFF_FW, &mut buf[..2048]);
        for w in 0..512 {
            let o = 4 * w;
            let word = u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
            diag(512 + w, word);
        }
        let mut hits = 0usize;
        let mut first_hit_off = 0u32;
        let mut off = 0usize;
        while off < 0x78_0000 && hits < 4 {
            dma_read(OFF_FW + off, buf);
            let mut pos = 0usize;
            while pos + 6 < buf.len() && hits < 4 {
                let mut matched = false;
                for &needle in &NEEDLES {
                    if pos + needle.len() <= buf.len() && &buf[pos..pos + needle.len()] == needle {
                        matched = true;
                        break;
                    }
                }
                if matched {
                    if hits == 0 {
                        first_hit_off = (off + pos) as u32;
                    }
                    let start = pos.saturating_sub(32).min(buf.len() - 128);
                    let base = 128 + hits * 32;
                    for w in 0..32 {
                        let o = start + 4 * w;
                        let word = u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
                        diag(base + w, word);
                    }
                    hits += 1;
                    pos += 128;
                } else {
                    pos += 1;
                }
            }
            off += buf.len();
        }
        diag(122, hits as u32);
        diag(123, first_hit_off);
    }

    /// Start IPCR channels 20 (TX) and 21 (RX).
    pub fn open_ipcr(&mut self) -> Result<(), u32> {
        const N: usize = 64;
        // Clean and zero IPCR RX buffers before posting descriptors so no dirty
        // CPU cache lines evict over incoming packets.
        dma_zero(OFF_IPCR_RX, N * 8192);
        dma_zero(OFF_IPCR_TX, 16 * 8192);
        Self::db(self.chdb + 8 * 127, 1); // keep awake
        for &(ch, ring_off, kind) in &[(20usize, OFF_IPCR_UP, 1u32), (21, OFF_IPCR_DOWN, 2)] {
            dma_zero(ring_off, 16 * N);
            Self::write_ring_hdr(
                OFF_CTX + 44 * ch,
                [1 | (2 << 8), kind, 1],
                dma_pa(ring_off),
                (16 * N) as u64,
                dma_pa(ring_off),
                dma_pa(ring_off),
            );
            self.cmd_ch(18, ch as u32)?;
        }
        for i in 0..N {
            let off = OFF_IPCR_DOWN + 16 * i;
            dma_wr64(off, dma_pa(OFF_IPCR_RX + 8192 * i));
            dma_wr32(off + 8, 8192);
            dma_wr32(off + 12, (2 << 16) | (1 << 9));
        }
        self.fed = N - 1;
        self.ring_wp(21, OFF_IPCR_DOWN, self.fed);
        Ok(())
    }

    fn ring_wp(&self, ch: usize, ring_off: usize, count: usize) {
        let wp = dma_pa(ring_off + 16 * (count % 64));
        dma_wr64(OFF_CTX + 44 * ch + 36, wp);
        Self::db(self.chdb + 8 * ch, wp);
    }

    fn cmd_ch(&mut self, what: u32, ch: u32) -> Result<(), u32> {
        let slot = self.commands % 128;
        let at_off = OFF_CMD + 16 * slot;
        let at_pa = dma_pa(at_off);
        self.commands += 1;
        dma_wr64(at_off, 0);
        dma_wr32(at_off + 8, 0);
        dma_wr32(at_off + 12, (ch << 24) | (what << 16));
        let wp = dma_pa(OFF_CMD + 16 * (self.commands % 128));
        dma_wr64(OFF_CTX + 0x3000 + 36, wp);
        Self::db(BAR_VA + 0x70, wp);
        let t0 = counter();
        let timeout = freq() * 5;
        loop {
            let _ = self.poll(|_| {});
            if self.last_done_ptr == at_pa {
                let code = self.last_done_code;
                self.last_done_ptr = 0;
                return if code == 1 { Ok(()) } else { Err(0x230 | u32::from(code)) };
            }
            if counter().wrapping_sub(t0) > timeout {
                return Err(0x23f);
            }
        }
    }

    pub fn send_ipcr(&mut self, data: &[u8]) -> Result<(), u32> {
        if data.len() > 8192 {
            return Err(0x240);
        }
        let i = self.sent % 16;
        let buf_off = OFF_IPCR_TX + 8192 * i;
        let pad = (4 - (data.len() & 3)) & 3;
        dma_write(buf_off, data);
        if pad != 0 {
            dma_zero(buf_off + data.len(), pad);
        }
        let tre_off = OFF_IPCR_UP + 16 * (self.sent % 64);
        dma_wr64(tre_off, dma_pa(buf_off));
        dma_wr32(tre_off + 8, data.len() as u32);
        dma_wr32(tre_off + 12, (2 << 16) | (1 << 9));
        self.sent += 1;
        self.ring_wp(20, OFF_IPCR_UP, self.sent);
        Ok(())
    }

    pub fn poll(&mut self, mut on_rx: impl FnMut(&[u8])) -> Result<(), u32> {
        const LENS: [usize; 2] = [32, 256];
        const BASES: [usize; 2] = [OFF_EV0, OFF_EV1];
        let rx_buf = unsafe { &mut *core::ptr::addr_of_mut!(IPCR_RX_SCRATCH) };
        for i in 0..2 {
            let rp = dma_rd64(OFF_CTX + 0x2000 + 44 * i + 28);
            let base_pa = dma_pa(BASES[i]);
            if rp < base_pa || ((rp - base_pa) % 16) != 0 {
                return Err(0x250);
            }
            let now = ((rp - base_pa) / 16) as usize;
            if now >= LENS[i] {
                return Err(0x251);
            }
            if now == self.seen[i] {
                continue;
            }
            while self.seen[i] != now {
                let ev_off = BASES[i] + 16 * self.seen[i];
                let ptr = dma_rd64(ev_off);
                let a = dma_rd32(ev_off + 8);
                let d = dma_rd32(ev_off + 12);
                self.seen[i] = (self.seen[i] + 1) % LENS[i];
                let code = (a >> 24) as u8;
                let size = (a & 0xffff) as usize;
                let ch = (d >> 24) as u8;
                let kind = ((d >> 16) & 0xff) as u8;
                if kind == 0x21 {
                    self.last_done_ptr = ptr;
                    self.last_done_code = code;
                } else if kind == 0x22 && ch == 21 {
                    let down_pa = dma_pa(OFF_IPCR_DOWN);
                    let slot = ((ptr.wrapping_sub(down_pa)) / 16) as usize;
                    if code == 2 && slot < 64 && size <= 8192 {
                        let aligned = (size + 3) & !3;
                        dma_read(OFF_IPCR_RX + 8192 * slot, &mut rx_buf[..aligned]);
                        on_rx(&rx_buf[..size]);
                        self.fed += 1;
                        self.ring_wp(21, OFF_IPCR_DOWN, self.fed);
                    }
                } else if kind == 0x40 && code == EE_RDDM as u8 {
                    diag(17, 1);
                }
            }
            let wp = dma_pa(BASES[i] + 16 * ((now + LENS[i] - 1) % LENS[i]));
            dma_wr64(OFF_CTX + 0x2000 + 44 * i + 36, wp);
            Self::db(self.erdb + 8 * i, wp);
        }
        Ok(())
    }
}
