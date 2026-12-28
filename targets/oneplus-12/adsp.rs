//! SMEM, IPCC, GLINK v1, `battmgr` (`PMIC_RTR_ADSP_APPS`), and QRTR (`IPCRTR`)
//! runtime for OnePlus 12 (SM8650 / "waffle").
//!
//! All SMEM/GLINK/battmgr/QRTR logic is built on pure traits (`SmemMem`, `GlinkIo`)
//! so it runs unmodified under host unit tests and over uncached Device MMIO in `POWER`.
#![allow(dead_code)]

pub const ADSP_DIAG_MAGIC: u32 = 0x3153_4441; // "ADS1"

// POWER virtual addresses (mapped by supervisor.c).
#[cfg(not(test))]
const ADSP_DIAG_VA: usize = 0x0905_2000;
#[cfg(not(test))]
const IPCC_VA: usize = 0x0905_1000;
#[cfg(not(test))]
const ADSP_CB41_VA: usize = 0x0905_3000;
#[cfg(not(test))]
const AUDIO_CTRL_VA: usize = 0x0905_4000;
#[cfg(not(test))]
const AUDIO_CB42_VA: usize = 0x0905_5000;
#[cfg(not(test))]
const FASTRPC_VA_BASE: usize = 0x09a4_0000; // PA 0xb2a4_0000..0xb2a8_0000 (256 KiB uncached RW)
#[cfg(not(test))]
const FASTRPC_IOVA_BASE: u64 = 0x0000_0004_8000_0000; // cb11 = 4 << 32 | IOVA 0x8000_0000
#[cfg(not(test))]
const SMEM_VA: usize = 0x0980_0000;
#[cfg(not(test))]
const POWER_DIAG_VA: usize = 0x0905_0000;

// IPCC register offsets (YAAP `drivers/mailbox/qcom-ipcc.c`).
pub const IPCC_REG_SEND_ID: usize = 0x0c;
pub const IPCC_REG_RECV_ID: usize = 0x10;
pub const IPCC_REG_RECV_SIGNAL_ENABLE: usize = 0x14;
pub const IPCC_REG_RECV_SIGNAL_DISABLE: usize = 0x18;
pub const IPCC_REG_RECV_SIGNAL_CLEAR: usize = 0x1c;
pub const IPCC_CLIENT_AOP: u32 = 0;
pub const IPCC_CLIENT_LPASS: u32 = 3;
pub const IPCC_SIGNAL_GLINK_SMEM: u32 = 0;
pub const IPCC_SIGNAL_SMP2P: u32 = 2;
pub const IPCC_NO_PENDING: u32 = 0xffff_ffff;

/// Trait for strictly aligned SMEM accesses (MMIO-safe on Device memory).
pub trait SmemMem {
    fn len(&self) -> usize;
    fn rd8(&self, off: usize) -> u8;
    fn wr8(&mut self, off: usize, v: u8);
    fn rd16(&self, off: usize) -> u16;
    fn wr16(&mut self, off: usize, v: u16);
    fn rd32(&self, off: usize) -> u32;
    fn wr32(&mut self, off: usize, v: u32);
}

/// Pure SMEM `$TOC` / `$PRT` partition parser and allocator (YAAP `drivers/soc/qcom/smem.c`).
pub mod smem {
    use super::SmemMem;

    pub const SMEM_SIZE: usize = 0x0020_0000;
    pub const PTABLE_OFF: usize = SMEM_SIZE - 4096;
    pub const PTABLE_MAGIC: u32 = 0x434f_5424; // "$TOC"
    pub const PART_MAGIC: u32 = 0x5452_5024;   // "$PRT"
    pub const PRIVATE_CANARY: u16 = 0xa5a5;
    pub const HOST_APPS: u16 = 0;
    pub const HOST_ADSP: u16 = 2;

    pub const ITEM_SMP2P_ADSP_IN: u16 = 429;
    pub const ITEM_GLINK_DESC: u16 = 478;
    pub const ITEM_GLINK_TX_FIFO: u16 = 479;
    pub const ITEM_GLINK_RX_FIFO: u16 = 480;

    /// Returns `(part_off, part_size, cacheline)` for partition connecting `(host_a, host_b)`.
    pub fn find_partition<M: SmemMem>(mem: &M, host_a: u16, host_b: u16) -> Option<(usize, usize, usize)> {
        let mlen = mem.len();
        if mlen < 4096 {
            return None;
        }
        let pt = mlen - 4096;
        if mem.rd32(pt) != PTABLE_MAGIC {
            return None;
        }
        let num = mem.rd32(pt + 8) as usize;
        if num > 64 {
            return None;
        }
        for i in 0..num {
            let e = pt + 32 + i * 48;
            if e + 48 > mlen {
                break;
            }
            let off = mem.rd32(e) as usize;
            let size = mem.rd32(e + 4) as usize;
            let h0 = mem.rd16(e + 12);
            let h1 = mem.rd16(e + 14);
            let cl = (mem.rd32(e + 16) as usize).max(32);
            let match_hosts = (h0 == host_a && h1 == host_b) || (h0 == host_b && h1 == host_a);
            if match_hosts && size >= 32 && off.checked_add(size).is_some_and(|end| end <= mlen) {
                if mem.rd32(off) == PART_MAGIC {
                    return Some((off, size, cl));
                }
            }
        }
        None
    }

    #[inline]
    fn align_up(v: usize, a: usize) -> usize {
        (v + a - 1) & !(a - 1)
    }

    /// Look up `item` in a private SMEM partition (searches uncached list first, then cached list).
    pub fn get_private_item<M: SmemMem>(
        mem: &M,
        part_off: usize,
        part_size: usize,
        cacheline: usize,
        item: u16,
    ) -> Option<(usize, usize)> {
        if part_size < 32 || part_off.checked_add(part_size).is_none_or(|e| e > mem.len()) {
            return None;
        }
        if mem.rd32(part_off) != PART_MAGIC {
            return None;
        }
        let free_uncached = mem.rd32(part_off + 12) as usize;
        let free_cached = mem.rd32(part_off + 16) as usize;
        if free_uncached < 32 || free_uncached > part_size || free_cached > part_size || free_uncached > free_cached {
            return None;
        }

        // 1. Walk uncached region forward from header + 32.
        let mut cur = part_off + 32;
        let uncached_end = part_off + free_uncached;
        while cur + 16 <= uncached_end {
            let canary = mem.rd16(cur);
            if canary != PRIVATE_CANARY {
                break;
            }
            let it = mem.rd16(cur + 2);
            let sz = mem.rd32(cur + 4) as usize;
            let pad_data = mem.rd16(cur + 8) as usize;
            let pad_hdr = mem.rd16(cur + 10) as usize;
            let data_off = cur.checked_add(16)?.checked_add(pad_hdr)?;
            let next = data_off.checked_add(sz)?;
            if next <= cur || next > uncached_end {
                break;
            }
            if it == item {
                return Some((data_off, sz.saturating_sub(pad_data)));
            }
            cur = next;
        }

        // 2. Walk cached region backward from partition end.
        let cl = cacheline.max(16);
        let hdr_sz = align_up(16, cl);
        let cached_limit = part_off + free_cached;
        if part_size >= hdr_sz {
            let mut cur_c = part_off + part_size - hdr_sz;
            while cur_c >= cached_limit && cur_c >= part_off + 32 {
                let canary = mem.rd16(cur_c);
                if canary != PRIVATE_CANARY {
                    break;
                }
                let it = mem.rd16(cur_c + 2);
                let sz = mem.rd32(cur_c + 4) as usize;
                let pad_data = mem.rd16(cur_c + 8) as usize;
                if sz > cur_c - part_off {
                    break;
                }
                let data_off = cur_c - sz;
                if data_off < cached_limit {
                    break;
                }
                if it == item {
                    return Some((data_off, sz.saturating_sub(pad_data)));
                }
                if data_off < hdr_sz {
                    break;
                }
                cur_c = data_off - hdr_sz;
            }
        }
        None
    }

    /// Allocate (or return existing) uncached item inside a private SMEM partition.
    pub fn alloc_private_item<M: SmemMem>(
        mem: &mut M,
        part_off: usize,
        part_size: usize,
        cacheline: usize,
        item: u16,
        size: usize,
        fence: impl Fn(),
    ) -> Result<(usize, usize), u32> {
        if let Some(existing) = get_private_item(mem, part_off, part_size, cacheline, item) {
            return Ok(existing);
        }
        if part_size < 32 || part_off.checked_add(part_size).is_none_or(|e| e > mem.len()) {
            return Err(0x101);
        }
        if mem.rd32(part_off) != PART_MAGIC {
            return Err(0x102);
        }
        let free_uncached = mem.rd32(part_off + 12) as usize;
        let free_cached = mem.rd32(part_off + 16) as usize;
        if free_uncached < 32 || free_uncached > free_cached || free_cached > part_size {
            return Err(0x103);
        }
        let aligned = align_up(size, 8);
        let alloc_sz = 16usize.checked_add(aligned).ok_or(0x104u32)?;
        if free_uncached.checked_add(alloc_sz).is_none_or(|end| end > free_cached) {
            return Err(0x105);
        }
        let hdr_off = part_off + free_uncached;
        let data_off = hdr_off + 16;

        // Zero payload using strictly aligned 32-bit writes.
        let mut p = 0usize;
        while p < aligned {
            mem.wr32(data_off + p, 0);
            p += 4;
        }
        mem.wr16(hdr_off, PRIVATE_CANARY);
        mem.wr16(hdr_off + 2, item);
        mem.wr32(hdr_off + 4, aligned as u32);
        mem.wr16(hdr_off + 8, (aligned - size) as u16);
        mem.wr16(hdr_off + 10, 0);
        mem.wr32(hdr_off + 12, 0);
        fence();
        mem.wr32(part_off + 12, (free_uncached + alloc_sz) as u32);
        fence();
        Ok((data_off, size))
    }
}

/// Pure GLINK v1 SMEM transport supporting `PMIC_RTR_ADSP_APPS` and `IPCRTR`.
pub mod glink {
    use super::SmemMem;

    pub const GLINK_VERSION_1: u16 = 1;
    pub const GLINK_FEATURE_INTENT_REUSE: u32 = 1 << 0;
    pub const CMD_VERSION: u16 = 0;
    pub const CMD_VERSION_ACK: u16 = 1;
    pub const CMD_OPEN: u16 = 2;
    pub const CMD_CLOSE: u16 = 3;
    pub const CMD_OPEN_ACK: u16 = 4;
    pub const CMD_INTENT: u16 = 5;
    pub const CMD_RX_DONE: u16 = 6;
    pub const CMD_INTENT_REQ: u16 = 7;
    pub const CMD_INTENT_REQ_ACK: u16 = 8;
    pub const CMD_TX_DATA: u16 = 9;
    pub const CMD_CLOSE_ACK: u16 = 11;
    pub const CMD_TX_DATA_CONT: u16 = 12;
    pub const CMD_READ_NOTIF: u16 = 13;
    pub const CMD_RX_DONE_REUSE: u16 = 14;
    pub const CMD_SIGNALS: u16 = 15;

    pub const CH_PMIC_RTR: u16 = 1;
    pub const CH_IPCRTR: u16 = 2;
    pub const CH_FASTRPC: u16 = 3;
    pub const CH_ADSP_APPS: u16 = 4;
    pub const NAME_PMIC_RTR: &[u8] = b"PMIC_RTR_ADSP_APPS";
    pub const NAME_IPCRTR: &[u8] = b"IPCRTR";
    pub const NAME_FASTRPC: &[u8] = b"fastrpcglink-apps-dsp";
    pub const NAME_ADSP_APPS: &[u8] = b"adsp_apps";

    pub const MAX_RX_PKT: usize = 4096;
    const FIFO_FULL_RESERVE: usize = 8;
    const TX_BLOCKED_RESERVE: usize = 8;

    pub trait GlinkIo: SmemMem {
        fn kick_ipcc(&mut self);
        fn clear_ipcc(&mut self);
        fn fence(&self);
    }

    #[derive(Clone, Copy)]
    pub struct RemoteIntent {
        pub id: u32,
        pub size: u32,
        pub in_use: bool,
        pub valid: bool,
    }

    #[derive(Clone, Copy)]
    pub struct ChannelState {
        pub lcid: u16,
        pub rcid: u16,
        pub local_open: bool,
        pub local_acked: bool,
        pub remote_open: bool,
        pub intents_sent: bool,
        pub intent_req_inflight: bool,
        pub rintents: [RemoteIntent; 32],
        pub rx_buf: [u8; MAX_RX_PKT],
        pub rx_len: usize,
        pub rx_expected_left: usize,
        pub rx_active_liid: u32,
    }

    impl ChannelState {
        pub const fn new(lcid: u16) -> Self {
            Self {
                lcid,
                rcid: 0,
                local_open: false,
                local_acked: false,
                remote_open: false,
                intents_sent: false,
                intent_req_inflight: false,
                rintents: [RemoteIntent { id: 0, size: 0, in_use: false, valid: false }; 32],
                rx_buf: [0u8; MAX_RX_PKT],
                rx_len: 0,
                rx_expected_left: 0,
                rx_active_liid: 0,
            }
        }

        pub fn clear_intents(&mut self) {
            for slot in self.rintents.iter_mut() {
                slot.id = 0;
                slot.size = 0;
                slot.in_use = false;
                slot.valid = false;
            }
        }

        pub fn push_intent(&mut self, id: u32, size: u32) {
            for slot in self.rintents.iter_mut() {
                if slot.valid && slot.id == id {
                    slot.size = size;
                    slot.in_use = false;
                    self.intent_req_inflight = false;
                    return;
                }
            }
            for slot in self.rintents.iter_mut() {
                if !slot.valid {
                    slot.id = id;
                    slot.size = size;
                    slot.in_use = false;
                    slot.valid = true;
                    self.intent_req_inflight = false;
                    return;
                }
            }
            let mut victim: Option<usize> = None;
            let mut victim_size = u32::MAX;
            for (i, slot) in self.rintents.iter().enumerate() {
                if slot.valid && !slot.in_use && slot.size < victim_size {
                    victim = Some(i);
                    victim_size = slot.size;
                }
            }
            if let Some(i) = victim {
                if size > victim_size {
                    self.rintents[i] = RemoteIntent { id, size, in_use: false, valid: true };
                    self.intent_req_inflight = false;
                }
            }
        }

        pub fn acquire_intent_for(&mut self, need: usize) -> Option<u32> {
            let mut best: Option<usize> = None;
            let mut best_size = u32::MAX;
            for (i, slot) in self.rintents.iter().enumerate() {
                if slot.valid && !slot.in_use && slot.size as usize >= need && slot.size <= best_size {
                    best = Some(i);
                    best_size = slot.size;
                }
            }
            if let Some(i) = best {
                self.rintents[i].in_use = true;
                Some(self.rintents[i].id)
            } else {
                None
            }
        }

        pub fn release_intent(&mut self, id: u32, reuse: bool) {
            for slot in self.rintents.iter_mut() {
                if slot.valid && slot.id == id {
                    if reuse {
                        slot.in_use = false;
                    } else {
                        slot.valid = false;
                        slot.in_use = false;
                    }
                    return;
                }
            }
        }

        pub fn free_intent_count(&self) -> usize {
            let mut n = 0usize;
            for slot in self.rintents.iter() {
                if slot.valid && !slot.in_use {
                    n += 1;
                }
            }
            n
        }

        pub fn max_free_intent_size(&self) -> u32 {
            let mut best = 0u32;
            for slot in self.rintents.iter() {
                if slot.valid && !slot.in_use && slot.size > best {
                    best = slot.size;
                }
            }
            best
        }

        pub fn valid_intent_count(&self) -> u32 {
            let mut n = 0u32;
            for slot in self.rintents.iter() {
                if slot.valid {
                    n += 1;
                }
            }
            n
        }

        pub fn is_open(&self) -> bool {
            self.local_acked && self.remote_open
        }

        pub fn ready_for_tx(&self) -> bool {
            self.is_open() && self.free_intent_count() > 0
        }

        pub fn state_bits(&self) -> u32 {
            (u32::from(self.local_open) << 0)
                | (u32::from(self.remote_open) << 1)
                | (u32::from(self.free_intent_count() > 0) << 2)
                | (u32::from(self.local_acked) << 3)
                | ((self.rcid as u32) << 16)
        }
    }

    pub struct Glink {
        pub desc_off: usize,
        pub tx_fifo_off: usize,
        pub tx_fifo_len: usize,
        pub rx_fifo_off: usize,
        pub rx_fifo_len: usize,
        pub ver_sent: bool,
        pub ver_ok: bool,
        pub reuse_ok: bool,
        pub rx_packets: u32,
        pub tx_packets: u32,
        pub rx_bytes: u32,
        pub pmic: ChannelState,
        pub ipcrtr: ChannelState,
        pub fastrpc: ChannelState,
        pub audio: ChannelState,
        next_local_iid: u32,
        rx_tmp: [u8; MAX_RX_PKT + 16],
        rx_pkt_buf: [u8; MAX_RX_PKT],
        tx_body: [u8; 8 + MAX_RX_PKT],
    }

    impl Glink {
        pub const fn empty() -> Self {
            Self {
                desc_off: 0,
                tx_fifo_off: 0,
                tx_fifo_len: 0,
                rx_fifo_off: 0,
                rx_fifo_len: 0,
                ver_sent: false,
                ver_ok: false,
                reuse_ok: false,
                rx_packets: 0,
                tx_packets: 0,
                rx_bytes: 0,
                pmic: ChannelState::new(CH_PMIC_RTR),
                ipcrtr: ChannelState::new(CH_IPCRTR),
                fastrpc: ChannelState::new(CH_FASTRPC),
                audio: ChannelState::new(CH_ADSP_APPS),
                next_local_iid: 1000,
                rx_tmp: [0u8; MAX_RX_PKT + 16],
                rx_pkt_buf: [0u8; MAX_RX_PKT],
                tx_body: [0u8; 8 + MAX_RX_PKT],
            }
        }

        pub const fn new(
            desc_off: usize,
            tx_fifo_off: usize,
            tx_fifo_len: usize,
            rx_fifo_off: usize,
            rx_fifo_len: usize,
        ) -> Self {
            Self {
                desc_off,
                tx_fifo_off,
                tx_fifo_len,
                rx_fifo_off,
                rx_fifo_len,
                ver_sent: false,
                ver_ok: false,
                reuse_ok: false,
                rx_packets: 0,
                tx_packets: 0,
                rx_bytes: 0,
                pmic: ChannelState::new(CH_PMIC_RTR),
                ipcrtr: ChannelState::new(CH_IPCRTR),
                fastrpc: ChannelState::new(CH_FASTRPC),
                audio: ChannelState::new(CH_ADSP_APPS),
                next_local_iid: 1000,
                rx_tmp: [0u8; MAX_RX_PKT + 16],
                rx_pkt_buf: [0u8; MAX_RX_PKT],
                tx_body: [0u8; 8 + MAX_RX_PKT],
            }
        }

        fn ch_by_lcid_mut(&mut self, lcid: u16) -> Option<&mut ChannelState> {
            match lcid {
                CH_PMIC_RTR => Some(&mut self.pmic),
                CH_IPCRTR => Some(&mut self.ipcrtr),
                CH_FASTRPC => Some(&mut self.fastrpc),
                CH_ADSP_APPS => Some(&mut self.audio),
                _ => None,
            }
        }

        fn ch_by_rcid_mut(&mut self, rcid: u16) -> Option<(u16, &mut ChannelState)> {
            if self.pmic.remote_open && rcid == self.pmic.rcid {
                Some((CH_PMIC_RTR, &mut self.pmic))
            } else if self.ipcrtr.remote_open && rcid == self.ipcrtr.rcid {
                Some((CH_IPCRTR, &mut self.ipcrtr))
            } else if self.fastrpc.remote_open && rcid == self.fastrpc.rcid {
                Some((CH_FASTRPC, &mut self.fastrpc))
            } else if self.audio.remote_open && rcid == self.audio.rcid {
                Some((CH_ADSP_APPS, &mut self.audio))
            } else {
                None
            }
        }

        pub fn reset(
            &mut self,
            desc_off: usize,
            tx_fifo_off: usize,
            tx_fifo_len: usize,
            rx_fifo_off: usize,
            rx_fifo_len: usize,
        ) {
            self.desc_off = desc_off;
            self.tx_fifo_off = tx_fifo_off;
            self.tx_fifo_len = tx_fifo_len;
            self.rx_fifo_off = rx_fifo_off;
            self.rx_fifo_len = rx_fifo_len;
            self.ver_sent = false;
            self.ver_ok = false;
            self.reuse_ok = false;
            self.rx_packets = 0;
            self.tx_packets = 0;
            self.rx_bytes = 0;
            for (ch, lcid) in [
                (&mut self.pmic, CH_PMIC_RTR),
                (&mut self.ipcrtr, CH_IPCRTR),
                (&mut self.fastrpc, CH_FASTRPC),
                (&mut self.audio, CH_ADSP_APPS),
            ] {
                ch.lcid = lcid;
                ch.rcid = 0;
                ch.local_open = false;
                ch.local_acked = false;
                ch.remote_open = false;
                ch.intents_sent = false;
                ch.intent_req_inflight = false;
                ch.clear_intents();
                ch.rx_len = 0;
                ch.rx_expected_left = 0;
                ch.rx_active_liid = 0;
            }
            self.next_local_iid = 300;
        }

        fn rx_avail<I: GlinkIo>(&self, io: &I) -> usize {
            if self.rx_fifo_len == 0 {
                return 0;
            }
            let tail = io.rd32(self.desc_off + 8) as usize;
            let head = io.rd32(self.desc_off + 12) as usize;
            if tail >= self.rx_fifo_len || head >= self.rx_fifo_len {
                return 0;
            }
            if head < tail {
                self.rx_fifo_len - tail + head
            } else {
                head - tail
            }
        }

        fn rx_peek<I: GlinkIo>(&self, io: &I, offset: usize, out: &mut [u8]) {
            let mut tail = io.rd32(self.desc_off + 8) as usize;
            tail += offset;
            if tail >= self.rx_fifo_len {
                tail %= self.rx_fifo_len;
            }
            io.fence();
            for (i, b) in out.iter_mut().enumerate() {
                let pos = (tail + i) % self.rx_fifo_len;
                *b = io.rd8(self.rx_fifo_off + pos);
            }
        }

        fn rx_advance<I: GlinkIo>(&self, io: &mut I, count: usize) {
            let mut tail = io.rd32(self.desc_off + 8) as usize;
            tail = (tail + count) % self.rx_fifo_len;
            io.fence();
            io.wr32(self.desc_off + 8, tail as u32);
            io.fence();
        }

        fn tx_avail<I: GlinkIo>(&self, io: &I) -> usize {
            if self.tx_fifo_len == 0 {
                return 0;
            }
            let tail = io.rd32(self.desc_off + 0) as usize;
            let head = io.rd32(self.desc_off + 4) as usize;
            if tail >= self.tx_fifo_len || head >= self.tx_fifo_len {
                return 0;
            }
            let avail = if tail <= head {
                self.tx_fifo_len - head + tail
            } else {
                tail - head
            };
            avail.saturating_sub(FIFO_FULL_RESERVE + TX_BLOCKED_RESERVE)
        }

        fn tx_write_bytes<I: GlinkIo>(&self, io: &mut I, mut head: usize, data: &[u8]) -> usize {
            for &b in data {
                io.wr8(self.tx_fifo_off + head, b);
                head += 1;
                if head >= self.tx_fifo_len {
                    head = 0;
                }
            }
            head
        }

        fn tx_frame<I: GlinkIo>(&mut self, io: &mut I, cmd: u16, param1: u16, param2: u32, data: &[u8]) -> bool {
            let total = (8 + data.len() + 7) & !7;
            if self.tx_avail(io) < total {
                return false;
            }
            let mut hdr = [0u8; 8];
            hdr[0..2].copy_from_slice(&cmd.to_le_bytes());
            hdr[2..4].copy_from_slice(&param1.to_le_bytes());
            hdr[4..8].copy_from_slice(&param2.to_le_bytes());

            let mut head = io.rd32(self.desc_off + 4) as usize;
            head = self.tx_write_bytes(io, head, &hdr);
            head = self.tx_write_bytes(io, head, data);
            let pad = total - (8 + data.len());
            if pad > 0 {
                let zeros = [0u8; 8];
                head = self.tx_write_bytes(io, head, &zeros[..pad]);
            }
            io.fence();
            io.wr32(self.desc_off + 4, head as u32);
            io.fence();
            io.kick_ipcc();
            self.tx_packets = self.tx_packets.wrapping_add(1);
            true
        }

        pub fn send_version<I: GlinkIo>(&mut self, io: &mut I) -> bool {
            if self.tx_frame(io, CMD_VERSION, GLINK_VERSION_1, GLINK_FEATURE_INTENT_REUSE, &[]) {
                self.ver_sent = true;
                true
            } else {
                false
            }
        }

        pub fn open_channel<I: GlinkIo>(&mut self, io: &mut I, lcid: u16, name: &[u8]) -> bool {
            let mut buf = [0u8; 32];
            let len = name.len().min(31);
            buf[..len].copy_from_slice(&name[..len]);
            buf[len] = 0;
            let ok = self.tx_frame(io, CMD_OPEN, lcid, (len + 1) as u32, &buf[..len + 1]);
            if ok {
                if let Some(ch) = self.ch_by_lcid_mut(lcid) {
                    ch.local_open = true;
                }
            }
            ok
        }

        pub fn advertise_intent<I: GlinkIo>(&mut self, io: &mut I, lcid: u16, size: u32, iid: u32) -> bool {
            let mut body = [0u8; 8];
            body[0..4].copy_from_slice(&size.to_le_bytes());
            body[4..8].copy_from_slice(&iid.to_le_bytes());
            self.tx_frame(io, CMD_INTENT, lcid, 1, &body)
        }

        pub fn request_remote_intent<I: GlinkIo>(&mut self, io: &mut I, lcid: u16, size: u32) -> bool {
            let ok = self.tx_frame(io, CMD_INTENT_REQ, lcid, size, &[]);
            if ok {
                if let Some(ch) = self.ch_by_lcid_mut(lcid) {
                    ch.intent_req_inflight = true;
                }
            }
            ok
        }

        pub fn send_data<I: GlinkIo>(&mut self, io: &mut I, lcid: u16, payload: &[u8]) -> bool {
            let riid = {
                let Some(ch) = self.ch_by_lcid_mut(lcid) else {
                    return false;
                };
                if !ch.is_open() {
                    return false;
                }
                match ch.acquire_intent_for(payload.len()) {
                    Some(id) => id,
                    None => {
                        if !ch.intent_req_inflight {
                            let min_req = if lcid == CH_ADSP_APPS { 512 } else { 256 };
                            let _ = self.request_remote_intent(io, lcid, payload.len().max(min_req) as u32);
                        }
                        return false;
                    }
                }
            };
            let plen = payload.len().min(MAX_RX_PKT);
            self.tx_body[0..4].copy_from_slice(&(plen as u32).to_le_bytes());
            self.tx_body[4..8].copy_from_slice(&0u32.to_le_bytes()); // left_size = 0
            self.tx_body[8..8 + plen].copy_from_slice(&payload[..plen]);
            let total = (8 + (8 + plen) + 7) & !7;
            if self.tx_avail(io) < total {
                if let Some(ch) = self.ch_by_lcid_mut(lcid) {
                    ch.release_intent(riid, true);
                }
                return false;
            }
            let mut hdr = [0u8; 8];
            hdr[0..2].copy_from_slice(&CMD_TX_DATA.to_le_bytes());
            hdr[2..4].copy_from_slice(&lcid.to_le_bytes());
            hdr[4..8].copy_from_slice(&riid.to_le_bytes());
            let mut head = io.rd32(self.desc_off + 4) as usize;
            head = self.tx_write_bytes(io, head, &hdr);
            head = self.tx_write_bytes(io, head, &self.tx_body[..8 + plen]);
            let pad = total - (8 + 8 + plen);
            if pad > 0 {
                let zeros = [0u8; 8];
                head = self.tx_write_bytes(io, head, &zeros[..pad]);
            }
            io.fence();
            io.wr32(self.desc_off + 4, head as u32);
            io.fence();
            io.kick_ipcc();
            self.tx_packets = self.tx_packets.wrapping_add(1);
            true
        }

        fn send_rx_intents_if_needed<I: GlinkIo>(&mut self, io: &mut I, lcid: u16) {
            let base = match lcid {
                CH_PMIC_RTR => 1u32,
                CH_IPCRTR => 101u32,
                CH_FASTRPC => 201u32,
                CH_ADSP_APPS => 401u32,
                _ => return,
            };
            let mut sent = true;
            for i in 0..4u32 {
                if !self.advertise_intent(io, lcid, 2048, base + i) {
                    sent = false;
                    break;
                }
            }
            if sent && lcid == CH_IPCRTR {
                for i in 0..2u32 {
                    if !self.advertise_intent(io, lcid, MAX_RX_PKT as u32, 105 + i) {
                        sent = false;
                        break;
                    }
                }
            }
            if sent {
                if let Some(ch) = self.ch_by_lcid_mut(lcid) {
                    ch.intents_sent = true;
                }
            }
        }

        /// Poll SMEM RX FIFO; delivers completed channel messages to `on_msg(lcid, payload)`.
        pub fn poll<I: GlinkIo>(
            &mut self,
            io: &mut I,
            mut on_msg: impl FnMut(u16, &[u8]),
        ) {
            io.clear_ipcc();
            if !self.ver_sent {
                self.send_version(io);
            }

            let mut hdr = [0u8; 8];
            for _ in 0..64 {
                let avail = self.rx_avail(io);
                if avail < 8 {
                    break;
                }
                self.rx_peek(io, 0, &mut hdr);
                let cmd = u16::from_le_bytes([hdr[0], hdr[1]]);
                let p1 = u16::from_le_bytes([hdr[2], hdr[3]]);
                let p2 = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

                let body_len = match cmd {
                    CMD_OPEN => (p2 as usize + 7) & !7,
                    CMD_INTENT => (p2 as usize) * 8,
                    CMD_TX_DATA | CMD_TX_DATA_CONT => {
                        if avail < 16 {
                            break;
                        }
                        let mut szb = [0u8; 8];
                        self.rx_peek(io, 8, &mut szb);
                        let chunk = u32::from_le_bytes([szb[0], szb[1], szb[2], szb[3]]) as usize;
                        8 + ((chunk + 7) & !7)
                    }
                    _ => 0,
                };
                let frame_len = (8 + body_len + 7) & !7;
                if avail < frame_len {
                    break;
                }
                let copy_len = body_len.min(self.rx_tmp.len());
                if copy_len > 0 {
                    let mut tail = io.rd32(self.desc_off + 8) as usize;
                    tail = (tail + 8) % self.rx_fifo_len;
                    io.fence();
                    for i in 0..copy_len {
                        let pos = (tail + i) % self.rx_fifo_len;
                        self.rx_tmp[i] = io.rd8(self.rx_fifo_off + pos);
                    }
                }
                self.rx_advance(io, frame_len);
                self.rx_packets = self.rx_packets.wrapping_add(1);
                self.rx_bytes = self.rx_bytes.wrapping_add(frame_len as u32);

                match cmd {
                    CMD_VERSION => {
                        let _ = self.tx_frame(io, CMD_VERSION_ACK, p1.min(GLINK_VERSION_1), p2 & GLINK_FEATURE_INTENT_REUSE, &[]);
                    }
                    CMD_VERSION_ACK => {
                        if p1 >= GLINK_VERSION_1 {
                            self.ver_ok = true;
                            self.reuse_ok = (p2 & GLINK_FEATURE_INTENT_REUSE) != 0;
                        }
                    }
                    CMD_OPEN => {
                        let name_len = (p2 as usize).min(copy_len);
                        let raw = &self.rx_tmp[..name_len];
                        let trimmed = raw.iter().position(|&c| c == 0).map_or(raw, |n| &raw[..n]);
                        if trimmed == NAME_PMIC_RTR {
                            self.pmic.rcid = p1;
                            self.pmic.remote_open = true;
                            let _ = self.tx_frame(io, CMD_OPEN_ACK, p1, 0, &[]);
                        } else if trimmed == NAME_IPCRTR {
                            self.ipcrtr.rcid = p1;
                            self.ipcrtr.remote_open = true;
                            let _ = self.tx_frame(io, CMD_OPEN_ACK, p1, 0, &[]);
                        } else if trimmed == NAME_FASTRPC {
                            self.fastrpc.rcid = p1;
                            self.fastrpc.remote_open = true;
                            let _ = self.tx_frame(io, CMD_OPEN_ACK, p1, 0, &[]);
                        } else if trimmed == NAME_ADSP_APPS {
                            self.audio.rcid = p1;
                            self.audio.remote_open = true;
                            let _ = self.tx_frame(io, CMD_OPEN_ACK, p1, 0, &[]);
                        }
                    }
                    CMD_OPEN_ACK => {
                        if let Some(ch) = self.ch_by_lcid_mut(p1) {
                            ch.local_acked = true;
                        }
                    }
                    CMD_INTENT => {
                        let count = (p2 as usize).min(copy_len / 8);
                        let ch_opt = if self.pmic.remote_open && p1 == self.pmic.rcid {
                            Some(&mut self.pmic)
                        } else if self.ipcrtr.remote_open && p1 == self.ipcrtr.rcid {
                            Some(&mut self.ipcrtr)
                        } else if self.fastrpc.remote_open && p1 == self.fastrpc.rcid {
                            Some(&mut self.fastrpc)
                        } else if self.audio.remote_open && p1 == self.audio.rcid {
                            Some(&mut self.audio)
                        } else {
                            None
                        };
                        if let Some(ch) = ch_opt {
                            for i in 0..count {
                                let off = i * 8;
                                let sz = u32::from_le_bytes([self.rx_tmp[off], self.rx_tmp[off + 1], self.rx_tmp[off + 2], self.rx_tmp[off + 3]]);
                                let id = u32::from_le_bytes([self.rx_tmp[off + 4], self.rx_tmp[off + 5], self.rx_tmp[off + 6], self.rx_tmp[off + 7]]);
                                ch.push_intent(id, sz);
                            }
                        }
                    }
                    CMD_INTENT_REQ => {
                        let req_sz = p2.max(256).min(MAX_RX_PKT as u32);
                        let lcid_opt = self.ch_by_rcid_mut(p1).map(|(lcid, _)| lcid);
                        if let Some(lcid) = lcid_opt {
                            let iid = self.next_local_iid;
                            self.next_local_iid = self.next_local_iid.wrapping_add(1);
                            let _ = self.advertise_intent(io, lcid, req_sz, iid);
                            let _ = self.tx_frame(io, CMD_INTENT_REQ_ACK, lcid, 1, &[]);
                        }
                    }
                    CMD_INTENT_REQ_ACK => {
                        if let Some((_, ch)) = self.ch_by_rcid_mut(p1) {
                            ch.intent_req_inflight = false;
                        } else if let Some(ch) = self.ch_by_lcid_mut(p1) {
                            ch.intent_req_inflight = false;
                        }
                    }
                    CMD_RX_DONE | CMD_RX_DONE_REUSE => {
                        let reuse = cmd == CMD_RX_DONE_REUSE;
                        if let Some((_, ch)) = self.ch_by_rcid_mut(p1) {
                            ch.release_intent(p2, reuse);
                        }
                    }
                    CMD_TX_DATA | CMD_TX_DATA_CONT => {
                        if copy_len < 8 {
                            continue;
                        }
                        let chunk = u32::from_le_bytes([self.rx_tmp[0], self.rx_tmp[1], self.rx_tmp[2], self.rx_tmp[3]]) as usize;
                        let left = u32::from_le_bytes([self.rx_tmp[4], self.rx_tmp[5], self.rx_tmp[6], self.rx_tmp[7]]) as usize;
                        let avail_data = copy_len - 8;
                        let take = chunk.min(avail_data);
                        let mut delivered: Option<(u16, u32, usize)> = None;
                        let ch_opt = if self.pmic.remote_open && p1 == self.pmic.rcid {
                            Some((CH_PMIC_RTR, &mut self.pmic))
                        } else if self.ipcrtr.remote_open && p1 == self.ipcrtr.rcid {
                            Some((CH_IPCRTR, &mut self.ipcrtr))
                        } else if self.fastrpc.remote_open && p1 == self.fastrpc.rcid {
                            Some((CH_FASTRPC, &mut self.fastrpc))
                        } else if self.audio.remote_open && p1 == self.audio.rcid {
                            Some((CH_ADSP_APPS, &mut self.audio))
                        } else {
                            None
                        };
                        if let Some((lcid, ch)) = ch_opt {
                            if cmd == CMD_TX_DATA {
                                ch.rx_len = 0;
                                ch.rx_active_liid = p2;
                            }
                            let space = MAX_RX_PKT.saturating_sub(ch.rx_len);
                            let n = take.min(space);
                            ch.rx_buf[ch.rx_len..ch.rx_len + n].copy_from_slice(&self.rx_tmp[8..8 + n]);
                            ch.rx_len += n;
                            ch.rx_expected_left = left;
                            if left == 0 {
                                delivered = Some((lcid, ch.rx_active_liid, ch.rx_len));
                            }
                        }
                        if let Some((lcid, liid, dlen)) = delivered {
                            let src = match lcid {
                                CH_PMIC_RTR => &self.pmic.rx_buf,
                                CH_IPCRTR => &self.ipcrtr.rx_buf,
                                CH_FASTRPC => &self.fastrpc.rx_buf,
                                _ => &self.audio.rx_buf,
                            };
                            self.rx_pkt_buf[..dlen].copy_from_slice(&src[..dlen]);
                            if let Some(ch) = self.ch_by_lcid_mut(lcid) {
                                ch.rx_len = 0;
                            }
                            let is_pre_intent = (1..=4).contains(&liid)
                                || (101..=106).contains(&liid)
                                || (201..=204).contains(&liid)
                                || (401..=404).contains(&liid);
                            let orig_size = if (105..=106).contains(&liid) { MAX_RX_PKT as u32 } else { 2048u32 };
                            if is_pre_intent && self.reuse_ok {
                                let _ = self.tx_frame(io, CMD_RX_DONE_REUSE, lcid, liid, &[]);
                            } else {
                                let _ = self.tx_frame(io, CMD_RX_DONE, lcid, liid, &[]);
                                if is_pre_intent {
                                    let _ = self.advertise_intent(io, lcid, orig_size, liid);
                                }
                            }
                            on_msg(lcid, &self.rx_pkt_buf[..dlen]);
                        }
                    }
                    CMD_CLOSE => {
                        let _ = self.tx_frame(io, CMD_CLOSE_ACK, p1, 0, &[]);
                        if let Some((_, ch)) = self.ch_by_rcid_mut(p1) {
                            ch.remote_open = false;
                        }
                    }
                    CMD_READ_NOTIF => {
                        io.kick_ipcc();
                    }
                    _ => {}
                }
            }
            if self.ver_ok {
                if !self.pmic.local_open {
                    self.open_channel(io, CH_PMIC_RTR, NAME_PMIC_RTR);
                }
                if !self.ipcrtr.local_open {
                    self.open_channel(io, CH_IPCRTR, NAME_IPCRTR);
                }
                if !self.fastrpc.local_open {
                    self.open_channel(io, CH_FASTRPC, NAME_FASTRPC);
                }
                if !self.audio.local_open {
                    self.open_channel(io, CH_ADSP_APPS, NAME_ADSP_APPS);
                }
                if self.pmic.local_acked && !self.pmic.intents_sent {
                    self.send_rx_intents_if_needed(io, CH_PMIC_RTR);
                }
                if self.ipcrtr.local_acked && !self.ipcrtr.intents_sent {
                    self.send_rx_intents_if_needed(io, CH_IPCRTR);
                }
                if self.fastrpc.local_acked && !self.fastrpc.intents_sent {
                    self.send_rx_intents_if_needed(io, CH_FASTRPC);
                }
                if self.audio.local_acked && !self.audio.intents_sent {
                    self.send_rx_intents_if_needed(io, CH_ADSP_APPS);
                }
            }
        }
    }
}

/// Pure `battmgr` / `PMIC_RTR_ADSP_APPS` protocol helpers (YAAP `qti_battery_charger.c` & `oplus_hal_adsp.c`).
pub mod battmgr {
    pub const MSG_OWNER_BC: u32 = 32778;
    pub const MSG_TYPE_REQ_RESP: u32 = 1;
    pub const MSG_TYPE_NOTIFY: u32 = 2;

    pub const BC_SET_NOTIFY_REQ: u32 = 0x04;
    pub const BC_NOTIFY_IND: u32 = 0x07;
    pub const BC_BATTERY_STATUS_GET: u32 = 0x30;
    pub const BC_USB_STATUS_GET: u32 = 0x32;
    pub const OEM_OPCODE_READ_BUFFER: u32 = 0x10000;

    pub const BATT_STATUS: u32 = 0;
    pub const BATT_HEALTH: u32 = 1;
    pub const BATT_PRESENT: u32 = 2;
    pub const BATT_CAPACITY: u32 = 4;
    pub const BATT_VOLT_NOW: u32 = 7;
    pub const BATT_CURR_NOW: u32 = 9;
    pub const BATT_TEMP: u32 = 12;

    pub const USB_ONLINE: u32 = 0;
    pub const USB_VOLT_NOW: u32 = 1;
    pub const USB_CURR_NOW: u32 = 3;

    pub fn build_set_notify_req() -> [u8; 28] {
        let mut m = [0u8; 28];
        m[0..4].copy_from_slice(&MSG_OWNER_BC.to_le_bytes());
        m[4..8].copy_from_slice(&MSG_TYPE_NOTIFY.to_le_bytes());
        m[8..12].copy_from_slice(&BC_SET_NOTIFY_REQ.to_le_bytes());
        m
    }

    pub fn build_get_prop(opcode: u32, prop_id: u32) -> [u8; 24] {
        let mut m = [0u8; 24];
        m[0..4].copy_from_slice(&MSG_OWNER_BC.to_le_bytes());
        m[4..8].copy_from_slice(&MSG_TYPE_REQ_RESP.to_le_bytes());
        m[8..12].copy_from_slice(&opcode.to_le_bytes());
        // battery_id = 0 at offset 12
        m[16..20].copy_from_slice(&prop_id.to_le_bytes());
        m
    }

    pub fn build_oem_read_buf(data_size: u32) -> [u8; 16] {
        let mut m = [0u8; 16];
        m[0..4].copy_from_slice(&MSG_OWNER_BC.to_le_bytes());
        m[4..8].copy_from_slice(&MSG_TYPE_REQ_RESP.to_le_bytes());
        m[8..12].copy_from_slice(&OEM_OPCODE_READ_BUFFER.to_le_bytes());
        m[12..16].copy_from_slice(&data_size.to_le_bytes());
        m
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum ParsedMsg {
        BattResp { prop_id: u32, value: u32, ret_code: u32 },
        UsbResp { prop_id: u32, value: u32, ret_code: u32 },
        OemBuf { words: [u32; 20], count: usize },
        Notify(u32),
        Other,
    }

    pub fn parse_msg(data: &[u8]) -> ParsedMsg {
        if data.len() < 12 {
            return ParsedMsg::Other;
        }
        let owner = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let mtype = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let opcode = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        if owner != MSG_OWNER_BC {
            return ParsedMsg::Other;
        }
        if mtype == MSG_TYPE_NOTIFY && opcode == BC_NOTIFY_IND && data.len() >= 16 {
            let n = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
            return ParsedMsg::Notify(n);
        }
        if (opcode == BC_BATTERY_STATUS_GET || opcode == BC_USB_STATUS_GET) && data.len() >= 24 {
            let prop_id = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
            let value = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
            let ret_code = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
            return if opcode == BC_BATTERY_STATUS_GET {
                ParsedMsg::BattResp { prop_id, value, ret_code }
            } else {
                ParsedMsg::UsbResp { prop_id, value, ret_code }
            };
        }
        if opcode == OEM_OPCODE_READ_BUFFER && data.len() >= 16 {
            let mut words = [0u32; 20];
            let avail_words = ((data.len() - 12) / 4).min(20);
            for i in 0..avail_words {
                let o = 12 + i * 4;
                words[i] = u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
            }
            return ParsedMsg::OemBuf { words, count: avail_words };
        }
        ParsedMsg::Other
    }

    /// Decode `BATT_CAPACITY` (centi-percent or integer percent) into `0..=100`.
    pub const fn decode_capacity(raw: u32) -> u32 {
        let pct = if raw <= 100 { raw } else { (raw + 50) / 100 };
        if pct > 100 { 100 } else { pct }
    }

    /// Decode `BATT_VOLT_NOW` (uV or mV) into mV.
    pub const fn decode_volt_mv(raw: u32) -> u32 {
        if raw > 100_000 { raw / 1000 } else { raw }
    }

    /// Decode `BATT_CURR_NOW` (uA or mA) into signed mA.
    pub const fn decode_curr_ma(raw: u32) -> i32 {
        let s = raw as i32;
        if s > 20_000 || s < -20_000 { s / 1000 } else { s }
    }

    /// Decode `BATT_TEMP` (deci-°C or centi-°C) into milli-°C.
    pub const fn decode_temp_mc(raw: u32) -> i32 {
        let s = raw as i32;
        let mc = if s >= -400 && s <= 1200 { s * 100 } else { s * 10 };
        if mc < -40_000 { -40_000 } else if mc > 120_000 { 120_000 } else { mc }
    }

    /// Pack `services/power/charger.rs` `Report::words()` format.
    pub const fn to_charge_words(
        batt_status: u32,
        usb_online: bool,
        usb_ma: u32,
        batt_mv: u32,
        batt_ma: i32,
    ) -> [u32; 2] {
        // POWER_SUPPLY_STATUS: 1=Charging, 2=Discharging, 3=NotCharging, 4=Full
        let state = match batt_status {
            1 => 2u32, // STATE_CHARGING
            4 => 3u32, // STATE_FULL
            2 => 1u32, // STATE_UNPLUGGED
            _ if usb_online => 8u32, // STATE_IDLE
            _ => 1u32,
        };
        let src = if usb_online { 1u32 } else { 0u32 };
        let chg_ma = if batt_ma > 0 { batt_ma as u32 } else { 0 };
        let in_step = usb_ma / 100;
        let in_clamped = if in_step > 0xff { 0xff } else { in_step };
        let chg_step = chg_ma / 20;
        let chg_clamped = if chg_step > 0xff { 0xff } else { chg_step };
        [
            (state & 0xf) | (src << 4) | (in_clamped << 12) | (chg_clamped << 20),
            (batt_mv & 0xffff) | ((batt_status & 0xff) << 16),
        ]
    }
}

/// Minimal QRTR v1 packet builder/parser for `IPCRTR` service discovery and data.
pub mod qrtr {
    pub const QRTR_TYPE_DATA: u32 = 1;
    pub const QRTR_TYPE_HELLO: u32 = 2;
    pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
    pub const QRTR_TYPE_RESUME_TX: u32 = 7;
    pub const QRTR_PORT_CTRL: u32 = 0xfffe;
    pub const SNS_CLIENT_SVC: u32 = 0x190;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct QrtrHdr<'a> {
        pub qtype: u32,
        pub src_node: u32,
        pub src_port: u32,
        pub confirm_rx: u32,
        pub size: u32,
        pub dst_node: u32,
        pub dst_port: u32,
        pub payload: &'a [u8],
    }

    #[inline]
    fn rd32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    /// Build a 56-byte QRTR v1 `HELLO` control packet.
    pub fn build_hello(local_node: u32) -> [u8; 56] {
        let mut p = [0u8; 56];
        // Header (32 bytes): ver=1, type=2 (HELLO), src_node, src_port, confirm_rx=0, size=24, dst_node, dst_port
        p[0..4].copy_from_slice(&1u32.to_le_bytes());
        p[4..8].copy_from_slice(&QRTR_TYPE_HELLO.to_le_bytes());
        p[8..12].copy_from_slice(&local_node.to_le_bytes());
        p[12..16].copy_from_slice(&QRTR_PORT_CTRL.to_le_bytes());
        p[16..20].copy_from_slice(&0u32.to_le_bytes());
        p[20..24].copy_from_slice(&24u32.to_le_bytes());
        p[24..28].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        p[28..32].copy_from_slice(&QRTR_PORT_CTRL.to_le_bytes());
        // Ctrl payload (24 bytes): cmd=HELLO (2)
        p[32..36].copy_from_slice(&QRTR_TYPE_HELLO.to_le_bytes());
        p
    }

    /// Build a QRTR v1 packet into `out` (32-byte header + 4-byte-padded payload).
    pub fn build_packet(
        out: &mut [u8],
        qtype: u32,
        src_node: u32,
        src_port: u32,
        dst_node: u32,
        dst_port: u32,
        payload: &[u8],
    ) -> Option<usize> {
        let padded = (payload.len() + 3) & !3;
        let total = 32usize.checked_add(padded)?;
        if total > out.len() {
            return None;
        }
        out[0..4].copy_from_slice(&1u32.to_le_bytes());
        out[4..8].copy_from_slice(&qtype.to_le_bytes());
        out[8..12].copy_from_slice(&src_node.to_le_bytes());
        out[12..16].copy_from_slice(&src_port.to_le_bytes());
        out[16..20].copy_from_slice(&0u32.to_le_bytes()); // confirm_rx = 0
        out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[24..28].copy_from_slice(&dst_node.to_le_bytes());
        out[28..32].copy_from_slice(&dst_port.to_le_bytes());
        out[32..32 + payload.len()].copy_from_slice(payload);
        for b in &mut out[32 + payload.len()..total] {
            *b = 0;
        }
        Some(total)
    }

    /// Build a 52-byte QRTR v1 `RESUME_TX` packet acknowledging `confirm_rx`.
    pub fn build_resume_tx(
        out: &mut [u8; 52],
        src_node: u32,
        local_port: u32,
        dst_node: u32,
        dst_port: u32,
    ) -> usize {
        let mut body = [0u8; 20];
        body[0..4].copy_from_slice(&QRTR_TYPE_RESUME_TX.to_le_bytes());
        body[4..8].copy_from_slice(&src_node.to_le_bytes());
        body[8..12].copy_from_slice(&local_port.to_le_bytes());
        build_packet(out, QRTR_TYPE_RESUME_TX, src_node, local_port, dst_node, dst_port, &body)
            .unwrap_or(0)
    }

    /// Parse a QRTR v1 header and return a slice of its declared payload.
    pub fn parse_header<'a>(pkt: &'a [u8]) -> Option<QrtrHdr<'a>> {
        if pkt.len() < 32 {
            return None;
        }
        if rd32(pkt, 0) != 1 {
            return None;
        }
        let size = rd32(pkt, 20) as usize;
        let end = 32usize.checked_add(size)?;
        if end > pkt.len() {
            return None;
        }
        Some(QrtrHdr {
            qtype: rd32(pkt, 4),
            src_node: rd32(pkt, 8),
            src_port: rd32(pkt, 12),
            confirm_rx: rd32(pkt, 16),
            size: size as u32,
            dst_node: rd32(pkt, 24),
            dst_port: rd32(pkt, 28),
            payload: &pkt[32..end],
        })
    }

    /// Parse a QRTR v1 `NEW_SERVER` packet into `(service, instance, node, port)`.
    pub fn parse_new_server(pkt: &[u8]) -> Option<(u32, u32, u32, u32)> {
        let h = parse_header(pkt)?;
        if h.qtype != QRTR_TYPE_NEW_SERVER || h.payload.len() < 20 {
            return None;
        }
        if rd32(h.payload, 0) != QRTR_TYPE_NEW_SERVER {
            return None;
        }
        Some((
            rd32(h.payload, 4),
            rd32(h.payload, 8),
            rd32(h.payload, 12),
            rd32(h.payload, 16),
        ))
    }
}

// ============================================================================
// Device runtime (POWER service)
// ============================================================================
#[cfg(not(test))]
mod rt {
    use super::*;
    use crate::process::policy::AccelSample;

    const FASTRPC_HANDLE_PG: u32 = 1;
    const FASTRPC_HANDLE_LISTENER: u32 = 3;
    const FASTRPC_SENSORS_PD: u64 = 2;
    const SNS_PORT_SUID: u32 = 0x5001;
    const SNS_PORT_STREAM: u32 = 0x5003;
    const SNS_PORT_ATTR: u32 = 0x5004;
    const LOCAL_QRTR_NODE: u32 = 1;
    const ACCEL_RATE_25HZ_F32: u32 = 0x41c8_0000;
    const VFS_ARENA_OFF: usize = 0x10000;
    const VFS_ARENA_CAP: usize = 0x30000;
    const VFS_STRUCT_SIZE: usize = 9312;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SscSuid {
        low: u64,
        high: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SscAccelBinding {
        suid: SscSuid,
        last_timestamp: u64,
        max_age: u64,
        bound: u32,
        accepted: u32,
        refused: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SscAccelSample {
        xyz_um_s2: [i32; 3],
        status: u32,
        timestamp: u64,
    }

    extern "C" {
        fn fastrpc_vfs_init(vfs: *mut u8, arena: *mut u8, arena_cap: u32);
        fn fastrpc_vfs_handle(
            vfs: *mut u8,
            handle: u32,
            sc: u32,
            inbuf: *const u8,
            inlen: u32,
            outbuf: *mut u8,
            outcap: u32,
            outlen_used: *mut u32,
        ) -> i32;
        fn ssc_encode_suid_lookup_req(
            out: *mut u8,
            cap: usize,
            len: *mut usize,
            data_type: *const u8,
            data_type_len: usize,
            default_only: i32,
        ) -> i32;
        fn ssc_encode_accel_stream_req(
            out: *mut u8,
            cap: usize,
            len: *mut usize,
            suid: *const SscSuid,
            sample_rate_f32_bits: u32,
        ) -> i32;
        fn ssc_decode_suid_event(
            p: *const u8,
            n: usize,
            data_type: *const u8,
            data_type_len: usize,
            out: *mut SscSuid,
        ) -> i32;
        fn ssc_decode_attr_name(
            p: *const u8,
            n: usize,
            name_out: *mut u8,
            name_cap: usize,
        ) -> i32;
        fn ssc_accel_bind(b: *mut SscAccelBinding, suid: *const SscSuid, max_age: u64) -> i32;
        fn ssc_decode_accel_events(
            b: *mut SscAccelBinding,
            p: *const u8,
            n: usize,
            now: u64,
            out: *mut SscAccelSample,
            data_events: *mut u32,
        ) -> i32;
        fn sns_qmi_encode_client_req(
            out: *mut u8,
            cap: usize,
            txn_id: u16,
            pb: *const u8,
            pb_len: usize,
        ) -> usize;
        fn sns_qmi_decode_resp(
            pkt: *const u8,
            len: usize,
            txn_id: *mut u16,
            qmi_err: *mut u16,
            sns_result: *mut u32,
            client_id: *mut u64,
        ) -> i32;
        fn sns_qmi_decode_ind(
            pkt: *const u8,
            len: usize,
            msg_id: *mut u16,
            client_id: *mut u64,
            pb_out: *mut *const u8,
            pb_len: *mut usize,
        ) -> i32;
    }

    #[repr(C, align(8))]
    struct VfsStorage([u8; VFS_STRUCT_SIZE]);

    static mut VFS: VfsStorage = VfsStorage([0u8; VFS_STRUCT_SIZE]);
    static mut BATT_MSGS: [battmgr::ParsedMsg; 8] = [battmgr::ParsedMsg::Other; 8];
    static mut QRTR_RX_BUF: [[u8; glink::MAX_RX_PKT]; 4] = [[0u8; glink::MAX_RX_PKT]; 4];
    static mut QRTR_RX_LEN: [usize; 4] = [0usize; 4];
    static mut RPC_RX_CTX: [u32; 8] = [0u32; 8];
    static mut RPC_RX_RET: [u32; 8] = [0u32; 8];
    static mut PB_TMP: [u8; 128] = [0u8; 128];
    static mut QPKT_TMP: [u8; 256] = [0u8; 256];
    static mut QRTR_TX_TMP: [u8; 320] = [0u8; 320];
    static mut QRTR_RESUME_TMP: [u8; 52] = [0u8; 52];
    static mut RPC_TX_TMP: [u8; 48] = [0u8; 48];

    #[inline(always)]
    fn rpc_rd32(addr: usize) -> u32 {
        unsafe { (addr as *const u32).read_volatile() }
    }
    #[inline(always)]
    fn rpc_wr32(addr: usize, v: u32) {
        unsafe { (addr as *mut u32).write_volatile(v) };
    }
    #[inline(always)]
    fn rpc_wr64(addr: usize, v: u64) {
        rpc_wr32(addr, v as u32);
        rpc_wr32(addr + 4, (v >> 32) as u32);
    }
    #[inline(always)]
    fn rpc_zero(addr: usize, bytes: usize) {
        let mut i = 0usize;
        while i < bytes {
            rpc_wr32(addr + i, 0);
            i += 4;
        }
    }
    #[inline(always)]
    fn dsb() {
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
    }

    fn rpc_pack_invoke(
        page_off: usize,
        sc: u32,
        lens: &[u32],
        in0: &[u8],
        in1: &[u8],
        in1_dma_off: usize,
        out3_dma_off: usize,
    ) -> (usize, usize) {
        let inbufs = ((sc >> 16) & 0xff) as usize;
        let outbufs = ((sc >> 8) & 0xff) as usize;
        let nargs = inbufs + outbufs;
        let va = FASTRPC_VA_BASE + page_off;
        let iova = FASTRPC_IOVA_BASE + page_off as u64;
        rpc_zero(va, 4096);

        let list_off = 16 * nargs;
        let pages_off = list_off + 8 * nargs;
        let metalen = pages_off + 16 * nargs + 484;
        let mut cur = (metalen + 127) & !127;
        let mut out2_off = 0usize;
        let mut out3_off = 0usize;

        for k in 0..nargs {
            let l = if k < lens.len() { lens[k] } else { 0 };
            if l == 0 {
                rpc_wr64(va + 16 * k, 0);
                rpc_wr64(va + 16 * k + 8, 0);
                rpc_wr32(va + list_off + 8 * k, 0);
                rpc_wr32(va + list_off + 8 * k + 4, k as u32);
                continue;
            }
            let ext_off = if k == 1 {
                in1_dma_off
            } else if k == 3 {
                out3_dma_off
            } else {
                0
            };
            if ext_off != 0 {
                let ext_iova = FASTRPC_IOVA_BASE + ext_off as u64;
                let page_sz = ((l as usize + (ext_off & 4095) + 4095) & !4095) as u64;
                rpc_wr64(va + 16 * k, ext_iova);
                rpc_wr64(va + 16 * k + 8, u64::from(l));
                rpc_wr32(va + list_off + 8 * k, 1);
                rpc_wr32(va + list_off + 8 * k + 4, k as u32);
                rpc_wr64(va + pages_off + 16 * k, ext_iova & !4095u64);
                rpc_wr64(va + pages_off + 16 * k + 8, page_sz);
                if k == 3 {
                    out3_off = ext_off;
                }
                continue;
            }
            let page_sz = ((l as usize + (cur & 4095) + 4095) & !4095) as u64;
            rpc_wr64(va + 16 * k, iova + cur as u64);
            rpc_wr64(va + 16 * k + 8, u64::from(l));
            rpc_wr32(va + list_off + 8 * k, 1);
            rpc_wr32(va + list_off + 8 * k + 4, k as u32);
            rpc_wr64(va + pages_off + 16 * k, iova + (cur & !4095) as u64);
            rpc_wr64(va + pages_off + 16 * k + 8, page_sz);
            let src = if k == 0 { in0 } else if k == 1 { in1 } else { &[] };
            let n = (l as usize).min(src.len());
            for b in 0..n {
                unsafe { ((va + cur + b) as *mut u8).write_volatile(src[b]) };
            }
            if k == 2 {
                out2_off = cur;
            } else if k == 3 {
                out3_off = cur;
            }
            cur = (cur + l as usize + 127) & !127;
        }
        dsb();
        (out2_off, out3_off)
    }

    fn send_fastrpc(
        g: &mut glink::Glink,
        io: &mut MmioSmem,
        pid: u32,
        tid: u32,
        ctx: u64,
        handle: u32,
        sc: u32,
        iova: u64,
        page_bytes: u64,
    ) -> bool {
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(RPC_TX_TMP) };
        buf[0..4].copy_from_slice(&pid.to_le_bytes());
        buf[4..8].copy_from_slice(&tid.to_le_bytes());
        buf[8..16].copy_from_slice(&ctx.to_le_bytes());
        buf[16..20].copy_from_slice(&handle.to_le_bytes());
        buf[20..24].copy_from_slice(&sc.to_le_bytes());
        buf[24..32].copy_from_slice(&iova.to_le_bytes());
        buf[32..40].copy_from_slice(&page_bytes.to_le_bytes());
        g.send_data(io, glink::CH_FASTRPC, &buf[..40])
    }

    fn qmi_append_jumbo(qpkt: &mut [u8], qlen: usize) -> usize {
        if qlen == 0 || qlen + 4 > qpkt.len() {
            return qlen;
        }
        let blen = u16::from_le_bytes([qpkt[5], qpkt[6]]).wrapping_add(4);
        qpkt[5..7].copy_from_slice(&blen.to_le_bytes());
        qpkt[qlen] = 0x10; // TLV 0x10: use_jumbo_report
        qpkt[qlen + 1] = 0x01;
        qpkt[qlen + 2] = 0x00;
        qpkt[qlen + 3] = 0x01;
        qlen + 4
    }

    fn encode_attr_qmi_req(qpkt: &mut [u8], txn: u16, suid: &SscSuid) -> usize {
        let pb = unsafe { &mut *core::ptr::addr_of_mut!(PB_TMP) };
        let mut n = 0usize;
        pb[n] = 0x0a; pb[n + 1] = 18; pb[n + 2] = 0x09; n += 3;
        pb[n..n + 8].copy_from_slice(&suid.low.to_le_bytes()); n += 8;
        pb[n] = 0x11; n += 1;
        pb[n..n + 8].copy_from_slice(&suid.high.to_le_bytes()); n += 8;
        pb[n..n + 5].copy_from_slice(&[0x15, 1, 0, 0, 0]); n += 5; // ATTR_REQ = 1
        pb[n..n + 6].copy_from_slice(&[0x1a, 4, 0x08, 1, 0x10, 0]); n += 6;
        pb[n..n + 2].copy_from_slice(&[0x22, 0]); n += 2; // empty sns_std_request
        pb[n..n + 2].copy_from_slice(&[0x38, 1]); n += 2; // SNS_TECH_SENSORS
        let qlen = unsafe { sns_qmi_encode_client_req(qpkt.as_mut_ptr(), qpkt.len(), txn, pb.as_ptr(), n) };
        qmi_append_jumbo(qpkt, qlen)
    }

    #[inline]
    fn vfs_rd32(off: usize) -> u32 {
        unsafe { ((core::ptr::addr_of!(VFS) as usize + off) as *const u32).read_volatile() }
    }

    struct MmioSmem;

    impl SmemMem for MmioSmem {
        fn len(&self) -> usize {
            smem::SMEM_SIZE
        }
        fn rd8(&self, off: usize) -> u8 {
            unsafe { ((SMEM_VA + off) as *const u8).read_volatile() }
        }
        fn wr8(&mut self, off: usize, v: u8) {
            unsafe { ((SMEM_VA + off) as *mut u8).write_volatile(v) }
        }
        fn rd16(&self, off: usize) -> u16 {
            unsafe { ((SMEM_VA + off) as *const u16).read_volatile() }
        }
        fn wr16(&mut self, off: usize, v: u16) {
            unsafe { ((SMEM_VA + off) as *mut u16).write_volatile(v) }
        }
        fn rd32(&self, off: usize) -> u32 {
            unsafe { ((SMEM_VA + off) as *const u32).read_volatile() }
        }
        fn wr32(&mut self, off: usize, v: u32) {
            unsafe { ((SMEM_VA + off) as *mut u32).write_volatile(v) }
        }
    }

    impl glink::GlinkIo for MmioSmem {
        fn kick_ipcc(&mut self) {
            unsafe {
                core::arch::asm!("dsb sy", options(nostack, preserves_flags));
                ((IPCC_VA + IPCC_REG_SEND_ID) as *mut u32)
                    .write_volatile((IPCC_CLIENT_LPASS << 16) | IPCC_SIGNAL_GLINK_SMEM);
                core::arch::asm!("dsb sy", options(nostack, preserves_flags));
            }
        }
        fn clear_ipcc(&mut self) {
            unsafe {
                for _ in 0..8 {
                    let id = ((IPCC_VA + IPCC_REG_RECV_ID) as *const u32).read_volatile();
                    if id == IPCC_NO_PENDING {
                        break;
                    }
                    ((IPCC_VA + IPCC_REG_RECV_SIGNAL_CLEAR) as *mut u32).write_volatile(id);
                }
            }
        }
        fn fence(&self) {
            unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) }
        }
    }

    #[inline]
    fn adiag_rd(w: usize) -> u32 {
        unsafe { ((ADSP_DIAG_VA + w * 4) as *const u32).read_volatile() }
    }

    #[inline]
    fn adiag_wr(w: usize, v: u32) {
        unsafe { ((ADSP_DIAG_VA + w * 4) as *mut u32).write_volatile(v) }
    }

    #[inline]
    fn pdiag_wr(w: usize, v: u32) {
        unsafe { ((POWER_DIAG_VA + w * 4) as *mut u32).write_volatile(v) }
    }

    #[cfg(daily_audio)]
    #[inline]
    fn actrl_rd(w: usize) -> u32 {
        unsafe { ((AUDIO_CTRL_VA + w * 4) as *const u32).read_volatile() }
    }

    #[cfg(daily_audio)]
    #[inline]
    fn actrl_wr(w: usize, v: u32) {
        unsafe { ((AUDIO_CTRL_VA + w * 4) as *mut u32).write_volatile(v) }
    }

    #[cfg(daily_audio)]
    static mut GPR_TX_BUF: [u8; 512] = [0u8; 512];
    #[cfg(daily_audio)]
    static mut GPR_RX_Q: [[u8; 128]; 8] = [[0u8; 128]; 8];
    #[cfg(daily_audio)]
    static mut GPR_RX_QLEN: [usize; 8] = [0usize; 8];

    const POLL_PROPS: &[(u32, u32)] = &[
        (battmgr::BC_BATTERY_STATUS_GET, battmgr::BATT_CAPACITY),
        (battmgr::BC_BATTERY_STATUS_GET, battmgr::BATT_VOLT_NOW),
        (battmgr::BC_BATTERY_STATUS_GET, battmgr::BATT_CURR_NOW),
        (battmgr::BC_BATTERY_STATUS_GET, battmgr::BATT_TEMP),
        (battmgr::BC_BATTERY_STATUS_GET, battmgr::BATT_STATUS),
        (battmgr::BC_BATTERY_STATUS_GET, battmgr::BATT_PRESENT),
        (battmgr::BC_USB_STATUS_GET, battmgr::USB_ONLINE),
        (battmgr::BC_USB_STATUS_GET, battmgr::USB_VOLT_NOW),
        (battmgr::BC_USB_STATUS_GET, battmgr::USB_CURR_NOW),
    ];

    struct State {
        glink: glink::Glink,
        glink_ready: bool,
        part: Option<(usize, usize, usize)>,
        notify_sent: bool,
        hello_sent: bool,
        oem_sent: bool,
        poll_idx: usize,
        last_poll_ms: u64,
        last_oem_ms: u64,
        last_ireq_ms: u64,
        pmic_rx_cnt: u32,
        hb: u32,
        batt_valid: bool,
        batt_updates: u32,
        have_soc: bool,
        have_mv: bool,
        soc: u32,
        volt_mv: u32,
        curr_ma: i32,
        temp_mc: i32,
        batt_status: u32,
        usb_online: bool,
        usb_mv: u32,
        usb_ma: u32,
        raw_cap: u32,
        raw_mv: u32,
        raw_ma: u32,
        raw_temp: u32,
        qrtr_count: u32,
        sns_found: bool,
        smp2p_kicked: bool,
        sns_node: u32,
        sns_port: u32,
        vfs_inited: bool,
        rpc_stage: u32,
        rpc_rx_cnt: u32,
        rpc_first_ret: u32,
        rpc_second_ret: u32,
        rpc_attach_tries: u32,
        rpc_retry_ms: u64,
        rpc_last_ret: u32,
        rpc_open_sent: u32,
        rpc_reg_sent: u32,
        rpc_dl_handle: u32,
        rpc_open_o2: usize,
        rpc_next_o2: usize,
        rpc_next_inflight: bool,
        rpc_getin_inflight: u32,
        rpc_prev_ctx: u32,
        rpc_prev_res: u32,
        rpc_prev_out_len: u32,
        rpc_req_ctx: u32,
        rpc_req_handle: u32,
        rpc_req_sc: u32,
        rpc_req_inlen: u32,
        rpc_last_ireq_ms: u64,
        ip_last_ireq_ms: u64,
        pending_resume: bool,
        pending_resume_node: u32,
        pending_resume_port: u32,
        pending_resume_local: u32,
        resume_tx_cnt: u32,
        accel_state: u32,
        accel_seq: u32,
        accel_x: i32,
        accel_y: i32,
        accel_z: i32,
        accel_status: u32,
        accel_ts: u64,
        chip_kind: u8,
        chip_name: [u8; 24],
        suid_req_cnt: u32,
        suid_ready: bool,
        next_suid_ms: u64,
        stream_req_sent: bool,
        stream_port_rx_cnt: u32,
        attr_req_sent: bool,
        attr_state: u32,
        attr_resp: u32,
        attr_len: u32,
        qmi_last_meta: u32,
        qmi_resp_word: u32,
        qmi_ind_word: u32,
        accel_suid: SscSuid,
        accel_binding: SscAccelBinding,
        // AudioReach GPR state (M8B-2)
        aud_stage: u32,
        aud_fail_stage: u32,
        aud_inflight_tok: u32,
        aud_inflight_op: u32,
        aud_inflight_ms: u64,
        aud_spf_ready: bool,
        aud_last_spf_ms: u64,
        aud_last_cmd_op: u32,
        aud_last_rsp_op: u32,
        aud_last_rsp_st: u32,
        aud_tok_seq: u32,
        aud_pcm_handle: u32,
        aud_i2s_bits: u32,
        aud_i2s_retried: bool,
        aud_pcm_sent: u32,
        aud_pcm_done: u32,
        aud_write_err: u32,
        aud_last_wr_st: u32,
        aud_wr_deadline_ms: u64,
        aud_last_ireq_ms: u64,
        aud_last_tx_len: u32,
        aud_tfa_probed: bool,
        aud_ctrl_cleared: bool,
    }

    static mut STATE: State = State {
        glink: glink::Glink::empty(),
        glink_ready: false,
        part: None,
        notify_sent: false,
        hello_sent: false,
        oem_sent: false,
        poll_idx: 0,
        last_poll_ms: 0,
        last_oem_ms: 0,
        last_ireq_ms: 0,
        pmic_rx_cnt: 0,
        hb: 0,
        batt_valid: false,
        batt_updates: 0,
        have_soc: false,
        have_mv: false,
        soc: 0,
        volt_mv: 0,
        curr_ma: 0,
        temp_mc: 25_000,
        batt_status: 0,
        usb_online: false,
        usb_mv: 0,
        usb_ma: 0,
        raw_cap: 0,
        raw_mv: 0,
        raw_ma: 0,
        raw_temp: 0,
        qrtr_count: 0,
        sns_found: false,
        smp2p_kicked: false,
        sns_node: 0,
        sns_port: 0,
        vfs_inited: false,
        rpc_stage: 0,
        rpc_rx_cnt: 0,
        rpc_first_ret: 0,
        rpc_second_ret: 0,
        rpc_attach_tries: 0,
        rpc_retry_ms: 0,
        rpc_last_ret: 0,
        rpc_open_sent: 0,
        rpc_reg_sent: 0,
        rpc_dl_handle: 0,
        rpc_open_o2: 0,
        rpc_next_o2: 0,
        rpc_next_inflight: false,
        rpc_getin_inflight: 0,
        rpc_prev_ctx: 0,
        rpc_prev_res: u32::MAX,
        rpc_prev_out_len: 0,
        rpc_req_ctx: 0,
        rpc_req_handle: 0,
        rpc_req_sc: 0,
        rpc_req_inlen: 0,
        rpc_last_ireq_ms: 0,
        ip_last_ireq_ms: 0,
        pending_resume: false,
        pending_resume_node: 0,
        pending_resume_port: 0,
        pending_resume_local: 0,
        resume_tx_cnt: 0,
        accel_state: 0,
        accel_seq: 0,
        accel_x: 0,
        accel_y: 0,
        accel_z: 0,
        accel_status: 0,
        accel_ts: 0,
        chip_kind: 4,
        chip_name: [0u8; 24],
        suid_req_cnt: 0,
        suid_ready: false,
        next_suid_ms: 0,
        stream_req_sent: false,
        stream_port_rx_cnt: 0,
        attr_req_sent: false,
        attr_state: 0,
        attr_resp: 0,
        attr_len: 0,
        qmi_last_meta: 0,
        qmi_resp_word: 0,
        qmi_ind_word: 0,
        accel_suid: SscSuid { low: 0, high: 0 },
        accel_binding: SscAccelBinding {
            suid: SscSuid { low: 0, high: 0 },
            last_timestamp: 0,
            max_age: 0,
            bound: 0,
            accepted: 0,
            refused: 0,
        },
        aud_stage: 0,
        aud_fail_stage: 0,
        aud_inflight_tok: 0,
        aud_inflight_op: 0,
        aud_inflight_ms: 0,
        aud_spf_ready: false,
        aud_last_spf_ms: 0,
        aud_last_cmd_op: 0,
        aud_last_rsp_op: 0,
        aud_last_rsp_st: 0,
        aud_tok_seq: 1,
        aud_pcm_handle: 0,
        aud_i2s_bits: 32,
        aud_i2s_retried: false,
        aud_pcm_sent: 0,
        aud_pcm_done: 0,
        aud_write_err: 0,
        aud_last_wr_st: 0,
        aud_wr_deadline_ms: 0,
        aud_last_ireq_ms: 0,
        aud_last_tx_len: 0,
        aud_tfa_probed: false,
        aud_ctrl_cleared: false,
    };

    pub fn init() {
        // Leave words 0..31 untouched (owned by STORAGE PAS boot).
        adiag_wr(32, 0);
        adiag_wr(112, 0);
    }

    pub fn poll(now_ms: u64) {
        let st = unsafe { &mut *core::ptr::addr_of_mut!(STATE) };
        st.hb = st.hb.wrapping_add(1);
        adiag_wr(112, st.hb);

        // Wait until STORAGE finishes ADSP PAS boot (ADSP_DIAG[0] == ADS1 && [1] == 10).
        if adiag_rd(0) != ADSP_DIAG_MAGIC || adiag_rd(1) != 10 {
            return;
        }

        #[cfg(daily_audio)]
        unsafe {
            actrl_wr(75, ((AUDIO_CB42_VA + 0x058) as *const u32).read_volatile());
            actrl_wr(76, ((AUDIO_CB42_VA + 0x060) as *const u32).read_volatile());
            actrl_wr(77, ((AUDIO_CB42_VA + 0x064) as *const u32).read_volatile());
        }

        let mut io = MmioSmem;
        if !st.glink_ready {
            let part = match st.part {
                Some(p) => p,
                None => match smem::find_partition(&io, smem::HOST_APPS, smem::HOST_ADSP) {
                    Some(p) => {
                        st.part = Some(p);
                        p
                    }
                    None => return,
                },
            };
            let desc = smem::get_private_item(&io, part.0, part.1, part.2, smem::ITEM_GLINK_DESC);
            let tx = smem::get_private_item(&io, part.0, part.1, part.2, smem::ITEM_GLINK_TX_FIFO);
            let rx = smem::get_private_item(&io, part.0, part.1, part.2, smem::ITEM_GLINK_RX_FIFO);
            if let (Some((d_off, _)), Some((t_off, t_len)), Some((r_off, r_len))) = (desc, tx, rx) {
                st.glink.reset(d_off, t_off, t_len, r_off, r_len);
                st.glink_ready = true;
                adiag_wr(32, 1);
            } else {
                return;
            }
        }

        let g = &mut st.glink;
        if !st.vfs_inited {
            unsafe {
                fastrpc_vfs_init(
                    core::ptr::addr_of_mut!(VFS) as *mut u8,
                    (FASTRPC_VA_BASE + VFS_ARENA_OFF) as *mut u8,
                    VFS_ARENA_CAP as u32,
                );
            }
            st.vfs_inited = true;
            st.accel_state = 2; // discovering ADSP GLINK/QRTR
        }

        let batt_msgs: &mut [battmgr::ParsedMsg; 8] = unsafe { &mut *core::ptr::addr_of_mut!(BATT_MSGS) };
        let qrtr_bufs = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_RX_BUF) };
        let qrtr_lens = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_RX_LEN) };
        let rpc_ctxs = unsafe { &mut *core::ptr::addr_of_mut!(RPC_RX_CTX) };
        let rpc_rets = unsafe { &mut *core::ptr::addr_of_mut!(RPC_RX_RET) };
        #[cfg(daily_audio)]
        let gpr_q = unsafe { &mut *core::ptr::addr_of_mut!(GPR_RX_Q) };
        #[cfg(daily_audio)]
        let gpr_qlen = unsafe { &mut *core::ptr::addr_of_mut!(GPR_RX_QLEN) };

        for _burst in 0..8 {
            let mut progress = false;
            let mut qrtr_n = 0usize;
            let mut batt_n = 0usize;
            let mut rpc_n = 0usize;
            #[cfg(daily_audio)]
            let mut gpr_n = 0usize;

            g.poll(&mut io, |lcid, payload| {
                progress = true;
                if lcid == glink::CH_PMIC_RTR {
                    st.pmic_rx_cnt = st.pmic_rx_cnt.wrapping_add(1);
                    adiag_wr(113, st.pmic_rx_cnt);
                    adiag_wr(114, payload.len() as u32);
                    for wi in 0..5 {
                        let o = wi * 4;
                        let word = if payload.len() >= o + 4 {
                            u32::from_le_bytes([payload[o], payload[o + 1], payload[o + 2], payload[o + 3]])
                        } else {
                            0
                        };
                        adiag_wr(115 + wi, word);
                    }
                    let m = battmgr::parse_msg(payload);
                    if batt_n < batt_msgs.len() && m != battmgr::ParsedMsg::Other {
                        batt_msgs[batt_n] = m;
                        batt_n += 1;
                    }
                } else if lcid == glink::CH_IPCRTR {
                    if qrtr_n < qrtr_bufs.len() && payload.len() <= glink::MAX_RX_PKT {
                        qrtr_bufs[qrtr_n][..payload.len()].copy_from_slice(payload);
                        qrtr_lens[qrtr_n] = payload.len();
                        qrtr_n += 1;
                    }
                } else if lcid == glink::CH_FASTRPC {
                    st.rpc_rx_cnt = st.rpc_rx_cnt.wrapping_add(1);
                    if payload.len() >= 16 && rpc_n < rpc_ctxs.len() {
                        rpc_ctxs[rpc_n] = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        rpc_rets[rpc_n] = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
                        rpc_n += 1;
                    }
                } else if lcid == glink::CH_ADSP_APPS {
                    #[cfg(daily_audio)]
                    if gpr_n < gpr_q.len() {
                        let take = payload.len().min(gpr_q[gpr_n].len());
                        gpr_q[gpr_n][..take].copy_from_slice(&payload[..take]);
                        gpr_qlen[gpr_n] = take;
                        gpr_n += 1;
                    }
                }
            });

            #[cfg(daily_audio)]
            for gi in 0..gpr_n {
                if let Some(rsp) = gpr::parse_gpr_rx(&gpr_q[gi][..gpr_qlen[gi]]) {
                    match rsp {
                        gpr::GprRsp::SpfState { state } => {
                            st.aud_last_rsp_op = gpr::GPR_RSP_SPF_STATE;
                            st.aud_last_rsp_st = state;
                            if state == 1 {
                                st.aud_spf_ready = true;
                                if st.aud_stage == 0 {
                                    st.aud_stage = 1;
                                }
                            }
                        }
                        gpr::GprRsp::Prm { op, token, status, .. } => {
                            st.aud_last_rsp_op = op;
                            st.aud_last_rsp_st = status;
                            if token == st.aud_inflight_tok {
                                st.aud_inflight_tok = 0;
                                if status == 0 {
                                    if st.aud_stage == 3 {
                                        crate::power_backend::tfa9874::configure_mi2s_pins(true);
                                    }
                                    st.aud_stage = st.aud_stage.saturating_add(1);
                                } else if st.aud_stage == 2 {
                                    // DCODEC=2 may be unsupported on MI2S-only boards; proceed to MI2S pins + clock.
                                    st.aud_stage = 3;
                                } else {
                                    st.aud_fail_stage = st.aud_stage;
                                    actrl_wr(3, 1);
                                }
                            }
                        }
                        gpr::GprRsp::Basic { token, cmd_op, status } => {
                            st.aud_last_rsp_op = gpr::GPR_RSP_BASIC;
                            st.aud_last_rsp_st = status;
                            if token == st.aud_inflight_tok && cmd_op == st.aud_inflight_op {
                                st.aud_inflight_tok = 0;
                                if status == 0 {
                                    st.aud_stage = st.aud_stage.saturating_add(1);
                                } else if (st.aud_stage == 9 || st.aud_stage == 10)
                                    && st.aud_i2s_bits == 32
                                    && !st.aud_i2s_retried
                                {
                                    // Retry once with 24-bit I2S_SINK format (matches PJD110 acdb_cal.acdb).
                                    st.aud_i2s_bits = 24;
                                    st.aud_i2s_retried = true;
                                    st.aud_stage = 9;
                                } else {
                                    st.aud_fail_stage = st.aud_stage;
                                    actrl_wr(3, 1);
                                }
                            }
                        }
                        gpr::GprRsp::ShmemMap { token, handle } => {
                            st.aud_last_rsp_op = gpr::GPR_RSP_SHMEM_MAP;
                            st.aud_last_rsp_st = handle;
                            if token == st.aud_inflight_tok {
                                st.aud_inflight_tok = 0;
                                if handle != 0 {
                                    st.aud_pcm_handle = handle;
                                    st.aud_stage = 13;
                                } else {
                                    st.aud_fail_stage = st.aud_stage;
                                    actrl_wr(3, 1);
                                }
                            }
                        }
                        gpr::GprRsp::WriteDone { status, .. } => {
                            st.aud_last_wr_st = status;
                            if status != 0 {
                                st.aud_write_err = st.aud_write_err.wrapping_add(1);
                                actrl_wr(3, 1);
                            } else {
                                let tail = actrl_rd(2).wrapping_add(1);
                                actrl_wr(2, tail);
                                st.aud_pcm_done = st.aud_pcm_done.wrapping_add(1);
                                if st.aud_pcm_sent != tail {
                                    st.aud_wr_deadline_ms = now_ms.saturating_add(2000);
                                }
                            }
                        }
                        gpr::GprRsp::Other(op) => {
                            st.aud_last_rsp_op = op;
                        }
                    }
                }
            }

            for i in 0..batt_n {
                match batt_msgs[i] {
                    battmgr::ParsedMsg::BattResp { prop_id, value, ret_code } => {
                        if ret_code != 0 {
                            continue;
                        }
                        match prop_id {
                            battmgr::BATT_CAPACITY => {
                                st.raw_cap = value;
                                st.soc = battmgr::decode_capacity(value);
                                st.have_soc = true;
                            }
                            battmgr::BATT_VOLT_NOW => {
                                st.raw_mv = value;
                                st.volt_mv = battmgr::decode_volt_mv(value);
                                st.have_mv = true;
                            }
                            battmgr::BATT_CURR_NOW => {
                                st.raw_ma = value;
                                st.curr_ma = battmgr::decode_curr_ma(value);
                            }
                            battmgr::BATT_TEMP => {
                                st.raw_temp = value;
                                st.temp_mc = battmgr::decode_temp_mc(value);
                            }
                            battmgr::BATT_STATUS => {
                                st.batt_status = value;
                            }
                            _ => {}
                        }
                        if st.have_soc && st.have_mv {
                            st.batt_valid = true;
                            st.batt_updates = st.batt_updates.wrapping_add(1);
                        }
                    }
                    battmgr::ParsedMsg::UsbResp { prop_id, value, ret_code } => {
                        if ret_code != 0 {
                            continue;
                        }
                        match prop_id {
                            battmgr::USB_ONLINE => st.usb_online = value != 0,
                            battmgr::USB_VOLT_NOW => st.usb_mv = battmgr::decode_volt_mv(value),
                            battmgr::USB_CURR_NOW => {
                                let ma = battmgr::decode_curr_ma(value);
                                st.usb_ma = if ma > 0 { ma as u32 } else { 0 };
                            }
                            _ => {}
                        }
                    }
                    battmgr::ParsedMsg::OemBuf { words, count } => {
                        for w in 0..count.min(20) {
                            adiag_wr(48 + w, words[w]);
                        }
                        if count >= 4 && (!st.have_soc || !st.have_mv) {
                            let mv = battmgr::decode_volt_mv(words[2]);
                            if words[2] > 0 && (2500..=10000).contains(&mv) && words[3] <= 10000 {
                                st.soc = battmgr::decode_capacity(words[3]);
                                st.volt_mv = mv;
                                st.curr_ma = battmgr::decode_curr_ma(words[1]);
                                if (words[0] as i32) != -400 {
                                    st.temp_mc = battmgr::decode_temp_mc(words[0]);
                                }
                                st.have_soc = true;
                                st.have_mv = true;
                                st.batt_valid = true;
                                st.batt_updates = st.batt_updates.wrapping_add(1);
                            }
                        }
                    }
                    _ => {}
                }
            }

            // Handle FastRPC responses (smq_invoke_rsp / smq_invoke_rspv2).
            for i in 0..rpc_n {
                let rctx = rpc_ctxs[i];
                let rret = rpc_rets[i];
                st.rpc_last_ret = rret;
                let cidx = (rctx & !0x3u32) >> 6;
                if cidx == 1 && st.rpc_stage == 1 {
                    st.rpc_first_ret = rret;
                    st.rpc_stage = if rret == 0 { 2 } else { 10 };
                    progress = true;
                } else if cidx == 7 && st.rpc_stage == 11 {
                    st.rpc_second_ret = rret;
                    if rret == 0 {
                        st.rpc_stage = 2;
                    } else if st.rpc_attach_tries < 16 {
                        st.rpc_attach_tries = st.rpc_attach_tries.wrapping_add(1);
                        st.rpc_retry_ms = now_ms.saturating_add(500);
                        st.rpc_stage = 0;
                    } else {
                        st.rpc_stage = 12;
                    }
                    progress = true;
                } else if cidx == 2 && st.rpc_stage == 3 && rret == 0 {
                    st.rpc_stage = 4;
                    progress = true;
                } else if cidx == 3 {
                    st.rpc_next_inflight = false;
                    progress = true;
                    if rret == 0 && st.rpc_next_o2 != 0 {
                        let p2 = FASTRPC_VA_BASE + 0x2000 + st.rpc_next_o2;
                        let r_ctx = rpc_rd32(p2);
                        let r_h = rpc_rd32(p2 + 4);
                        let r_sc = rpc_rd32(p2 + 8);
                        let r_len = rpc_rd32(p2 + 12);
                        if r_len <= 8192 {
                            let mut out_used = 0u32;
                            let vrc = unsafe {
                                fastrpc_vfs_handle(
                                    core::ptr::addr_of_mut!(VFS) as *mut u8,
                                    r_h,
                                    r_sc,
                                    (FASTRPC_VA_BASE + 0xa000) as *const u8,
                                    r_len,
                                    (FASTRPC_VA_BASE + 0x8000) as *mut u8,
                                    8192,
                                    &mut out_used,
                                )
                            };
                            st.rpc_prev_ctx = r_ctx;
                            st.rpc_prev_res = vrc as u32;
                            st.rpc_prev_out_len = out_used;
                        } else if r_len <= 16384 {
                            st.rpc_req_ctx = r_ctx;
                            st.rpc_req_handle = r_h;
                            st.rpc_req_sc = r_sc;
                            st.rpc_req_inlen = r_len;
                            st.rpc_getin_inflight = 1;
                        } else {
                            st.rpc_prev_ctx = r_ctx;
                            st.rpc_prev_res = 14;
                            st.rpc_prev_out_len = 0;
                        }
                    }
                } else if cidx == 6 {
                    st.rpc_getin_inflight = 0;
                    progress = true;
                    if rret == 0 {
                        let mut out_used = 0u32;
                        let vrc = unsafe {
                            fastrpc_vfs_handle(
                                core::ptr::addr_of_mut!(VFS) as *mut u8,
                                st.rpc_req_handle,
                                st.rpc_req_sc,
                                (FASTRPC_VA_BASE + 0xc000) as *const u8,
                                st.rpc_req_inlen,
                                (FASTRPC_VA_BASE + 0x8000) as *mut u8,
                                8192,
                                &mut out_used,
                            )
                        };
                        st.rpc_prev_ctx = st.rpc_req_ctx;
                        st.rpc_prev_res = vrc as u32;
                        st.rpc_prev_out_len = out_used;
                    } else {
                        st.rpc_prev_ctx = st.rpc_req_ctx;
                        st.rpc_prev_res = rret;
                        st.rpc_prev_out_len = 0;
                    }
                } else if cidx == 4 && rret == 0 {
                    let p5 = FASTRPC_VA_BASE + 0x5000 + st.rpc_open_o2;
                    let h = rpc_rd32(p5);
                    let derr = rpc_rd32(p5 + 4);
                    st.rpc_dl_handle = h;
                    if derr == 0 && h != 0 {
                        st.rpc_open_sent = 2;
                        progress = true;
                    }
                } else if cidx == 5 {
                    st.rpc_reg_sent = 2;
                    progress = true;
                }
            }

            // Handle QRTR IPCRTR packets (NEW_SERVER, confirm_rx RESUME_TX, SNS QMI/Protobuf).
            for i in 0..qrtr_n {
                let pkt = &qrtr_bufs[i][..qrtr_lens[i]];
                let Some(h) = qrtr::parse_header(pkt) else {
                    continue;
                };
                if h.confirm_rx != 0 {
                    let rbuf = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_RESUME_TMP) };
                    let rlen = qrtr::build_resume_tx(rbuf, LOCAL_QRTR_NODE, h.dst_port, h.src_node, h.src_port);
                    if rlen > 0 && g.send_data(&mut io, glink::CH_IPCRTR, &rbuf[..rlen]) {
                        st.resume_tx_cnt = st.resume_tx_cnt.wrapping_add(1);
                    } else {
                        st.pending_resume = true;
                        st.pending_resume_node = h.src_node;
                        st.pending_resume_port = h.src_port;
                        st.pending_resume_local = h.dst_port;
                    }
                }
                if h.qtype == qrtr::QRTR_TYPE_NEW_SERVER {
                    if let Some((svc, _inst, node, port)) = qrtr::parse_new_server(pkt) {
                        let idx = st.qrtr_count as usize;
                        if idx < 16 {
                            adiag_wr(80 + idx * 2, svc);
                            adiag_wr(80 + idx * 2 + 1, (node << 16) | (port & 0xffff));
                        }
                        st.qrtr_count = st.qrtr_count.wrapping_add(1);
                        if svc == qrtr::SNS_CLIENT_SVC {
                            st.sns_found = true;
                            st.sns_node = node;
                            st.sns_port = port;
                            if st.accel_state < 3 {
                                st.accel_state = 3;
                            }
                        }
                    }
                } else if h.qtype == qrtr::QRTR_TYPE_DATA
                    && (h.dst_port == SNS_PORT_SUID || h.dst_port == SNS_PORT_STREAM || h.dst_port == SNS_PORT_ATTR)
                    && h.payload.len() >= 7
                {
                    st.qmi_last_meta = ((h.qtype & 0xf) << 20)
                        | ((h.dst_port & 0xff) << 12)
                        | ((h.confirm_rx != 0) as u32) << 11
                        | (h.payload.len() as u32 & 0x7ff);
                    if h.dst_port == SNS_PORT_STREAM {
                        st.stream_port_rx_cnt = st.stream_port_rx_cnt.wrapping_add(1);
                    }
                    let mut txn = 0u16;
                    let mut qerr = 0u16;
                    let mut sres = 0u32;
                    let mut cid = 0u64;
                    let rc_resp = unsafe {
                        sns_qmi_decode_resp(
                            h.payload.as_ptr(),
                            h.payload.len(),
                            &mut txn,
                            &mut qerr,
                            &mut sres,
                            &mut cid,
                        )
                    };
                    if h.dst_port == SNS_PORT_ATTR {
                        if rc_resp == 0 {
                            st.attr_resp = 0x80
                                | if qerr != 0 || sres != 0 { 0x40 } else { 0 }
                                | ((if qerr != 0 { u32::from(qerr) } else { sres }) & 0x3f);
                            if st.attr_state < 1 {
                                st.attr_state = 1;
                            }
                        } else {
                            let mut mid = 0u16;
                            let mut pb_ptr: *const u8 = core::ptr::null();
                            let mut pb_len = 0usize;
                            let rc_ind = unsafe {
                                sns_qmi_decode_ind(
                                    h.payload.as_ptr(),
                                    h.payload.len(),
                                    &mut mid,
                                    &mut cid,
                                    &mut pb_ptr,
                                    &mut pb_len,
                                )
                            };
                            if rc_ind == 0 && !pb_ptr.is_null() {
                                st.attr_len = pb_len as u32;
                                let rc_name = unsafe {
                                    ssc_decode_attr_name(
                                        pb_ptr,
                                        pb_len,
                                        st.chip_name.as_mut_ptr(),
                                        st.chip_name.len(),
                                    )
                                };
                                st.attr_state = if rc_name == 0 { 3 } else { 2 };
                            }
                        }
                    } else if rc_resp == 0 {
                        st.qmi_resp_word = 0x8000_0000
                            | (u32::from(qerr) << 16)
                            | (u32::from(txn & 0xff) << 8)
                            | (sres & 0xff);
                        if (qerr != 0 || sres != 0) && st.accel_state != 1 {
                            st.accel_state = 6;
                        }
                    } else {
                        let mut mid = 0u16;
                        let mut pb_ptr: *const u8 = core::ptr::null();
                        let mut pb_len = 0usize;
                        let rc_ind = unsafe {
                            sns_qmi_decode_ind(
                                h.payload.as_ptr(),
                                h.payload.len(),
                                &mut mid,
                                &mut cid,
                                &mut pb_ptr,
                                &mut pb_len,
                            )
                        };
                        if rc_ind == 0 && !pb_ptr.is_null() {
                            if !st.suid_ready && h.dst_port == SNS_PORT_SUID {
                                let mut found = SscSuid { low: 0, high: 0 };
                                let rc = unsafe {
                                    ssc_decode_suid_event(pb_ptr, pb_len, b"accel".as_ptr(), 5, &mut found)
                                };
                                st.qmi_ind_word = 0x8000_0000
                                    | (((rc as u32) & 0xff) << 20)
                                    | ((pb_len as u32) & 0xfffff);
                                if rc == 0 {
                                    st.accel_suid = found;
                                    unsafe {
                                        let _ = ssc_accel_bind(&mut st.accel_binding, &st.accel_suid, u64::MAX);
                                    }
                                    st.suid_ready = true;
                                    if st.accel_state < 5 {
                                        st.accel_state = 5;
                                    }
                                    progress = true;
                                }
                            } else if st.suid_ready {
                                let mut sample = SscAccelSample {
                                    xyz_um_s2: [0; 3],
                                    status: 0,
                                    timestamp: 0,
                                };
                                let mut evs = 0u32;
                                let rc = unsafe {
                                    ssc_decode_accel_events(
                                        &mut st.accel_binding,
                                        pb_ptr,
                                        pb_len,
                                        u64::MAX,
                                        &mut sample,
                                        &mut evs,
                                    )
                                };
                                if rc == 0 && evs > 0 {
                                    st.accel_x = sample.xyz_um_s2[0];
                                    st.accel_y = sample.xyz_um_s2[1];
                                    st.accel_z = sample.xyz_um_s2[2];
                                    st.accel_status = sample.status;
                                    st.accel_ts = sample.timestamp;
                                    st.accel_seq = st.accel_seq.wrapping_add(1);
                                    st.accel_state = 1;
                                } else if rc != -5 {
                                    st.qmi_ind_word = 0x8000_0000
                                        | (((rc as u32) & 0xff) << 20)
                                        | ((pb_len as u32) & 0xfffff);
                                }
                            }
                        } else {
                            st.qmi_ind_word = 0x4000_0000
                                | (((rc_resp as u32) & 0xff) << 8)
                                | ((rc_ind as u32) & 0xff);
                        }
                    }
                }
            }

            // Recover dropped intent requests across all 3 channels.
            if g.pmic.intent_req_inflight && g.pmic.free_intent_count() == 0 {
                if now_ms.wrapping_sub(st.last_ireq_ms) >= 2000 {
                    g.pmic.intent_req_inflight = false;
                    st.last_ireq_ms = now_ms;
                }
            } else {
                st.last_ireq_ms = now_ms;
            }
            if g.ipcrtr.intent_req_inflight && g.ipcrtr.free_intent_count() == 0 {
                if now_ms.wrapping_sub(st.ip_last_ireq_ms) >= 2000 {
                    g.ipcrtr.intent_req_inflight = false;
                    st.ip_last_ireq_ms = now_ms;
                }
            } else {
                st.ip_last_ireq_ms = now_ms;
            }
            if g.fastrpc.intent_req_inflight && g.fastrpc.free_intent_count() == 0 {
                if now_ms.wrapping_sub(st.rpc_last_ireq_ms) >= 2000 {
                    g.fastrpc.intent_req_inflight = false;
                    st.rpc_last_ireq_ms = now_ms;
                }
            } else {
                st.rpc_last_ireq_ms = now_ms;
            }
            #[cfg(daily_audio)]
            if g.audio.intent_req_inflight {
                if now_ms.wrapping_sub(st.aud_last_ireq_ms) >= 2000 {
                    g.audio.intent_req_inflight = false;
                    st.aud_last_ireq_ms = now_ms;
                }
            } else {
                st.aud_last_ireq_ms = now_ms;
            }

            // Drive FastRPC reverse-RPC bootstrap + listener loop.
            if g.fastrpc.is_open() {
                if g.fastrpc.free_intent_count() == 0 {
                    if !g.fastrpc.intent_req_inflight {
                        let _ = g.request_remote_intent(&mut io, glink::CH_FASTRPC, 64);
                    }
                } else if st.rpc_stage == 0 && st.sns_found && now_ms >= st.rpc_retry_ms {
                    let tgid = 100u32.to_le_bytes();
                    let _ = rpc_pack_invoke(0x0000, 0x0001_0000, &[4], &tgid, &[], 0, 0);
                    if send_fastrpc(
                        g, &mut io, 0, 1, (1u64 << 6) | FASTRPC_SENSORS_PD,
                        FASTRPC_HANDLE_PG, 0x0001_0000, FASTRPC_IOVA_BASE, 4096,
                    ) {
                        st.rpc_stage = 1;
                        progress = true;
                    }
                } else if st.rpc_stage == 10 {
                    let mut param = [0u8; 8];
                    param[0..4].copy_from_slice(&100u32.to_le_bytes());
                    param[4..8].copy_from_slice(&8u32.to_le_bytes());
                    let _ = rpc_pack_invoke(0x0000, 0x0c02_0000, &[8, 8], &param, b"sscrpcd\0", 0, 0);
                    if send_fastrpc(
                        g, &mut io, 0, 1, (7u64 << 6) | FASTRPC_SENSORS_PD,
                        FASTRPC_HANDLE_PG, 0x0c02_0000, FASTRPC_IOVA_BASE, 4096,
                    ) {
                        st.rpc_stage = 11;
                        progress = true;
                    }
                } else if st.rpc_stage == 2 {
                    let _ = rpc_pack_invoke(0x1000, 0x0300_0000, &[], &[], &[], 0, 0);
                    if send_fastrpc(
                        g, &mut io, 100, 1, (2u64 << 6) | FASTRPC_SENSORS_PD,
                        FASTRPC_HANDLE_LISTENER, 0x0300_0000, FASTRPC_IOVA_BASE + 0x1000, 4096,
                    ) {
                        st.rpc_stage = 3;
                        progress = true;
                    }
                } else if st.rpc_stage == 4 || st.rpc_stage == 5 {
                    if st.rpc_stage == 4 {
                        st.rpc_stage = 5;
                    }
                    if st.rpc_open_sent == 0 && g.fastrpc.free_intent_count() > 0 {
                        let in0 = [22u32, 255u32];
                        let in0_b = [
                            in0[0].to_le_bytes()[0], in0[0].to_le_bytes()[1], in0[0].to_le_bytes()[2], in0[0].to_le_bytes()[3],
                            in0[1].to_le_bytes()[0], in0[1].to_le_bytes()[1], in0[1].to_le_bytes()[2], in0[1].to_le_bytes()[3],
                        ];
                        let name_dl = b"adsp_default_listener\0";
                        let (o2, _) = rpc_pack_invoke(0x5000, 0x0002_0200, &[8, 22, 8, 255], &in0_b, name_dl, 0, 0);
                        st.rpc_open_o2 = o2;
                        if send_fastrpc(
                            g, &mut io, 100, 2, (4u64 << 6) | FASTRPC_SENSORS_PD,
                            0, 0x0002_0200, FASTRPC_IOVA_BASE + 0x5000, 4096,
                        ) {
                            st.rpc_open_sent = 1;
                            progress = true;
                        }
                    } else if st.rpc_open_sent == 2 && st.rpc_reg_sent == 0 && st.rpc_dl_handle != 0 && g.fastrpc.free_intent_count() > 0 {
                        let _ = rpc_pack_invoke(0x6000, 0x0000_0000, &[], &[], &[], 0, 0);
                        if send_fastrpc(
                            g, &mut io, 100, 2, (5u64 << 6) | FASTRPC_SENSORS_PD,
                            st.rpc_dl_handle, 0x0000_0000, FASTRPC_IOVA_BASE + 0x6000, 4096,
                        ) {
                            st.rpc_reg_sent = 1;
                            progress = true;
                        }
                    }
                    if st.rpc_getin_inflight == 1 && g.fastrpc.free_intent_count() > 0 {
                        let mut in6 = [0u8; 12];
                        in6[0..4].copy_from_slice(&st.rpc_req_ctx.to_le_bytes());
                        in6[8..12].copy_from_slice(&16384u32.to_le_bytes());
                        let _ = rpc_pack_invoke(0x7000, 0x0501_0200, &[12, 16384, 4], &in6, &[], 0xc000, 0);
                        if send_fastrpc(
                            g, &mut io, 100, 1, (6u64 << 6) | FASTRPC_SENSORS_PD,
                            FASTRPC_HANDLE_LISTENER, 0x0501_0200, FASTRPC_IOVA_BASE + 0x7000, 4096,
                        ) {
                            st.rpc_getin_inflight = 2;
                            progress = true;
                        }
                    } else if !st.rpc_next_inflight && st.rpc_getin_inflight == 0 && g.fastrpc.free_intent_count() > 0 {
                        let mut in0 = [0u8; 16];
                        in0[0..4].copy_from_slice(&st.rpc_prev_ctx.to_le_bytes());
                        in0[4..8].copy_from_slice(&st.rpc_prev_res.to_le_bytes());
                        in0[8..12].copy_from_slice(&st.rpc_prev_out_len.to_le_bytes());
                        in0[12..16].copy_from_slice(&8192u32.to_le_bytes());
                        let in1_dma = if st.rpc_prev_out_len > 0 { 0x8000 } else { 0 };
                        let (o2, _) = rpc_pack_invoke(
                            0x2000, 0x0402_0200, &[16, st.rpc_prev_out_len, 16, 8192],
                            &in0, &[], in1_dma, 0xa000,
                        );
                        st.rpc_next_o2 = o2;
                        if send_fastrpc(
                            g, &mut io, 100, 1, (3u64 << 6) | FASTRPC_SENSORS_PD,
                            FASTRPC_HANDLE_LISTENER, 0x0402_0200, FASTRPC_IOVA_BASE + 0x2000, 4096,
                        ) {
                            st.rpc_next_inflight = true;
                            progress = true;
                        }
                    }
                }
            }

            // Flush deferred QRTR RESUME_TX.
            if g.ipcrtr.is_open() && st.pending_resume && g.ipcrtr.free_intent_count() > 0 {
                let rbuf = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_RESUME_TMP) };
                let rlen = qrtr::build_resume_tx(
                    rbuf,
                    LOCAL_QRTR_NODE,
                    st.pending_resume_local,
                    st.pending_resume_node,
                    st.pending_resume_port,
                );
                if rlen > 0 && g.send_data(&mut io, glink::CH_IPCRTR, &rbuf[..rlen]) {
                    st.resume_tx_cnt = st.resume_tx_cnt.wrapping_add(1);
                    st.pending_resume = false;
                }
            }

            if !progress {
                break;
            }
        }

        // Send initial control packets and periodic battmgr queries.
        if g.pmic.is_open() {
            if !st.notify_sent {
                let req = battmgr::build_set_notify_req();
                if g.send_data(&mut io, glink::CH_PMIC_RTR, &req) {
                    st.notify_sent = true;
                }
            } else {
                let due = st.batt_updates == 0
                    || now_ms.wrapping_sub(st.last_poll_ms) >= 250;
                if due && st.poll_idx < POLL_PROPS.len() {
                    let (op, prop) = POLL_PROPS[st.poll_idx];
                    let req = battmgr::build_get_prop(op, prop);
                    if g.send_data(&mut io, glink::CH_PMIC_RTR, &req) {
                        st.poll_idx = (st.poll_idx + 1) % POLL_PROPS.len();
                        st.last_poll_ms = now_ms;
                    }
                }
                if !st.oem_sent || now_ms.wrapping_sub(st.last_oem_ms) >= 4000 {
                    let req = battmgr::build_oem_read_buf(512);
                    if g.send_data(&mut io, glink::CH_PMIC_RTR, &req) {
                        st.oem_sent = true;
                        st.last_oem_ms = now_ms;
                    }
                }
            }
        }

        if g.ipcrtr.is_open() && !st.hello_sent {
            let hello = qrtr::build_hello(LOCAL_QRTR_NODE);
            if g.send_data(&mut io, glink::CH_IPCRTR, &hello) {
                st.hello_sent = true;
            }
        }

        // Drive SSC SNS_CLIENT_SVC (0x190) discovery -> 25 Hz stream + ATTR query.
        if g.ipcrtr.is_open() && st.hello_sent && st.sns_found {
            if !st.smp2p_kicked {
                if let Some((poff, psize, pfree)) = st.part {
                    let rx_smp = smem::get_private_item(&io, poff, psize, pfree, 443);
                    let rx_smp_sz = rx_smp.map_or(0, |(_, sz)| sz);
                    adiag_wr(25, rx_smp_sz as u32);
                    if let Some((rx_off, rx_sz)) = rx_smp {
                        if rx_sz >= 20 {
                            let in_w1 = io.rd32(rx_off + 4);
                            let in_ver = in_w1 & 0xff;
                            let in_feat = (in_w1 >> 8) & 0xff_ffff;
                            let in_flags = io.rd32(rx_off + 16);
                            if in_ver != 0 {
                                if let Some((tx_off, tx_sz)) = smem::get_private_item(&io, poff, psize, pfree, 429) {
                                    if tx_sz >= 20 {
                                        let tx_w1 = (in_ver & 0xff) | ((in_feat & 1) << 8);
                                        io.wr32(tx_off + 4, tx_w1);
                                        let restart_ack = (in_flags & 1) << 1;
                                        let tx_flags = (io.rd32(tx_off + 16) & !2u32) | restart_ack;
                                        io.wr32(tx_off + 16, tx_flags);
                                        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
                                    }
                                }
                            }
                        }
                    }
                }
                unsafe {
                    core::arch::asm!("dsb sy", options(nostack, preserves_flags));
                    ((IPCC_VA + IPCC_REG_SEND_ID) as *mut u32)
                        .write_volatile((IPCC_CLIENT_LPASS << 16) | IPCC_SIGNAL_SMP2P);
                    core::arch::asm!("dsb sy", options(nostack, preserves_flags));
                }
                st.smp2p_kicked = true;
            }
            if !st.suid_ready && (st.rpc_reg_sent == 2 || now_ms >= 4000) && now_ms >= st.next_suid_ms {
                let pb = unsafe { &mut *core::ptr::addr_of_mut!(PB_TMP) };
                let qpkt = unsafe { &mut *core::ptr::addr_of_mut!(QPKT_TMP) };
                let qtx = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_TX_TMP) };
                let mut pb_len = 0usize;
                if unsafe {
                    ssc_encode_suid_lookup_req(pb.as_mut_ptr(), pb.len(), &mut pb_len, b"accel".as_ptr(), 5, 0)
                } == 0 {
                    let qlen = unsafe {
                        sns_qmi_encode_client_req(
                            qpkt.as_mut_ptr(),
                            qpkt.len(),
                            st.suid_req_cnt.wrapping_add(1) as u16,
                            pb.as_ptr(),
                            pb_len,
                        )
                    };
                    if let Some(plen) = qrtr::build_packet(
                        qtx,
                        qrtr::QRTR_TYPE_DATA,
                        LOCAL_QRTR_NODE,
                        SNS_PORT_SUID,
                        st.sns_node,
                        st.sns_port,
                        &qpkt[..qlen],
                    ) {
                        if g.send_data(&mut io, glink::CH_IPCRTR, &qtx[..plen]) {
                            st.suid_req_cnt = st.suid_req_cnt.wrapping_add(1);
                            let wait = if st.suid_req_cnt < 32 { 500 } else { 5000 };
                            st.next_suid_ms = now_ms.saturating_add(wait);
                            if st.accel_state < 4 {
                                st.accel_state = 4;
                            }
                        }
                    }
                }
            }
            if st.suid_ready && !st.stream_req_sent && g.ipcrtr.free_intent_count() > 0 {
                let pb = unsafe { &mut *core::ptr::addr_of_mut!(PB_TMP) };
                let qpkt = unsafe { &mut *core::ptr::addr_of_mut!(QPKT_TMP) };
                let qtx = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_TX_TMP) };
                let mut pb_len = 0usize;
                if unsafe {
                    ssc_encode_accel_stream_req(pb.as_mut_ptr(), pb.len(), &mut pb_len, &st.accel_suid, ACCEL_RATE_25HZ_F32)
                } == 0 {
                    let qlen = unsafe {
                        sns_qmi_encode_client_req(qpkt.as_mut_ptr(), qpkt.len(), 0x200, pb.as_ptr(), pb_len)
                    };
                    let qlen = qmi_append_jumbo(qpkt, qlen);
                    if let Some(plen) = qrtr::build_packet(
                        qtx,
                        qrtr::QRTR_TYPE_DATA,
                        LOCAL_QRTR_NODE,
                        SNS_PORT_STREAM,
                        st.sns_node,
                        st.sns_port,
                        &qpkt[..qlen],
                    ) {
                        if g.send_data(&mut io, glink::CH_IPCRTR, &qtx[..plen]) {
                            st.stream_req_sent = true;
                        }
                    }
                }
            }
            if st.suid_ready && !st.attr_req_sent && g.ipcrtr.free_intent_count() > 0 {
                let qpkt = unsafe { &mut *core::ptr::addr_of_mut!(QPKT_TMP) };
                let qtx = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_TX_TMP) };
                let qlen = encode_attr_qmi_req(qpkt, 0x300, &st.accel_suid);
                if let Some(plen) = qrtr::build_packet(
                    qtx,
                    qrtr::QRTR_TYPE_DATA,
                    LOCAL_QRTR_NODE,
                    SNS_PORT_ATTR,
                    st.sns_node,
                    st.sns_port,
                    &qpkt[..qlen],
                ) {
                    if g.send_data(&mut io, glink::CH_IPCRTR, &qtx[..plen]) {
                        st.attr_req_sent = true;
                    }
                }
            }
        }

        // Drive AudioReach GPR startup + PCM streaming on CH_ADSP_APPS (M8B-2).
        #[cfg(daily_audio)]
        {
            if !st.aud_ctrl_cleared {
                for i in 0..128 {
                    actrl_wr(i, 0);
                }
                st.aud_ctrl_cleared = true;
            }
            let cb42_ok = adiag_rd(171) == 1;
            if g.audio.is_open() && cb42_ok && st.aud_fail_stage == 0 {
                let tx = unsafe { &mut *core::ptr::addr_of_mut!(GPR_TX_BUF) };
                if st.aud_stage == 0 && !st.aud_spf_ready {
                    if now_ms.wrapping_sub(st.aud_last_spf_ms) >= 250 {
                        let tok = st.aud_tok_seq;
                        let n = gpr::build_get_spf_state(tx, tok);
                        if g.send_data(&mut io, glink::CH_ADSP_APPS, &tx[..n]) {
                            st.aud_tok_seq = st.aud_tok_seq.wrapping_add(1).max(1);
                            st.aud_last_cmd_op = gpr::GPR_OP_GET_SPF_STATE;
                            st.aud_last_spf_ms = now_ms;
                        }
                    }
                } else if st.aud_stage >= 1 && st.aud_stage <= 12 {
                    if st.aud_inflight_tok != 0 {
                        if now_ms.wrapping_sub(st.aud_inflight_ms) >= 2000 {
                            st.aud_fail_stage = st.aud_stage;
                            st.aud_inflight_tok = 0;
                            actrl_wr(3, 1);
                        }
                    } else {
                        let tok = st.aud_tok_seq;
                        let (n, op) = match st.aud_stage {
                            1 => (gpr::build_prm_hw_core(tx, tok, gpr::HW_CORE_LPASS, true), gpr::GPR_OP_PRM_REQ),
                            2 => (gpr::build_prm_hw_core(tx, tok, gpr::HW_CORE_DCODEC, true), gpr::GPR_OP_PRM_REQ),
                            3 => {
                                crate::power_backend::tfa9874::configure_mi2s_pins(true);
                                (gpr::build_prm_mi2s_clk(tx, tok, gpr::CLOCK_ID_SEC_MI2S_IBIT, gpr::SEC_MI2S_IBIT_HZ, true), gpr::GPR_OP_PRM_REQ)
                            }
                            4 => (gpr::build_graph_open_i2s_sink(tx, tok), gpr::GPR_OP_GRAPH_OPEN),
                            5 => (gpr::build_graph_open_mfc(tx, tok), gpr::GPR_OP_GRAPH_OPEN),
                            6 => (gpr::build_graph_open_stream(tx, tok), gpr::GPR_OP_GRAPH_OPEN),
                            7 => (gpr::build_graph_link(tx, tok), gpr::GPR_OP_GRAPH_OPEN),
                            8 => (gpr::build_set_cfg_stream(tx, tok), gpr::GPR_OP_SET_CFG),
                            9 => (gpr::build_set_cfg_i2s(tx, tok, st.aud_i2s_bits), gpr::GPR_OP_SET_CFG),
                            10 => (gpr::build_graph_mgmt(tx, tok, gpr::GPR_OP_GRAPH_PREPARE), gpr::GPR_OP_GRAPH_PREPARE),
                            11 => (gpr::build_graph_mgmt(tx, tok, gpr::GPR_OP_GRAPH_START), gpr::GPR_OP_GRAPH_START),
                            12 => (gpr::build_shmem_map(tx, tok, gpr::AUDIO_IOVA_BASE, gpr::AUDIO_IOVA_MSW, gpr::AUDIO_RING_BYTES), gpr::GPR_OP_SHMEM_MAP),
                            _ => (0, 0),
                        };
                        st.aud_last_tx_len = n as u32;
                        if n > 0 && g.send_data(&mut io, glink::CH_ADSP_APPS, &tx[..n]) {
                            st.aud_tok_seq = st.aud_tok_seq.wrapping_add(1).max(1);
                            st.aud_inflight_tok = tok;
                            st.aud_inflight_op = op;
                            st.aud_last_cmd_op = op;
                            st.aud_inflight_ms = now_ms;
                        }
                    }
                }
            }

            if st.aud_stage == 13 && st.aud_pcm_handle != 0 && !st.aud_tfa_probed {
                st.aud_tfa_probed = true;
                let _ = crate::power_backend::tfa9874::probe_and_init();
                unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
                actrl_wr(0, gpr::AUDIO_READY_MAGIC);
            }

            // Pump queued stereo PCM blocks (max 3 in flight, matching Moto audio_transport.c).
            if st.aud_stage == 13 && st.aud_pcm_handle != 0 && actrl_rd(3) == 0 && g.audio.is_open() {
                let head_q = actrl_rd(1);
                let mut tail_q = actrl_rd(2);
                let queued_q = head_q.wrapping_sub(tail_q);
                if queued_q > gpr::AUDIO_SLOTS {
                    actrl_wr(3, 1);
                } else {
                    let drop = actrl_rd(8);
                    let mut drop_valid = drop != tail_q && drop.wrapping_sub(tail_q) <= queued_q;
                    if st.aud_pcm_sent == tail_q && drop_valid {
                        actrl_wr(2, drop);
                        st.aud_pcm_sent = drop;
                        tail_q = drop;
                        drop_valid = false;
                    }
                    if st.aud_pcm_sent != tail_q && now_ms >= st.aud_wr_deadline_ms && st.aud_wr_deadline_ms != 0 {
                        actrl_wr(3, 1);
                        st.aud_write_err = st.aud_write_err.wrapping_add(1);
                    } else {
                        let tx = unsafe { &mut *core::ptr::addr_of_mut!(GPR_TX_BUF) };
                        while st.aud_pcm_sent.wrapping_sub(tail_q) < gpr::AUDIO_MAX_INFLIGHT && st.aud_pcm_sent != head_q {
                            if drop_valid && drop.wrapping_sub(tail_q) > st.aud_pcm_sent.wrapping_sub(tail_q) {
                                break;
                            }
                            let slot = st.aud_pcm_sent % gpr::AUDIO_SLOTS;
                            let frames = actrl_rd(32 + slot as usize);
                            if frames == 0 || frames > gpr::AUDIO_BLOCK_FRAMES {
                                actrl_wr(3, 1);
                                break;
                            }
                            let tok = st.aud_pcm_sent.wrapping_add(1);
                            let n = gpr::build_pcm_write(
                                tx,
                                tok,
                                gpr::AUDIO_IOVA_BASE + slot * gpr::AUDIO_SLOT_BYTES,
                                gpr::AUDIO_IOVA_MSW,
                                st.aud_pcm_handle,
                                frames * 4,
                            );
                            if !g.send_data(&mut io, glink::CH_ADSP_APPS, &tx[..n]) {
                                break;
                            }
                            if st.aud_pcm_sent == tail_q {
                                st.aud_wr_deadline_ms = now_ms.saturating_add(2000);
                            }
                            st.aud_pcm_sent = st.aud_pcm_sent.wrapping_add(1);
                        }
                    }
                }
            }

            // Publish rich AUDIO_DIAG telemetry (words 64..77).
            actrl_wr(64, st.aud_stage);
            actrl_wr(65, st.aud_last_cmd_op);
            actrl_wr(66, st.aud_last_rsp_op);
            actrl_wr(67, st.aud_last_rsp_st);
            actrl_wr(68, st.aud_fail_stage);
            actrl_wr(69, st.aud_pcm_handle);
            actrl_wr(70, st.aud_pcm_sent);
            actrl_wr(71, st.aud_pcm_done);
            actrl_wr(72, st.aud_write_err);
            actrl_wr(73, st.aud_last_wr_st);
            actrl_wr(74, g.audio.state_bits());
            unsafe {
                actrl_wr(75, ((AUDIO_CB42_VA + 0x058) as *const u32).read_volatile());
                actrl_wr(76, ((AUDIO_CB42_VA + 0x060) as *const u32).read_volatile());
                actrl_wr(77, ((AUDIO_CB42_VA + 0x064) as *const u32).read_volatile());
            }
            actrl_wr(
                85,
                (g.audio.max_free_intent_size() & 0xffff)
                    | ((g.audio.valid_intent_count() & 0xffff) << 16),
            );
            actrl_wr(86, st.aud_last_tx_len);
        }

        // Publish GLINK + battmgr + QRTR telemetry.
        let stage = if st.batt_valid {
            5
        } else if g.pmic.local_acked && g.pmic.remote_open {
            4
        } else if g.ver_ok {
            3
        } else if g.ver_sent {
            2
        } else {
            1
        };
        adiag_wr(32, stage);
        adiag_wr(33, g.rx_packets);
        adiag_wr(34, g.tx_packets);
        adiag_wr(35, g.rx_bytes);
        adiag_wr(36, g.pmic.state_bits());
        adiag_wr(37, g.ipcrtr.state_bits());
        adiag_wr(38, u32::from(st.batt_valid));
        adiag_wr(39, st.batt_updates);
        adiag_wr(40, st.soc);
        adiag_wr(41, st.volt_mv);
        adiag_wr(42, st.curr_ma as u32);
        adiag_wr(43, st.temp_mc as u32);
        adiag_wr(44, st.batt_status);
        adiag_wr(45, u32::from(st.usb_online));
        adiag_wr(46, st.usb_mv);
        adiag_wr(47, st.usb_ma);
        adiag_wr(68, st.raw_cap);
        adiag_wr(69, st.raw_mv);
        adiag_wr(70, st.raw_ma);
        adiag_wr(71, st.raw_temp);
        adiag_wr(72, st.qrtr_count);
        adiag_wr(73, u32::from(st.sns_found));
        adiag_wr(74, st.sns_node);
        adiag_wr(75, st.sns_port);

        // Publish M8B-1 FastRPC VFS + SSC accel diagnostics (words 120..155) + CB41 RO snapshot (164..167).
        adiag_wr(120, g.fastrpc.state_bits());
        adiag_wr(121, st.rpc_stage);
        adiag_wr(
            122,
            (st.rpc_open_sent & 0xf)
                | ((st.rpc_reg_sent & 0xf) << 4)
                | (u32::from(st.rpc_next_inflight) << 8)
                | ((st.rpc_getin_inflight & 0xf) << 12)
                | ((st.rpc_dl_handle & 0xffff) << 16),
        );
        adiag_wr(123, st.rpc_rx_cnt);
        adiag_wr(124, st.rpc_last_ret);
        adiag_wr(125, vfs_rd32(9200)); // rev_calls
        adiag_wr(126, (vfs_rd32(9208) & 0xffff) | (vfs_rd32(9212) << 16)); // fopen_calls | fopen_fail
        adiag_wr(127, (vfs_rd32(9216) & 0xffff) | (vfs_rd32(9220) << 16)); // opendir | readdir
        adiag_wr(128, (vfs_rd32(9244) & 0xffff) | (vfs_rd32(9272) << 16)); // unhandled | ram_count
        adiag_wr(129, vfs_rd32(9248)); // last_handle
        adiag_wr(130, vfs_rd32(9252)); // last_sc
        adiag_wr(131, vfs_rd32(9256)); // last_ret
        adiag_wr(132, vfs_rd32(9276)); // fail_reason
        adiag_wr(133, vfs_rd32(9280)); // fail_sc
        for wi in 0..5 {
            adiag_wr(134 + wi, vfs_rd32(9284 + wi * 4)); // fail_tail[0..20]
        }
        adiag_wr(139, st.accel_state);
        adiag_wr(140, st.accel_seq);
        adiag_wr(141, st.accel_x as u32);
        adiag_wr(142, st.accel_y as u32);
        adiag_wr(143, st.accel_z as u32);
        adiag_wr(144, (u32::from(st.chip_kind) << 8) | (st.accel_status & 0xff));
        adiag_wr(145, st.accel_ts as u32);
        adiag_wr(
            146,
            (st.suid_req_cnt & 0xffff)
                | (u32::from(st.suid_ready) << 16)
                | (u32::from(st.stream_req_sent) << 17)
                | (u32::from(st.attr_req_sent) << 18)
                | ((st.attr_state & 0xf) << 20)
                | ((st.resume_tx_cnt & 0xff) << 24),
        );
        adiag_wr(147, st.qmi_resp_word);
        adiag_wr(148, st.qmi_ind_word);
        adiag_wr(149, st.qmi_last_meta);
        adiag_wr(150, st.stream_port_rx_cnt);
        adiag_wr(151, (st.attr_resp & 0xffff) | (st.attr_len << 16));
        for wi in 0..4 {
            let o = wi * 4;
            let w = u32::from_le_bytes([
                st.chip_name[o],
                st.chip_name[o + 1],
                st.chip_name[o + 2],
                st.chip_name[o + 3],
            ]);
            adiag_wr(152 + wi, w);
        }
        adiag_wr(157, st.rpc_first_ret);
        adiag_wr(168, st.rpc_second_ret);
        adiag_wr(169, st.rpc_attach_tries);
        unsafe {
            adiag_wr(164, ((ADSP_CB41_VA + 0x058) as *const u32).read_volatile()); // CB41 FSR
            adiag_wr(165, ((ADSP_CB41_VA + 0x068) as *const u32).read_volatile()); // CB41 FSYNR0
            adiag_wr(166, ((ADSP_CB41_VA + 0x060) as *const u32).read_volatile()); // CB41 FAR_LO
            adiag_wr(167, ((ADSP_CB41_VA + 0x064) as *const u32).read_volatile()); // CB41 FAR_HI
        }

        let cw = charge_words();
        pdiag_wr(31, battery_percent() as u32);
        pdiag_wr(36, u32::from(st.usb_online));
        pdiag_wr(37, st.usb_mv);
        pdiag_wr(38, cw[0]);
        pdiag_wr(39, cw[1]);
        if st.batt_valid {
            pdiag_wr(32, st.volt_mv);
            pdiag_wr(33, st.curr_ma as u32);
            pdiag_wr(34, st.temp_mc as u32);
            pdiag_wr(35, st.batt_status);
        }
    }

    pub fn battery_percent() -> i32 {
        let st = unsafe { &*core::ptr::addr_of!(STATE) };
        if st.batt_valid { st.soc as i32 } else { -1 }
    }

    pub fn battery_reading() -> Option<(u32, u32)> {
        let st = unsafe { &*core::ptr::addr_of!(STATE) };
        if st.batt_valid { Some((st.soc, st.volt_mv)) } else { None }
    }

    pub fn battery_reading_full() -> Option<(u32, u32, i32)> {
        let st = unsafe { &*core::ptr::addr_of!(STATE) };
        if st.batt_valid { Some((st.soc, st.volt_mv, st.curr_ma)) } else { None }
    }

    pub fn accel_sample() -> Option<AccelSample> {
        if adiag_rd(0) != ADSP_DIAG_MAGIC || adiag_rd(1) != 10 {
            return None;
        }
        let st = unsafe { &*core::ptr::addr_of!(STATE) };
        Some(AccelSample {
            state: st.accel_state,
            chip: st.chip_kind,
            id: st.accel_status as u8,
            seq: st.accel_seq,
            x_um_s2: st.accel_x,
            y_um_s2: st.accel_y,
            z_um_s2: st.accel_z,
        })
    }

    pub fn wake_ms() -> Option<u64> {
        if adiag_rd(0) != ADSP_DIAG_MAGIC || adiag_rd(1) != 10 {
            return Some(100);
        }
        let st = unsafe { &*core::ptr::addr_of!(STATE) };
        #[cfg(daily_audio)]
        {
            if st.aud_stage < 13 && st.aud_fail_stage == 0 {
                return Some(5);
            }
            if st.aud_pcm_handle != 0 && actrl_rd(1) != actrl_rd(2) {
                return Some(2);
            }
        }
        if st.accel_state != 1 {
            Some(5)
        } else {
            Some(20)
        }
    }

    pub fn charge_words() -> [u32; 2] {
        let st = unsafe { &*core::ptr::addr_of!(STATE) };
        if !st.batt_valid {
            return [0, 0];
        }
        battmgr::to_charge_words(st.batt_status, st.usb_online, st.usb_ma, st.volt_mv, st.curr_ma)
    }
}

#[cfg(not(test))]
pub use rt::{accel_sample, battery_percent, battery_reading_full, charge_words, init, poll, wake_ms};

/// Pure AudioReach GPR v2 packet builders and response parser for OnePlus 12
/// (`adsp_apps` channel, static 3-subgraph 4-module path:
/// `SH_MEM_EP 0x4001 -> PCM_DEC 0x4003 -> MFC 0x40b6 -> I2S_SINK 0x42c8`).
pub mod gpr {
    pub const AUDIO_READY_MAGIC: u32 = 0x3141_4746; // "FGA1"
    pub const AUDIO_IOVA_BASE: u32 = 0x1000_0000;
    pub const AUDIO_IOVA_MSW: u32 = 1;
    pub const AUDIO_RING_BYTES: u32 = 65_536;
    pub const AUDIO_SLOTS: u32 = 8;
    pub const AUDIO_BLOCK_FRAMES: u32 = 1024;
    pub const AUDIO_SLOT_BYTES: u32 = AUDIO_BLOCK_FRAMES * 4;
    pub const AUDIO_MAX_INFLIGHT: u32 = 3;

    pub const GPR_OP_GRAPH_OPEN: u32 = 0x0100_1000;
    pub const GPR_OP_GRAPH_PREPARE: u32 = 0x0100_1001;
    pub const GPR_OP_GRAPH_START: u32 = 0x0100_1002;
    pub const GPR_OP_GRAPH_STOP: u32 = 0x0100_1003;
    pub const GPR_OP_GRAPH_CLOSE: u32 = 0x0100_1004;
    pub const GPR_OP_SET_CFG: u32 = 0x0100_1006;
    pub const GPR_OP_GET_SPF_STATE: u32 = 0x0100_1021;
    pub const GPR_OP_SHMEM_MAP: u32 = 0x0100_100c;
    pub const GPR_OP_PRM_REQ: u32 = 0x0100_100f;
    pub const GPR_OP_PRM_REL: u32 = 0x0100_1010;
    pub const GPR_OP_WR_DATA: u32 = 0x0400_100a;

    pub const GPR_RSP_SHMEM_MAP: u32 = 0x0200_1001;
    pub const GPR_RSP_PRM_REQ: u32 = 0x0200_1002;
    pub const GPR_RSP_PRM_REL: u32 = 0x0200_1003;
    pub const GPR_RSP_BASIC: u32 = 0x0200_1005;
    pub const GPR_RSP_SPF_STATE: u32 = 0x0200_1007;
    pub const GPR_RSP_WR_DONE: u32 = 0x0500_1004;

    pub const HW_CORE_LPASS: u32 = 1;
    pub const HW_CORE_DCODEC: u32 = 2;
    pub const CLOCK_ID_SEC_MI2S_IBIT: u32 = 0x102;
    pub const SEC_MI2S_IBIT_HZ: u32 = 48_000 * 2 * 32; // 3_072_000 Hz

    pub const SG_I2S_SINK: u32 = 0xb000_0002;
    pub const SG_MFC: u32 = 0xb000_001c;
    pub const SG_STREAM: u32 = 0xb000_0001;

    pub const CONT_I2S_SINK: u32 = 0xe000_0002;
    pub const CONT_MFC: u32 = 0xe000_0024;
    pub const CONT_STREAM: u32 = 0xe000_0001;

    pub const MIID_SHMEM_EP: u32 = 0x4001;
    pub const MIID_PCM_DEC: u32 = 0x4003;
    pub const MIID_MFC: u32 = 0x40b6;
    pub const MIID_I2S_SINK: u32 = 0x42c8;

    pub const MID_SHMEM_EP: u32 = 0x0700_1000;
    pub const MID_PCM_DEC: u32 = 0x0700_1005;
    pub const MID_MFC: u32 = 0x0700_1015;
    pub const MID_I2S_SINK: u32 = 0x0700_100a;

    struct W<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl<'a> W<'a> {
        fn new(buf: &'a mut [u8]) -> Self {
            Self { buf, pos: 0 }
        }
        fn u32(&mut self, v: u32) {
            self.buf[self.pos..self.pos + 4].copy_from_slice(&v.to_le_bytes());
            self.pos += 4;
        }
        fn bytes(&mut self, b: &[u8]) {
            self.buf[self.pos..self.pos + b.len()].copy_from_slice(b);
            self.pos += b.len();
        }
        fn pad8(&mut self, payload_len: usize) {
            let p = (8 - (payload_len & 7)) & 7;
            for _ in 0..p {
                self.buf[self.pos] = 0;
                self.pos += 1;
            }
        }
        fn param_hdr(&mut self, miid: u32, pid: u32, plen: usize) {
            self.u32(miid);
            self.u32(pid);
            self.u32(plen as u32);
            self.u32(0);
        }
        fn patch_apm_hdr(&mut self, src: u32, dst: u32, token: u32, opcode: u32) {
            let total = self.pos;
            let param_bytes = total - 40;
            let saved = self.pos;
            self.pos = 0;
            self.u32(((total as u32) << 8) | 0x60);
            self.u32(0x0302);
            self.u32(src);
            self.u32(dst);
            self.u32(token);
            self.u32(opcode);
            self.u32(0);
            self.u32(0);
            self.u32(0);
            self.u32(param_bytes as u32);
            self.pos = saved;
        }
        fn reserve_apm_hdr(&mut self) {
            for _ in 0..10 {
                self.u32(0);
            }
        }
    }

    fn write_sg_cfg(w: &mut W<'_>, sg: u32, perf_mode: u32, direction: u32, scenario: u32) {
        w.param_hdr(1, 0x0800_1001, 48);
        w.u32(1); // num subgraphs
        w.u32(sg);
        w.u32(3); // 3 props
        w.u32(0x0800_100e); w.u32(4); w.u32(perf_mode);
        w.u32(0x0800_100f); w.u32(4); w.u32(direction);
        w.u32(0x0800_1010); w.u32(4); w.u32(scenario);
    }

    fn write_cont_cfg(w: &mut W<'_>, cont: u32, cap_id: u32, pos: u32, frame_us: u32, heap_id: u32) {
        w.param_hdr(1, 0x0800_1000, 100);
        w.u32(1); // num containers
        w.u32(cont);
        w.u32(7); // 7 props
        w.u32(0x0800_1011); w.u32(8); w.u32(1); w.u32(cap_id);
        w.u32(0x0800_1012); w.u32(4); w.u32(pos);
        w.u32(0x0800_1013); w.u32(4); w.u32(frame_us);
        w.u32(0x0800_1014); w.u32(4); w.u32(heap_id);
        w.u32(0x0800_1174); w.u32(4); w.u32(1);
        w.u32(0x0800_10cb); w.u32(4); w.u32(0xffff_ffff);
        w.u32(0x0800_124d); w.u32(4); w.u32(1);
        w.pad8(100);
    }

    pub fn build_get_spf_state(out: &mut [u8], token: u32) -> usize {
        let mut w = W::new(out);
        w.u32((24 << 8) | 0x60);
        w.u32(0x0302);
        w.u32(3); // spf_core service port
        w.u32(1);
        w.u32(token);
        w.u32(GPR_OP_GET_SPF_STATE);
        w.pos
    }

    pub fn build_prm_hw_core(out: &mut [u8], token: u32, core_id: u32, enable: bool) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        w.param_hdr(2, 0x0800_1032, 8);
        w.u32(core_id);
        w.u32(0);
        if enable {
            w.param_hdr(2, 0x0800_131d, 0);
        }
        w.patch_apm_hdr(7, 2, token, if enable { GPR_OP_PRM_REQ } else { GPR_OP_PRM_REL });
        w.pos
    }

    pub fn build_prm_mi2s_clk(out: &mut [u8], token: u32, clk_id: u32, freq_hz: u32, enable: bool) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        if enable {
            w.param_hdr(2, 0x0800_102c, 20);
            w.u32(1);
            w.u32(clk_id);
            w.u32(freq_hz);
            w.u32(1); // COUPLE_NO
            w.u32(0); // CLOCK_ROOT_DEFAULT
            w.pad8(20);
        } else {
            w.param_hdr(2, 0x0800_102c, 8);
            w.u32(1);
            w.u32(clk_id);
        }
        w.patch_apm_hdr(7, 2, token, if enable { GPR_OP_PRM_REQ } else { GPR_OP_PRM_REL });
        w.pos
    }

    pub fn build_graph_open_i2s_sink(out: &mut [u8], token: u32) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        write_sg_cfg(&mut w, SG_I2S_SINK, 2, 2, 0xffff_ffff);
        write_cont_cfg(&mut w, CONT_I2S_SINK, 0x0b00_1001, 4, 0x1000, 2);
        // MODULE_LIST (1 sg/cont, 1 module)
        w.param_hdr(1, 0x0800_1002, 24);
        w.u32(1); w.u32(SG_I2S_SINK); w.u32(CONT_I2S_SINK); w.u32(1);
        w.u32(MID_I2S_SINK); w.u32(MIID_I2S_SINK);
        // MODULE_PROP (1 module, 1 in / 0 out)
        w.param_hdr(1, 0x0800_1003, 28);
        w.u32(1); w.u32(MIID_I2S_SINK); w.u32(1);
        w.u32(0x0800_1015); w.u32(8); w.u32(1); w.u32(0);
        w.pad8(28);
        w.patch_apm_hdr(0x2003, 1, token, GPR_OP_GRAPH_OPEN);
        w.pos
    }

    pub fn build_graph_open_mfc(out: &mut [u8], token: u32) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        write_sg_cfg(&mut w, SG_MFC, 1, 2, 1);
        write_cont_cfg(&mut w, CONT_MFC, 0x0b00_1000, 2, 0x1000, 2);
        w.param_hdr(1, 0x0800_1002, 24);
        w.u32(1); w.u32(SG_MFC); w.u32(CONT_MFC); w.u32(1);
        w.u32(MID_MFC); w.u32(MIID_MFC);
        w.param_hdr(1, 0x0800_1003, 28);
        w.u32(1); w.u32(MIID_MFC); w.u32(1);
        w.u32(0x0800_1015); w.u32(8); w.u32(1); w.u32(1);
        w.pad8(28);
        w.patch_apm_hdr(0x2003, 1, token, GPR_OP_GRAPH_OPEN);
        w.pos
    }

    pub fn build_graph_open_stream(out: &mut [u8], token: u32) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        write_sg_cfg(&mut w, SG_STREAM, 1, 2, 1);
        write_cont_cfg(&mut w, CONT_STREAM, 0x0b00_1001, 1, 0x1000, 2);
        w.param_hdr(1, 0x0800_1002, 32);
        w.u32(1); w.u32(SG_STREAM); w.u32(CONT_STREAM); w.u32(2);
        w.u32(MID_SHMEM_EP); w.u32(MIID_SHMEM_EP);
        w.u32(MID_PCM_DEC); w.u32(MIID_PCM_DEC);
        w.param_hdr(1, 0x0800_1003, 52);
        w.u32(2);
        w.u32(MIID_SHMEM_EP); w.u32(1); w.u32(0x0800_1015); w.u32(8); w.u32(0); w.u32(1);
        w.u32(MIID_PCM_DEC); w.u32(1); w.u32(0x0800_1015); w.u32(8); w.u32(1); w.u32(1);
        w.pad8(52);
        w.param_hdr(1, 0x0800_1004, 20);
        w.u32(1); w.u32(MIID_SHMEM_EP); w.u32(1); w.u32(MIID_PCM_DEC); w.u32(2);
        w.pad8(20);
        w.patch_apm_hdr(0x2003, 1, token, GPR_OP_GRAPH_OPEN);
        w.pos
    }

    pub fn build_graph_link(out: &mut [u8], token: u32) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        w.param_hdr(1, 0x0800_1004, 36);
        w.u32(2);
        w.u32(MIID_PCM_DEC); w.u32(1); w.u32(MIID_MFC); w.u32(2);
        w.u32(MIID_MFC); w.u32(1); w.u32(MIID_I2S_SINK); w.u32(2);
        w.pad8(36);
        w.patch_apm_hdr(0x2003, 1, token, GPR_OP_GRAPH_OPEN);
        w.pos
    }

    pub fn build_set_cfg_stream(out: &mut [u8], token: u32) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        // SH_MEM_EP media format: 48 kHz s16 stereo interleaved
        let ep_fmt: [u8; 16] = [
            0x80, 0xbb, 0x00, 0x00, // 48000 Hz
            16, 0,                  // bit_width = 16
            1, 1,                   // little-endian, signed
            16, 0, 15, 0,           // sample_word_size=16, q_factor=15
            1, 0, 2, 0,             // data_interleaving=1, num_channels=2
        ];
        let mut ep_full = [0u8; 18];
        ep_full[..16].copy_from_slice(&ep_fmt);
        ep_full[16] = 1; // FL
        ep_full[17] = 2; // FR
        w.param_hdr(MIID_SHMEM_EP, 0x0800_100c, 12 + ep_full.len());
        w.u32(1); w.u32(0x0900_1000); w.u32(ep_full.len() as u32);
        w.bytes(&ep_full);
        w.pad8(12 + ep_full.len());

        // PCM_DEC output format: 32-bit Q31 stereo
        let dec_fmt: [u8; 18] = [
            32, 0, 1, 0, 32, 0, 31, 0, 1, 0, 3, 0, 0, 0, 2, 0, 1, 2,
        ];
        w.param_hdr(MIID_PCM_DEC, 0x0800_1008, 12 + dec_fmt.len());
        w.u32(1); w.u32(0x0900_1000); w.u32(dec_fmt.len() as u32);
        w.bytes(&dec_fmt);
        w.pad8(12 + dec_fmt.len());

        // MFC output format: 48 kHz 32-bit stereo [FL=1, FR=2]
        w.param_hdr(MIID_MFC, 0x0800_1024, 12);
        w.u32(48_000);
        w.u32(32 | (2 << 16));
        w.u32(1 | (2 << 16));
        w.pad8(12);
        w.patch_apm_hdr(0x2003, 1, token, GPR_OP_SET_CFG);
        w.pos
    }

    pub fn build_set_cfg_i2s(out: &mut [u8], token: u32, bit_width: u32) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        // Exact PJD110 ACDB HW_INTF_CFG: [intf_idx=0, sd_line_idx=1, ws_src=1 (internal), sync_mode=2]
        w.param_hdr(MIID_I2S_SINK, 0x0800_1019, 12);
        w.u32(0);
        w.u32(1);
        w.u32(2 | (1 << 16));
        w.pad8(12);
        // Media format: 48 kHz, stereo, bit_width (32 or 24), data_format=1 (LPCM)
        w.param_hdr(MIID_I2S_SINK, 0x0800_1017, 12);
        w.u32(48_000);
        w.u32((bit_width & 0xffff) | (2 << 16));
        w.u32(1);
        w.pad8(12);
        // EP media format mode
        w.param_hdr(MIID_I2S_SINK, 0x0800_1018, 4);
        w.u32(1);
        w.pad8(4);
        w.patch_apm_hdr(0x2003, 1, token, GPR_OP_SET_CFG);
        w.pos
    }

    pub fn build_graph_mgmt(out: &mut [u8], token: u32, op: u32) -> usize {
        let mut w = W::new(out);
        w.reserve_apm_hdr();
        w.param_hdr(1, 0x0800_1005, 16);
        w.u32(3);
        w.u32(SG_I2S_SINK);
        w.u32(SG_MFC);
        w.u32(SG_STREAM);
        w.patch_apm_hdr(0x2003, 1, token, op);
        w.pos
    }

    pub fn build_shmem_map(out: &mut [u8], token: u32, iova_lsw: u32, iova_msw: u32, bytes: u32) -> usize {
        let mut w = W::new(out);
        w.u32((44 << 8) | 0x60);
        w.u32(0x0302);
        w.u32(0x2003);
        w.u32(1);
        w.u32(token);
        w.u32(GPR_OP_SHMEM_MAP);
        w.u32(0x10003);
        w.u32(0);
        w.u32(iova_lsw);
        w.u32(iova_msw);
        w.u32(bytes);
        w.pos
    }

    /// Exact 68-byte `DATA_CMD_WR_SH_MEM_EP_DATA_BUFFER_V2` matching Moto `audio_transport.c:1015`.
    pub fn build_pcm_write(out: &mut [u8], token: u32, iova_lsw: u32, iova_msw: u32, mem_handle: u32, bytes: u32) -> usize {
        let mut w = W::new(out);
        w.u32((68 << 8) | 0x60);
        w.u32(0x0302);
        w.u32(0x2003);
        w.u32(MIID_SHMEM_EP);
        w.u32(token);
        w.u32(GPR_OP_WR_DATA);
        w.u32(iova_lsw);
        w.u32(iova_msw);
        w.u32(mem_handle);
        w.u32(bytes);
        w.u32(0);
        w.u32(0);
        w.u32(0x10);
        w.u32(0);
        w.u32(0);
        w.u32(0);
        w.u32(0);
        w.pos
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum GprRsp {
        SpfState { state: u32 },
        Prm { op: u32, token: u32, param_id: u32, status: u32 },
        Basic { token: u32, cmd_op: u32, status: u32 },
        ShmemMap { token: u32, handle: u32 },
        WriteDone { token: u32, buf_lsw: u32, handle: u32, status: u32 },
        Other(u32),
    }

    #[inline]
    fn rd_u32(b: &[u8], word: usize) -> u32 {
        let o = word * 4;
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }

    pub fn parse_gpr_rx(pkt: &[u8]) -> Option<GprRsp> {
        if pkt.len() < 24 {
            return None;
        }
        let token = rd_u32(pkt, 4);
        let opcode = rd_u32(pkt, 5);
        Some(match opcode {
            GPR_RSP_SPF_STATE if pkt.len() >= 28 => GprRsp::SpfState { state: rd_u32(pkt, 6) },
            GPR_RSP_PRM_REQ | GPR_RSP_PRM_REL if pkt.len() >= 32 => GprRsp::Prm {
                op: opcode,
                token,
                param_id: rd_u32(pkt, 6),
                status: rd_u32(pkt, 7),
            },
            GPR_RSP_BASIC if pkt.len() >= 32 => GprRsp::Basic {
                token,
                cmd_op: rd_u32(pkt, 6),
                status: rd_u32(pkt, 7),
            },
            GPR_RSP_SHMEM_MAP if pkt.len() >= 28 => GprRsp::ShmemMap {
                token,
                handle: rd_u32(pkt, 6),
            },
            GPR_RSP_WR_DONE if pkt.len() >= 40 => GprRsp::WriteDone {
                token,
                buf_lsw: rd_u32(pkt, 6),
                handle: rd_u32(pkt, 8),
                status: rd_u32(pkt, 9),
            },
            _ => GprRsp::Other(opcode),
        })
    }
}

// ============================================================================
// Host unit tests
// ============================================================================
#[cfg(test)]
mod tests {
    use super::*;

    struct VecMem {
        buf: Vec<u8>,
        kicks: u32,
        clears: u32,
    }

    impl VecMem {
        fn new(size: usize) -> Self {
            Self { buf: vec![0u8; size], kicks: 0, clears: 0 }
        }
    }

    impl SmemMem for VecMem {
        fn len(&self) -> usize { self.buf.len() }
        fn rd8(&self, off: usize) -> u8 { self.buf[off] }
        fn wr8(&mut self, off: usize, v: u8) { self.buf[off] = v; }
        fn rd16(&self, off: usize) -> u16 { u16::from_le_bytes([self.buf[off], self.buf[off + 1]]) }
        fn wr16(&mut self, off: usize, v: u16) { self.buf[off..off + 2].copy_from_slice(&v.to_le_bytes()); }
        fn rd32(&self, off: usize) -> u32 {
            u32::from_le_bytes([self.buf[off], self.buf[off + 1], self.buf[off + 2], self.buf[off + 3]])
        }
        fn wr32(&mut self, off: usize, v: u32) { self.buf[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
    }

    impl glink::GlinkIo for VecMem {
        fn kick_ipcc(&mut self) { self.kicks += 1; }
        fn clear_ipcc(&mut self) { self.clears += 1; }
        fn fence(&self) {}
    }

    fn setup_smem_with_part(mem: &mut VecMem, part_off: usize, part_size: usize) {
        let pt = mem.len() - 4096;
        mem.wr32(pt, smem::PTABLE_MAGIC);
        mem.wr32(pt + 8, 1);
        let e = pt + 32;
        mem.wr32(e, part_off as u32);
        mem.wr32(e + 4, part_size as u32);
        mem.wr16(e + 12, smem::HOST_APPS);
        mem.wr16(e + 14, smem::HOST_ADSP);
        mem.wr32(e + 16, 64);
        mem.wr32(part_off, smem::PART_MAGIC);
        mem.wr16(part_off + 4, smem::HOST_APPS);
        mem.wr16(part_off + 6, smem::HOST_ADSP);
        mem.wr32(part_off + 8, part_size as u32);
        mem.wr32(part_off + 12, 32); // offset_free_uncached
        mem.wr32(part_off + 16, part_size as u32); // offset_free_cached
    }

    #[test]
    fn smem_partition_alloc_get_and_overflow() {
        let mut mem = VecMem::new(0x1_0000);
        setup_smem_with_part(&mut mem, 0x1000, 0x4000);
        let (poff, psiz, cl) = smem::find_partition(&mem, smem::HOST_APPS, smem::HOST_ADSP).unwrap();
        assert_eq!((poff, psiz, cl), (0x1000, 0x4000, 64));

        let (d_off, d_len) = smem::alloc_private_item(&mut mem, poff, psiz, cl, 478, 32, || {}).unwrap();
        assert_eq!(d_len, 32);
        mem.wr32(d_off, 0x1234_5678);
        assert_eq!(smem::get_private_item(&mem, poff, psiz, cl, 478), Some((d_off, 32)));
        assert_eq!(mem.rd32(d_off), 0x1234_5678);

        // Re-allocating existing item returns it idempotently.
        assert_eq!(smem::alloc_private_item(&mut mem, poff, psiz, cl, 478, 32, || {}), Ok((d_off, 32)));
        // Overflow rejected cleanly.
        assert!(smem::alloc_private_item(&mut mem, poff, psiz, cl, 479, 0x8000, || {}).is_err());

        // Corrupt canary stops walk safely.
        mem.wr16(poff + 32, 0xbeef);
        assert_eq!(smem::get_private_item(&mem, poff, psiz, cl, 478), None);
    }

    #[test]
    fn glink_handshake_wrap_and_reassembly() {
        let mut mem = VecMem::new(0x1_0000);
        let desc = 0x1000usize;
        let tx = 0x1100usize;
        let rx = 0x1300usize;
        let flen = 512usize;
        let mut g = glink::Glink::new(desc, tx, flen, rx, flen);

        // First poll sends VERSION.
        let mut got = Vec::<(u16, Vec<u8>)>::new();
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert!(g.ver_sent && !g.ver_ok);
        assert_eq!(mem.rd16(tx), glink::CMD_VERSION);

        // Inject VERSION_ACK, OPEN("PMIC_RTR_ADSP_APPS"), INTENT, OPEN_ACK, and fragmented TX_DATA/CONT.
        let mut rx_head = 0usize;
        let push_rx = |m: &mut VecMem, head: &mut usize, cmd: u16, p1: u16, p2: u32, data: &[u8]| {
            let mut f = vec![0u8; (8 + data.len() + 7) & !7];
            f[0..2].copy_from_slice(&cmd.to_le_bytes());
            f[2..4].copy_from_slice(&p1.to_le_bytes());
            f[4..8].copy_from_slice(&p2.to_le_bytes());
            f[8..8 + data.len()].copy_from_slice(data);
            for b in f {
                m.wr8(rx + *head, b);
                *head = (*head + 1) % flen;
            }
            m.wr32(desc + 12, *head as u32);
        };

        push_rx(&mut mem, &mut rx_head, glink::CMD_VERSION_ACK, 1, glink::GLINK_FEATURE_INTENT_REUSE, &[]);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert!(g.ver_ok && g.reuse_ok && g.pmic.local_open && g.ipcrtr.local_open);

        push_rx(&mut mem, &mut rx_head, glink::CMD_OPEN_ACK, glink::CH_PMIC_RTR, 0, &[]);
        let name = b"PMIC_RTR_ADSP_APPS\0";
        push_rx(&mut mem, &mut rx_head, glink::CMD_OPEN, 7, name.len() as u32, name);
        let mut intent_body = [0u8; 8];
        intent_body[0..4].copy_from_slice(&1024u32.to_le_bytes());
        intent_body[4..8].copy_from_slice(&42u32.to_le_bytes());
        push_rx(&mut mem, &mut rx_head, glink::CMD_INTENT, 7, 1, &intent_body);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert!(g.pmic.ready_for_tx());

        // Inject a fragmented 24-byte battmgr response (12 + 12 bytes) wrapping the 256 B FIFO.
        let mut resp = [0u8; 24];
        resp[0..4].copy_from_slice(&battmgr::MSG_OWNER_BC.to_le_bytes());
        resp[4..8].copy_from_slice(&battmgr::MSG_TYPE_REQ_RESP.to_le_bytes());
        resp[8..12].copy_from_slice(&battmgr::BC_BATTERY_STATUS_GET.to_le_bytes());
        resp[12..16].copy_from_slice(&battmgr::BATT_CAPACITY.to_le_bytes());
        resp[16..20].copy_from_slice(&8100u32.to_le_bytes());

        let mut c1 = [0u8; 20];
        c1[0..4].copy_from_slice(&12u32.to_le_bytes());
        c1[4..8].copy_from_slice(&12u32.to_le_bytes());
        c1[8..20].copy_from_slice(&resp[..12]);
        push_rx(&mut mem, &mut rx_head, glink::CMD_TX_DATA, 7, 1, &c1);

        let mut c2 = [0u8; 20];
        c2[0..4].copy_from_slice(&12u32.to_le_bytes());
        c2[4..8].copy_from_slice(&0u32.to_le_bytes());
        c2[8..20].copy_from_slice(&resp[12..24]);
        push_rx(&mut mem, &mut rx_head, glink::CMD_TX_DATA_CONT, 7, 1, &c2);

        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, glink::CH_PMIC_RTR);
        assert_eq!(got[0].1.as_slice(), &resp);

        // Verify TX RX_DONE_REUSE frame emitted by us used lcid (1), not rcid (7).
        let tx_head = mem.rd32(desc + 4) as usize;
        let last_off = (tx_head + flen - 8) % flen;
        assert_eq!(mem.rd16(tx + last_off), glink::CMD_RX_DONE_REUSE);
        assert_eq!(mem.rd16(tx + last_off + 2), glink::CH_PMIC_RTR);
        assert_eq!(mem.rd32(tx + last_off + 4), 1);

        // Verify remote intent reuse on RX CMD_RX_DONE_REUSE.
        let notify = battmgr::build_set_notify_req();
        assert_eq!(u32::from_le_bytes([notify[4], notify[5], notify[6], notify[7]]), battmgr::MSG_TYPE_NOTIFY);
        assert!(g.send_data(&mut mem, glink::CH_PMIC_RTR, &notify));
        assert_eq!(g.pmic.free_intent_count(), 0);
        push_rx(&mut mem, &mut rx_head, glink::CMD_RX_DONE_REUSE, 7, 42, &[]);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert_eq!(g.pmic.free_intent_count(), 1);
        assert!(g.send_data(&mut mem, glink::CH_PMIC_RTR, &notify));
    }

    #[test]
    fn battmgr_decode_and_charge_words() {
        let req = battmgr::build_get_prop(battmgr::BC_BATTERY_STATUS_GET, battmgr::BATT_CAPACITY);
        assert_eq!(u32::from_le_bytes([req[0], req[1], req[2], req[3]]), battmgr::MSG_OWNER_BC);
        assert_eq!(u32::from_le_bytes([req[8], req[9], req[10], req[11]]), battmgr::BC_BATTERY_STATUS_GET);
        assert_eq!(u32::from_le_bytes([req[16], req[17], req[18], req[19]]), battmgr::BATT_CAPACITY);

        assert_eq!(battmgr::decode_capacity(8100), 81);
        assert_eq!(battmgr::decode_capacity(81), 81);
        assert_eq!(battmgr::decode_volt_mv(4_156_000), 4156);
        assert_eq!(battmgr::decode_volt_mv(4156), 4156);
        assert_eq!(battmgr::decode_curr_ma((-450_000i32) as u32), -450);
        assert_eq!(battmgr::decode_temp_mc(3420), 34_200);
        assert_eq!(battmgr::decode_temp_mc(342), 34_200);

        let w = battmgr::to_charge_words(1, true, 500, 4156, 300);
        assert_eq!(w[0] & 0xf, 2); // STATE_CHARGING
        assert_eq!((w[0] >> 4) & 0xf, 1); // Source::Usb
        assert_eq!((w[0] >> 12) & 0xff, 5); // 500 mA / 100
        assert_eq!(w[1] & 0xffff, 4156);
    }

    #[test]
    fn qrtr_hello_and_new_server() {
        let h = qrtr::build_hello(1);
        assert_eq!(h.len(), 56);
        assert_eq!(u32::from_le_bytes([h[0], h[1], h[2], h[3]]), 1);
        assert_eq!(u32::from_le_bytes([h[4], h[5], h[6], h[7]]), qrtr::QRTR_TYPE_HELLO);

        let mut ns = [0u8; 56];
        ns[0..4].copy_from_slice(&1u32.to_le_bytes());
        ns[4..8].copy_from_slice(&qrtr::QRTR_TYPE_NEW_SERVER.to_le_bytes());
        ns[20..24].copy_from_slice(&20u32.to_le_bytes());
        ns[32..36].copy_from_slice(&qrtr::QRTR_TYPE_NEW_SERVER.to_le_bytes());
        ns[36..40].copy_from_slice(&qrtr::SNS_CLIENT_SVC.to_le_bytes());
        ns[40..44].copy_from_slice(&0x101u32.to_le_bytes());
        ns[44..48].copy_from_slice(&5u32.to_le_bytes());
        ns[48..52].copy_from_slice(&0x4002u32.to_le_bytes());
        assert_eq!(qrtr::parse_new_server(&ns), Some((0x190, 0x101, 5, 0x4002)));
    }

    #[test]
    fn glink_three_channel_fastrpc_and_4k_rx() {
        let mut mem = VecMem::new(0x1_0000);
        let desc = 0x1000usize;
        let tx = 0x1100usize;
        let rx = 0x2000usize;
        let flen = 0x3000usize;
        let mut g = glink::Glink::new(desc, tx, flen, rx, flen);
        let mut got = Vec::<(u16, Vec<u8>)>::new();

        let mut rx_head = 0usize;
        let push_rx = |m: &mut VecMem, head: &mut usize, cmd: u16, p1: u16, p2: u32, data: &[u8]| {
            let mut f = vec![0u8; (8 + data.len() + 7) & !7];
            f[0..2].copy_from_slice(&cmd.to_le_bytes());
            f[2..4].copy_from_slice(&p1.to_le_bytes());
            f[4..8].copy_from_slice(&p2.to_le_bytes());
            f[8..8 + data.len()].copy_from_slice(data);
            for b in f {
                m.wr8(rx + *head, b);
                *head = (*head + 1) % flen;
            }
            m.wr32(desc + 12, *head as u32);
        };

        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        push_rx(&mut mem, &mut rx_head, glink::CMD_VERSION_ACK, 1, glink::GLINK_FEATURE_INTENT_REUSE, &[]);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert!(g.pmic.local_open && g.ipcrtr.local_open && g.fastrpc.local_open);

        push_rx(&mut mem, &mut rx_head, glink::CMD_OPEN_ACK, glink::CH_FASTRPC, 0, &[]);
        let fname = b"fastrpcglink-apps-dsp\0";
        push_rx(&mut mem, &mut rx_head, glink::CMD_OPEN, 9, fname.len() as u32, fname);
        let mut ib = [0u8; 8];
        ib[0..4].copy_from_slice(&256u32.to_le_bytes());
        ib[4..8].copy_from_slice(&77u32.to_le_bytes());
        push_rx(&mut mem, &mut rx_head, glink::CMD_INTENT, 9, 1, &ib);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert!(g.fastrpc.ready_for_tx() && g.fastrpc.intents_sent);
        let msg = [0xaau8; 40];
        assert!(g.send_data(&mut mem, glink::CH_FASTRPC, &msg));

        // 4096-byte jumbo RX delivery on IPCRTR via pre-advertised intent 105.
        push_rx(&mut mem, &mut rx_head, glink::CMD_OPEN_ACK, glink::CH_IPCRTR, 0, &[]);
        let iname = b"IPCRTR\0";
        push_rx(&mut mem, &mut rx_head, glink::CMD_OPEN, 8, iname.len() as u32, iname);
        let mut jumbo = vec![0u8; 8 + 3000];
        jumbo[0..4].copy_from_slice(&3000u32.to_le_bytes());
        jumbo[4..8].copy_from_slice(&0u32.to_le_bytes());
        for i in 0..3000 {
            jumbo[8 + i] = (i & 0xff) as u8;
        }
        push_rx(&mut mem, &mut rx_head, glink::CMD_TX_DATA, 8, 105, &jumbo);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, glink::CH_IPCRTR);
        assert_eq!(got[0].1.len(), 3000);
        assert_eq!(got[0].1[2999], (2999 & 0xff) as u8);
    }

    #[test]
    fn qrtr_data_and_resume_tx_codec() {
        let mut buf = [0u8; 128];
        let payload = [1u8, 2, 3, 4, 5];
        let n = qrtr::build_packet(&mut buf, qrtr::QRTR_TYPE_DATA, 1, 0x5001, 5, 20, &payload).unwrap();
        assert_eq!(n, 40); // 32 + align4(5)
        let h = qrtr::parse_header(&buf[..n]).unwrap();
        assert_eq!(h.qtype, qrtr::QRTR_TYPE_DATA);
        assert_eq!(h.src_node, 1);
        assert_eq!(h.src_port, 0x5001);
        assert_eq!(h.dst_node, 5);
        assert_eq!(h.dst_port, 20);
        assert_eq!(h.payload, &payload);

        let mut rbuf = [0u8; 52];
        let rn = qrtr::build_resume_tx(&mut rbuf, 1, 0x5003, 5, 20);
        assert_eq!(rn, 52);
        let rh = qrtr::parse_header(&rbuf[..rn]).unwrap();
        assert_eq!(rh.qtype, qrtr::QRTR_TYPE_RESUME_TX);
        assert_eq!(u32::from_le_bytes([rh.payload[0], rh.payload[1], rh.payload[2], rh.payload[3]]), 7);
        assert_eq!(u32::from_le_bytes([rh.payload[4], rh.payload[5], rh.payload[6], rh.payload[7]]), 1);
        assert_eq!(u32::from_le_bytes([rh.payload[8], rh.payload[9], rh.payload[10], rh.payload[11]]), 0x5003);
    }

    #[test]
    fn gpr_builders_and_response_parser() {
        let mut b = [0u8; 512];
        let n = gpr::build_get_spf_state(&mut b, 1);
        assert_eq!(n, 24);
        assert_eq!(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), (24 << 8) | 0x60);
        assert_eq!(u32::from_le_bytes([b[8], b[9], b[10], b[11]]), 3);
        assert_eq!(u32::from_le_bytes([b[12], b[13], b[14], b[15]]), 1);
        assert_eq!(u32::from_le_bytes([b[20], b[21], b[22], b[23]]), 0x0100_1021);

        let n = gpr::build_prm_hw_core(&mut b, 2, gpr::HW_CORE_LPASS, true);
        assert_eq!(n, 40 + 24 + 16);
        assert_eq!(u32::from_le_bytes([b[8], b[9], b[10], b[11]]), 7);
        assert_eq!(u32::from_le_bytes([b[12], b[13], b[14], b[15]]), 2);

        let n = gpr::build_prm_mi2s_clk(&mut b, 3, gpr::CLOCK_ID_SEC_MI2S_IBIT, gpr::SEC_MI2S_IBIT_HZ, true);
        assert_eq!(n, 40 + 16 + 24);
        assert_eq!(u32::from_le_bytes([b[56], b[57], b[58], b[59]]), 1);
        assert_eq!(u32::from_le_bytes([b[60], b[61], b[62], b[63]]), 0x102);
        assert_eq!(u32::from_le_bytes([b[64], b[65], b[66], b[67]]), 3_072_000);

        let n_sink = gpr::build_graph_open_i2s_sink(&mut b, 4);
        assert_eq!(n_sink % 8, 0);
        assert!(n_sink <= 512);
        let n_mfc = gpr::build_graph_open_mfc(&mut b, 5);
        assert_eq!(n_mfc % 8, 0);
        let n_str = gpr::build_graph_open_stream(&mut b, 6);
        assert_eq!(n_str % 8, 0);
        assert!(n_str <= 512);
        let n_lnk = gpr::build_graph_link(&mut b, 7);
        assert_eq!(n_lnk % 8, 0);
        let n_cfg = gpr::build_set_cfg_stream(&mut b, 8);
        assert_eq!(n_cfg % 8, 0);
        let n_i2s = gpr::build_set_cfg_i2s(&mut b, 9, 32);
        assert_eq!(n_i2s % 8, 0);
        let n_mgm = gpr::build_graph_mgmt(&mut b, 10, gpr::GPR_OP_GRAPH_PREPARE);
        assert_eq!(n_mgm, 40 + 32);
        let n_map = gpr::build_shmem_map(&mut b, 11, gpr::AUDIO_IOVA_BASE, gpr::AUDIO_IOVA_MSW, gpr::AUDIO_RING_BYTES);
        assert_eq!(n_map, 44);
        let n_wr = gpr::build_pcm_write(&mut b, 12, gpr::AUDIO_IOVA_BASE, 1, 0x1234, 4096);
        assert_eq!(n_wr, 68);
        assert_eq!(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), (68 << 8) | 0x60);
        assert_eq!(u32::from_le_bytes([b[12], b[13], b[14], b[15]]), gpr::MIID_SHMEM_EP);
        assert_eq!(u32::from_le_bytes([b[20], b[21], b[22], b[23]]), gpr::GPR_OP_WR_DATA);

        let mut r = [0u8; 28];
        r[20..24].copy_from_slice(&gpr::GPR_RSP_SPF_STATE.to_le_bytes());
        r[24..28].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(gpr::parse_gpr_rx(&r), Some(gpr::GprRsp::SpfState { state: 1 }));

        let mut wd = [0u8; 56];
        wd[16..20].copy_from_slice(&12u32.to_le_bytes());
        wd[20..24].copy_from_slice(&gpr::GPR_RSP_WR_DONE.to_le_bytes());
        wd[24..28].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        wd[32..36].copy_from_slice(&0x1234u32.to_le_bytes());
        wd[36..40].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            gpr::parse_gpr_rx(&wd),
            Some(gpr::GprRsp::WriteDone { token: 12, buf_lsw: 0x1000_0000, handle: 0x1234, status: 0 })
        );
    }

    #[test]
    fn glink_four_channel_adsp_apps() {
        let mut mem = VecMem::new(0x1_0000);
        let desc = 0x1000usize;
        let tx = 0x1100usize;
        let rx = 0x2000usize;
        let flen = 0x3000usize;
        let mut g = glink::Glink::new(desc, tx, flen, rx, flen);
        let mut got = Vec::<(u16, Vec<u8>)>::new();
        let mut rx_head = 0usize;
        let push_rx = |m: &mut VecMem, head: &mut usize, cmd: u16, p1: u16, p2: u32, data: &[u8]| {
            let mut f = vec![0u8; (8 + data.len() + 7) & !7];
            f[0..2].copy_from_slice(&cmd.to_le_bytes());
            f[2..4].copy_from_slice(&p1.to_le_bytes());
            f[4..8].copy_from_slice(&p2.to_le_bytes());
            f[8..8 + data.len()].copy_from_slice(data);
            for b in f {
                m.wr8(rx + *head, b);
                *head = (*head + 1) % flen;
            }
            m.wr32(desc + 12, *head as u32);
        };
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        push_rx(&mut mem, &mut rx_head, glink::CMD_VERSION_ACK, 1, glink::GLINK_FEATURE_INTENT_REUSE, &[]);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert!(g.audio.local_open);

        push_rx(&mut mem, &mut rx_head, glink::CMD_OPEN_ACK, glink::CH_ADSP_APPS, 0, &[]);
        let aname = b"adsp_apps\0";
        push_rx(&mut mem, &mut rx_head, glink::CMD_OPEN, 11, aname.len() as u32, aname);
        let mut ib = [0u8; 8];
        ib[0..4].copy_from_slice(&512u32.to_le_bytes());
        ib[4..8].copy_from_slice(&91u32.to_le_bytes());
        push_rx(&mut mem, &mut rx_head, glink::CMD_INTENT, 11, 1, &ib);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert!(g.audio.ready_for_tx() && g.audio.intents_sent);

        let mut spf_rsp = vec![0u8; 8 + 28];
        spf_rsp[0..4].copy_from_slice(&28u32.to_le_bytes());
        spf_rsp[28..32].copy_from_slice(&gpr::GPR_RSP_SPF_STATE.to_le_bytes());
        spf_rsp[32..36].copy_from_slice(&1u32.to_le_bytes());
        push_rx(&mut mem, &mut rx_head, glink::CMD_TX_DATA, 11, 401, &spf_rsp);
        g.poll(&mut mem, |l, d| got.push((l, d.to_vec())));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, glink::CH_ADSP_APPS);
        assert_eq!(gpr::parse_gpr_rx(&got[0].1), Some(gpr::GprRsp::SpfState { state: 1 }));

        // Verify 32-slot capacity + smallest-free-slot eviction keeps large intents.
        let mut ch = glink::ChannelState::new(glink::CH_ADSP_APPS);
        for i in 1..=36u32 {
            ch.push_intent(i, 128);
        }
        assert_eq!(ch.valid_intent_count(), 32);
        assert_eq!(ch.max_free_intent_size(), 128);
        ch.push_intent(99, 512);
        assert_eq!(ch.valid_intent_count(), 32);
        assert_eq!(ch.max_free_intent_size(), 512);
        assert_eq!(ch.acquire_intent_for(384), Some(99));
    }
}
