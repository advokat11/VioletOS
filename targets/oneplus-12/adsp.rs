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
    pub const NAME_PMIC_RTR: &[u8] = b"PMIC_RTR_ADSP_APPS";
    pub const NAME_IPCRTR: &[u8] = b"IPCRTR";

    pub const MAX_RX_PKT: usize = 2048;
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
        pub rintents: [RemoteIntent; 16],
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
                rintents: [RemoteIntent { id: 0, size: 0, in_use: false, valid: false }; 16],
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
                next_local_iid: 200,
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
                next_local_iid: 200,
                rx_tmp: [0u8; MAX_RX_PKT + 16],
                rx_pkt_buf: [0u8; MAX_RX_PKT],
                tx_body: [0u8; 8 + MAX_RX_PKT],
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
            self.pmic.lcid = CH_PMIC_RTR;
            self.pmic.rcid = 0;
            self.pmic.local_open = false;
            self.pmic.local_acked = false;
            self.pmic.remote_open = false;
            self.pmic.intents_sent = false;
            self.pmic.intent_req_inflight = false;
            self.pmic.clear_intents();
            self.pmic.rx_len = 0;
            self.pmic.rx_expected_left = 0;
            self.pmic.rx_active_liid = 0;
            self.ipcrtr.lcid = CH_IPCRTR;
            self.ipcrtr.rcid = 0;
            self.ipcrtr.local_open = false;
            self.ipcrtr.local_acked = false;
            self.ipcrtr.remote_open = false;
            self.ipcrtr.intents_sent = false;
            self.ipcrtr.intent_req_inflight = false;
            self.ipcrtr.clear_intents();
            self.ipcrtr.rx_len = 0;
            self.ipcrtr.rx_expected_left = 0;
            self.ipcrtr.rx_active_liid = 0;
            self.next_local_iid = 200;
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
                if lcid == CH_PMIC_RTR {
                    self.pmic.local_open = true;
                } else if lcid == CH_IPCRTR {
                    self.ipcrtr.local_open = true;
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
                if lcid == CH_PMIC_RTR {
                    self.pmic.intent_req_inflight = true;
                } else if lcid == CH_IPCRTR {
                    self.ipcrtr.intent_req_inflight = true;
                }
            }
            ok
        }

        pub fn send_data<I: GlinkIo>(&mut self, io: &mut I, lcid: u16, payload: &[u8]) -> bool {
            let riid = {
                let ch = if lcid == CH_PMIC_RTR { &mut self.pmic } else { &mut self.ipcrtr };
                if !ch.is_open() {
                    return false;
                }
                match ch.acquire_intent_for(payload.len()) {
                    Some(id) => id,
                    None => {
                        if !ch.intent_req_inflight {
                            let _ = self.request_remote_intent(io, lcid, payload.len().max(256) as u32);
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
                let ch = if lcid == CH_PMIC_RTR { &mut self.pmic } else { &mut self.ipcrtr };
                ch.release_intent(riid, true);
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
            let base = if lcid == CH_PMIC_RTR { 1u32 } else { 101u32 };
            let mut sent = true;
            for i in 0..4u32 {
                if !self.advertise_intent(io, lcid, MAX_RX_PKT as u32, base + i) {
                    sent = false;
                    break;
                }
            }
            if sent {
                if lcid == CH_PMIC_RTR {
                    self.pmic.intents_sent = true;
                } else {
                    self.ipcrtr.intents_sent = true;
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
                        }
                    }
                    CMD_OPEN_ACK => {
                        if p1 == CH_PMIC_RTR {
                            self.pmic.local_acked = true;
                        } else if p1 == CH_IPCRTR {
                            self.ipcrtr.local_acked = true;
                        }
                    }
                    CMD_INTENT => {
                        let count = (p2 as usize).min(copy_len / 8);
                        let ch_opt = if self.pmic.remote_open && p1 == self.pmic.rcid {
                            Some(&mut self.pmic)
                        } else if self.ipcrtr.remote_open && p1 == self.ipcrtr.rcid {
                            Some(&mut self.ipcrtr)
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
                        let lcid_opt = if self.pmic.remote_open && p1 == self.pmic.rcid {
                            Some(CH_PMIC_RTR)
                        } else if self.ipcrtr.remote_open && p1 == self.ipcrtr.rcid {
                            Some(CH_IPCRTR)
                        } else {
                            None
                        };
                        if let Some(lcid) = lcid_opt {
                            let iid = self.next_local_iid;
                            self.next_local_iid = self.next_local_iid.wrapping_add(1);
                            let _ = self.advertise_intent(io, lcid, req_sz, iid);
                            let _ = self.tx_frame(io, CMD_INTENT_REQ_ACK, lcid, 1, &[]);
                        }
                    }
                    CMD_INTENT_REQ_ACK => {
                        if (self.pmic.remote_open && p1 == self.pmic.rcid) || p1 == CH_PMIC_RTR {
                            self.pmic.intent_req_inflight = false;
                        } else if (self.ipcrtr.remote_open && p1 == self.ipcrtr.rcid) || p1 == CH_IPCRTR {
                            self.ipcrtr.intent_req_inflight = false;
                        }
                    }
                    CMD_RX_DONE | CMD_RX_DONE_REUSE => {
                        let reuse = cmd == CMD_RX_DONE_REUSE;
                        if self.pmic.remote_open && p1 == self.pmic.rcid {
                            self.pmic.release_intent(p2, reuse);
                        } else if self.ipcrtr.remote_open && p1 == self.ipcrtr.rcid {
                            self.ipcrtr.release_intent(p2, reuse);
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
                            let src = if lcid == CH_PMIC_RTR { &self.pmic.rx_buf } else { &self.ipcrtr.rx_buf };
                            self.rx_pkt_buf[..dlen].copy_from_slice(&src[..dlen]);
                            if lcid == CH_PMIC_RTR {
                                self.pmic.rx_len = 0;
                            } else {
                                self.ipcrtr.rx_len = 0;
                            }
                            let is_pre_intent = (1..=4).contains(&liid) || (101..=104).contains(&liid);
                            if is_pre_intent && self.reuse_ok {
                                let _ = self.tx_frame(io, CMD_RX_DONE_REUSE, lcid, liid, &[]);
                            } else {
                                let _ = self.tx_frame(io, CMD_RX_DONE, lcid, liid, &[]);
                                if is_pre_intent {
                                    let _ = self.advertise_intent(io, lcid, MAX_RX_PKT as u32, liid);
                                }
                            }
                            on_msg(lcid, &self.rx_pkt_buf[..dlen]);
                        }
                    }
                    CMD_CLOSE => {
                        let _ = self.tx_frame(io, CMD_CLOSE_ACK, p1, 0, &[]);
                        if self.pmic.remote_open && p1 == self.pmic.rcid {
                            self.pmic.remote_open = false;
                        } else if self.ipcrtr.remote_open && p1 == self.ipcrtr.rcid {
                            self.ipcrtr.remote_open = false;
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
                if self.pmic.local_acked && !self.pmic.intents_sent {
                    self.send_rx_intents_if_needed(io, CH_PMIC_RTR);
                }
                if self.ipcrtr.local_acked && !self.ipcrtr.intents_sent {
                    self.send_rx_intents_if_needed(io, CH_IPCRTR);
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

/// Minimal QRTR v1 control packet builder/parser for `IPCRTR` service discovery.
pub mod qrtr {
    pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
    pub const QRTR_TYPE_HELLO: u32 = 2;
    pub const QRTR_PORT_CTRL: u32 = 0xfffe;
    pub const SNS_CLIENT_SVC: u32 = 0x190;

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

    /// Parse a QRTR v1 `NEW_SERVER` packet into `(service, instance, node, port)`.
    pub fn parse_new_server(pkt: &[u8]) -> Option<(u32, u32, u32, u32)> {
        if pkt.len() < 52 {
            return None;
        }
        let ver = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        let ptype = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        if ver != 1 || ptype != QRTR_TYPE_NEW_SERVER {
            return None;
        }
        let cmd = u32::from_le_bytes([pkt[32], pkt[33], pkt[34], pkt[35]]);
        if cmd != QRTR_TYPE_NEW_SERVER {
            return None;
        }
        let service = u32::from_le_bytes([pkt[36], pkt[37], pkt[38], pkt[39]]);
        let instance = u32::from_le_bytes([pkt[40], pkt[41], pkt[42], pkt[43]]);
        let node = u32::from_le_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]);
        let port = u32::from_le_bytes([pkt[48], pkt[49], pkt[50], pkt[51]]);
        Some((service, instance, node, port))
    }
}

// ============================================================================
// Device runtime (POWER service)
// ============================================================================
#[cfg(not(test))]
mod rt {
    use super::*;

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
        sns_node: u32,
        sns_port: u32,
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
        sns_node: 0,
        sns_port: 0,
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
        static mut BATT_MSGS: [battmgr::ParsedMsg; 8] = [battmgr::ParsedMsg::Other; 8];
        static mut QRTR_NEW: [(u32, u32, u32, u32); 4] = [(0, 0, 0, 0); 4];
        let batt_msgs: &mut [battmgr::ParsedMsg; 8] = unsafe { &mut *core::ptr::addr_of_mut!(BATT_MSGS) };
        let qrtr_new: &mut [(u32, u32, u32, u32); 4] = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_NEW) };
        let mut qrtr_n = 0usize;
        let mut batt_n = 0usize;

        g.poll(&mut io, |lcid, payload| {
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
                if let Some(ns) = qrtr::parse_new_server(payload) {
                    if qrtr_n < qrtr_new.len() {
                        qrtr_new[qrtr_n] = ns;
                        qrtr_n += 1;
                    }
                }
            }
        });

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

        for i in 0..qrtr_n {
            let (svc, _inst, node, port) = qrtr_new[i];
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
            }
        }

        // Recover if an intent request got dropped while free_intent_count() == 0.
        if g.pmic.intent_req_inflight && g.pmic.free_intent_count() == 0 {
            if now_ms.wrapping_sub(st.last_ireq_ms) >= 2000 {
                g.pmic.intent_req_inflight = false;
                st.last_ireq_ms = now_ms;
            }
        } else {
            st.last_ireq_ms = now_ms;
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
            let hello = qrtr::build_hello(1);
            if g.send_data(&mut io, glink::CH_IPCRTR, &hello) {
                st.hello_sent = true;
            }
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

    pub fn charge_words() -> [u32; 2] {
        let st = unsafe { &*core::ptr::addr_of!(STATE) };
        if !st.batt_valid {
            return [0, 0];
        }
        battmgr::to_charge_words(st.batt_status, st.usb_online, st.usb_ma, st.volt_mv, st.curr_ma)
    }
}

#[cfg(not(test))]
pub use rt::{battery_percent, battery_reading_full, charge_words, init, poll};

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
        let rx = 0x1200usize;
        let flen = 256usize;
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
        ns[32..36].copy_from_slice(&qrtr::QRTR_TYPE_NEW_SERVER.to_le_bytes());
        ns[36..40].copy_from_slice(&qrtr::SNS_CLIENT_SVC.to_le_bytes());
        ns[40..44].copy_from_slice(&0x101u32.to_le_bytes());
        ns[44..48].copy_from_slice(&5u32.to_le_bytes());
        ns[48..52].copy_from_slice(&0x4002u32.to_le_bytes());
        assert_eq!(qrtr::parse_new_server(&ns), Some((0x190, 0x101, 5, 0x4002)));
    }
}
