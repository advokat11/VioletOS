//! OnePlus 12 (SM8650 / "waffle") Modem MPSS SMEM host (0, 1) + GLINK v1 (`IPCRTR`)
//! + QRTR v1 service/lookup discovery running inside `services/radio`.
//!
//! Concurrency invariant: `POWER` owns `IPCC_REG_RECV_ID` (`+0x10`) / `CLEAR` (`+0x1c`)
//! for ADSP; this module NEVER reads or clears IPCC RX registers. It ONLY writes the
//! write-only doorbell `IPCC_REG_SEND_ID` (`+0x0c`) for MPSS client `2`, and polls
//! SMEM partition `(0, 1)` FIFO head/tail pointers directly in uncached SMEM.
#![allow(dead_code)]

pub const SMEM_SIZE: usize = 0x0020_0000;
pub const PTABLE_MAGIC: u32 = 0x434f_5424; // "$TOC"
pub const PART_MAGIC: u32 = 0x5452_5024;   // "$PRT"
pub const PRIVATE_CANARY: u16 = 0xa5a5;
pub const HOST_APPS: u16 = 0;
pub const HOST_MPSS: u16 = 1;

pub const ITEM_SMP2P_MPSS_RX: u16 = 435; // 0x1b3 (MPSS -> AP)
pub const ITEM_GLINK_DESC: u16 = 478;
pub const ITEM_GLINK_TX_FIFO: u16 = 479;
pub const ITEM_GLINK_RX_FIFO: u16 = 480;

pub const IPCC_REG_SEND_ID: usize = 0x0c;
pub const IPCC_CLIENT_MPSS: u32 = 2;
pub const IPCC_SIGNAL_GLINK_SMEM: u32 = 0;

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

pub const CH_IPCRTR: u16 = 1;
pub const NAME_IPCRTR: &[u8] = b"IPCRTR";
pub const MAX_RX_PKT: usize = 4096;
const FIFO_FULL_RESERVE: usize = 8;
const TX_BLOCKED_RESERVE: usize = 8;

pub const QRTR_TYPE_DATA: u32 = 1;
pub const QRTR_TYPE_HELLO: u32 = 2;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_RESUME_TX: u32 = 7;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_PORT_CTRL: u32 = 0xfffe;
pub const LOCAL_QRTR_NODE: u32 = 1;

// Well-known Qualcomm QMI service IDs tracked in known_svc_mask (MPSS_DIAG[75]).
pub const QMI_SVC_WDS: u32 = 0x01;
pub const QMI_SVC_DMS: u32 = 0x02;
pub const QMI_SVC_NAS: u32 = 0x03;
pub const QMI_SVC_VOICE: u32 = 0x09;
pub const QMI_SVC_UIM: u32 = 0x0b;
pub const QMI_SVC_RMTFS: u32 = 0x0e;
pub const QMI_SVC_LOC: u32 = 0x10;
pub const QMI_SVC_TIME: u32 = 0x18;
pub const QMI_SVC_MEMSHARE: u32 = 0x22;
pub const QMI_SVC_PDC: u32 = 0x24;
pub const QMI_SVC_SSCTL: u32 = 0x2b;

pub trait MpssIo {
    fn len(&self) -> usize;
    fn rd8(&self, off: usize) -> u8;
    fn wr8(&mut self, off: usize, v: u8);
    fn rd16(&self, off: usize) -> u16;
    fn rd32(&self, off: usize) -> u32;
    fn wr32(&mut self, off: usize, v: u32);
    fn kick_ipcc(&mut self);
    fn fence(&self);
}

#[inline]
fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

pub fn find_partition<I: MpssIo>(io: &I, host_a: u16, host_b: u16) -> Option<(usize, usize, usize)> {
    let mlen = io.len();
    if mlen < 4096 {
        return None;
    }
    let pt = mlen - 4096;
    if io.rd32(pt) != PTABLE_MAGIC {
        return None;
    }
    let num = io.rd32(pt + 8) as usize;
    if num > 64 {
        return None;
    }
    for i in 0..num {
        let e = pt + 32 + i * 48;
        if e + 48 > mlen {
            break;
        }
        let off = io.rd32(e) as usize;
        let size = io.rd32(e + 4) as usize;
        let h0 = io.rd16(e + 12);
        let h1 = io.rd16(e + 14);
        let cl = (io.rd32(e + 16) as usize).max(32);
        let match_hosts = (h0 == host_a && h1 == host_b) || (h0 == host_b && h1 == host_a);
        if match_hosts && size >= 32 && off.checked_add(size).is_some_and(|end| end <= mlen) {
            if io.rd32(off) == PART_MAGIC {
                return Some((off, size, cl));
            }
        }
    }
    None
}

pub fn get_private_item<I: MpssIo>(
    io: &I,
    part_off: usize,
    part_size: usize,
    cacheline: usize,
    item: u16,
) -> Option<(usize, usize)> {
    if part_size < 32 || part_off.checked_add(part_size).is_none_or(|e| e > io.len()) {
        return None;
    }
    if io.rd32(part_off) != PART_MAGIC {
        return None;
    }
    let free_uncached = io.rd32(part_off + 12) as usize;
    let free_cached = io.rd32(part_off + 16) as usize;
    if free_uncached < 32 || free_uncached > part_size || free_cached > part_size || free_uncached > free_cached {
        return None;
    }
    let mut cur = part_off + 32;
    let uncached_end = part_off + free_uncached;
    while cur + 16 <= uncached_end {
        if io.rd16(cur) != PRIVATE_CANARY {
            break;
        }
        let it = io.rd16(cur + 2);
        let sz = io.rd32(cur + 4) as usize;
        let pad_data = io.rd16(cur + 8) as usize;
        let pad_hdr = io.rd16(cur + 10) as usize;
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
    let cl = cacheline.max(16);
    let hdr_sz = align_up(16, cl);
    let cached_limit = part_off + free_cached;
    if part_size >= hdr_sz {
        let mut cur_c = part_off + part_size - hdr_sz;
        while cur_c >= cached_limit && cur_c >= part_off + 32 {
            if io.rd16(cur_c) != PRIVATE_CANARY {
                break;
            }
            let it = io.rd16(cur_c + 2);
            let sz = io.rd32(cur_c + 4) as usize;
            let pad_data = io.rd16(cur_c + 8) as usize;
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

#[derive(Clone, Copy)]
struct RemoteIntent {
    id: u32,
    size: u32,
    in_use: bool,
    valid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrtrService {
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

impl QrtrService {
    pub const fn empty() -> Self {
        Self { service: 0, instance: 0, node: 0, port: 0 }
    }
}

pub fn build_qrtr_hello(local_node: u32) -> [u8; 56] {
    let mut p = [0u8; 56];
    p[0..4].copy_from_slice(&1u32.to_le_bytes());
    p[4..8].copy_from_slice(&QRTR_TYPE_HELLO.to_le_bytes());
    p[8..12].copy_from_slice(&local_node.to_le_bytes());
    p[12..16].copy_from_slice(&QRTR_PORT_CTRL.to_le_bytes());
    p[20..24].copy_from_slice(&24u32.to_le_bytes());
    p[24..28].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    p[28..32].copy_from_slice(&QRTR_PORT_CTRL.to_le_bytes());
    p[32..36].copy_from_slice(&QRTR_TYPE_HELLO.to_le_bytes());
    p
}

pub fn build_qrtr_resume_tx(src_node: u32, local_port: u32, dst_node: u32, dst_port: u32) -> [u8; 52] {
    let mut p = [0u8; 52];
    p[0..4].copy_from_slice(&1u32.to_le_bytes());
    p[4..8].copy_from_slice(&QRTR_TYPE_RESUME_TX.to_le_bytes());
    p[8..12].copy_from_slice(&src_node.to_le_bytes());
    p[12..16].copy_from_slice(&local_port.to_le_bytes());
    p[20..24].copy_from_slice(&20u32.to_le_bytes());
    p[24..28].copy_from_slice(&dst_node.to_le_bytes());
    p[28..32].copy_from_slice(&dst_port.to_le_bytes());
    p[32..36].copy_from_slice(&QRTR_TYPE_RESUME_TX.to_le_bytes());
    p[36..40].copy_from_slice(&src_node.to_le_bytes());
    p[40..44].copy_from_slice(&local_port.to_le_bytes());
    p
}

#[inline]
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn known_service_bit(svc: u32) -> u32 {
    match svc {
        QMI_SVC_RMTFS => 1 << 0,
        QMI_SVC_DMS => 1 << 1,
        QMI_SVC_NAS => 1 << 2,
        QMI_SVC_UIM => 1 << 3,
        QMI_SVC_LOC => 1 << 4,
        QMI_SVC_WDS => 1 << 5,
        QMI_SVC_VOICE => 1 << 6,
        QMI_SVC_SSCTL => 1 << 7,
        QMI_SVC_TIME => 1 << 8,
        QMI_SVC_MEMSHARE => 1 << 9,
        QMI_SVC_PDC => 1 << 10,
        _ => 0,
    }
}

pub struct MpssLink {
    pub attached: bool,
    pub part_off: usize,
    pub part_size: usize,
    pub cacheline: usize,
    pub desc_off: usize,
    pub tx_fifo_off: usize,
    pub tx_fifo_len: usize,
    pub rx_fifo_off: usize,
    pub rx_fifo_len: usize,

    pub ver_sent: bool,
    pub ver_ok: bool,
    pub reuse_ok: bool,
    pub local_open: bool,
    pub local_acked: bool,
    pub remote_open: bool,
    pub rcid: u16,
    pub intents_sent: bool,
    pub intent_req_inflight: bool,
    pub hello_sent: bool,

    pub rx_packets: u32,
    pub tx_packets: u32,
    pub rx_bytes: u32,
    pub qrtr_rx_pkts: u32,
    pub qrtr_hello_rx: u32,
    pub known_svc_mask: u32,
    pub servers: [QrtrService; 32],
    pub server_count: usize,
    pub lookups: [QrtrService; 8],
    pub lookup_count: usize,
    pub smp2p_rx_val0: u32,
    pub last_err: u32,

    next_local_iid: u32,
    rintents: [RemoteIntent; 32],
    rx_buf: [u8; MAX_RX_PKT],
    rx_len: usize,
    rx_active_liid: u32,
    rx_tmp: [u8; MAX_RX_PKT + 16],
    tx_body: [u8; 8 + 256],
}

impl MpssLink {
    pub const fn new() -> Self {
        Self {
            attached: false,
            part_off: 0,
            part_size: 0,
            cacheline: 64,
            desc_off: 0,
            tx_fifo_off: 0,
            tx_fifo_len: 0,
            rx_fifo_off: 0,
            rx_fifo_len: 0,
            ver_sent: false,
            ver_ok: false,
            reuse_ok: false,
            local_open: false,
            local_acked: false,
            remote_open: false,
            rcid: 0,
            intents_sent: false,
            intent_req_inflight: false,
            hello_sent: false,
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            qrtr_rx_pkts: 0,
            qrtr_hello_rx: 0,
            known_svc_mask: 0,
            servers: [QrtrService::empty(); 32],
            server_count: 0,
            lookups: [QrtrService::empty(); 8],
            lookup_count: 0,
            smp2p_rx_val0: 0,
            last_err: 0,
            next_local_iid: 300,
            rintents: [RemoteIntent { id: 0, size: 0, in_use: false, valid: false }; 32],
            rx_buf: [0u8; MAX_RX_PKT],
            rx_len: 0,
            rx_active_liid: 0,
            rx_tmp: [0u8; MAX_RX_PKT + 16],
            tx_body: [0u8; 8 + 256],
        }
    }

    pub fn try_attach<I: MpssIo>(&mut self, io: &I) -> bool {
        if self.attached {
            return true;
        }
        let Some((poff, psize, cl)) = find_partition(io, HOST_APPS, HOST_MPSS) else {
            self.last_err = 0x101;
            return false;
        };
        let Some((desc_off, desc_sz)) = get_private_item(io, poff, psize, cl, ITEM_GLINK_DESC) else {
            self.last_err = 0x102;
            return false;
        };
        let Some((tx_off, tx_sz)) = get_private_item(io, poff, psize, cl, ITEM_GLINK_TX_FIFO) else {
            self.last_err = 0x103;
            return false;
        };
        let Some((rx_off, rx_sz)) = get_private_item(io, poff, psize, cl, ITEM_GLINK_RX_FIFO) else {
            self.last_err = 0x104;
            return false;
        };
        if desc_sz < 16 || tx_sz < 4096 || rx_sz < 4096 {
            self.last_err = 0x105;
            return false;
        }
        self.part_off = poff;
        self.part_size = psize;
        self.cacheline = cl;
        self.desc_off = desc_off;
        self.tx_fifo_off = tx_off;
        self.tx_fifo_len = tx_sz;
        self.rx_fifo_off = rx_off;
        self.rx_fifo_len = rx_sz;
        self.attached = true;
        self.last_err = 0;
        true
    }

    pub fn state_code(&self) -> u32 {
        if !self.attached {
            0
        } else if !self.ver_ok {
            1
        } else if !(self.local_acked && self.remote_open) {
            2
        } else if !self.hello_sent {
            3
        } else if self.server_count == 0 && self.lookup_count == 0 {
            4
        } else {
            5
        }
    }

    pub fn ipcrtr_state_bits(&self) -> u32 {
        (u32::from(self.local_open) << 0)
            | (u32::from(self.remote_open) << 1)
            | (u32::from(self.free_intent_count() > 0) << 2)
            | (u32::from(self.local_acked) << 3)
            | (u32::from(self.intents_sent) << 4)
            | (u32::from(self.hello_sent) << 5)
            | ((self.rcid as u32) << 16)
    }

    pub fn free_intent_count(&self) -> usize {
        let mut n = 0usize;
        for s in self.rintents.iter() {
            if s.valid && !s.in_use {
                n += 1;
            }
        }
        n
    }

    fn push_intent(&mut self, id: u32, size: u32) {
        for s in self.rintents.iter_mut() {
            if s.valid && s.id == id {
                s.size = size;
                s.in_use = false;
                self.intent_req_inflight = false;
                return;
            }
        }
        for s in self.rintents.iter_mut() {
            if !s.valid {
                *s = RemoteIntent { id, size, in_use: false, valid: true };
                self.intent_req_inflight = false;
                return;
            }
        }
    }

    fn acquire_intent_for(&mut self, need: usize) -> Option<u32> {
        let mut best: Option<usize> = None;
        let mut best_sz = u32::MAX;
        for (i, s) in self.rintents.iter().enumerate() {
            if s.valid && !s.in_use && (s.size as usize) >= need && s.size <= best_sz {
                best = Some(i);
                best_sz = s.size;
            }
        }
        if let Some(i) = best {
            self.rintents[i].in_use = true;
            Some(self.rintents[i].id)
        } else {
            None
        }
    }

    fn release_intent(&mut self, id: u32, reuse: bool) {
        for s in self.rintents.iter_mut() {
            if s.valid && s.id == id {
                s.in_use = false;
                if !reuse {
                    s.valid = false;
                }
                return;
            }
        }
    }

    fn rx_avail<I: MpssIo>(&self, io: &I) -> usize {
        if self.rx_fifo_len == 0 {
            return 0;
        }
        let tail = io.rd32(self.desc_off + 8) as usize;
        let head = io.rd32(self.desc_off + 12) as usize;
        if tail >= self.rx_fifo_len || head >= self.rx_fifo_len {
            return 0;
        }
        if head < tail { self.rx_fifo_len - tail + head } else { head - tail }
    }

    fn rx_peek<I: MpssIo>(&self, io: &I, offset: usize, out: &mut [u8]) {
        let mut tail = io.rd32(self.desc_off + 8) as usize;
        tail = (tail + offset) % self.rx_fifo_len;
        io.fence();
        for (i, b) in out.iter_mut().enumerate() {
            *b = io.rd8(self.rx_fifo_off + ((tail + i) % self.rx_fifo_len));
        }
    }

    fn rx_advance<I: MpssIo>(&self, io: &mut I, count: usize) {
        let tail = (io.rd32(self.desc_off + 8) as usize + count) % self.rx_fifo_len;
        io.fence();
        io.wr32(self.desc_off + 8, tail as u32);
        io.fence();
    }

    fn tx_avail<I: MpssIo>(&self, io: &I) -> usize {
        if self.tx_fifo_len == 0 {
            return 0;
        }
        let tail = io.rd32(self.desc_off + 0) as usize;
        let head = io.rd32(self.desc_off + 4) as usize;
        if tail >= self.tx_fifo_len || head >= self.tx_fifo_len {
            return 0;
        }
        let avail = if tail <= head { self.tx_fifo_len - head + tail } else { tail - head };
        avail.saturating_sub(FIFO_FULL_RESERVE + TX_BLOCKED_RESERVE)
    }

    fn tx_write_bytes<I: MpssIo>(&self, io: &mut I, mut head: usize, data: &[u8]) -> usize {
        for &b in data {
            io.wr8(self.tx_fifo_off + head, b);
            head += 1;
            if head >= self.tx_fifo_len {
                head = 0;
            }
        }
        head
    }

    fn tx_frame<I: MpssIo>(&mut self, io: &mut I, cmd: u16, p1: u16, p2: u32, data: &[u8]) -> bool {
        let total = (8 + data.len() + 7) & !7;
        if self.tx_avail(io) < total {
            return false;
        }
        let mut hdr = [0u8; 8];
        hdr[0..2].copy_from_slice(&cmd.to_le_bytes());
        hdr[2..4].copy_from_slice(&p1.to_le_bytes());
        hdr[4..8].copy_from_slice(&p2.to_le_bytes());
        let mut head = io.rd32(self.desc_off + 4) as usize;
        head = self.tx_write_bytes(io, head, &hdr);
        head = self.tx_write_bytes(io, head, data);
        let pad = total - (8 + data.len());
        if pad > 0 {
            let z = [0u8; 8];
            head = self.tx_write_bytes(io, head, &z[..pad]);
        }
        io.fence();
        io.wr32(self.desc_off + 4, head as u32);
        io.fence();
        io.kick_ipcc();
        self.tx_packets = self.tx_packets.wrapping_add(1);
        true
    }

    fn advertise_intent<I: MpssIo>(&mut self, io: &mut I, size: u32, iid: u32) -> bool {
        let mut body = [0u8; 8];
        body[0..4].copy_from_slice(&size.to_le_bytes());
        body[4..8].copy_from_slice(&iid.to_le_bytes());
        self.tx_frame(io, CMD_INTENT, CH_IPCRTR, 1, &body)
    }

    pub fn send_data<I: MpssIo>(&mut self, io: &mut I, payload: &[u8]) -> bool {
        if !(self.local_acked && self.remote_open) || payload.len() > 256 {
            return false;
        }
        let Some(riid) = self.acquire_intent_for(payload.len()) else {
            if !self.intent_req_inflight {
                let req_sz = payload.len().max(256) as u32;
                if self.tx_frame(io, CMD_INTENT_REQ, CH_IPCRTR, req_sz, &[]) {
                    self.intent_req_inflight = true;
                }
            }
            return false;
        };
        let plen = payload.len();
        self.tx_body[0..4].copy_from_slice(&(plen as u32).to_le_bytes());
        self.tx_body[4..8].copy_from_slice(&0u32.to_le_bytes());
        self.tx_body[8..8 + plen].copy_from_slice(payload);
        let total = (8 + (8 + plen) + 7) & !7;
        if self.tx_avail(io) < total {
            self.release_intent(riid, true);
            return false;
        }
        let mut hdr = [0u8; 8];
        hdr[0..2].copy_from_slice(&CMD_TX_DATA.to_le_bytes());
        hdr[2..4].copy_from_slice(&CH_IPCRTR.to_le_bytes());
        hdr[4..8].copy_from_slice(&riid.to_le_bytes());
        let mut head = io.rd32(self.desc_off + 4) as usize;
        head = self.tx_write_bytes(io, head, &hdr);
        head = self.tx_write_bytes(io, head, &self.tx_body[..8 + plen]);
        let pad = total - (8 + 8 + plen);
        if pad > 0 {
            let z = [0u8; 8];
            head = self.tx_write_bytes(io, head, &z[..pad]);
        }
        io.fence();
        io.wr32(self.desc_off + 4, head as u32);
        io.fence();
        io.kick_ipcc();
        self.tx_packets = self.tx_packets.wrapping_add(1);
        true
    }

    fn record_server(&mut self, svc: QrtrService) {
        self.known_svc_mask |= known_service_bit(svc.service);
        for i in 0..self.server_count {
            if self.servers[i].service == svc.service
                && self.servers[i].instance == svc.instance
                && self.servers[i].node == svc.node
                && self.servers[i].port == svc.port
            {
                return;
            }
        }
        if self.server_count < self.servers.len() {
            self.servers[self.server_count] = svc;
            self.server_count += 1;
        }
    }

    fn record_lookup(&mut self, svc: QrtrService) {
        self.known_svc_mask |= known_service_bit(svc.service);
        for i in 0..self.lookup_count {
            if self.lookups[i].service == svc.service && self.lookups[i].instance == svc.instance {
                return;
            }
        }
        if self.lookup_count < self.lookups.len() {
            self.lookups[self.lookup_count] = svc;
            self.lookup_count += 1;
        }
    }

    fn handle_qrtr<I: MpssIo>(&mut self, io: &mut I, pkt: &[u8]) {
        if pkt.len() < 32 || le32(pkt, 0) != 1 {
            return;
        }
        let qtype = le32(pkt, 4);
        let src_node = le32(pkt, 8);
        let src_port = le32(pkt, 12);
        let confirm_rx = le32(pkt, 16);
        let size = le32(pkt, 20) as usize;
        let dst_port = le32(pkt, 28);
        if 32 + size > pkt.len() {
            return;
        }
        self.qrtr_rx_pkts = self.qrtr_rx_pkts.wrapping_add(1);
        let body = &pkt[32..32 + size];
        if confirm_rx != 0 {
            let rtx = build_qrtr_resume_tx(LOCAL_QRTR_NODE, dst_port, src_node, src_port);
            let _ = self.send_data(io, &rtx);
        }
        match qtype {
            QRTR_TYPE_HELLO => {
                self.qrtr_hello_rx = self.qrtr_hello_rx.wrapping_add(1);
                if !self.hello_sent {
                    let h = build_qrtr_hello(LOCAL_QRTR_NODE);
                    if self.send_data(io, &h) {
                        self.hello_sent = true;
                    }
                }
            }
            QRTR_TYPE_NEW_SERVER if body.len() >= 20 && le32(body, 0) == QRTR_TYPE_NEW_SERVER => {
                self.record_server(QrtrService {
                    service: le32(body, 4),
                    instance: le32(body, 8),
                    node: le32(body, 12),
                    port: le32(body, 16),
                });
            }
            QRTR_TYPE_NEW_LOOKUP if body.len() >= 20 && le32(body, 0) == QRTR_TYPE_NEW_LOOKUP => {
                self.record_lookup(QrtrService {
                    service: le32(body, 4),
                    instance: le32(body, 8),
                    node: le32(body, 12),
                    port: le32(body, 16),
                });
            }
            _ => {}
        }
    }

    pub fn poll<I: MpssIo>(&mut self, io: &mut I) -> bool {
        if !self.try_attach(io) {
            return false;
        }
        // Snapshot live MPSS->AP SMP2P entry 0 ("slave-kernel") from SMEM item 435.
        if let Some((soff, ssz)) = get_private_item(io, self.part_off, self.part_size, self.cacheline, ITEM_SMP2P_MPSS_RX) {
            if ssz >= 40 && io.rd32(soff) == 0x504d_5324 {
                self.smp2p_rx_val0 = io.rd32(soff + 36);
            }
        }
        let mut moved = false;
        if !self.ver_sent {
            if self.tx_frame(io, CMD_VERSION, GLINK_VERSION_1, GLINK_FEATURE_INTENT_REUSE, &[]) {
                self.ver_sent = true;
                moved = true;
            }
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
                    self.rx_tmp[i] = io.rd8(self.rx_fifo_off + ((tail + i) % self.rx_fifo_len));
                }
            }
            self.rx_advance(io, frame_len);
            self.rx_packets = self.rx_packets.wrapping_add(1);
            self.rx_bytes = self.rx_bytes.wrapping_add(frame_len as u32);
            moved = true;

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
                    if trimmed == NAME_IPCRTR {
                        self.rcid = p1;
                        self.remote_open = true;
                        let _ = self.tx_frame(io, CMD_OPEN_ACK, p1, 0, &[]);
                    }
                }
                CMD_OPEN_ACK => {
                    if p1 == CH_IPCRTR {
                        self.local_acked = true;
                    }
                }
                CMD_INTENT => {
                    if self.remote_open && p1 == self.rcid {
                        let count = (p2 as usize).min(copy_len / 8);
                        for i in 0..count {
                            let off = i * 8;
                            let sz = le32(&self.rx_tmp, off);
                            let id = le32(&self.rx_tmp, off + 4);
                            self.push_intent(id, sz);
                        }
                    }
                }
                CMD_INTENT_REQ => {
                    if self.remote_open && p1 == self.rcid {
                        let req_sz = p2.max(256).min(MAX_RX_PKT as u32);
                        let iid = self.next_local_iid;
                        self.next_local_iid = self.next_local_iid.wrapping_add(1);
                        let _ = self.advertise_intent(io, req_sz, iid);
                        let _ = self.tx_frame(io, CMD_INTENT_REQ_ACK, CH_IPCRTR, 1, &[]);
                    }
                }
                CMD_INTENT_REQ_ACK => {
                    self.intent_req_inflight = false;
                }
                CMD_RX_DONE | CMD_RX_DONE_REUSE => {
                    if (self.remote_open && p1 == self.rcid) || p1 == CH_IPCRTR {
                        self.release_intent(p2, cmd == CMD_RX_DONE_REUSE);
                    }
                }
                CMD_TX_DATA | CMD_TX_DATA_CONT => {
                    if copy_len < 8 || !self.remote_open || p1 != self.rcid {
                        continue;
                    }
                    let chunk = le32(&self.rx_tmp, 0) as usize;
                    let left = le32(&self.rx_tmp, 4) as usize;
                    let take = chunk.min(copy_len - 8);
                    if cmd == CMD_TX_DATA {
                        self.rx_len = 0;
                        self.rx_active_liid = p2;
                    }
                    let space = MAX_RX_PKT.saturating_sub(self.rx_len);
                    let n = take.min(space);
                    self.rx_buf[self.rx_len..self.rx_len + n].copy_from_slice(&self.rx_tmp[8..8 + n]);
                    self.rx_len += n;
                    if left == 0 {
                        let liid = self.rx_active_liid;
                        let pkt_len = self.rx_len;
                        let mut copy = [0u8; MAX_RX_PKT];
                        copy[..pkt_len].copy_from_slice(&self.rx_buf[..pkt_len]);
                        self.rx_len = 0;
                        if self.reuse_ok {
                            let _ = self.tx_frame(io, CMD_RX_DONE_REUSE, CH_IPCRTR, liid, &[]);
                        } else {
                            let _ = self.tx_frame(io, CMD_RX_DONE, CH_IPCRTR, liid, &[]);
                            let nid = self.next_local_iid;
                            self.next_local_iid = self.next_local_iid.wrapping_add(1);
                            let _ = self.advertise_intent(io, MAX_RX_PKT as u32, nid);
                        }
                        self.handle_qrtr(io, &copy[..pkt_len]);
                    }
                }
                CMD_READ_NOTIF | CMD_SIGNALS | CMD_CLOSE | CMD_CLOSE_ACK => {}
                _ => {}
            }
        }

        // Open IPCRTR once GLINK version negotiation finishes.
        if self.ver_ok && !self.local_open {
            let mut buf = [0u8; 16];
            buf[..NAME_IPCRTR.len()].copy_from_slice(NAME_IPCRTR);
            buf[NAME_IPCRTR.len()] = 0;
            if self.tx_frame(io, CMD_OPEN, CH_IPCRTR, (NAME_IPCRTR.len() + 1) as u32, &buf[..NAME_IPCRTR.len() + 1]) {
                self.local_open = true;
                moved = true;
            }
        }
        // Advertise RX intents once IPCRTR is open on both ends.
        if self.local_acked && self.remote_open && !self.intents_sent {
            let mut ok = true;
            for i in 0..4u32 {
                if !self.advertise_intent(io, 2048, 101 + i) {
                    ok = false;
                    break;
                }
            }
            if ok {
                for i in 0..2u32 {
                    if !self.advertise_intent(io, MAX_RX_PKT as u32, 105 + i) {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                self.intents_sent = true;
                moved = true;
            }
        }
        // Send QRTR HELLO as soon as IPCRTR is open and has a remote intent.
        if self.local_acked && self.remote_open && self.intents_sent && !self.hello_sent {
            let hello = build_qrtr_hello(LOCAL_QRTR_NODE);
            if self.send_data(io, &hello) {
                self.hello_sent = true;
                moved = true;
            }
        }
        moved
    }
}

#[cfg(target_os = "none")]
mod rt {
    use super::*;
    use super::super::hw::{dsb, rd32, wr32, MPSS_DIAG_MAGIC, MPSS_DIAG_VA, MPSS_IPCC_VA, MPSS_SMEM_VA};
    use core::ptr::addr_of_mut;

    struct RadioSmemIo;

    impl MpssIo for RadioSmemIo {
        fn len(&self) -> usize { SMEM_SIZE }
        fn rd8(&self, off: usize) -> u8 {
            unsafe { ((MPSS_SMEM_VA + off) as *const u8).read_volatile() }
        }
        fn wr8(&mut self, off: usize, v: u8) {
            unsafe { ((MPSS_SMEM_VA + off) as *mut u8).write_volatile(v) }
        }
        fn rd16(&self, off: usize) -> u16 {
            unsafe { ((MPSS_SMEM_VA + off) as *const u16).read_volatile() }
        }
        fn rd32(&self, off: usize) -> u32 {
            rd32(MPSS_SMEM_VA + off)
        }
        fn wr32(&mut self, off: usize, v: u32) {
            wr32(MPSS_SMEM_VA + off, v)
        }
        fn kick_ipcc(&mut self) {
            dsb();
            // Write-only doorbell for MPSS client 2, signal 0 (GLINK). Never touches RECV_ID!
            wr32(MPSS_IPCC_VA + IPCC_REG_SEND_ID, (IPCC_CLIENT_MPSS << 16) | IPCC_SIGNAL_GLINK_SMEM);
            dsb();
        }
        fn fence(&self) {
            dsb();
        }
    }

    static mut LINK: MpssLink = MpssLink::new();

    #[inline(always)]
    fn mdiag(idx: usize, val: u32) {
        wr32(MPSS_DIAG_VA + idx * 4, val);
    }

    pub fn poll() -> bool {
        // Wait until STORAGE finishes MPSS PAS AUTH_AND_RESET (stage >= 8).
        if rd32(MPSS_DIAG_VA) != MPSS_DIAG_MAGIC || rd32(MPSS_DIAG_VA + 4) < 8 {
            return false;
        }
        let link = unsafe { &mut *addr_of_mut!(LINK) };
        let mut io = RadioSmemIo;
        let moved = link.poll(&mut io);

        mdiag(64, link.state_code());
        mdiag(65, link.rx_packets);
        mdiag(66, link.tx_packets);
        mdiag(67, link.rx_bytes);
        mdiag(68, link.ipcrtr_state_bits());
        mdiag(69, link.free_intent_count() as u32);
        mdiag(70, link.qrtr_rx_pkts);
        mdiag(71, link.qrtr_hello_rx);
        mdiag(72, link.server_count as u32);
        mdiag(73, link.smp2p_rx_val0);
        mdiag(74, link.last_err);
        mdiag(75, link.known_svc_mask);
        mdiag(76, link.lookup_count as u32);
        for i in 0..link.server_count.min(32) {
            let s = link.servers[i];
            let base = 80 + i * 4;
            mdiag(base + 0, s.service);
            mdiag(base + 1, s.instance);
            mdiag(base + 2, s.node);
            mdiag(base + 3, s.port);
        }
        for i in 0..link.lookup_count.min(8) {
            let s = link.lookups[i];
            let base = 208 + i * 4;
            mdiag(base + 0, s.service);
            mdiag(base + 1, s.instance);
            mdiag(base + 2, s.node);
            mdiag(base + 3, s.port);
        }
        moved
    }
}

#[cfg(target_os = "none")]
pub use rt::poll;
