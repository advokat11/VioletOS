//! WCN7850 Copy Engine rings, UMAC WBM/REO setup, HTC, HTT RX rings, WMI ready,
//! passive 2.4+5 GHz scan, beacon IE parser, and STA join command builders.
//! Ported from targets/oneplus-12/violet_wlan.py (ath12k BSD-3-Clause-Clear).

#[cfg(target_os = "none")]
use super::{hw::*, mhi::Mhi, qmi::{Qmi, QmiBuilder}};

pub const HTT_RX_START: u16 = 144;
pub const HTT_RX_HEADER: u16 = 272;
pub const HTT_RX_PAYLOAD: u16 = 400;

// WMI command IDs (ath12k wmi.h, BSD-3-Clause-Clear).
pub const WMI_INIT_CMDID: u32 = 0x0001;
pub const WMI_START_SCAN_CMDID: u32 = 0x3001;
pub const WMI_SCAN_CHAN_LIST_CMDID: u32 = 0x3003;
pub const WMI_PDEV_SET_HW_MODE_CMDID: u32 = 0x401e;
pub const WMI_VDEV_CREATE_CMDID: u32 = 0x5001;
pub const WMI_VDEV_START_CMDID: u32 = 0x5003;
pub const WMI_VDEV_UP_CMDID: u32 = 0x5005;
pub const WMI_VDEV_DOWN_CMDID: u32 = 0x5006;
pub const WMI_VDEV_INSTALL_KEY_CMDID: u32 = 0x500b;
pub const WMI_PEER_CREATE_CMDID: u32 = 0x6001;
pub const WMI_PEER_DELETE_CMDID: u32 = 0x6002;
pub const WMI_PEER_ASSOC_CMDID: u32 = 0x6006;
pub const WMI_MGMT_TX_CMDID: u32 = 0x7001;

// WMI event IDs.
pub const WMI_SERVICE_READY_EVENTID: u32 = 0x0001;
pub const WMI_READY_EVENTID: u32 = 0x0002;
pub const WMI_SCAN_EVENTID: u32 = 0x3001;
pub const WMI_SERVICE_READY_EXT_EVENTID: u32 = 0x4009;
pub const WMI_PDEV_SET_HW_MODE_RESP_EVENTID: u32 = 0x4010;
pub const WMI_PDEV_HW_MODE_TRANSITION_EVENTID: u32 = 0x4011;
pub const WMI_MGMT_RX_EVENTID: u32 = 0x7001;

pub const MAX_APS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApRecord {
    pub bssid: [u8; 6],
    pub freq: u16,
    pub rssi: i16,
    pub snr: u16,
    pub safe: bool,
    pub ssid_len: u8,
    pub ssid: [u8; 32],
}

impl ApRecord {
    pub const fn empty() -> Self {
        Self { bssid: [0; 6], freq: 0, rssi: 0, snr: 0, safe: false, ssid_len: 0, ssid: [0; 32] }
    }
    pub fn channel(&self) -> u8 {
        if self.freq >= 2412 && self.freq <= 2472 {
            ((self.freq - 2407) / 5) as u8
        } else if self.freq == 2484 {
            14
        } else if self.freq >= 5000 && self.freq < 6000 {
            ((self.freq - 5000) / 5) as u8
        } else {
            0
        }
    }
    pub fn profile_id(&self) -> u32 {
        let mut h = 0x811c_9dc5u32;
        for &b in &self.bssid {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h.max(1)
    }
}

/// Pure-Rust WMI TLV builder.
pub struct WmiBuilder<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> WmiBuilder<'a> {
    pub fn new(buf: &'a mut [u8], cmd_id: u32) -> Self {
        buf[0..4].copy_from_slice(&cmd_id.to_le_bytes());
        Self { buf, len: 4 }
    }
    pub fn tlv(&mut self, tag: u16, data: &[u8]) {
        let hdr = (u32::from(tag) << 16) | (data.len() as u32 & 0xffff);
        self.buf[self.len..self.len + 4].copy_from_slice(&hdr.to_le_bytes());
        self.buf[self.len + 4..self.len + 4 + data.len()].copy_from_slice(data);
        self.len += 4 + data.len();
    }
    pub fn tlv_words(&mut self, tag: u16, words: &[u32]) {
        let hdr = (u32::from(tag) << 16) | ((words.len() * 4) as u32 & 0xffff);
        self.buf[self.len..self.len + 4].copy_from_slice(&hdr.to_le_bytes());
        for (i, &w) in words.iter().enumerate() {
            let o = self.len + 4 + 4 * i;
            self.buf[o..o + 4].copy_from_slice(&w.to_le_bytes());
        }
        self.len += 4 + words.len() * 4;
    }
    pub fn finish(self) -> usize {
        self.len
    }
}

pub fn wmi_tlv_find(body: &[u8], want_tag: u16) -> Option<&[u8]> {
    let mut at = 0usize;
    while at + 4 <= body.len() {
        let h = u32::from_le_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
        let tag = (h >> 16) as u16;
        let len = (h & 0xffff) as usize;
        if at + 4 + len > body.len() {
            return None;
        }
        if tag == want_tag {
            return Some(&body[at + 4..at + 4 + len]);
        }
        at += 4 + len;
    }
    None
}

/// Parse HTC credit update records (`HTC_RECORD_CREDITS = 1`) from a frame trailer.
/// Supports both standard 4-byte ath12k entries `(ep, credits, pad, pad)` and
/// compact 2-byte entries `(ep, credits)` while guarding against truncated records.
pub fn parse_htc_credits(mut trailer: &[u8], want_ep: u8) -> u32 {
    if want_ep == 0 {
        return 0;
    }
    let mut added = 0u32;
    while trailer.len() >= 4 && trailer[1] != 0 {
        let rec_len = trailer[1] as usize;
        if 4 + rec_len > trailer.len() {
            break;
        }
        if trailer[0] == 1 {
            let mut k = 0usize;
            while k + 2 <= rec_len {
                if trailer[4 + k] == want_ep {
                    added = added.wrapping_add(u32::from(trailer[4 + k + 1]));
                }
                k += 4;
            }
        }
        trailer = &trailer[4 + rec_len..];
    }
    added
}

/// Parse an 802.11 Beacon / Probe Response frame into SSID, RSN (WPA2/3) flag, and BSSID.
pub fn parse_beacon_frame(frame: &[u8], freq: u16, rssi: i16, snr: u16) -> Option<ApRecord> {
    if frame.len() < 38 || (frame[0] != 0x80 && frame[0] != 0x50) {
        return None;
    }
    let mut rec = ApRecord::empty();
    rec.bssid.copy_from_slice(&frame[16..22]);
    rec.freq = freq;
    rec.rssi = rssi;
    rec.snr = snr;
    let mut at = 36usize;
    while at + 2 <= frame.len() {
        let id = frame[at];
        let n = frame[at + 1] as usize;
        if at + 2 + n > frame.len() {
            break;
        }
        if id == 0 {
            let take = n.min(32);
            rec.ssid_len = take as u8;
            rec.ssid[..take].copy_from_slice(&frame[at + 2..at + 2 + take]);
        } else if id == 48 {
            rec.safe = true;
        }
        at += 2 + n;
    }
    Some(rec)
}

// Pure-Rust STA join WMI command builders (ready for Milestone 4b / supplicant wiring).
pub fn build_vdev_create(out: &mut [u8], vdev_id: u32, mac: [u8; 6]) -> usize {
    let mac_lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let mac_hi = u32::from_le_bytes([mac[4], mac[5], 0, 0]);
    let mut b = WmiBuilder::new(out, WMI_VDEV_CREATE_CMDID);
    b.tlv_words(0x56, &[vdev_id, 2, 0, mac_lo, mac_hi, 2, 0, 0, 0, 0, 0xff]);
    b.finish()
}

pub fn build_vdev_start(out: &mut [u8], vdev_id: u32, freq: u32, ch_info: u32) -> usize {
    let mut b = WmiBuilder::new(out, WMI_VDEV_START_CMDID);
    b.tlv_words(0x58, &[0, vdev_id, 0, 100, 2, 0, 0, 0]);
    b.tlv_words(0x50, &[freq, freq, 0, ch_info, 0, 0]);
    b.finish()
}

pub fn build_vdev_up(out: &mut [u8], vdev_id: u32, assoc_id: u32, bssid: [u8; 6]) -> usize {
    let lo = u32::from_le_bytes([bssid[0], bssid[1], bssid[2], bssid[3]]);
    let hi = u32::from_le_bytes([bssid[4], bssid[5], 0, 0]);
    let mut b = WmiBuilder::new(out, WMI_VDEV_UP_CMDID);
    b.tlv_words(0x5a, &[vdev_id, assoc_id, lo, hi]);
    b.finish()
}

pub fn build_vdev_down(out: &mut [u8], vdev_id: u32) -> usize {
    let mut b = WmiBuilder::new(out, WMI_VDEV_DOWN_CMDID);
    b.tlv_words(0x5b, &[vdev_id]);
    b.finish()
}

pub fn build_peer_create(out: &mut [u8], vdev_id: u32, mac: [u8; 6]) -> usize {
    let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let hi = u32::from_le_bytes([mac[4], mac[5], 0, 0]);
    let mut b = WmiBuilder::new(out, WMI_PEER_CREATE_CMDID);
    b.tlv_words(0x63, &[vdev_id, lo, hi, 1 /* AP */]);
    b.finish()
}

pub fn build_peer_delete(out: &mut [u8], vdev_id: u32, mac: [u8; 6]) -> usize {
    let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let hi = u32::from_le_bytes([mac[4], mac[5], 0, 0]);
    let mut b = WmiBuilder::new(out, WMI_PEER_DELETE_CMDID);
    b.tlv_words(0x64, &[vdev_id, lo, hi]);
    b.finish()
}

pub fn build_peer_assoc(out: &mut [u8], vdev_id: u32, mac: [u8; 6], aid: u32, caps: u32) -> usize {
    let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let hi = u32::from_le_bytes([mac[4], mac[5], 0, 0]);
    let mut b = WmiBuilder::new(out, WMI_PEER_ASSOC_CMDID);
    b.tlv_words(0x69, &[lo, hi, vdev_id, caps, 1, 0, aid]);
    b.finish()
}

pub fn build_vdev_install_key(
    out: &mut [u8],
    vdev_id: u32,
    mac: [u8; 6],
    key_idx: u32,
    cipher: u32,
    key: &[u8],
) -> usize {
    let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let hi = u32::from_le_bytes([mac[4], mac[5], 0, 0]);
    let mut b = WmiBuilder::new(out, WMI_VDEV_INSTALL_KEY_CMDID);
    b.tlv_words(0x5e, &[vdev_id, lo, hi, key_idx, 0, cipher, key.len() as u32]);
    b.tlv(0x11, key);
    b.finish()
}

pub fn build_mgmt_tx(out: &mut [u8], vdev_id: u32, chan_freq: u32, frame: &[u8]) -> usize {
    let mut b = WmiBuilder::new(out, WMI_MGMT_TX_CMDID);
    b.tlv_words(0x74, &[vdev_id, chan_freq, 0, frame.len() as u32]);
    b.tlv(0x11, frame);
    b.finish()
}

#[cfg(target_os = "none")]
mod rt {
    use super::*;

    const CE_DEPTH: usize = 32;
    const CE_SIZE: usize = 2048;

    const SERVICES: [(u32, u32, u32); 14] = [
        (0x104, 2, 3), (0x104, 1, 2), (0x102, 2, 3), (0x102, 1, 2),
        (0x101, 2, 3), (0x101, 1, 2), (0x103, 2, 3), (0x103, 1, 2),
        (0x100, 2, 3), (0x100, 1, 2), (1, 2, 0), (1, 1, 2),
        (0x300, 2, 4), (0x300, 1, 1),
    ];
    const ENGINES: [(u32, u32, u32, u32, u32); 9] = [
        (0, 2, 32, 2048, 0), (1, 1, 32, 2048, 0), (2, 1, 32, 2048, 0),
        (3, 2, 32, 2048, 0), (4, 2, 256, 256, 8), (5, 1, 32, 2048, 0),
        (6, 3, 32, 16384, 0), (7, 4, 0, 0, 8), (8, 3, 32, 16384, 0),
    ];

    static mut CE_FRAME_BUF: [u8; 2048] = [0u8; 2048];
    static mut HTC_TX_BUF: [u8; 2048] = [0u8; 2048];
    static mut CH_TLV_BUF: [u8; 38 * 28] = [0u8; 38 * 28];
    static mut WMI_CMD_BUF: [u8; 2048] = [0u8; 2048];
    static mut QMI_CFG_BUF: [u8; 1024] = [0u8; 1024];
    static mut CTRL_QUEUE: [[u8; 256]; 4] = [[0u8; 256]; 4];
    static mut CTRL_LENS: [usize; 4] = [0; 4];
    static mut WMI_EVT_BUF: [u8; 2048] = [0u8; 2048];
    pub static mut AP_TABLE: [ApRecord; MAX_APS] = [ApRecord::empty(); MAX_APS];

    fn window(at: u32) {
        wr32(BAR_VA + 0x310c, 0x4000_0000 | (at >> 19));
        let _ = rd32(BAR_VA + 0x310c);
    }
    fn ce_regs(n: usize, down: usize) -> usize {
        BAR_VA + 0x80000 + 0x2000 * n + 0x1000 * down
    }
    fn ce_src(r: usize, at_pa: u64, words: u32, ptr_pa: u64, vec: u32, batch: u32) {
        wr32(r + 0x48, dma_pa(OFF_MSI) as u32);
        wr32(r + 0x4c, 1 << 8);
        wr32(r + 0x50, vec);
        wr32(r, at_pa as u32);
        wr32(r + 4, (words * CE_DEPTH as u32) << 8);
        wr32(r + 8, words);
        wr32(r + 0x30, batch * words);
        wr32(r + 0x34, 0);
        wr32(r + 0x1c, ptr_pa as u32);
        wr32(r + 0x20, 0);
        wr32(r + 0x400, 0);
        wr32(r + 0x404, 0);
        wr32(r + 0x10, (1 << 6) | (1 << 1));
    }
    fn ce_dst_status(r: usize, heads: usize, at_pa: u64, ptr_pa: u64, vec: u32, ring_id: u32) {
        wr32(r + 0x48, dma_pa(OFF_MSI) as u32);
        wr32(r + 0x4c, 1 << 8);
        wr32(r + 0x50, vec);
        wr32(r, at_pa as u32);
        wr32(r + 4, (4 * CE_DEPTH as u32) << 8);
        wr32(r + 8, (ring_id << 8) | 4);
        wr32(r + 0x24, ((0x1000 >> 3) << 16) | 4);
        wr32(r + 0x14, ptr_pa as u32);
        wr32(r + 0x18, 0);
        wr32(heads, 0);
        wr32(heads + 4, 0);
        wr32(r + 0x10, 1 << 6);
    }

    pub struct Wmi {
        head: [usize; 5],
        tail: [usize; 3],
        posted: [usize; 3],
        at_off: [usize; 5],
        buf_off: [usize; 5],
        seq: [u8; 8],
        pipe_of: [usize; 8],
        ctrl_head: usize,
        ctrl_tail: usize,
        htt_ep: u8,
        wmi_ep: u8,
        htt_ver: u32,
        total: u32,
        credits: u32,
        credits_returned: u32,
        wmi_cmd_seq: u32,
        unit: u32,
        pub mac: [u8; 6],
        pub chains: u32,
        pub ap_count: usize,
        pub beacon_count: u32,
        got_evt: bool,
        evt_id: u32,
        evt_len: usize,
        evt_trace_cnt: u32,
        got_htt: bool,
        htt_ans: u32,
        scan_done: bool,
    }

    impl Wmi {
        pub const fn new() -> Self {
            Self {
                head: [0; 5],
                tail: [0; 3],
                posted: [0; 3],
                at_off: [0; 5],
                buf_off: [0; 5],
                seq: [0; 8],
                pipe_of: [0; 8],
                ctrl_head: 0,
                ctrl_tail: 0,
                htt_ep: 0,
                wmi_ep: 0,
                htt_ver: 0,
                total: 0,
                credits: 0,
                credits_returned: 0,
                wmi_cmd_seq: 0,
                unit: 0,
                mac: [0x02, 0x56, 0x4f, 0x53, 0x00, 0x01],
                chains: 3,
                ap_count: 0,
                beacon_count: 0,
                got_evt: false,
                evt_id: 0,
                evt_len: 0,
                evt_trace_cnt: 0,
                got_htt: false,
                htt_ans: 0,
                scan_done: false,
            }
        }

        fn init_rings(&mut self) {
            wr32(BAR_VA + 0x3004, 1);
            // UMAC WBM descriptors & REO timers (prevents FW crash on WMI init).
            window(0x00a0_0000);
            const COUNT: usize = 4096;
            dma_zero(OFF_WBM_LINKS, 128 * COUNT);
            for i in 0..COUNT {
                let link_pa = dma_pa(OFF_WBM_LINKS + 128 * i) as u32;
                let info = (1 << 8) | (((((COUNT - i + 0x4000) << 3) & 0xfffff) as u32) << 12);
                dma_wr32(OFF_WBM_RING + 8 * i, link_pa);
                dma_wr32(OFF_WBM_RING + 8 * i + 4, info);
            }
            let r = BAR_VA + 0x80000 + 0x34000 + 0xd3c;
            let reo = BAR_VA + 0x80000 + 0x38000;
            wr32(r, dma_pa(OFF_WBM_RING) as u32);
            wr32(r + 4, (2 * COUNT as u32) << 8);
            wr32(r + 8, 2);
            wr32(r + 0x30, (256 << 16) | 2);
            wr32(r + 0x34, 0);
            let heads = BAR_VA + 0x80000 + 0x34000 + 0x30b8;
            wr32(heads, 0);
            wr32(heads + 4, 0);
            wr32(r + 0x10, (1 << 6) | (1 << 1) | 1);
            wr32(heads, (2 * (COUNT - 1)) as u32);
            set32(reo, 0, (1 << 2) | (1 << 3));
            set32(reo + 0xb7c, 0xff << 17, 0);
            wr32(reo + 0xb08, 100_000);
            wr32(reo + 0xb0c, 100_000);
            wr32(reo + 0xb10, 100_000);
            wr32(reo + 0xb14, 40_000);
            wr32(reo + 0x0c, 0x4321_4321);
            wr32(reo + 0x10, 0x4321_4321);

            // Copy Engine rings.
            window(0x01b8_0000);
            dma_zero(OFF_CE_MEM, 0x1_0000);
            let mut free = OFF_CE_MEM + 0x1_0000;
            for (i, &n) in [0usize, 3, 4, 1, 2].iter().enumerate() {
                self.at_off[n] = OFF_CE_MEM + 0x1000 * (i + 1);
                self.buf_off[n] = free;
                free += CE_SIZE * CE_DEPTH;
            }
            // Zero all CE RX buffers before posting descriptors.
            dma_zero(self.buf_off[1], CE_SIZE * CE_DEPTH);
            dma_zero(self.buf_off[2], CE_SIZE * CE_DEPTH);

            for &n in &[0usize, 3, 4] {
                ce_src(ce_regs(n, 0), dma_pa(self.at_off[n]), 4, dma_pa(OFF_CE_MEM + 4 * n), 3 + n as u32, 1);
                self.head[n] = 0;
            }
            for &n in &[1usize, 2] {
                let r = ce_regs(n, 1);
                ce_src(r, dma_pa(self.at_off[n]), 2, dma_pa(OFF_CE_MEM + 4 * (16 + n)), 3 + n as u32, 0);
                set32(r + 0xb0, 0xffff, CE_SIZE as u32);
                ce_dst_status(r + 0x58, r + 0x408, dma_pa(self.at_off[n] + 0x800), dma_pa(OFF_CE_MEM + 4 * (32 + n)), 3 + n as u32, 100 + n as u32);
                for j in 0..CE_DEPTH {
                    dma_wr32(self.at_off[n] + 8 * j, dma_pa(self.buf_off[n] + CE_SIZE * j) as u32);
                    dma_wr32(self.at_off[n] + 8 * j + 4, 0);
                }
                self.tail[n] = 0;
                self.posted[n] = CE_DEPTH - 1;
            }
            for &n in &[1usize, 2] {
                wr32(ce_regs(n, 1) + 0x400, (2 * self.posted[n]) as u32);
            }
        }

        fn ce_send(&mut self, n: usize, data: &[u8], tag: u32) -> Result<(), u32> {
            if data.len() > CE_SIZE {
                return Err(0x401);
            }
            let i = self.head[n];
            let t0 = counter();
            let timeout = freq() * 3;
            while (i + 1) % CE_DEPTH == (dma_rd32(OFF_CE_MEM + 4 * n) / 4) as usize {
                if counter().wrapping_sub(t0) > timeout {
                    return Err(0x402);
                }
            }
            let buf_off = self.buf_off[n] + CE_SIZE * i;
            let pad = (4 - (data.len() & 3)) & 3;
            dma_write(buf_off, data);
            if pad != 0 {
                dma_zero(buf_off + data.len(), pad);
            }
            let d = self.at_off[n] + 16 * i;
            dma_wr32(d, dma_pa(buf_off) as u32);
            dma_wr32(d + 4, (data.len() as u32) << 16);
            dma_wr32(d + 8, tag);
            dma_wr32(d + 12, 0);
            self.head[n] = (i + 1) % CE_DEPTH;
            wr32(ce_regs(n, 0) + 0x400, (4 * self.head[n]) as u32);
            Ok(())
        }

        fn ce_poll(&mut self, qmi: &mut Qmi, mhi: &mut Mhi) -> Result<(), u32> {
            let _ = qmi.turn(mhi);
            let rx = unsafe { &mut *core::ptr::addr_of_mut!(CE_FRAME_BUF) };
            for &n in &[1usize, 2] {
                let now = (dma_rd32(OFF_CE_MEM + 4 * (32 + n)) / 4) as usize;
                if self.tail[n] != now {
                    let i = self.tail[n];
                    let size = (dma_rd32(self.at_off[n] + 0x800 + 16 * i) >> 16) as usize;
                    if size == 0 || size > CE_SIZE {
                        return Err(0x405);
                    }
                    let aligned = (size + 3) & !3;
                    dma_read(self.buf_off[n] + CE_SIZE * i, &mut rx[..aligned]);
                    self.tail[n] = (i + 1) % CE_DEPTH;
                    self.posted[n] = (self.posted[n] + 1) % CE_DEPTH;
                    wr32(ce_regs(n, 1) + 0x40c, (4 * self.tail[n]) as u32);
                    wr32(ce_regs(n, 1) + 0x400, (2 * self.posted[n]) as u32);
                    diag(102, diag_rd(102).wrapping_add(1));
                    self.handle_htc(&rx[..size]);
                }
            }
            Ok(())
        }

        fn handle_htc(&mut self, p: &[u8]) {
            if p.len() < 8 {
                return;
            }
            let info = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            let ctrl = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
            let ep = (info & 0xff) as u8;
            let flags = (info >> 8) & 0xff;
            let size = (info >> 16) as usize;
            let tail_len = (ctrl & 0xff) as usize;
            if 8 + size > p.len() {
                return;
            }
            let mut body = &p[8..8 + size];
            if flags & 2 != 0 && tail_len <= body.len() {
                let trailer = &body[body.len() - tail_len..];
                body = &body[..body.len() - tail_len];
                let added = parse_htc_credits(trailer, self.wmi_ep);
                if added != 0 {
                    self.credits = self.credits.wrapping_add(added);
                    self.credits_returned = self.credits_returned.wrapping_add(added);
                    diag(112, self.credits_returned);
                }
            }
            if body.is_empty() {
                return;
            }
            if ep == 0 {
                let slot = self.ctrl_head & 3;
                let take = body.len().min(256);
                unsafe {
                    CTRL_QUEUE[slot][..take].copy_from_slice(&body[..take]);
                    CTRL_LENS[slot] = take;
                }
                self.ctrl_head = self.ctrl_head.wrapping_add(1);
            } else if ep == self.htt_ep && self.htt_ep != 0 && body.len() >= 4 {
                self.got_htt = true;
                self.htt_ans = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            } else if ep == self.wmi_ep && self.wmi_ep != 0 && body.len() >= 4 {
                let id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) & 0xff_ffff;
                let payload = &body[4..];
                if id == WMI_SCAN_EVENTID {
                    if let Some(v) = wmi_tlv_find(payload, 0x24) {
                        if v.len() >= 8 {
                            let kind = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
                            let reason = u32::from_le_bytes([v[4], v[5], v[6], v[7]]);
                            diag(101, (kind << 16) | (reason & 0xffff));
                            if kind & 0x42 != 0 {
                                self.scan_done = true;
                            }
                        }
                    }
                } else if id == WMI_MGMT_RX_EVENTID {
                    diag(103, diag_rd(103).wrapping_add(1));
                    self.record_beacon(payload);
                } else {
                    diag(100, id);
                    let idx = self.evt_trace_cnt as usize;
                    if idx < 16 {
                        diag(256 + idx, id);
                    }
                    self.evt_trace_cnt = self.evt_trace_cnt.wrapping_add(1);
                    diag(119, self.evt_trace_cnt);
                    let take = payload.len().min(2048);
                    unsafe {
                        WMI_EVT_BUF[..take].copy_from_slice(&payload[..take]);
                    }
                    self.evt_id = id;
                    self.evt_len = take;
                    self.got_evt = true;
                }
            }
        }

        fn record_beacon(&mut self, payload: &[u8]) {
            let (Some(h), Some(frame)) = (wmi_tlv_find(payload, 0x2c), wmi_tlv_find(payload, 0x11)) else {
                return;
            };
            if h.len() < 68 {
                return;
            }
            let word = |i: usize| u32::from_le_bytes([h[4 * i], h[4 * i + 1], h[4 * i + 2], h[4 * i + 3]]);
            let flen = (word(4) as usize).min(frame.len());
            let freq = word(16) as u16;
            let rssi = (word(11) as i32) as i16;
            let snr = word(1) as u16;
            let Some(ap) = parse_beacon_frame(&frame[..flen], freq, rssi, snr) else {
                return;
            };
            self.beacon_count = self.beacon_count.saturating_add(1);
            unsafe {
                for i in 0..self.ap_count {
                    if AP_TABLE[i].bssid == ap.bssid {
                        AP_TABLE[i] = ap;
                        return;
                    }
                }
                if self.ap_count < MAX_APS {
                    AP_TABLE[self.ap_count] = ap;
                    self.ap_count += 1;
                }
            }
        }

        fn htc_frame(&mut self, ep: u8, data: &[u8], flags: u8) -> Result<(), u32> {
            let n = self.seq[ep as usize];
            self.seq[ep as usize] = n.wrapping_add(1);
            let pkt = unsafe { &mut *core::ptr::addr_of_mut!(HTC_TX_BUF) };
            let hdr0 = u32::from(ep) | (u32::from(flags) << 8) | ((data.len() as u32) << 16);
            let hdr1 = u32::from(n) << 8;
            pkt[0..4].copy_from_slice(&hdr0.to_le_bytes());
            pkt[4..8].copy_from_slice(&hdr1.to_le_bytes());
            pkt[8..8 + data.len()].copy_from_slice(data);
            let pipe = self.pipe_of[ep as usize];
            self.ce_send(pipe, &pkt[..8 + data.len()], u32::from(ep))
        }

        fn wait_ctrl(&mut self, qmi: &mut Qmi, mhi: &mut Mhi, out: &mut [u8; 256], secs: u64) -> Result<usize, u32> {
            let t0 = counter();
            let timeout = freq() * secs;
            while self.ctrl_tail == self.ctrl_head {
                self.ce_poll(qmi, mhi)?;
                if counter().wrapping_sub(t0) > timeout {
                    return Err(0x410);
                }
            }
            let slot = self.ctrl_tail & 3;
            let len = unsafe {
                let n = CTRL_LENS[slot];
                out[..n].copy_from_slice(&CTRL_QUEUE[slot][..n]);
                n
            };
            self.ctrl_tail = self.ctrl_tail.wrapping_add(1);
            Ok(len)
        }

        fn wait_evt(&mut self, qmi: &mut Qmi, mhi: &mut Mhi, want: u32, secs: u64) -> Result<usize, u32> {
            let t0 = counter();
            let timeout = freq() * secs;
            loop {
                if self.got_evt && self.evt_id == want {
                    self.got_evt = false;
                    return Ok(self.evt_len);
                }
                self.ce_poll(qmi, mhi)?;
                if counter().wrapping_sub(t0) > timeout {
                    return Err(0x420 | (want & 0xff));
                }
            }
        }

        fn htc_connect(&mut self, qmi: &mut Qmi, mhi: &mut Mhi, svc: u32, pipe: usize, flags: u32) -> Result<u8, u32> {
            let mut req = [0u8; 8];
            req[0..4].copy_from_slice(&(2 | (svc << 16)).to_le_bytes());
            req[4..8].copy_from_slice(&flags.to_le_bytes());
            self.htc_frame(0, &req, 0)?;
            let mut rsp = [0u8; 256];
            let n = self.wait_ctrl(qmi, mhi, &mut rsp, 5)?;
            if n < 8 {
                return Err(0x412);
            }
            let a = u32::from_le_bytes([rsp[0], rsp[1], rsp[2], rsp[3]]);
            let d = u32::from_le_bytes([rsp[4], rsp[5], rsp[6], rsp[7]]);
            if a != (3 | (svc << 16)) || (d & 0xff) != 0 {
                return Err(0x413);
            }
            let ep = ((d >> 8) & 0xff) as u8;
            self.pipe_of[ep as usize] = pipe;
            Ok(ep)
        }

        fn poll_ms(&mut self, qmi: &mut Qmi, mhi: &mut Mhi, ms: u64) -> Result<(), u32> {
            let t0 = counter();
            let span = freq() * ms / 1000;
            loop {
                self.ce_poll(qmi, mhi)?;
                if counter().wrapping_sub(t0) >= span {
                    return Ok(());
                }
            }
        }

        fn ce_wait_drain(&self, n: usize, ms: u64) {
            let want = (4 * self.head[n]) as u32;
            let t0 = counter();
            let span = freq() * ms / 1000;
            while dma_rd32(OFF_CE_MEM + 4 * n) != want && counter().wrapping_sub(t0) < span {}
        }

        fn drain_credits(&mut self, qmi: &mut Qmi, mhi: &mut Mhi, want: u32, ms: u64) -> Result<(), u32> {
            let t0 = counter();
            let span = freq() * ms / 1000;
            while self.credits < want && counter().wrapping_sub(t0) < span {
                self.ce_poll(qmi, mhi)?;
            }
            Ok(())
        }

        fn wmi_cmd(&mut self, qmi: &mut Qmi, mhi: &mut Mhi, data: &[u8]) -> Result<(), u32> {
            let need = ((data.len() + 8) + self.unit as usize - 1) / self.unit.max(1) as usize;
            self.wmi_cmd_seq = self.wmi_cmd_seq.wrapping_add(1);
            diag(109, self.wmi_cmd_seq);
            diag(108, (self.credits << 16) | (need as u32 & 0xffff));
            let t0 = counter();
            let timeout = freq() * 5;
            while (self.credits as usize) < need {
                self.ce_poll(qmi, mhi)?;
                if mhi.ee() == 3 {
                    diag(108, (self.credits << 16) | (need as u32 & 0xffff));
                    diag(110, dma_rd32(OFF_CE_MEM + 12));
                    diag(111, dma_rd32(OFF_CE_MEM + 4 * 34));
                    return Err(0x433);
                }
                if counter().wrapping_sub(t0) > timeout {
                    diag(108, (self.credits << 16) | (need as u32 & 0xffff));
                    diag(110, dma_rd32(OFF_CE_MEM + 12));
                    diag(111, dma_rd32(OFF_CE_MEM + 4 * 34));
                    return Err(0x430);
                }
            }
            self.credits -= need as u32;
            self.htc_frame(self.wmi_ep, data, 1)
        }

        /// Configure CE pipes via QMI (0x2F, 0x23, 0x22), bring up HTC, WMI, and HTT RX rings.
        pub fn init(&mut self, qmi: &mut Qmi, mhi: &mut Mhi) -> Result<u32, u32> {
            let msg = unsafe { &mut *core::ptr::addr_of_mut!(QMI_CFG_BUF) };
            // 0x2F log
            let mut b = QmiBuilder::new(msg, qmi.next_txn(), 0x2f);
            b.u8(0x10, 1);
            let n = b.finish();
            qmi.ask(mhi, &msg[..n], false)?;

            // 0x23 pipe config
            let mut eng = [0u8; 1 + 9 * 20];
            eng[0] = ENGINES.len() as u8;
            for (i, &(a, b0, c, d, e)) in ENGINES.iter().enumerate() {
                let o = 1 + 20 * i;
                for (k, &w) in [a, b0, c, d, e].iter().enumerate() {
                    eng[o + 4 * k..o + 4 * k + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
            let mut svc = [0u8; 1 + 14 * 12];
            svc[0] = SERVICES.len() as u8;
            for (i, &(a, b0, c)) in SERVICES.iter().enumerate() {
                let o = 1 + 12 * i;
                for (k, &w) in [a, b0, c].iter().enumerate() {
                    svc[o + 4 * k..o + 4 * k + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
            let mut b = QmiBuilder::new(msg, qmi.next_txn(), 0x23);
            b.tlv(0x10, b"VioletOS\0");
            b.tlv(0x11, &eng);
            b.tlv(0x12, &svc);
            let n = b.finish();
            qmi.ask(mhi, &msg[..n], false)?;

            // 0x22 mode = mission (0)
            let mut b = QmiBuilder::new(msg, qmi.next_txn(), 0x22);
            b.u32(1, 0);
            b.u8(0x10, 0);
            let n = b.finish();
            qmi.ask(mhi, &msg[..n], false)?;

            // Start CE rings + HTC handshake.
            self.pipe_of[0] = 0;
            self.init_rings();
            let mut ctrl = [0u8; 256];
            let n = self.wait_ctrl(qmi, mhi, &mut ctrl, 10)?;
            if n < 8 {
                return Err(0x411);
            }
            let a = u32::from_le_bytes([ctrl[0], ctrl[1], ctrl[2], ctrl[3]]);
            let sz = u32::from_le_bytes([ctrl[4], ctrl[5], ctrl[6], ctrl[7]]);
            if a & 0xffff != 1 {
                return Err(0x414);
            }
            let total = a >> 16;
            self.total = total;
            self.unit = sz & 0xffff;
            self.htt_ep = self.htc_connect(qmi, mhi, 0x300, 4, 1 << 3)?;
            self.wmi_ep = self.htc_connect(qmi, mhi, 0x100, 3, total << 8)?;
            self.credits = total;
            diag(104, total);
            diag(105, self.unit);
            diag(106, u32::from(self.wmi_ep) | (u32::from(self.htt_ep) << 8));
            let done = [5u32, 0, 0];
            let mut db = [0u8; 12];
            for (i, &w) in done.iter().enumerate() {
                db[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
            }
            self.htc_frame(0, &db, 0)?;

            // WMI_SERVICE_READY (1) + EXT (0x4009)
            let len = self.wait_evt(qmi, mhi, WMI_SERVICE_READY_EVENTID, 10)?;
            let mut chains = 3u32;
            unsafe {
                if let Some(svc_tlv) = wmi_tlv_find(&WMI_EVT_BUF[..len], 0x20) {
                    if svc_tlv.len() >= 40 {
                        let n_ant = u32::from_le_bytes([svc_tlv[36], svc_tlv[37], svc_tlv[38], svc_tlv[39]]);
                        if n_ant > 0 && n_ant <= 8 {
                            chains = (1u32 << n_ant) - 1;
                        }
                    }
                }
            }
            self.chains = chains;
            let _ = self.wait_evt(qmi, mhi, WMI_SERVICE_READY_EXT_EVENTID, 10)?;

            // WMI_INIT (1)
            let head = [
                4, 16, 3, 3, 2, 32, 16, chains, chains, 100, 100, 100, 40, 1, 4, 3, 3, 8, 0, 0, 0,
                1024, 0, 0, 0, 0, 0, 2, 0x400, 10, 1, 8, 2, 0x20, 0x16,
            ];
            let mut cfg72 = [0u32; 72];
            cfg72[..35].copy_from_slice(&head);
            cfg72[43] = 1 << 5;
            cfg72[53] = 1;
            cfg72[56] = 1;
            cfg72[67] = 1 << 9;
            let cmd = unsafe { &mut *core::ptr::addr_of_mut!(WMI_CMD_BUF) };
            let mut wb = WmiBuilder::new(cmd, WMI_INIT_CMDID);
            wb.tlv_words(0x4a, &[0u32; 7]);
            wb.tlv_words(0x4b, &cfg72);
            wb.tlv(0x12, &[]);
            let wn = wb.finish();
            self.wmi_cmd(qmi, mhi, &cmd[..wn])?;

            let rlen = self.wait_evt(qmi, mhi, WMI_READY_EVENTID, 10)?;
            unsafe {
                if let Some(rt) = wmi_tlv_find(&WMI_EVT_BUF[..rlen], 0x23) {
                    if rt.len() >= 36 {
                        let status = u32::from_le_bytes([rt[32], rt[33], rt[34], rt[35]]);
                        if status != 0 {
                            return Err(0x440 | (status & 0xff));
                        }
                        if rt[24..30].iter().any(|&x| x != 0) {
                            self.mac.copy_from_slice(&rt[24..30]);
                        }
                    }
                }
            }
            let mut wb = WmiBuilder::new(cmd, WMI_PDEV_SET_HW_MODE_CMDID);
            wb.tlv_words(0x203, &[0, 1, 0]);
            let wn = wb.finish();
            self.wmi_cmd(qmi, mhi, &cmd[..wn])?;

            let t_hw = counter();
            let hlen = self.wait_evt(qmi, mhi, WMI_PDEV_SET_HW_MODE_RESP_EVENTID, 5)?;
            let hw_ms = {
                let f = freq();
                if f > 0 { ((counter().wrapping_sub(t_hw)) * 1000 / f) as u32 } else { 0 }
            };
            diag(117, hw_ms);
            unsafe {
                for w in 0..4 {
                    if 4 * (w + 1) <= hlen {
                        let val = u32::from_le_bytes([
                            WMI_EVT_BUF[4 * w], WMI_EVT_BUF[4 * w + 1],
                            WMI_EVT_BUF[4 * w + 2], WMI_EVT_BUF[4 * w + 3],
                        ]);
                        diag(113 + w, val);
                    }
                }
            }
            self.drain_credits(qmi, mhi, self.total, 500)?;
            self.poll_ms(qmi, mhi, 250)?;
            diag(118, mhi.ee());
            if mhi.ee() == 3 {
                return Err(0x454);
            }

            // HTT version & 4 RX rings
            self.got_htt = false;
            self.htc_frame(self.htt_ep, &0u32.to_le_bytes(), 0)?;
            let t0 = counter();
            let timeout = freq() * 5;
            while !self.got_htt {
                self.ce_poll(qmi, mhi)?;
                if counter().wrapping_sub(t0) > timeout {
                    return Err(0x450);
                }
            }
            self.htt_ver = self.htt_ans;
            diag(5, self.htt_ver);

            // Zero HTT RX rings + RX buffers + pointers before posting!
            dma_zero(OFF_HTT_RINGS, 0x4_0000);
            dma_zero(OFF_HTT_BUFS, 512 * 2048);
            for i in 0..512usize {
                dma_wr32(OFF_HTT_RINGS + 16 * i, dma_pa(OFF_HTT_BUFS + 2048 * i) as u32);
                dma_wr32(OFF_HTT_RINGS + 16 * i + 4, (6 << 8) | (((i + 1) as u32) << 12));
            }
            dma_zero(OFF_HTT_PTRS, 64);
            dma_wr32(OFF_HTT_PTRS, 4 * 511);
            let rings = [
                (5u32, 2u32, 0u32, OFF_HTT_RINGS, 512u32, 4u32),
                (0, 1, 1, OFF_HTT_RINGS + 0x10000, 1024, 4),
                (0, 1, 2, OFF_HTT_RINGS + 0x18000, 1024, 4),
                (6, 0, 1, OFF_HTT_RINGS + 0x20000, 1024, 8),
            ];
            for (i, &(ring, kind, pdev, base_off, count, sz)) in rings.iter().enumerate() {
                let heads = dma_pa(OFF_HTT_PTRS + 8 * i) as u32;
                let bufs = kind != 0;
                let words = [
                    0x0b | (pdev << 8) | (ring << 16) | (kind << 24),
                    dma_pa(base_off) as u32,
                    0,
                    (count * sz) | (sz << 16) | ((u32::from(kind == 1)) << 25),
                    heads,
                    0,
                    heads + 4,
                    0, 0, 0, 0,
                    if bufs { (500 >> 3) << 16 } else { ((256 >> 3) << 16) | sz },
                    if bufs { count >> 3 } else { 0 },
                ];
                let mut h = [0u8; 52];
                for (k, &w) in words.iter().enumerate() {
                    h[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
                }
                self.htc_frame(self.htt_ep, &h, 0)?;
                self.ce_wait_drain(4, 200);
                delay_ms(10);
                self.ce_poll(qmi, mhi)?;
            }
            for pdev in 1u32..=2 {
                let words = [
                    0x0c | (pdev << 8) | (1 << 26),
                    2048, 0, 0, 1 << 24,
                    (1 << 18) | (1 << 21) | (1 << 24),
                    (1 << 0) | (1 << 2) | (1 << 3),
                    u32::from(HTT_RX_PAYLOAD) | (u32::from(HTT_RX_HEADER) << 16),
                    u32::from(HTT_RX_START) << 16,
                    0, 0, 0, 0, 0, 0, 0, 0,
                ];
                let mut h = [0u8; 68];
                for (k, &w) in words.iter().enumerate() {
                    h[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
                }
                self.htc_frame(self.htt_ep, &h, 0)?;
                self.ce_wait_drain(4, 200);
                delay_ms(10);
                self.ce_poll(qmi, mhi)?;
            }
            self.drain_credits(qmi, mhi, self.total, 300)?;
            self.poll_ms(qmi, mhi, 200)?;
            diag(95, mhi.ee());
            if mhi.ee() == 3 {
                return Err(0x455);
            }
            Ok(self.htt_ver)
        }

        /// Start passive 2.4 + 5 GHz scan and collect beacons into `AP_TABLE`.
        pub fn scan(&mut self, qmi: &mut Qmi, mhi: &mut Mhi, secs: u64) -> Result<(usize, u32), u32> {
            diag(107, self.credits);
            let cmd = unsafe { &mut *core::ptr::addr_of_mut!(WMI_CMD_BUF) };
            let n_ant = self.chains.count_ones().max(1);
            let mac_lo = u32::from_le_bytes([self.mac[0], self.mac[1], self.mac[2], self.mac[3]]);
            let mac_hi = u32::from_le_bytes([self.mac[4], self.mac[5], 0, 0]);
            let mut bands = [0u8; 32];
            for band in 0u32..2 {
                let o = 16 * band as usize;
                bands[o..o + 4].copy_from_slice(&((0x19bu32 << 16) | 12).to_le_bytes());
                bands[o + 4..o + 8].copy_from_slice(&band.to_le_bytes());
                bands[o + 8..o + 12].copy_from_slice(&n_ant.to_le_bytes());
                bands[o + 12..o + 16].copy_from_slice(&n_ant.to_le_bytes());
            }
            let mut wb = WmiBuilder::new(cmd, WMI_VDEV_CREATE_CMDID);
            wb.tlv_words(0x56, &[0, 2, 0, mac_lo, mac_hi, 2, 0, 0, 0, 0, 0xff]);
            wb.tlv(0x12, &bands);
            let wn = wb.finish();
            diag(304, self.chains);
            diag(305, dma_rd32(OFF_CE_MEM + 12));
            diag(306, dma_rd32(OFF_CE_MEM + 16));
            diag(307, rd32(BAR_VA + 0x48));
            self.wmi_cmd(qmi, mhi, &cmd[..wn])?;
            self.drain_credits(qmi, mhi, self.total, 500)?;
            self.poll_ms(qmi, mhi, 50)?;
            diag(96, mhi.ee());
            if mhi.ee() == 3 {
                return Err(0x434);
            }

            const NCH: usize = 38;
            let mut chans = [0u32; NCH];
            let mut ci = 0usize;
            for i in 0..13 { chans[ci] = 2412 + 5 * i; ci += 1; }
            for i in 0..8 { chans[ci] = 5180 + 20 * i; ci += 1; }
            for i in 0..12 { chans[ci] = 5500 + 20 * i; ci += 1; }
            for i in 0..5 { chans[ci] = 5745 + 20 * i; ci += 1; }

            let ch_tlvs = unsafe { &mut *core::ptr::addr_of_mut!(CH_TLV_BUF) };
            for (i, &c) in chans.iter().enumerate() {
                let o = i * 28;
                let flags = (1 << 7) | (1 << 11) | if c < 5000 { 5 } else { 4 };
                let words = [(0x50u32 << 16) | 24, c, c, 0, flags, (20 << 8) | (20 << 16), 0];
                for (k, &w) in words.iter().enumerate() {
                    ch_tlvs[o + 4 * k..o + 4 * k + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
            let mut wb = WmiBuilder::new(cmd, WMI_SCAN_CHAN_LIST_CMDID);
            wb.tlv_words(0x4f, &[NCH as u32, 0, 0]);
            wb.tlv(0x12, ch_tlvs);
            let wn = wb.finish();
            self.wmi_cmd(qmi, mhi, &cmd[..wn])?;
            self.drain_credits(qmi, mhi, self.total, 500)?;
            self.poll_ms(qmi, mhi, 50)?;
            diag(97, mhi.ee());
            if mhi.ee() == 3 {
                return Err(0x435);
            }

            let mut head = [0u32; 39];
            let h0 = [
                0xa000, 1, 0, 1, 0x1f | 0x40, 50, 150, 50, 500, 0, 0, 0, 20000, 5, 0x11, 0,
                NCH as u32, 1, 0, 0, 0,
            ];
            head[..21].copy_from_slice(&h0);
            head[36] = 40;
            head[37] = 30;
            let mut wb = WmiBuilder::new(cmd, WMI_START_SCAN_CMDID);
            wb.tlv_words(0x4d, &head);
            wb.tlv_words(0x10, &chans);
            wb.tlv(0x13, &[]);
            wb.tlv(0x13, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0]);
            wb.tlv(0x11, &[]);
            let wn = wb.finish();
            self.scan_done = false;
            self.wmi_cmd(qmi, mhi, &cmd[..wn])?;
            self.drain_credits(qmi, mhi, self.total, 500)?;
            self.poll_ms(qmi, mhi, 50)?;
            diag(98, mhi.ee());
            if mhi.ee() == 3 {
                return Err(0x436);
            }
            diag(99, self.credits);

            let t0 = counter();
            let timeout = freq() * secs;
            while !self.scan_done && counter().wrapping_sub(t0) < timeout {
                self.ce_poll(qmi, mhi)?;
                if mhi.ee() == 3 {
                    diag(17, 1);
                    break;
                }
            }
            Ok((self.ap_count, self.beacon_count))
        }
    }
}

#[cfg(target_os = "none")]
pub use rt::{Wmi, AP_TABLE};
