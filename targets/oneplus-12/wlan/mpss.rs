//! OnePlus 12 (SM8650 / "waffle") Modem MPSS runtime inside `services/radio`:
//! - SMEM host (0, 1) + GLINK v1 (`IPCRTR`) + QRTR v1 transport (buffered TX queue)
//! - AP QRTR servers: RMTFS (`0x0e`, strictly RAM-backed EFS, ZERO UFS writes),
//!   MEMSHARE (`0x34`), PD_MAPPER (`0x40`), and minimal TFTP (`0x1000`)
//! - QMI Cellular client: DMS (`0x02`), UIM (`0x0b`), NAS (`0x03`)
//! - QMI Location (GPS) client: LOC (`0x10`), strictly integer/no-FP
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
pub const MAX_TX_PKT: usize = 1024;
const TX_Q_DEPTH: usize = 16;
const FIFO_FULL_RESERVE: usize = 8;
const TX_BLOCKED_RESERVE: usize = 8;

pub const QRTR_TYPE_DATA: u32 = 1;
pub const QRTR_TYPE_HELLO: u32 = 2;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_RESUME_TX: u32 = 7;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_PORT_CTRL_32: u32 = 0xffff_fffe;
pub const QRTR_PORT_CTRL_16: u32 = 0xfffe;
pub const LOCAL_QRTR_NODE: u32 = 1;
pub const MPSS_QRTR_NODE: u32 = 0;

// AP-hosted QRTR services & ports (matching targets/moto-g-play-2024/wlan/modem_smem.c).
pub const PORT_RMTFS: u32 = 14;
pub const PORT_MEMSHARE: u32 = 52;
pub const PORT_PD_MAPPER: u32 = 64;
pub const PORT_TFTP: u32 = 4096;

// Ephemeral QMI client ports on AP node 1.
pub const CLIENT_LOC: u32 = 0x7003;
pub const CLIENT_DMS: u32 = 0x7004;
pub const CLIENT_UIM: u32 = 0x7005;
pub const CLIENT_NAS: u32 = 0x7007;

// Well-known Qualcomm QMI service IDs.
pub const QMI_SVC_WDS: u32 = 0x01;
pub const QMI_SVC_DMS: u32 = 0x02;
pub const QMI_SVC_NAS: u32 = 0x03;
pub const QMI_SVC_VOICE: u32 = 0x09;
pub const QMI_SVC_UIM: u32 = 0x0b;
pub const QMI_SVC_RMTFS: u32 = 0x0e;
pub const QMI_SVC_LOC: u32 = 0x10;
pub const QMI_SVC_TIME: u32 = 0x18;
pub const QMI_SVC_PDC: u32 = 0x24;
pub const QMI_SVC_SSCTL: u32 = 0x2b;
pub const QMI_SVC_MEMSHARE: u32 = 0x34;
pub const QMI_SVC_PD_MAPPER: u32 = 0x40;
pub const QMI_SVC_TFTP: u32 = 0x1000;

// Named behavioral constants.
pub const CELL_SET_ONLINE: bool = true;
pub const CELL_POLL_MS: u32 = 2000;

// QMI message IDs.
pub const QMI_DMS_GET_IDS: u16 = 0x0025;
pub const QMI_DMS_GET_OP_MODE: u16 = 0x002d;
pub const QMI_DMS_SET_OP_MODE: u16 = 0x002e;
pub const QMI_UIM_GET_CARD_STATUS: u16 = 0x002f;
pub const QMI_UIM_GET_SLOT_STATUS: u16 = 0x0047;
pub const QMI_NAS_GET_SIGNAL_STRENGTH: u16 = 0x0020;
pub const QMI_NAS_GET_SERVING_SYSTEM: u16 = 0x0024;
pub const QMI_NAS_GET_RF_BAND_INFO: u16 = 0x0031;
pub const QMI_NAS_GET_SIGNAL_INFO: u16 = 0x004f;
pub const QMI_LOC_REGISTER: u16 = 0x0021;
pub const QMI_LOC_START: u16 = 0x0022;
pub const QMI_LOC_STOP: u16 = 0x0023;
pub const QMI_LOC_POSITION: u16 = 0x0024;

// Shared EFS RAM snapshot offsets inside 16 MiB MPSS_EFS_STAGE_VA.
pub const EFS_FS1_OFF: usize = 0x0000_0000;
pub const EFS_FS1_CAP: usize = 0x0040_0000;
pub const EFS_FS2_OFF: usize = 0x0040_0000;
pub const EFS_FS2_CAP: usize = 0x0040_0000;
pub const EFS_FSG_OFF: usize = 0x0080_0000;
pub const EFS_FSG_CAP: usize = 0x0040_0000;
pub const EFS_FSC_OFF: usize = 0x00c0_0000;
pub const EFS_FSC_CAP: usize = 0x0002_0000;
pub const EFS_HDR_OFF: usize = 0x00fe_0000;
pub const EFS_MAGIC: u32 = 0x3153_4645; // "EFS1"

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

/// Abstract memory backend for RAM-only RMTFS DMA + volatile EFS snapshot.
pub trait RmtfsBacking {
    fn rmtfs_ready(&self) -> bool;
    fn memshare_ready(&self) -> bool;
    fn rmtfs_dma_pa(&self) -> u64;
    fn rmtfs_dma_len(&self) -> usize;
    fn memshare_c1_pa(&self) -> u64;
    fn memshare_c1_len(&self) -> u32;
    fn memshare_c6_pa(&self) -> u64;
    fn memshare_c6_len(&self) -> u32;
    fn file_size(&self, id: u32) -> usize;
    /// Copy `bytes` between volatile EFS file (`id`, `file_off`) and RMTFS DMA (`dma_off`).
    /// `write_to_efs == true` writes to volatile RAM only — NEVER to flash/UFS.
    fn copy_iovec(&mut self, id: u32, file_off: usize, dma_off: usize, bytes: usize, write_to_efs: bool) -> bool;
}

#[inline]
fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}
#[inline]
fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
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

// ============================================================================
// Pure QRTR v1 packet builders
// ============================================================================

pub fn build_qrtr_packet(
    out: &mut [u8],
    qtype: u32,
    src_node: u32,
    src_port: u32,
    dst_node: u32,
    dst_port: u32,
    body: &[u8],
) -> Option<usize> {
    let padded = (body.len() + 3) & !3;
    let total = 32usize.checked_add(padded)?;
    if total > out.len() {
        return None;
    }
    out[0..4].copy_from_slice(&1u32.to_le_bytes());
    out[4..8].copy_from_slice(&qtype.to_le_bytes());
    out[8..12].copy_from_slice(&src_node.to_le_bytes());
    out[12..16].copy_from_slice(&src_port.to_le_bytes());
    out[16..20].copy_from_slice(&0u32.to_le_bytes());
    out[20..24].copy_from_slice(&(body.len() as u32).to_le_bytes());
    out[24..28].copy_from_slice(&dst_node.to_le_bytes());
    out[28..32].copy_from_slice(&dst_port.to_le_bytes());
    out[32..32 + body.len()].copy_from_slice(body);
    for b in &mut out[32 + body.len()..total] {
        *b = 0;
    }
    Some(total)
}

pub fn build_qrtr_hello(local_node: u32) -> [u8; 52] {
    let mut body = [0u8; 20];
    body[0..4].copy_from_slice(&QRTR_TYPE_HELLO.to_le_bytes());
    let mut p = [0u8; 52];
    let _ = build_qrtr_packet(
        &mut p,
        QRTR_TYPE_HELLO,
        local_node,
        QRTR_PORT_CTRL_32,
        MPSS_QRTR_NODE,
        QRTR_PORT_CTRL_32,
        &body,
    );
    p
}

pub fn build_qrtr_new_server(local_node: u32, service: u32, instance: u32, port: u32) -> [u8; 52] {
    let mut body = [0u8; 20];
    body[0..4].copy_from_slice(&QRTR_TYPE_NEW_SERVER.to_le_bytes());
    body[4..8].copy_from_slice(&service.to_le_bytes());
    body[8..12].copy_from_slice(&instance.to_le_bytes());
    body[12..16].copy_from_slice(&local_node.to_le_bytes());
    body[16..20].copy_from_slice(&port.to_le_bytes());
    let mut p = [0u8; 52];
    let _ = build_qrtr_packet(
        &mut p,
        QRTR_TYPE_NEW_SERVER,
        local_node,
        QRTR_PORT_CTRL_32,
        MPSS_QRTR_NODE,
        QRTR_PORT_CTRL_32,
        &body,
    );
    p
}

pub fn build_qrtr_resume_tx(src_node: u32, local_port: u32, dst_node: u32, dst_port: u32) -> [u8; 52] {
    let mut body = [0u8; 20];
    body[0..4].copy_from_slice(&QRTR_TYPE_RESUME_TX.to_le_bytes());
    body[4..8].copy_from_slice(&src_node.to_le_bytes());
    body[8..12].copy_from_slice(&local_port.to_le_bytes());
    let mut p = [0u8; 52];
    let _ = build_qrtr_packet(&mut p, QRTR_TYPE_RESUME_TX, src_node, local_port, dst_node, dst_port, &body);
    p
}

// ============================================================================
// Pure QMI TLV helpers & Cellular / LOC / RMTFS / MEMSHARE / PD_MAPPER codecs
// ============================================================================

pub fn qmi_init_msg(buf: &mut [u8], cntl: u8, txn: u16, msg_id: u16) -> usize {
    buf[0] = cntl;
    buf[1..3].copy_from_slice(&txn.to_le_bytes());
    buf[3..5].copy_from_slice(&msg_id.to_le_bytes());
    buf[5..7].copy_from_slice(&0u16.to_le_bytes());
    7
}

pub fn qmi_add_tlv(buf: &mut [u8], off: &mut usize, tag: u8, val: &[u8]) -> bool {
    if *off + 3 + val.len() > buf.len() {
        return false;
    }
    buf[*off] = tag;
    buf[*off + 1..*off + 3].copy_from_slice(&(val.len() as u16).to_le_bytes());
    buf[*off + 3..*off + 3 + val.len()].copy_from_slice(val);
    *off += 3 + val.len();
    true
}

pub fn qmi_finish(buf: &mut [u8], total: usize) -> usize {
    let payload_len = (total - 7) as u16;
    buf[5..7].copy_from_slice(&payload_len.to_le_bytes());
    total
}

pub fn qmi_parse_result(buf: &[u8]) -> Option<(u16, u16)> {
    if buf.len() < 7 || le16(buf, 5) as usize != buf.len() - 7 {
        return None;
    }
    let mut off = 7usize;
    while off + 3 <= buf.len() {
        let tag = buf[off];
        let vlen = le16(buf, off + 1) as usize;
        off += 3;
        if off + vlen > buf.len() {
            return None;
        }
        if tag == 0x02 && vlen == 4 {
            return Some((le16(buf, off), le16(buf, off + 2)));
        }
        off += vlen;
    }
    None
}

fn gsm7_char(s: u8) -> u8 {
    match s {
        0x00 => b'@',
        0x02 => b'$',
        0x0a | 0x0d => b' ',
        0x11 => b'_',
        0x20..=0x5a | 0x61..=0x7a => s,
        _ => 0,
    }
}

pub fn decode_plmn_name(src: &[u8], dst: &mut [u8; 24]) {
    *dst = [0u8; 24];
    let mut len = src.len();
    while len > 0 && src[len - 1] == 0 {
        len -= 1;
    }
    if len == 0 {
        return;
    }
    if src[..len].iter().all(|&c| (0x20..0x7f).contains(&c)) {
        let n = len.min(23);
        dst[..n].copy_from_slice(&src[..n]);
        return;
    }
    // Try 3GPP TS 23.038 7-bit packed GSM string (e.g. "T-Mobile" in 7 bytes).
    let max_sep = (len * 8) / 7;
    let mut tmp = [0u8; 24];
    let mut out_n = 0usize;
    let mut ok = true;
    for i in 0..max_sep.min(23) {
        let bit = i * 7;
        let idx = bit >> 3;
        let sh = bit & 7;
        let mut raw = u16::from(src[idx]);
        if idx + 1 < len {
            raw |= u16::from(src[idx + 1]) << 8;
        }
        let sep = ((raw >> sh) & 0x7f) as u8;
        if i + 1 == max_sep && (sep == 0 || sep == 0x0d) {
            break;
        }
        let ch = gsm7_char(sep);
        if ch == 0 {
            ok = false;
            break;
        }
        tmp[out_n] = ch;
        out_n += 1;
    }
    if ok && out_n > 0 {
        dst[..out_n].copy_from_slice(&tmp[..out_n]);
        return;
    }
    let n = len.min(23);
    for i in 0..n {
        let c = src[i];
        dst[i] = if (0x20..0x7f).contains(&c) { c } else { b'?' };
    }
}

fn decode_bcd_iccid(bcd: &[u8], out: &mut [u8; 24]) -> usize {
    *out = [0u8; 24];
    let mut n = 0usize;
    for &byte in bcd {
        for nib in [byte & 0x0f, (byte >> 4) & 0x0f] {
            if nib == 0x0f {
                return n;
            }
            if nib <= 9 && n < 23 {
                out[n] = b'0' + nib;
                n += 1;
            }
        }
    }
    n
}

fn rsrp_to_bars(rsrp: i16, rssi: i16) -> u8 {
    if rsrp < 0 && rsrp > -150 {
        if rsrp >= -85 { 4 }
        else if rsrp >= -95 { 3 }
        else if rsrp >= -105 { 2 }
        else if rsrp >= -120 { 1 }
        else { 0 }
    } else if rssi < 0 && rssi > -125 {
        if rssi >= -75 { 4 }
        else if rssi >= -85 { 3 }
        else if rssi >= -95 { 2 }
        else if rssi >= -105 { 1 }
        else { 0 }
    } else {
        0
    }
}

pub fn format_u16_digits(v: u16, width: usize, out: &mut [u8; 4]) {
    *out = [0u8; 4];
    if width == 2 {
        out[0] = b'0' + ((v / 10) % 10) as u8;
        out[1] = b'0' + (v % 10) as u8;
    } else {
        out[0] = b'0' + ((v / 100) % 10) as u8;
        out[1] = b'0' + ((v / 10) % 10) as u8;
        out[2] = b'0' + (v % 10) as u8;
    }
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
        QMI_SVC_PD_MAPPER => 1 << 11,
        _ => 0,
    }
}

// ============================================================================
// Cellular & Location state snapshots (consumed by RADIO IPC + MPSS_DIAG)
// ============================================================================

#[derive(Clone, Copy)]
pub struct CellStatus {
    pub sim_state: u8,       // 0=absent, 1=present, 2=pin, 3=puk, 4=ready, 5=err
    pub num_slots: u8,
    pub card_known: bool,
    pub pin_retries: i8,
    pub dms_mode: u8,        // 0=online, 1=lpm, 0xff=unknown
    pub nas_registered: u8,  // 0=not_reg, 1=reg, 2=searching, 3=denied
    pub ps_attached: u8,
    pub roaming: u8,
    pub rat: u8,             // 8=LTE, 0x0c=NR5G, ...
    pub signal_bars: u8,
    pub rssi_dbm: i16,
    pub rsrp_dbm: i16,
    pub rsrq_db: i8,
    pub snr_tenth_db: i16,
    pub mcc: [u8; 4],
    pub mnc: [u8; 4],
    pub mnc_len: u8,
    pub operator_name: [u8; 24],
    pub imei: [u8; 16],
    pub imei_valid: bool,
    pub iccid: [u8; 24],
    pub iccid_valid: bool,
    pub lte_band: u16,
    pub lte_earfcn: u32,
    pub qmi_tx: u32,
    pub qmi_rx: u32,
}

impl CellStatus {
    pub const fn new() -> Self {
        Self {
            sim_state: 0,
            num_slots: 0,
            card_known: false,
            pin_retries: -1,
            dms_mode: 0xff,
            nas_registered: 0,
            ps_attached: 0,
            roaming: 0,
            rat: 0,
            signal_bars: 0,
            rssi_dbm: 0,
            rsrp_dbm: 0,
            rsrq_db: 0,
            snr_tenth_db: 0,
            mcc: [0; 4],
            mnc: [0; 4],
            mnc_len: 0,
            operator_name: [0; 24],
            imei: [0; 16],
            imei_valid: false,
            iccid: [0; 24],
            iccid_valid: false,
            lte_band: 0,
            lte_earfcn: 0,
            qmi_tx: 0,
            qmi_rx: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct LocState {
    pub port: u32,
    pub node: u32,
    pub owner: u32,
    pub active_owner: u32,
    pub txn: u16,
    pub waiting: u16,
    pub registered: bool,
    pub active: bool,
    pub session: u8,
    pub valid: bool,
    pub fix: [u8; 16],
    pub expires_ms: u32,
    pub retry_ms: u32,
    pub fix_ms: u32,
    pub rx_cnt: u32,
}

impl LocState {
    pub const fn new() -> Self {
        Self {
            port: 0,
            node: 0,
            owner: 0,
            active_owner: 0,
            txn: 0,
            waiting: 0,
            registered: false,
            active: false,
            session: 0,
            valid: false,
            fix: [0; 16],
            expires_ms: 0,
            retry_ms: 0,
            fix_ms: 0,
            rx_cnt: 0,
        }
    }

    pub fn query(&mut self, owner: u32, out: &mut [u8; 16], now_ms: u32) -> i32 {
        if owner != self.owner {
            self.valid = false;
            self.fix = [0; 16];
        }
        self.owner = owner;
        self.expires_ms = if owner != 0 { now_ms.wrapping_add(5000) } else { 0 };
        if owner == 0 || self.port == 0 {
            return -1;
        }
        if !self.valid || self.active_owner != owner || now_ms.wrapping_sub(self.fix_ms) > 5000 {
            return 0;
        }
        *out = self.fix;
        1
    }

    pub fn build_next_request(&mut self, out: &mut [u8; 32], now_ms: u32) -> usize {
        if self.owner != 0 && now_ms.wrapping_sub(self.expires_ms) < 0x8000_0000 {
            self.owner = 0;
            self.valid = false;
            self.fix = [0; 16];
        }
        if self.port == 0 || (self.retry_ms != 0 && now_ms.wrapping_sub(self.retry_ms) >= 0x8000_0000) {
            return 0;
        }
        let op = if self.active && self.active_owner != self.owner {
            QMI_LOC_STOP
        } else if self.owner != 0 && !self.registered {
            QMI_LOC_REGISTER
        } else if self.owner != 0 && !self.active {
            QMI_LOC_START
        } else if self.waiting != 0 {
            self.waiting
        } else {
            return 0;
        };
        let txn = if op == self.waiting { self.txn } else { self.txn.wrapping_add(1).max(1) };
        let mut off = qmi_init_msg(out, 0, txn, op);
        if op == QMI_LOC_REGISTER {
            let mask = 1u64.to_le_bytes(); // Position Report event
            let _ = qmi_add_tlv(out, &mut off, 0x01, &mask);
        } else {
            let sess = if op == QMI_LOC_START && !self.active {
                (self.session % 255) + 1
            } else {
                self.session
            };
            let _ = qmi_add_tlv(out, &mut off, 0x01, &[sess]);
            if op == QMI_LOC_START {
                let _ = qmi_add_tlv(out, &mut off, 0x10, &1u32.to_le_bytes()); // periodic
                let _ = qmi_add_tlv(out, &mut off, 0x13, &1000u32.to_le_bytes()); // 1000 ms
            }
        }
        self.waiting = op;
        self.txn = txn;
        self.retry_ms = now_ms.wrapping_add(1000);
        if op == QMI_LOC_START && !self.active {
            self.session = out[10];
            self.active_owner = self.owner;
            self.active = true;
            self.valid = false;
            self.fix = [0; 16];
        }
        qmi_finish(out, off)
    }

    pub fn handle_rx(&mut self, msg: &[u8], now_ms: u32) {
        if msg.len() < 7 || le16(msg, 5) as usize != msg.len() - 7 {
            return;
        }
        self.rx_cnt = self.rx_cnt.wrapping_add(1);
        let cntl = msg[0];
        let txn = le16(msg, 1);
        let id = le16(msg, 3);
        let is_reply = cntl == 2 && id == self.waiting && txn == self.txn;
        let is_pos = cntl == 4
            && id == QMI_LOC_POSITION
            && self.active
            && self.owner != 0
            && self.active_owner == self.owner
            && now_ms.wrapping_sub(self.expires_ms) >= 0x8000_0000;
        if !is_reply && !is_pos {
            return;
        }
        let mut result = u32::MAX;
        let mut status = u32::MAX;
        let mut session = 0u8;
        let mut satellite = 1u32;
        let mut lat: Option<[u8; 8]> = None;
        let mut lon: Option<[u8; 8]> = None;
        let mut off = 7usize;
        while off + 3 <= msg.len() {
            let tag = msg[off];
            let vlen = le16(msg, off + 1) as usize;
            off += 3;
            if off + vlen > msg.len() {
                return;
            }
            let val = &msg[off..off + vlen];
            if is_reply && tag == 0x02 && vlen == 4 {
                result = u32::from(le16(val, 0));
            }
            if is_pos {
                match (tag, vlen) {
                    (0x01, 4) => status = le32(val, 0),
                    (0x02, 1) => session = val[0],
                    (0x10, 8) => lat = Some([val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]]),
                    (0x11, 8) => lon = Some([val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]]),
                    (0x23, 4) => satellite = le32(val, 0) & 1,
                    _ => {}
                }
            }
            off += vlen;
        }
        if is_reply && result != u32::MAX {
            self.waiting = 0;
            if id == QMI_LOC_REGISTER {
                self.registered = result == 0;
            }
            if (id == QMI_LOC_STOP && result == 0) || (id == QMI_LOC_START && result != 0) {
                self.active = false;
                self.active_owner = 0;
                self.valid = false;
                self.fix = [0; 16];
            }
            if result == 0 {
                self.retry_ms = now_ms;
            }
            return;
        }
        if !is_pos || status != 0 || session != self.session || satellite == 0 {
            return;
        }
        let (Some(lat_b), Some(lon_b)) = (lat, lon) else { return };
        // Binary64 absolute bounds check (|lat| <= 90.0, |lon| <= 180.0) without FP regs.
        const ABS_MASK: u64 = u64::MAX >> 1;
        if (u64::from_le_bytes(lat_b) & ABS_MASK) > 0x4056_8000_0000_0000
            || (u64::from_le_bytes(lon_b) & ABS_MASK) > 0x4066_8000_0000_0000
        {
            return;
        }
        self.fix[0..8].copy_from_slice(&lat_b);
        self.fix[8..16].copy_from_slice(&lon_b);
        self.valid = true;
        self.fix_ms = now_ms;
    }
}

// ============================================================================
// Pure AP QRTR Service Handlers: RMTFS (0x0e), MEMSHARE (0x34), PD_MAPPER (0x40), TFTP (0x1000)
// ============================================================================

#[derive(Clone, Copy)]
pub struct RmtfsState {
    pub handles_open: u32,
    pub handles_ever: u32,
    pub last_id: u32,
    pub rw_ops: u32,
    pub err_cnt: u32,
    pub bytes_read: u32,
    pub bytes_written: u32,
    pub unknown_path: [u8; 32],
}

impl RmtfsState {
    pub const fn new() -> Self {
        Self {
            handles_open: 0,
            handles_ever: 0,
            last_id: 0,
            rw_ops: 0,
            err_cnt: 0,
            bytes_read: 0,
            bytes_written: 0,
            unknown_path: [0; 32],
        }
    }

    pub fn diag_word(&self) -> u32 {
        let ever = (self.handles_ever >> 1) & 0x0f;
        let open = (self.handles_open >> 1) & 0x0f;
        let ops = self.rw_ops.min(0xff);
        let errs = self.err_cnt.min(0xff);
        ever | (open << 4) | ((self.last_id & 0xff) << 8) | (ops << 16) | (errs << 24)
    }

    fn map_path(path: &[u8]) -> u32 {
        let trimmed = path.iter().position(|&b| b == 0).map_or(path, |n| &path[..n]);
        match trimmed {
            b"/boot/modem_fs1" => 1,
            b"/boot/modem_fs2" => 2,
            b"/boot/modem_fsg" => 3,
            b"/boot/modem_fsc" => 4,
            _ => 0,
        }
    }

    pub fn handle<B: RmtfsBacking>(&mut self, backing: &mut B, req: &[u8], rsp: &mut [u8; 64]) -> usize {
        if req.len() < 7 || req[0] != 0 || le16(req, 5) as usize != req.len() - 7 {
            return 0;
        }
        let txn = le16(req, 1);
        let op = le16(req, 3);
        let mut params: [Option<&[u8]>; 5] = [None; 5];
        let mut error = 0u16;
        let mut at = 7usize;
        while at < req.len() {
            if req.len() - at < 3 {
                error = 2;
                break;
            }
            let tag = req[at] as usize;
            let len = le16(req, at + 1) as usize;
            at += 3;
            if len > req.len() - at {
                error = 2;
                break;
            }
            if tag < 5 {
                if params[tag].is_some() {
                    error = 2;
                    break;
                }
                params[tag] = Some(&req[at..at + len]);
            }
            at += len;
        }

        let mut width = 0usize;
        let mut value = 0u64;
        if error == 0 && !backing.rmtfs_ready() {
            error = 1;
        }
        if error == 0 {
            match op {
                1 => {
                    // OPEN
                    if let Some(p) = params[1] {
                        let id = Self::map_path(p);
                        if id == 0 {
                            if self.unknown_path[0] == 0 {
                                let n = p.len().min(31);
                                self.unknown_path[..n].copy_from_slice(&p[..n]);
                            }
                            error = 1;
                        } else {
                            self.handles_open |= 1u32 << id;
                            self.handles_ever |= 1u32 << id;
                            self.last_id = id;
                            value = u64::from(id);
                            width = 4;
                        }
                    } else {
                        error = 2;
                    }
                }
                2 | 3 | 4 | 5 => {
                    let id = params[1].filter(|b| b.len() == 4).map_or(0, |b| le32(b, 0));
                    if id == 0 || id > 4 || (self.handles_open & (1u32 << id)) == 0 {
                        error = 1;
                    } else {
                        self.last_id = id;
                        match op {
                            2 => {
                                // CLOSE
                                self.handles_open &= !(1u32 << id);
                            }
                            3 => {
                                // RW_IOVEC (volatile RAM only!)
                                self.rw_ops = self.rw_ops.wrapping_add(1);
                                let ok = match (params[2], params[3]) {
                                    (Some(dir_b), Some(vec_b))
                                        if dir_b.len() == 1 && !vec_b.is_empty() && dir_b[0] <= 1 =>
                                    {
                                        let write = dir_b[0] == 1;
                                        let entries = vec_b[0] as usize;
                                        let dma_base = backing.rmtfs_dma_pa();
                                        let dma_len = backing.rmtfs_dma_len() as u64;
                                        let fsz = backing.file_size(id) as u64;
                                        if vec_b.len() != 1 + entries * 12 || (write && id == 3) {
                                            false
                                        } else {
                                            let mut valid = true;
                                            for k in 0..entries {
                                                let e = &vec_b[1 + 12 * k..1 + 12 * (k + 1)];
                                                let start = u64::from(le32(e, 0)) << 9;
                                                let phys = u64::from(le32(e, 4));
                                                let nbytes = u64::from(le32(e, 8)) << 9;
                                                if start > fsz
                                                    || nbytes > fsz - start
                                                    || phys < dma_base
                                                    || phys > dma_base + dma_len
                                                    || nbytes > dma_base + dma_len - phys
                                                {
                                                    valid = false;
                                                    break;
                                                }
                                            }
                                            if valid {
                                                for k in 0..entries {
                                                    let e = &vec_b[1 + 12 * k..1 + 12 * (k + 1)];
                                                    let start = (le32(e, 0) as usize) << 9;
                                                    let dma_off = (u64::from(le32(e, 4)) - dma_base) as usize;
                                                    let nbytes = (le32(e, 8) as usize) << 9;
                                                    if !backing.copy_iovec(id, start, dma_off, nbytes, write) {
                                                        valid = false;
                                                        break;
                                                    }
                                                    if write {
                                                        self.bytes_written = self.bytes_written.wrapping_add(nbytes as u32);
                                                    } else {
                                                        self.bytes_read = self.bytes_read.wrapping_add(nbytes as u32);
                                                    }
                                                }
                                            }
                                            valid
                                        }
                                    }
                                    _ => false,
                                };
                                if !ok {
                                    error = 1;
                                }
                            }
                            4 => {
                                // ALLOC_BUFF
                                if let Some(sz_b) = params[2].filter(|b| b.len() == 4) {
                                    let want = le32(sz_b, 0) as usize;
                                    if want <= backing.rmtfs_dma_len() {
                                        value = backing.rmtfs_dma_pa();
                                        width = 8;
                                    } else {
                                        error = 1;
                                    }
                                } else {
                                    error = 1;
                                }
                            }
                            5 => {
                                // GET_DEV_ERROR
                                value = 0;
                                width = 1;
                            }
                            _ => error = 2,
                        }
                    }
                }
                _ => error = 2,
            }
        }
        if error != 0 {
            self.err_cnt = self.err_cnt.wrapping_add(1);
        }
        let mut off = qmi_init_msg(rsp, 2, txn, op);
        let mut res_tlv = [0u8; 4];
        res_tlv[0..2].copy_from_slice(&(u16::from(error != 0)).to_le_bytes());
        res_tlv[2..4].copy_from_slice(&error.to_le_bytes());
        let _ = qmi_add_tlv(rsp, &mut off, 0x02, &res_tlv);
        if width > 0 {
            let vb = value.to_le_bytes();
            let _ = qmi_add_tlv(rsp, &mut off, 0x10, &vb[..width]);
        }
        qmi_finish(rsp, off)
    }
}

#[derive(Clone, Copy)]
pub struct MemshareState {
    pub alloc_ok: u32,
    pub query_cnt: u32,
    pub last_client: u32,
    pub last_proc: u32,
    pub last_bytes: u32,
}

impl MemshareState {
    pub const fn new() -> Self {
        Self { alloc_ok: 0, query_cnt: 0, last_client: 0, last_proc: 0, last_bytes: 0 }
    }

    pub fn diag_word(&self) -> u32 {
        self.alloc_ok.min(0xff)
            | ((self.last_client & 0xff) << 8)
            | ((self.last_proc & 0xff) << 16)
            | (self.query_cnt.min(0xff) << 24)
    }

    pub fn handle<B: RmtfsBacking>(&mut self, backing: &B, req: &[u8], rsp: &mut [u8; 64]) -> usize {
        if req.len() < 7 || req[0] != 0 || le16(req, 5) as usize != req.len() - 7 {
            return 0;
        }
        let txn = le16(req, 1);
        let op = le16(req, 3);
        let mut fields: [Option<&[u8]>; 5] = [None; 5];
        let mut proc_tlv: Option<&[u8]> = None;
        let mut at = 7usize;
        while at < req.len() {
            if req.len() - at < 3 {
                return 0;
            }
            let tag = req[at];
            let len = le16(req, at + 1) as usize;
            at += 3;
            if len > req.len() - at {
                return 0;
            }
            if (tag as usize) < 5 {
                fields[tag as usize] = Some(&req[at..at + len]);
            } else if tag == 0x10 {
                proc_tlv = Some(&req[at..at + len]);
            }
            at += len;
        }
        let mut off = qmi_init_msg(rsp, 2, txn, op);
        let mut error = 2u16;
        let mut extra_buf = [0u8; 32];
        let mut extra_len = 0usize;
        if backing.memshare_ready() {
            if op == 0x24 {
                if let Some(cb) = fields[1].filter(|b| b.len() == 4) {
                    let cid = le32(cb, 0);
                    let pid = proc_tlv.filter(|b| b.len() == 4).map_or(0, |b| le32(b, 0));
                    self.query_cnt = self.query_cnt.wrapping_add(1);
                    self.last_client = cid;
                    self.last_proc = pid;
                    let sz = match cid {
                        1 => Some(backing.memshare_c1_len()),
                        6 => Some(backing.memshare_c6_len()),
                        _ => None,
                    };
                    if let Some(size) = sz {
                        error = 0;
                        extra_buf[0] = 0x10;
                        extra_buf[1..3].copy_from_slice(&4u16.to_le_bytes());
                        extra_buf[3..7].copy_from_slice(&size.to_le_bytes());
                        extra_len = 7;
                    }
                }
            } else if op == 0x22 {
                if let (Some(cap_b), Some(cid_b), Some(pid_b), Some(seq_b)) = (
                    fields[1].filter(|b| b.len() == 4),
                    fields[2].filter(|b| b.len() == 4),
                    fields[3].filter(|b| b.len() == 4),
                    fields[4].filter(|b| b.len() == 4),
                ) {
                    let cap = le32(cap_b, 0);
                    let cid = le32(cid_b, 0);
                    let pid = le32(pid_b, 0);
                    let seq = le32(seq_b, 0);
                    self.last_client = cid;
                    self.last_proc = pid;
                    self.last_bytes = cap;
                    let region = match cid {
                        1 if cap > 0 && cap <= backing.memshare_c1_len() => Some(backing.memshare_c1_pa()),
                        6 if cap > 0 && cap <= backing.memshare_c6_len() => Some(backing.memshare_c6_pa()),
                        _ => None,
                    };
                    if let Some(pa) = region {
                        self.alloc_ok = self.alloc_ok.wrapping_add(1);
                        error = 0;
                        // TLV 0x10: sequence_id (u32)
                        extra_buf[0] = 0x10;
                        extra_buf[1..3].copy_from_slice(&4u16.to_le_bytes());
                        extra_buf[3..7].copy_from_slice(&seq.to_le_bytes());
                        // TLV 0x11: dhms_mem_alloc_addr_info (1 byte count=1 + u64 pa + u32 len)
                        extra_buf[7] = 0x11;
                        extra_buf[8..10].copy_from_slice(&13u16.to_le_bytes());
                        extra_buf[10] = 1;
                        extra_buf[11..19].copy_from_slice(&pa.to_le_bytes());
                        extra_buf[19..23].copy_from_slice(&cap.to_le_bytes());
                        extra_len = 23;
                    }
                }
            }
        }
        let mut res_tlv = [0u8; 4];
        res_tlv[0..2].copy_from_slice(&(u16::from(error != 0)).to_le_bytes());
        res_tlv[2..4].copy_from_slice(&error.to_le_bytes());
        let _ = qmi_add_tlv(rsp, &mut off, 0x02, &res_tlv);
        if extra_len > 0 && off + extra_len <= rsp.len() {
            rsp[off..off + extra_len].copy_from_slice(&extra_buf[..extra_len]);
            off += extra_len;
        }
        qmi_finish(rsp, off)
    }
}

pub fn pd_mapper_handle(req: &[u8], rsp: &mut [u8; 128]) -> usize {
    if req.len() < 7 || req[0] != 0 || le16(req, 5) as usize != req.len() - 7 {
        return 0;
    }
    let txn = le16(req, 1);
    let op = le16(req, 3);
    if op != 0x21 && op != 0x24 {
        return 0;
    }
    let mut name: Option<&[u8]> = None;
    let mut offset = 0u32;
    let mut at = 7usize;
    while at < req.len() {
        if req.len() - at < 3 {
            return 0;
        }
        let tag = req[at];
        let len = le16(req, at + 1) as usize;
        at += 3;
        if len > req.len() - at {
            return 0;
        }
        if tag == 1 {
            name = Some(&req[at..at + len]);
        } else if tag == 0x10 && len == 4 {
            offset = le32(req, at);
        }
        at += len;
    }
    let error = if name.is_none_or(|n| n.is_empty() || n.len() > 64) { 2u16 } else { 0u16 };
    let domain: Option<&[u8]> = if error == 0 && op == 0x21 {
        let raw = name.unwrap();
        let trimmed = raw.iter().position(|&b| b == 0).map_or(raw, |n| &raw[..n]);
        match trimmed {
            b"gps/gps_service" | b"tms/servreg" => Some(b"msm/modem/root_pd"),
            b"oempd/srv1" => Some(b"msm/modem/oem_pd"),
            _ => None,
        }
    } else {
        None
    };
    let mut off = qmi_init_msg(rsp, 2, txn, op);
    let mut res_tlv = [0u8; 4];
    res_tlv[0..2].copy_from_slice(&(u16::from(error != 0)).to_le_bytes());
    res_tlv[2..4].copy_from_slice(&error.to_le_bytes());
    let _ = qmi_add_tlv(rsp, &mut off, 0x02, &res_tlv);
    if error == 0 && op == 0x21 {
        let _ = qmi_add_tlv(rsp, &mut off, 0x10, &u16::from(domain.is_some()).to_le_bytes());
        let _ = qmi_add_tlv(rsp, &mut off, 0x11, &1u16.to_le_bytes());
        if let Some(dom) = domain {
            if offset == 0 {
                let mut dlist = [0u8; 48];
                let n = dom.len();
                dlist[0] = 1;
                dlist[1] = n as u8;
                dlist[2..2 + n].copy_from_slice(dom);
                dlist[2 + n..6 + n].copy_from_slice(&180u32.to_le_bytes()); // modemr.jsn qmi_instance_id
                let _ = qmi_add_tlv(rsp, &mut off, 0x12, &dlist[..11 + n]);
            }
        }
    }
    qmi_finish(rsp, off)
}

// ============================================================================
// MpssLink: SMEM + GLINK + QRTR + AP services + QMI Cellular/LOC state machine
// ============================================================================

#[derive(Clone, Copy)]
struct RemoteIntent {
    id: u32,
    size: u32,
    in_use: bool,
    valid: bool,
}

#[derive(Clone, Copy)]
struct TxSlot {
    len: u16,
    data: [u8; MAX_TX_PKT],
}

impl TxSlot {
    const fn empty() -> Self {
        Self { len: 0, data: [0; MAX_TX_PKT] }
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
    pub servers_announced: bool,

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

    pub rmtfs: RmtfsState,
    pub memshare: MemshareState,
    pub tftp_rx_cnt: u32,
    pub tftp_err_cnt: u32,
    pub tftp_first_path: [u8; 64],
    pub pdm_rx_cnt: u32,
    pub cell: CellStatus,
    pub loc: LocState,

    qmi_txn: u16,
    cell_step: u8,
    cell_last_poll_ms: u32,
    dms_online_sent: bool,
    next_local_iid: u32,
    rintents: [RemoteIntent; 32],
    tx_q: [TxSlot; TX_Q_DEPTH],
    tx_q_head: usize,
    tx_q_tail: usize,
    rx_buf: [u8; MAX_RX_PKT],
    rx_len: usize,
    rx_active_liid: u32,
    rx_tmp: [u8; MAX_RX_PKT + 16],
    tx_body: [u8; 8 + MAX_TX_PKT],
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
            servers_announced: false,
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
            rmtfs: RmtfsState::new(),
            memshare: MemshareState::new(),
            tftp_rx_cnt: 0,
            tftp_err_cnt: 0,
            tftp_first_path: [0; 64],
            pdm_rx_cnt: 0,
            cell: CellStatus::new(),
            loc: LocState::new(),
            qmi_txn: 1,
            cell_step: 0,
            cell_last_poll_ms: 0,
            dms_online_sent: false,
            next_local_iid: 300,
            rintents: [RemoteIntent { id: 0, size: 0, in_use: false, valid: false }; 32],
            tx_q: [TxSlot::empty(); TX_Q_DEPTH],
            tx_q_head: 0,
            tx_q_tail: 0,
            rx_buf: [0u8; MAX_RX_PKT],
            rx_len: 0,
            rx_active_liid: 0,
            rx_tmp: [0u8; MAX_RX_PKT + 16],
            tx_body: [0u8; 8 + MAX_TX_PKT],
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
        if !self.attached { 0 }
        else if !self.ver_ok { 1 }
        else if !(self.local_acked && self.remote_open) { 2 }
        else if !self.hello_sent { 3 }
        else if self.server_count == 0 && self.lookup_count == 0 { 4 }
        else if self.find_service(QMI_SVC_DMS).is_some() || self.find_service(QMI_SVC_UIM).is_some() { 6 }
        else { 5 }
    }

    pub fn ipcrtr_state_bits(&self) -> u32 {
        (u32::from(self.local_open) << 0)
            | (u32::from(self.remote_open) << 1)
            | (u32::from(self.free_intent_count() > 0) << 2)
            | (u32::from(self.local_acked) << 3)
            | (u32::from(self.intents_sent) << 4)
            | (u32::from(self.hello_sent) << 5)
            | (u32::from(self.servers_announced) << 6)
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

    pub fn find_service(&self, svc: u32) -> Option<QrtrService> {
        for i in 0..self.server_count {
            if self.servers[i].service == svc {
                return Some(self.servers[i]);
            }
        }
        None
    }

    fn enqueue_tx(&mut self, pkt: &[u8]) -> bool {
        if pkt.is_empty() || pkt.len() > MAX_TX_PKT {
            return false;
        }
        if self.tx_q_tail.wrapping_sub(self.tx_q_head) >= TX_Q_DEPTH {
            return false;
        }
        let slot = &mut self.tx_q[self.tx_q_tail % TX_Q_DEPTH];
        slot.len = pkt.len() as u16;
        slot.data[..pkt.len()].copy_from_slice(pkt);
        self.tx_q_tail = self.tx_q_tail.wrapping_add(1);
        true
    }

    fn enqueue_qrtr_data(&mut self, src_port: u32, dst_node: u32, dst_port: u32, qmi: &[u8]) -> bool {
        let mut pkt = [0u8; MAX_TX_PKT];
        let Some(n) = build_qrtr_packet(&mut pkt, QRTR_TYPE_DATA, LOCAL_QRTR_NODE, src_port, dst_node, dst_port, qmi) else {
            return false;
        };
        self.enqueue_tx(&pkt[..n])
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
        if !(self.local_acked && self.remote_open) || payload.len() > MAX_TX_PKT {
            return false;
        }
        let Some(riid) = self.acquire_intent_for(payload.len()) else {
            if !self.intent_req_inflight {
                let req_sz = payload.len().max(512) as u32;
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

    fn drain_tx<I: MpssIo>(&mut self, io: &mut I) -> bool {
        let mut moved = false;
        while self.tx_q_head != self.tx_q_tail {
            let idx = self.tx_q_head % TX_Q_DEPTH;
            let len = self.tx_q[idx].len as usize;
            let mut tmp = [0u8; MAX_TX_PKT];
            tmp[..len].copy_from_slice(&self.tx_q[idx].data[..len]);
            if self.send_data(io, &tmp[..len]) {
                self.tx_q_head = self.tx_q_head.wrapping_add(1);
                moved = true;
            } else {
                break;
            }
        }
        moved
    }

    fn record_server(&mut self, svc: QrtrService) {
        self.known_svc_mask |= known_service_bit(svc.service);
        if svc.service == QMI_SVC_LOC {
            self.loc.node = svc.node;
            self.loc.port = svc.port;
        }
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

    fn handle_cell_qmi_rx(&mut self, dst_port: u32, msg: &[u8]) {
        if msg.len() < 7 || le16(msg, 5) as usize != msg.len() - 7 {
            return;
        }
        self.cell.qmi_rx = self.cell.qmi_rx.wrapping_add(1);
        let msg_id = le16(msg, 3);
        let Some((res, _err)) = qmi_parse_result(msg) else { return };
        if res != 0 {
            return;
        }
        let mut off = 7usize;
        match (dst_port, msg_id) {
            (CLIENT_DMS, QMI_DMS_GET_IDS) => {
                while off + 3 <= msg.len() {
                    let tag = msg[off];
                    let vlen = le16(msg, off + 1) as usize;
                    off += 3;
                    if off + vlen > msg.len() { break; }
                    if tag == 0x11 && vlen >= 14 && vlen <= 16 {
                        let val = &msg[off..off + vlen];
                        let mut n = 0usize;
                        while n < vlen && n < 15 && val[n] != 0 {
                            self.cell.imei[n] = val[n];
                            n += 1;
                        }
                        self.cell.imei[n] = 0;
                        self.cell.imei_valid = n >= 14 && self.cell.imei[..n].iter().all(|b| b.is_ascii_digit());
                    }
                    off += vlen;
                }
            }
            (CLIENT_DMS, QMI_DMS_GET_OP_MODE) => {
                while off + 3 <= msg.len() {
                    let tag = msg[off];
                    let vlen = le16(msg, off + 1) as usize;
                    off += 3;
                    if off + vlen > msg.len() { break; }
                    if tag == 0x01 && vlen >= 1 {
                        self.cell.dms_mode = msg[off];
                    }
                    off += vlen;
                }
            }
            (CLIENT_DMS, QMI_DMS_SET_OP_MODE) => {
                self.cell.dms_mode = 0;
            }
            (CLIENT_UIM, QMI_UIM_GET_CARD_STATUS) => {
                while off + 3 <= msg.len() {
                    let tag = msg[off];
                    let vlen = le16(msg, off + 1) as usize;
                    off += 3;
                    if off + vlen > msg.len() { break; }
                    if tag == 0x10 && vlen >= 9 {
                        let val = &msg[off..off + vlen];
                        let idx_gw_pri = le16(val, 0);
                        let num_slots = val[8];
                        self.cell.num_slots = num_slots;
                        self.cell.card_known = true;
                        let mut pos = 9usize;
                        let mut best_score = -1i32;
                        let mut best_card = 0u8;
                        let mut best_app_st = 0u8;
                        let mut best_pin_ret = -1i8;
                        for s in 0..num_slots as usize {
                            if vlen - pos < 6 { break; }
                            let card_st = val[pos];
                            let num_app = val[pos + 5] as usize;
                            pos += 6;
                            if s == 0 && best_score < 0 {
                                best_card = card_st;
                            }
                            for a in 0..num_app {
                                if vlen - pos < 7 { break; }
                                let app_type = val[pos];
                                let app_st = val[pos + 1];
                                let aid_len = val[pos + 6] as usize;
                                pos += 7;
                                if vlen - pos < aid_len + 7 { break; }
                                pos += aid_len;
                                let pin1_retries = val[pos + 2] as i8;
                                pos += 7;
                                let mut score = if s == 0 && a == 0 { 1 } else { 0 };
                                if idx_gw_pri != 0xffff
                                    && s == ((idx_gw_pri >> 8) as usize)
                                    && a == ((idx_gw_pri & 0xff) as usize)
                                {
                                    score = if app_type == 2 || app_type == 1 { 5 } else { 4 };
                                } else if app_type == 2 || app_type == 1 {
                                    score = if app_st == 7 { 3 } else { 2 };
                                }
                                if score > best_score {
                                    best_score = score;
                                    best_card = card_st;
                                    best_app_st = app_st;
                                    best_pin_ret = pin1_retries;
                                }
                            }
                        }
                        self.cell.pin_retries = best_pin_ret;
                        self.cell.sim_state = if best_card == 0 {
                            0 // ABSENT
                        } else if best_card != 1 {
                            5 // ERROR
                        } else if best_app_st == 7 {
                            4 // READY
                        } else if best_app_st == 2 {
                            2 // PIN REQUIRED
                        } else if best_app_st == 3 {
                            3 // PUK/BLOCKED
                        } else {
                            1 // PRESENT
                        };
                    }
                    off += vlen;
                }
            }
            (CLIENT_UIM, QMI_UIM_GET_SLOT_STATUS) => {
                while off + 3 <= msg.len() {
                    let tag = msg[off];
                    let vlen = le16(msg, off + 1) as usize;
                    off += 3;
                    if off + vlen > msg.len() { break; }
                    if tag == 0x10 && vlen >= 1 {
                        let val = &msg[off..off + vlen];
                        let n = val[0] as usize;
                        let mut pos = 1usize;
                        for _ in 0..n {
                            if vlen - pos < 10 { break; }
                            let slot_st = le32(val, pos + 4);
                            let icc_len = val[pos + 9] as usize;
                            pos += 10;
                            if vlen - pos < icc_len { break; }
                            if icc_len > 0 && (!self.cell.iccid_valid || slot_st == 1) {
                                let dlen = decode_bcd_iccid(&val[pos..pos + icc_len], &mut self.cell.iccid);
                                self.cell.iccid_valid = dlen >= 15;
                            }
                            pos += icc_len;
                        }
                    }
                    off += vlen;
                }
            }
            (CLIENT_NAS, QMI_NAS_GET_SERVING_SYSTEM) => {
                let mut mnc_pcs = 0u8;
                let mut has_plmn = false;
                let mut mcc_v = 0u16;
                let mut mnc_v = 0u16;
                while off + 3 <= msg.len() {
                    let tag = msg[off];
                    let vlen = le16(msg, off + 1) as usize;
                    off += 3;
                    if off + vlen > msg.len() { break; }
                    let val = &msg[off..off + vlen];
                    if tag == 0x01 && vlen >= 5 {
                        self.cell.nas_registered = val[0];
                        self.cell.ps_attached = u8::from(val[2] == 1);
                        let n = val[4] as usize;
                        if n > 0 && 5 + n <= vlen {
                            self.cell.rat = val[5];
                        }
                    } else if tag == 0x10 && vlen >= 1 {
                        self.cell.roaming = u8::from(val[0] == 0);
                    } else if tag == 0x12 && vlen >= 5 {
                        mcc_v = le16(val, 0);
                        mnc_v = le16(val, 2);
                        has_plmn = true;
                        let dlen = val[4] as usize;
                        if dlen <= vlen - 5 {
                            decode_plmn_name(&val[5..5 + dlen], &mut self.cell.operator_name);
                        }
                    } else if (tag == 0x1a || tag == 0x26) && vlen >= 1 {
                        mnc_pcs = val[0];
                    }
                    off += vlen;
                }
                if has_plmn {
                    format_u16_digits(mcc_v, 3, &mut self.cell.mcc);
                    let mlen = if mnc_pcs != 0 || mnc_v >= 100 { 3 } else { 2 };
                    self.cell.mnc_len = mlen;
                    format_u16_digits(mnc_v, mlen as usize, &mut self.cell.mnc);
                }
            }
            (CLIENT_NAS, QMI_NAS_GET_SIGNAL_INFO) => {
                while off + 3 <= msg.len() {
                    let tag = msg[off];
                    let vlen = le16(msg, off + 1) as usize;
                    off += 3;
                    if off + vlen > msg.len() { break; }
                    let val = &msg[off..off + vlen];
                    if tag == 0x14 && vlen >= 6 {
                        // LTE signal info
                        self.cell.rssi_dbm = i16::from(val[0] as i8);
                        self.cell.rsrq_db = val[1] as i8;
                        self.cell.rsrp_dbm = le16(val, 2) as i16;
                        self.cell.snr_tenth_db = le16(val, 4) as i16;
                        self.cell.signal_bars = rsrp_to_bars(self.cell.rsrp_dbm, self.cell.rssi_dbm);
                    } else if tag == 0x17 && vlen >= 4 && self.cell.rsrp_dbm == 0 {
                        // NR5G signal info (RSRP i16 + SNR i16)
                        let rsrp = le16(val, 0) as i16;
                        if rsrp < 0 && rsrp > -150 {
                            self.cell.rsrp_dbm = rsrp;
                            self.cell.snr_tenth_db = le16(val, 2) as i16;
                            self.cell.signal_bars = rsrp_to_bars(self.cell.rsrp_dbm, self.cell.rssi_dbm);
                        }
                    }
                    off += vlen;
                }
            }
            (CLIENT_NAS, QMI_NAS_GET_SIGNAL_STRENGTH) => {
                while off + 3 <= msg.len() {
                    let tag = msg[off];
                    let vlen = le16(msg, off + 1) as usize;
                    off += 3;
                    if off + vlen > msg.len() { break; }
                    if tag == 0x01 && vlen >= 2 && self.cell.rssi_dbm == 0 {
                        self.cell.rssi_dbm = i16::from(msg[off] as i8);
                        self.cell.signal_bars = rsrp_to_bars(self.cell.rsrp_dbm, self.cell.rssi_dbm);
                    }
                    off += vlen;
                }
            }
            (CLIENT_NAS, QMI_NAS_GET_RF_BAND_INFO) => {
                while off + 3 <= msg.len() {
                    let tag = msg[off];
                    let vlen = le16(msg, off + 1) as usize;
                    off += 3;
                    if off + vlen > msg.len() { break; }
                    let val = &msg[off..off + vlen];
                    if (tag == 0x01 && vlen >= 6) || (tag == 0x11 && vlen >= 8) {
                        let n = val[0] as usize;
                        if n > 0 {
                            self.cell.lte_band = le16(val, 2);
                            self.cell.lte_earfcn = if tag == 0x11 { le32(val, 4) } else { u32::from(le16(val, 4)) };
                        }
                    }
                    off += vlen;
                }
            }
            _ => {}
        }
    }

    fn handle_qrtr<B: RmtfsBacking>(&mut self, backing: &mut B, pkt: &[u8], now_ms: u32) {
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
            let _ = self.enqueue_tx(&rtx);
        }
        match qtype {
            QRTR_TYPE_HELLO => {
                self.qrtr_hello_rx = self.qrtr_hello_rx.wrapping_add(1);
                if !self.hello_sent {
                    let h = build_qrtr_hello(LOCAL_QRTR_NODE);
                    if self.enqueue_tx(&h) {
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
            QRTR_TYPE_DATA => match dst_port {
                PORT_RMTFS => {
                    let mut rsp = [0u8; 64];
                    let n = self.rmtfs.handle(backing, body, &mut rsp);
                    if n > 0 {
                        let _ = self.enqueue_qrtr_data(PORT_RMTFS, src_node, src_port, &rsp[..n]);
                    }
                }
                PORT_MEMSHARE => {
                    let mut rsp = [0u8; 64];
                    let n = self.memshare.handle(backing, body, &mut rsp);
                    if n > 0 {
                        let _ = self.enqueue_qrtr_data(PORT_MEMSHARE, src_node, src_port, &rsp[..n]);
                    }
                }
                PORT_PD_MAPPER => {
                    self.pdm_rx_cnt = self.pdm_rx_cnt.wrapping_add(1);
                    let mut rsp = [0u8; 128];
                    let n = pd_mapper_handle(body, &mut rsp);
                    if n > 0 {
                        let _ = self.enqueue_qrtr_data(PORT_PD_MAPPER, src_node, src_port, &rsp[..n]);
                    }
                }
                PORT_TFTP => {
                    self.tftp_rx_cnt = self.tftp_rx_cnt.wrapping_add(1);
                    if self.tftp_first_path[0] == 0 && body.len() > 2 {
                        let path = &body[2..];
                        let n = path.iter().position(|&b| b == 0).unwrap_or(path.len()).min(63);
                        self.tftp_first_path[..n].copy_from_slice(&path[..n]);
                    }
                    // Reply TFTP ERROR (opcode=5, code=1 File Not Found) cleanly so MPSS never hangs.
                    self.tftp_err_cnt = self.tftp_err_cnt.wrapping_add(1);
                    let err_pkt = [0u8, 5, 0, 1, b'N', b'O', b'E', b'N', b'T', 0];
                    let _ = self.enqueue_qrtr_data(PORT_TFTP, src_node, src_port, &err_pkt);
                }
                CLIENT_LOC => {
                    self.loc.handle_rx(body, now_ms);
                }
                CLIENT_DMS | CLIENT_UIM | CLIENT_NAS => {
                    self.handle_cell_qmi_rx(dst_port, body);
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn step_cellular_and_loc(&mut self, now_ms: u32) {
        // 1. Step QMI LOC whenever active/owned/waiting.
        if self.loc.port != 0 && (self.loc.owner != 0 || self.loc.active || self.loc.waiting != 0) {
            let mut req = [0u8; 32];
            let n = self.loc.build_next_request(&mut req, now_ms);
            if n > 0 {
                let _ = self.enqueue_qrtr_data(CLIENT_LOC, self.loc.node, self.loc.port, &req[..n]);
            }
        }
        // 2. Periodically poll DMS / UIM / NAS once discovered.
        let interval = if self.cell_step < 7 { 250 } else { CELL_POLL_MS };
        if self.cell_last_poll_ms != 0 && now_ms.wrapping_sub(self.cell_last_poll_ms) < interval {
            return;
        }
        let dms = self.find_service(QMI_SVC_DMS);
        let uim = self.find_service(QMI_SVC_UIM);
        let nas = self.find_service(QMI_SVC_NAS);
        if dms.is_none() && uim.is_none() && nas.is_none() {
            return;
        }
        self.cell_last_poll_ms = now_ms;
        let txn = self.qmi_txn;
        self.qmi_txn = self.qmi_txn.wrapping_add(1).max(1);
        let mut req = [0u8; 32];

        // If DMS reported LPM (mode != 0) and CELL_SET_ONLINE, switch to ONLINE once.
        if CELL_SET_ONLINE && !self.dms_online_sent && self.cell.dms_mode != 0xff && self.cell.dms_mode != 0 {
            if let Some(s) = dms {
                let mut off = qmi_init_msg(&mut req, 0, txn, QMI_DMS_SET_OP_MODE);
                let _ = qmi_add_tlv(&mut req, &mut off, 0x01, &[0u8]); // ONLINE
                let n = qmi_finish(&mut req, off);
                if self.enqueue_qrtr_data(CLIENT_DMS, s.node, s.port, &req[..n]) {
                    self.dms_online_sent = true;
                    self.cell.qmi_tx = self.cell.qmi_tx.wrapping_add(1);
                    return;
                }
            }
        }

        let step = self.cell_step % 7;
        self.cell_step = self.cell_step.wrapping_add(1);
        let sent = match step {
            0 => dms.map(|s| {
                let off = qmi_init_msg(&mut req, 0, txn, QMI_DMS_GET_OP_MODE);
                let n = qmi_finish(&mut req, off);
                self.enqueue_qrtr_data(CLIENT_DMS, s.node, s.port, &req[..n])
            }),
            1 if !self.cell.imei_valid => dms.map(|s| {
                let off = qmi_init_msg(&mut req, 0, txn, QMI_DMS_GET_IDS);
                let n = qmi_finish(&mut req, off);
                self.enqueue_qrtr_data(CLIENT_DMS, s.node, s.port, &req[..n])
            }),
            2 => uim.map(|s| {
                let off = qmi_init_msg(&mut req, 0, txn, QMI_UIM_GET_CARD_STATUS);
                let n = qmi_finish(&mut req, off);
                self.enqueue_qrtr_data(CLIENT_UIM, s.node, s.port, &req[..n])
            }),
            3 if !self.cell.iccid_valid => uim.map(|s| {
                let off = qmi_init_msg(&mut req, 0, txn, QMI_UIM_GET_SLOT_STATUS);
                let n = qmi_finish(&mut req, off);
                self.enqueue_qrtr_data(CLIENT_UIM, s.node, s.port, &req[..n])
            }),
            4 => nas.map(|s| {
                let off = qmi_init_msg(&mut req, 0, txn, QMI_NAS_GET_SERVING_SYSTEM);
                let n = qmi_finish(&mut req, off);
                self.enqueue_qrtr_data(CLIENT_NAS, s.node, s.port, &req[..n])
            }),
            5 => nas.map(|s| {
                let off = qmi_init_msg(&mut req, 0, txn, QMI_NAS_GET_SIGNAL_INFO);
                let n = qmi_finish(&mut req, off);
                self.enqueue_qrtr_data(CLIENT_NAS, s.node, s.port, &req[..n])
            }),
            _ => nas.map(|s| {
                let id = if self.cell.rssi_dbm == 0 {
                    QMI_NAS_GET_SIGNAL_STRENGTH
                } else {
                    QMI_NAS_GET_RF_BAND_INFO
                };
                let off = qmi_init_msg(&mut req, 0, txn, id);
                let n = qmi_finish(&mut req, off);
                self.enqueue_qrtr_data(CLIENT_NAS, s.node, s.port, &req[..n])
            }),
        };
        if sent == Some(true) {
            self.cell.qmi_tx = self.cell.qmi_tx.wrapping_add(1);
        }
    }

    pub fn poll<I: MpssIo, B: RmtfsBacking>(&mut self, io: &mut I, backing: &mut B, now_ms: u32) -> bool {
        if !self.try_attach(io) {
            return false;
        }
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
                        self.handle_qrtr(backing, &copy[..pkt_len], now_ms);
                    }
                }
                CMD_READ_NOTIF | CMD_SIGNALS | CMD_CLOSE | CMD_CLOSE_ACK => {}
                _ => {}
            }
        }

        if self.ver_ok && !self.local_open {
            let mut buf = [0u8; 16];
            buf[..NAME_IPCRTR.len()].copy_from_slice(NAME_IPCRTR);
            buf[NAME_IPCRTR.len()] = 0;
            if self.tx_frame(io, CMD_OPEN, CH_IPCRTR, (NAME_IPCRTR.len() + 1) as u32, &buf[..NAME_IPCRTR.len() + 1]) {
                self.local_open = true;
                moved = true;
            }
        }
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
        if self.local_acked && self.remote_open && self.intents_sent && !self.hello_sent {
            let hello = build_qrtr_hello(LOCAL_QRTR_NODE);
            if self.enqueue_tx(&hello) {
                self.hello_sent = true;
                moved = true;
            }
        }
        if self.hello_sent && !self.servers_announced {
            let _ = self.enqueue_tx(&build_qrtr_new_server(LOCAL_QRTR_NODE, QMI_SVC_PD_MAPPER, 0x101, PORT_PD_MAPPER));
            let _ = self.enqueue_tx(&build_qrtr_new_server(LOCAL_QRTR_NODE, QMI_SVC_TFTP, 1, PORT_TFTP));
            if backing.memshare_ready() {
                let _ = self.enqueue_tx(&build_qrtr_new_server(LOCAL_QRTR_NODE, QMI_SVC_MEMSHARE, 0x101, PORT_MEMSHARE));
            }
            if backing.rmtfs_ready() {
                let _ = self.enqueue_tx(&build_qrtr_new_server(LOCAL_QRTR_NODE, QMI_SVC_RMTFS, 1, PORT_RMTFS));
            }
            self.servers_announced = true;
            moved = true;
        }
        if self.servers_announced {
            self.step_cellular_and_loc(now_ms);
        }
        if self.drain_tx(io) {
            moved = true;
        }
        moved
    }
}

#[cfg(target_os = "none")]
mod rt {
    use super::*;
    use super::super::hw::{
        civac, dsb, rd32, wr32, MPSS_DIAG_MAGIC, MPSS_DIAG_VA, MPSS_EFS_STAGE_VA, MPSS_IPCC_VA,
        MPSS_MEMSHARE_C1_BYTES, MPSS_MEMSHARE_C1_PA, MPSS_MEMSHARE_C6_BYTES, MPSS_MEMSHARE_C6_PA,
        MPSS_RMTFS_DMA_BYTES, MPSS_RMTFS_DMA_PA, MPSS_RMTFS_DMA_VA, MPSS_SMEM_VA,
    };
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
            wr32(MPSS_IPCC_VA + IPCC_REG_SEND_ID, (IPCC_CLIENT_MPSS << 16) | IPCC_SIGNAL_GLINK_SMEM);
            dsb();
        }
        fn fence(&self) {
            dsb();
        }
    }

    struct RadioRmtfsBacking {
        inited: bool,
        efs_ok: bool,
        rmtfs_ok: bool,
        memshare_ok: bool,
        sizes: [usize; 4],
    }

    impl RadioRmtfsBacking {
        const fn new() -> Self {
            Self { inited: false, efs_ok: false, rmtfs_ok: false, memshare_ok: false, sizes: [0; 4] }
        }

        fn ensure_init(&mut self) {
            if self.inited {
                return;
            }
            let extra_mask = rd32(MPSS_DIAG_VA + 39 * 4);
            self.rmtfs_ok = (extra_mask & 1) != 0;
            self.memshare_ok = (extra_mask & 2) != 0;
            civac(MPSS_EFS_STAGE_VA + EFS_HDR_OFF, 64);
            let magic = rd32(MPSS_EFS_STAGE_VA + EFS_HDR_OFF);
            let ready = rd32(MPSS_EFS_STAGE_VA + EFS_HDR_OFF + 4);
            if magic == EFS_MAGIC && ready == 1 {
                self.sizes[0] = (rd32(MPSS_EFS_STAGE_VA + EFS_HDR_OFF + 8) as usize).min(EFS_FS1_CAP);
                self.sizes[1] = (rd32(MPSS_EFS_STAGE_VA + EFS_HDR_OFF + 12) as usize).min(EFS_FS2_CAP);
                self.sizes[2] = (rd32(MPSS_EFS_STAGE_VA + EFS_HDR_OFF + 16) as usize).min(EFS_FSG_CAP);
                self.sizes[3] = (rd32(MPSS_EFS_STAGE_VA + EFS_HDR_OFF + 20) as usize).min(EFS_FSC_CAP);
                civac(MPSS_EFS_STAGE_VA + EFS_FS1_OFF, self.sizes[0]);
                civac(MPSS_EFS_STAGE_VA + EFS_FS2_OFF, self.sizes[1]);
                civac(MPSS_EFS_STAGE_VA + EFS_FSG_OFF, self.sizes[2]);
                civac(MPSS_EFS_STAGE_VA + EFS_FSC_OFF, self.sizes[3]);
                self.efs_ok = true;
            }
            self.inited = true;
        }
    }

    impl RmtfsBacking for RadioRmtfsBacking {
        fn rmtfs_ready(&self) -> bool { self.rmtfs_ok && self.efs_ok }
        fn memshare_ready(&self) -> bool { self.memshare_ok }
        fn rmtfs_dma_pa(&self) -> u64 { MPSS_RMTFS_DMA_PA }
        fn rmtfs_dma_len(&self) -> usize { MPSS_RMTFS_DMA_BYTES }
        fn memshare_c1_pa(&self) -> u64 { MPSS_MEMSHARE_C1_PA }
        fn memshare_c1_len(&self) -> u32 { MPSS_MEMSHARE_C1_BYTES }
        fn memshare_c6_pa(&self) -> u64 { MPSS_MEMSHARE_C6_PA }
        fn memshare_c6_len(&self) -> u32 { MPSS_MEMSHARE_C6_BYTES }
        fn file_size(&self, id: u32) -> usize {
            match id {
                1 => self.sizes[0],
                2 => self.sizes[1],
                3 => self.sizes[2],
                4 => self.sizes[3],
                _ => 0,
            }
        }
        fn copy_iovec(&mut self, id: u32, file_off: usize, dma_off: usize, bytes: usize, write_to_efs: bool) -> bool {
            let base = match id {
                1 => EFS_FS1_OFF,
                2 => EFS_FS2_OFF,
                3 => EFS_FSG_OFF,
                4 => EFS_FSC_OFF,
                _ => return false,
            };
            let fsz = self.file_size(id);
            if file_off + bytes > fsz || dma_off + bytes > MPSS_RMTFS_DMA_BYTES {
                return false;
            }
            let efs_ptr = (MPSS_EFS_STAGE_VA + base + file_off) as *mut u8;
            let dma_ptr = (MPSS_RMTFS_DMA_VA + dma_off) as *mut u8;
            dsb();
            // Strictly aligned volatile copy to/from uncached RMTFS DMA window.
            let mut i = 0usize;
            if write_to_efs {
                while bytes - i >= 8 && (((dma_ptr as usize + i) | (efs_ptr as usize + i)) & 7) == 0 {
                    let v = unsafe { (dma_ptr.add(i) as *const u64).read_volatile() };
                    unsafe { (efs_ptr.add(i) as *mut u64).write(v) };
                    i += 8;
                }
                while i < bytes {
                    let b = unsafe { dma_ptr.add(i).read_volatile() };
                    unsafe { efs_ptr.add(i).write(b) };
                    i += 1;
                }
            } else {
                while bytes - i >= 8 && (((dma_ptr as usize + i) | (efs_ptr as usize + i)) & 7) == 0 {
                    let v = unsafe { (efs_ptr.add(i) as *const u64).read() };
                    unsafe { (dma_ptr.add(i) as *mut u64).write_volatile(v) };
                    i += 8;
                }
                while i < bytes {
                    let b = unsafe { efs_ptr.add(i).read() };
                    unsafe { dma_ptr.add(i).write_volatile(b) };
                    i += 1;
                }
            }
            dsb();
            true
        }
    }

    static mut LINK: MpssLink = MpssLink::new();
    static mut BACKING: RadioRmtfsBacking = RadioRmtfsBacking::new();

    #[inline(always)]
    fn mdiag(idx: usize, val: u32) {
        wr32(MPSS_DIAG_VA + idx * 4, val);
    }

    fn mdiag_bytes(word_start: usize, bytes: &[u8]) {
        for (k, chunk) in bytes.chunks(4).enumerate() {
            let mut w = [0u8; 4];
            w[..chunk.len()].copy_from_slice(chunk);
            mdiag(word_start + k, u32::from_le_bytes(w));
        }
    }

    pub fn poll(now_ms: u32) -> bool {
        if rd32(MPSS_DIAG_VA) != MPSS_DIAG_MAGIC || rd32(MPSS_DIAG_VA + 4) < 8 {
            return false;
        }
        let link = unsafe { &mut *addr_of_mut!(LINK) };
        let backing = unsafe { &mut *addr_of_mut!(BACKING) };
        backing.ensure_init();
        let mut io = RadioSmemIo;
        let moved = link.poll(&mut io, backing, now_ms);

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
        mdiag(77, link.pdm_rx_cnt);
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
        // M10B RMTFS / MEMSHARE / TFTP / QMI Cellular / LOC diagnostics (words 240..287).
        mdiag(240, link.rmtfs.diag_word());
        mdiag(241, link.rmtfs.bytes_read);
        mdiag(242, link.rmtfs.bytes_written);
        mdiag(243, link.memshare.diag_word());
        mdiag(244, link.memshare.last_bytes);
        mdiag(245, (link.tftp_rx_cnt & 0xffff) | ((link.tftp_err_cnt & 0xffff) << 16));
        mdiag(246, ((link.cell.qmi_tx & 0xffff) << 16) | (link.cell.qmi_rx & 0xffff));
        let sim_dms = u32::from(link.cell.sim_state)
            | (u32::from(link.cell.num_slots & 0xf) << 8)
            | (u32::from(link.cell.card_known) << 12)
            | (u32::from(link.cell.dms_mode) << 16)
            | (u32::from(link.cell.imei_valid) << 24)
            | (u32::from(link.cell.iccid_valid) << 25);
        mdiag(247, sim_dms);
        let nas_sig = u32::from(link.cell.nas_registered)
            | (u32::from(link.cell.ps_attached & 1) << 8)
            | (u32::from(link.cell.roaming & 1) << 9)
            | (u32::from(link.cell.rat & 0xf) << 12)
            | (u32::from(link.cell.signal_bars & 0xf) << 16)
            | (u32::from(link.cell.lte_band & 0xfff) << 20);
        mdiag(248, nas_sig);
        mdiag(249, (u32::from(link.cell.rssi_dbm as u16)) | (u32::from(link.cell.rsrp_dbm as u16) << 16));
        mdiag(250, u32::from_le_bytes(link.cell.mcc) | (u32::from(link.cell.mnc_len) << 24));
        mdiag(251, u32::from_le_bytes(link.cell.mnc));
        mdiag_bytes(252, &link.cell.operator_name);
        let loc_d = (link.loc.port & 0xffff)
            | (u32::from(link.loc.registered) << 16)
            | (u32::from(link.loc.active) << 17)
            | (u32::from(link.loc.valid) << 18)
            | ((link.loc.rx_cnt & 0xfff) << 20);
        mdiag(262, loc_d);
        mdiag_bytes(264, &link.rmtfs.unknown_path);
        mdiag_bytes(272, &link.tftp_first_path);
        moved
    }

    pub fn cell_status() -> CellStatus {
        unsafe { (*addr_of_mut!(LINK)).cell }
    }

    pub fn modem_available() -> bool {
        let link = unsafe { &*addr_of_mut!(LINK) };
        link.state_code() >= 5
    }

    pub fn location_query(owner: u32, out: &mut [u8; 16], now_ms: u32) -> i32 {
        let link = unsafe { &mut *addr_of_mut!(LINK) };
        link.loc.query(owner, out, now_ms)
    }
}

#[cfg(target_os = "none")]
pub use rt::{cell_status, location_query, modem_available, poll};
