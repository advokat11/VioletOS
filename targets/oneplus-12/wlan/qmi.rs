//! QRTR v1/v3 codec and QMI WLFW (0x45) client for WCN7850 bring-up.
//! Ported from targets/oneplus-12/violet_wlan.py.

#[cfg(target_os = "none")]
use super::{hw::*, mhi::Mhi};

pub const QRTR_ME: u32 = 1;
pub const QRTR_PORT: u32 = 0x4001;
pub const QRTR_CTRL: u32 = 0xffff_fffe;
pub const QRTR_DATA: u32 = 1;
pub const QRTR_HELLO: u32 = 2;
pub const QRTR_NEW_SERVER: u32 = 4;
pub const QRTR_RESUME_TX: u32 = 7;
pub const QMI_SVC_WLFW: u32 = 0x45;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrtrPacket<'a> {
    pub kind: u32,
    pub node: u32,
    pub port: u32,
    pub to_port: u32,
    pub confirm: bool,
    pub body: &'a [u8],
}

pub fn qrtr_decode(p: &[u8]) -> Option<QrtrPacket<'_>> {
    if p.len() < 16 {
        return None;
    }
    match p[0] {
        1 if p.len() >= 32 => {
            let kind = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
            let node = u32::from_le_bytes([p[8], p[9], p[10], p[11]]);
            let port = u32::from_le_bytes([p[12], p[13], p[14], p[15]]);
            let confirm = u32::from_le_bytes([p[16], p[17], p[18], p[19]]) != 0;
            let len = u32::from_le_bytes([p[20], p[21], p[22], p[23]]) as usize;
            let to_port = u32::from_le_bytes([p[28], p[29], p[30], p[31]]);
            if 32 + len > p.len() {
                return None;
            }
            Some(QrtrPacket { kind, node, port, to_port, confirm, body: &p[32..32 + len] })
        }
        3 if p.len() >= 16 => {
            let kind = u32::from(p[1]);
            let confirm = (p[2] & 1) != 0;
            let opt = p[3] as usize;
            let len = u32::from_le_bytes([p[4], p[5], p[6], p[7]]) as usize;
            let node = u32::from(u16::from_le_bytes([p[8], p[9]]));
            let port = u32::from(u16::from_le_bytes([p[10], p[11]]));
            let to_port = u32::from(u16::from_le_bytes([p[14], p[15]]));
            if 16 + opt + len > p.len() {
                return None;
            }
            Some(QrtrPacket { kind, node, port, to_port, confirm, body: &p[16 + opt..16 + opt + len] })
        }
        _ => None,
    }
}

pub fn qrtr_encode(out: &mut [u8], kind: u32, src: u32, dst_node: u32, dst_port: u32, body: &[u8]) -> usize {
    let pad = (4 - (body.len() & 3)) & 3;
    let total = 32 + body.len() + pad;
    let words = [1u32, kind, QRTR_ME, src, 0, body.len() as u32, dst_node, dst_port];
    for (i, &w) in words.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out[32..32 + body.len()].copy_from_slice(body);
    for b in &mut out[32 + body.len()..total] {
        *b = 0;
    }
    total
}

pub fn qmi_tlv_find(body: &[u8], want_key: u8) -> Option<&[u8]> {
    let mut at = 0usize;
    while at + 3 <= body.len() {
        let k = body[at];
        let n = u16::from_le_bytes([body[at + 1], body[at + 2]]) as usize;
        if at + 3 + n > body.len() {
            return None;
        }
        if k == want_key {
            return Some(&body[at + 3..at + 3 + n]);
        }
        at += 3 + n;
    }
    None
}

pub struct QmiBuilder<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> QmiBuilder<'a> {
    pub fn new(buf: &'a mut [u8], txn: u16, msg: u16) -> Self {
        buf[0] = 0; // REQ
        buf[1..3].copy_from_slice(&txn.to_le_bytes());
        buf[3..5].copy_from_slice(&msg.to_le_bytes());
        buf[5..7].copy_from_slice(&0u16.to_le_bytes());
        Self { buf, len: 7 }
    }
    pub fn tlv(&mut self, k: u8, val: &[u8]) {
        self.buf[self.len] = k;
        self.buf[self.len + 1..self.len + 3].copy_from_slice(&(val.len() as u16).to_le_bytes());
        self.buf[self.len + 3..self.len + 3 + val.len()].copy_from_slice(val);
        self.len += 3 + val.len();
    }
    pub fn u8(&mut self, k: u8, v: u8) { self.tlv(k, &[v]); }
    pub fn u16(&mut self, k: u8, v: u16) { self.tlv(k, &v.to_le_bytes()); }
    pub fn u32(&mut self, k: u8, v: u32) { self.tlv(k, &v.to_le_bytes()); }
    pub fn u64(&mut self, k: u8, v: u64) { self.tlv(k, &v.to_le_bytes()); }
    pub fn finish(self) -> usize {
        let body_len = (self.len - 7) as u16;
        self.buf[5..7].copy_from_slice(&body_len.to_le_bytes());
        self.len
    }
}

/// Pack a single QMI WLFW `MEM_RSP` segment (`<QIIB` = 17 bytes: addr:u64, size:u32, kind:u32, secure:u8).
pub fn qmi_pack_mem_rsp_seg(out: &mut [u8], addr: u64, size: u32, kind: u32, secure: u8) {
    out[0..8].copy_from_slice(&addr.to_le_bytes());
    out[8..12].copy_from_slice(&size.to_le_bytes());
    out[12..16].copy_from_slice(&kind.to_le_bytes());
    out[16] = secure;
}

#[cfg(target_os = "none")]
static mut QRTR_TX_BUF: [u8; 8192] = [0u8; 8192];
#[cfg(target_os = "none")]
static mut QMI_MSG_BUF: [u8; 7000] = [0u8; 7000];
#[cfg(target_os = "none")]
static mut QMI_PART_BUF: [u8; 6146] = [0u8; 6146];

#[cfg(target_os = "none")]
pub struct Qmi {
    pub wlfw: Option<(u32, u32)>,
    txn: u16,
    got_reply: bool,
    reply_txn: u16,
    reply_len: usize,
    reply_buf: [u8; 4096],
    got_sig: bool,
    sig_msg: u16,
    sig_len: usize,
    sig_buf: [u8; 4096],
    pub mem_free: usize,
    pub chip_id: u32,
    pub board_id: u32,
    pub fw_ver: [u8; 32],
}

#[cfg(target_os = "none")]
impl Qmi {
    pub fn new() -> Self {
        Self {
            wlfw: None,
            txn: 0,
            got_reply: false,
            reply_txn: 0,
            reply_len: 0,
            reply_buf: [0; 4096],
            got_sig: false,
            sig_msg: 0,
            sig_len: 0,
            sig_buf: [0; 4096],
            mem_free: OFF_QMI_MEM,
            chip_id: 0,
            board_id: 0xff,
            fw_ver: [0; 32],
        }
    }

    fn send_qrtr(mhi: &mut Mhi, kind: u32, src: u32, dst: (u32, u32), body: &[u8]) -> Result<(), u32> {
        let pkt = unsafe { &mut *core::ptr::addr_of_mut!(QRTR_TX_BUF) };
        let n = qrtr_encode(pkt, kind, src, dst.0, dst.1, body);
        mhi.send_ipcr(&pkt[..n])
    }

    pub fn turn(&mut self, mhi: &mut Mhi) -> Result<(), u32> {
        let mut pending: [(u32, [u8; 20], u32, u32); 4] = [(0, [0; 20], 0, 0); 4];
        let mut pcount = 0usize;
        mhi.poll(|raw| {
            let Some(pkt) = qrtr_decode(raw) else { return };
            match pkt.kind {
                QRTR_HELLO => {
                    if pcount < 4 {
                        let mut b = [0u8; 20];
                        b[0..4].copy_from_slice(&QRTR_HELLO.to_le_bytes());
                        pending[pcount] = (QRTR_HELLO, b, pkt.node, QRTR_CTRL);
                        pcount += 1;
                    }
                }
                QRTR_NEW_SERVER if pkt.body.len() >= 20 => {
                    let svc = u32::from_le_bytes([pkt.body[4], pkt.body[5], pkt.body[6], pkt.body[7]]);
                    let n2 = u32::from_le_bytes([pkt.body[12], pkt.body[13], pkt.body[14], pkt.body[15]]);
                    let p2 = u32::from_le_bytes([pkt.body[16], pkt.body[17], pkt.body[18], pkt.body[19]]);
                    if svc == QMI_SVC_WLFW {
                        self.wlfw = Some((n2, p2));
                    }
                }
                QRTR_DATA if pkt.body.len() >= 7 => {
                    let qkind = pkt.body[0];
                    let txn = u16::from_le_bytes([pkt.body[1], pkt.body[2]]);
                    let msg = u16::from_le_bytes([pkt.body[3], pkt.body[4]]);
                    let n = u16::from_le_bytes([pkt.body[5], pkt.body[6]]) as usize;
                    if 7 + n <= pkt.body.len() && n <= 4096 {
                        if qkind == 2 {
                            self.got_reply = true;
                            self.reply_txn = txn;
                            self.reply_len = n;
                            self.reply_buf[..n].copy_from_slice(&pkt.body[7..7 + n]);
                        } else if qkind == 4 {
                            self.got_sig = true;
                            self.sig_msg = msg;
                            self.sig_len = n;
                            self.sig_buf[..n].copy_from_slice(&pkt.body[7..7 + n]);
                        }
                    }
                }
                _ => {}
            }
            if pkt.confirm && pcount < 4 {
                let mut b = [0u8; 20];
                b[0..4].copy_from_slice(&QRTR_RESUME_TX.to_le_bytes());
                b[4..8].copy_from_slice(&QRTR_ME.to_le_bytes());
                b[8..12].copy_from_slice(&pkt.to_port.to_le_bytes());
                pending[pcount] = (QRTR_RESUME_TX, b, pkt.node, QRTR_CTRL);
                pcount += 1;
            }
        })?;
        for i in 0..pcount {
            let (kind, body, node, port) = pending[i];
            Self::send_qrtr(mhi, kind, QRTR_CTRL, (node, port), &body)?;
        }
        Ok(())
    }

    pub fn wait_wlfw(&mut self, mhi: &mut Mhi) -> Result<(), u32> {
        let t0 = counter();
        let timeout = freq() * 10;
        while self.wlfw.is_none() {
            self.turn(mhi)?;
            if counter().wrapping_sub(t0) > timeout {
                return Err(0x301);
            }
        }
        Ok(())
    }

    pub fn ask(&mut self, mhi: &mut Mhi, qmi_msg: &[u8], soft: bool) -> Result<bool, u32> {
        let dst = self.wlfw.ok_or(0x302u32)?;
        let txn = u16::from_le_bytes([qmi_msg[1], qmi_msg[2]]);
        self.got_reply = false;
        Self::send_qrtr(mhi, QRTR_DATA, QRTR_PORT, dst, qmi_msg)?;
        let t0 = counter();
        let timeout = freq() * 10;
        loop {
            self.turn(mhi)?;
            if self.got_reply && self.reply_txn == txn {
                self.got_reply = false;
                let res = qmi_tlv_find(&self.reply_buf[..self.reply_len], 2).ok_or(0x303u32)?;
                if res.len() < 4 {
                    return Err(0x304);
                }
                let result = u16::from_le_bytes([res[0], res[1]]);
                let err = u16::from_le_bytes([res[2], res[3]]);
                if result != 0 {
                    return if soft { Ok(false) } else { Err(0x310 | u32::from(err & 0xfff)) };
                }
                return Ok(true);
            }
            if counter().wrapping_sub(t0) > timeout {
                return Err(0x305);
            }
        }
    }

    pub fn next_txn(&mut self) -> u16 {
        self.txn = self.txn.wrapping_add(1).max(1);
        self.txn
    }

    pub fn wait_sig(&mut self, mhi: &mut Mhi, want: u16, secs: u64) -> Result<usize, u32> {
        let t0 = counter();
        let timeout = freq() * secs;
        loop {
            if self.got_sig && self.sig_msg == want {
                self.got_sig = false;
                return Ok(self.sig_len);
            }
            self.turn(mhi)?;
            if counter().wrapping_sub(t0) > timeout {
                return Err(0x320 | u32::from(want));
            }
        }
    }

    /// Run full WLFW QMI handshake through FW_READY (0x38).
    pub fn configure(&mut self, mhi: &mut Mhi, regdb: &[u8], bdwlan: &[u8], phy_ucode: &[u8]) -> Result<(), u32> {
        let msg = unsafe { &mut *core::ptr::addr_of_mut!(QMI_MSG_BUF) };

        // 0x57 PHY (soft)
        let n = QmiBuilder::new(msg, self.next_txn(), 0x57).finish();
        let _ = self.ask(mhi, &msg[..n], true);

        // 0x20 ind_register
        let mut b = QmiBuilder::new(msg, self.next_txn(), 0x20);
        b.u8(0x10, 1);
        b.u32(0x15, 0x4b4e_454c);
        b.u8(0x16, 1);
        b.u8(0x17, 1);
        b.u8(0x18, 1);
        b.u8(0x1b, 1);
        let n = b.finish();
        self.ask(mhi, &msg[..n], false)?;

        // 0x34 host_cap (with mandatory MLO limits!)
        let links = [0u8, 2, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut b = QmiBuilder::new(msg, self.next_txn(), 0x34);
        b.u8(0x21, 1);
        b.u16(0x22, 0);
        b.u8(0x23, 0);
        b.u16(0x24, 32);
        b.u8(0x25, 1);
        b.tlv(0x26, &links);
        b.u32(0x10, 1);
        b.u8(0x13, 2 | 4 | 8);
        b.u8(0x14, 1);
        b.u8(0x16, 1);
        b.u8(0x17, 1);
        b.u8(0x1a, 0);
        b.u8(0x1c, 0);
        b.u64(0x27, (1 << 3) | (1 << 4));
        let n = b.finish();
        self.ask(mhi, &msg[..n], false)?;

        // 0x35 mem_req indication -> allocate in 0xb0a0_0000..0xb1c0_0000
        let sig_len = self.wait_sig(mhi, 0x35, 10)?;
        let req = qmi_tlv_find(&self.sig_buf[..sig_len], 1).ok_or(0x330u32)?;
        let count = req[0] as usize;
        let mut at = 1usize;
        let mut rsp_seg = [0u8; 1 + 16 * 17];
        rsp_seg[0] = count.min(16) as u8;
        diag(272, count as u32);
        let mut free = OFF_QMI_MEM;
        for i in 0..count.min(16) {
            if at + 9 > req.len() {
                return Err(0x331);
            }
            let size = u32::from_le_bytes([req[at], req[at + 1], req[at + 2], req[at + 3]]);
            let kind = u32::from_le_bytes([req[at + 4], req[at + 5], req[at + 6], req[at + 7]]);
            let n_cfg = req[at + 8] as usize;
            at += 9 + 13 * n_cfg;
            let known = matches!(kind, 1 | 3 | 4 | 9);
            let addr = if known { dma_pa(free) } else { 0 };
            if known {
                let aligned = ((size as usize) + 0xffff) & !0xffff;
                if free + aligned > OFF_QMI_LIMIT {
                    return Err(0x332);
                }
                dma_zero(free, aligned);
                free += aligned;
            }
            if i < 4 {
                diag(273 + 3 * i, addr as u32);
                diag(274 + 3 * i, size);
                diag(275 + 3 * i, kind);
            }
            let o = 1 + 17 * i;
            qmi_pack_mem_rsp_seg(&mut rsp_seg[o..o + 17], addr, size, kind, 0);
        }
        let mut b = QmiBuilder::new(msg, self.next_txn(), 0x36);
        b.tlv(1, &rsp_seg[..1 + 17 * count.min(16)]);
        let n = b.finish();
        self.ask(mhi, &msg[..n], false)?;
        self.wait_sig(mhi, 0x37, 10)?;

        // 0x24 cap_req
        let n = QmiBuilder::new(msg, self.next_txn(), 0x24).finish();
        self.ask(mhi, &msg[..n], false)?;
        if let Some(v) = qmi_tlv_find(&self.reply_buf[..self.reply_len], 0x11) {
            if v.len() >= 4 {
                self.board_id = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
            }
        }
        if let Some(v) = qmi_tlv_find(&self.reply_buf[..self.reply_len], 0x10) {
            if v.len() >= 4 {
                self.chip_id = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
            }
        }
        if let Some(v) = qmi_tlv_find(&self.reply_buf[..self.reply_len], 0x14) {
            let take = v.len().min(32);
            self.fw_ver[..take].copy_from_slice(&v[..take]);
        }
        diag(6, self.chip_id);
        diag(7, self.board_id);

        // 0x25 upload regdb.bin (kind=4) and bdwlan.b0c (kind=1) in 6144-byte chunks
        let part = unsafe { &mut *core::ptr::addr_of_mut!(QMI_PART_BUF) };
        for &(data, kind) in &[(regdb, 4u8), (bdwlan, 1u8)] {
            let mut left = data.len();
            let mut off = 0usize;
            let mut idx = 0u32;
            while off < data.len() {
                let take = (data.len() - off).min(6144);
                part[0..2].copy_from_slice(&(take as u16).to_le_bytes());
                part[2..2 + take].copy_from_slice(&data[off..off + take]);
                let mut b = QmiBuilder::new(msg, self.next_txn(), 0x25);
                b.u8(1, 1);
                b.u32(0x10, self.board_id);
                b.u32(0x11, left as u32);
                b.u32(0x12, idx);
                b.tlv(0x13, &part[..2 + take]);
                b.u8(0x14, u8::from(off + take >= data.len()));
                b.u8(0x15, kind);
                let n = b.finish();
                self.ask(mhi, &msg[..n], false)?;
                left -= take;
                off += take;
                idx += 1;
            }
        }

        // 0x3C phy_ucode20.elf (M3)
        let pad = (4 - (phy_ucode.len() & 3)) & 3;
        if free + phy_ucode.len() + pad > OFF_QMI_LIMIT {
            return Err(0x340);
        }
        dma_write(free, phy_ucode);
        if pad != 0 {
            dma_zero(free + phy_ucode.len(), pad);
        }
        let mut b = QmiBuilder::new(msg, self.next_txn(), 0x3c);
        b.u64(1, dma_pa(free));
        b.u32(2, phy_ucode.len() as u32);
        let n = b.finish();
        self.ask(mhi, &msg[..n], false)?;
        self.mem_free = free + ((phy_ucode.len() + 0xffff) & !0xffff);
        diag(311, dma_pa(self.mem_free) as u32);

        // 0x38 FW_READY
        self.wait_sig(mhi, 0x38, 20)?;
        Ok(())
    }
}
