//! WCN7850 ("Hamilton") Bluetooth HCI driver over SM8650 QUPv3 SE14 HS-UART
//! (`0x0089_8000`, TLMM GPIOs 24..27 = CTS/RTS/TX/RX, BT_EN = GPIO 17).
//!
//! Bridges standard H4 packets to VioletOS `services/bluetooth` via the two
//! shared `"HCI1"` pages at `BT_HCI_VA` (`0x0b04_0000`), matching
//! `targets/moto-g-pure/bt.rs` and `runtime/open/hci.rs`.
#![allow(dead_code)]

#[cfg(target_os = "none")]
use super::hw::*;

pub const HCI1_MAGIC: u32 = 0x3149_4348; // "HCI1"
pub const HCI_OFF: u32 = 0;
pub const HCI_STARTING: u32 = 1;
pub const HCI_ON: u32 = 2;
pub const HCI_FAILED: u32 = 3;

pub const QCA_BAUDRATE_115200: u8 = 0x00;
pub const QCA_BAUDRATE_1000000: u8 = 0x0b;
pub const QCA_BAUDRATE_2000000: u8 = 0x0d;
pub const QCA_BAUDRATE_3200000: u8 = 0x11;

pub const EDL_PATCH_CMD_OPCODE: u16 = 0xfc00;
pub const EDL_PATCH_VER_REQ_CMD: u8 = 0x19;
pub const EDL_PATCH_TLV_REQ_CMD: u8 = 0x1e;
pub const EDL_GET_BID_REQ_CMD: u8 = 0x23;
pub const EDL_TAG_ID_BD_ADDR: u16 = 2;
pub const EDL_TAG_ID_HCI: u16 = 17;
pub const EDL_TAG_ID_DEEP_SLEEP: u16 = 27;
pub const MAX_TLV_SEG: usize = 243;

/// Compute Qualcomm RCG2 `(M, N_reg, D_reg)` register values from `(m, n)`
/// following Linux `drivers/clk/qcom/clk-rcg2.c`.
pub fn rcg2_mnd(m: u32, n: u32) -> (u32, u32, u32) {
    let diff = n.saturating_sub(m);
    let n_reg = (!diff) & 0xffff;
    let d_val = n.clamp(m, diff.saturating_mul(2));
    let d_reg = (!d_val) & 0xffff;
    (m & 0xffff, n_reg, d_reg)
}

/// Patch WCN7850 `hmtnv20.bin` in-place for pure H4 (IBS disabled, deep sleep off)
/// and set the requested UART baud rate code. Returns `Ok(true)` if tag 17 was found.
pub fn patch_nvm_for_h4(nvm: &mut [u8], qca_baud: u8) -> Result<bool, u32> {
    if nvm.len() < 4 {
        return Err(0x601);
    }
    let mut off = 0usize;
    let mut type_len = u32::from_le_bytes([nvm[0], nvm[1], nvm[2], nvm[3]]);
    let mut kind = type_len & 0xff;
    let mut len = (type_len >> 8) as usize;
    if kind == 4 {
        if nvm.len() < 8 {
            return Err(0x602);
        }
        off = 4;
        type_len = u32::from_le_bytes([nvm[4], nvm[5], nvm[6], nvm[7]]);
        kind = type_len & 0xff;
        len = (type_len >> 8) as usize;
    }
    if kind != 2 {
        return Err(0x603);
    }
    let start = off + 4;
    if start + len > nvm.len() {
        return Err(0x604);
    }
    let mut idx = 0usize;
    let mut found_hci = false;
    while idx + 12 <= len {
        let base = start + idx;
        let tag_id = u16::from_le_bytes([nvm[base], nvm[base + 1]]);
        let tag_len = u16::from_le_bytes([nvm[base + 2], nvm[base + 3]]) as usize;
        if idx + 12 + tag_len > len {
            return Err(0x605);
        }
        let d = base + 12;
        if tag_id == EDL_TAG_ID_HCI && tag_len >= 3 {
            // Clear bit 7 to disable software in-band sleep (pure H4 UART).
            nvm[d] &= !0x80;
            // WCN3991+ / Hamilton stores UART baudrate code at byte 1.
            nvm[d + 1] = qca_baud;
            found_hci = true;
        } else if tag_id == EDL_TAG_ID_DEEP_SLEEP {
            if tag_len >= 2 {
                // New Qualcomm NVM format (Hamilton WCN7850, 12-byte tag 27):
                // byte 1 bit 0 is SIBS/deep-sleep enable; preserve byte 0.
                nvm[d + 1] &= !0x01;
            } else if tag_len == 1 {
                nvm[d] &= !0x01;
            }
        }
        idx += 12 + tag_len;
    }
    Ok(found_hci)
}

/// Return the total expected byte length of an H4 packet given its leading bytes,
/// or `None` if more header bytes are needed (or invalid type `0x00`/unknown).
pub fn h4_packet_len(hdr: &[u8]) -> Option<usize> {
    let &ty = hdr.first()?;
    match ty {
        0x01 if hdr.len() >= 4 => Some(4 + hdr[3] as usize),
        0x02 if hdr.len() >= 5 => Some(5 + u16::from_le_bytes([hdr[3], hdr[4]]) as usize),
        0x03 if hdr.len() >= 4 => Some(4 + hdr[3] as usize),
        0x04 if hdr.len() >= 3 => Some(3 + hdr[2] as usize),
        _ => None,
    }
}

/// Circular-buffer H4 event parser that cleanly skips Hamilton startup `0x04 0xff`
/// debug VSEs and resyncs past stray non-H4 bytes without losing framing.
pub struct H4Parser {
    head: usize,
    tail: usize,
    pub first_non_h4: u32,
    pub skipped_vse: u32,
    pub drops: u32,
}

impl H4Parser {
    pub const fn new() -> Self {
        Self {
            head: 0,
            tail: 0,
            first_non_h4: 0,
            skipped_vse: 0,
            drops: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.head.wrapping_sub(self.tail)
    }

    #[inline]
    pub fn clear(&mut self) {
        self.tail = self.head;
    }

    #[inline]
    pub fn tail(&self) -> usize {
        self.tail
    }

    pub fn push(&mut self, ring: &mut [u8], b: u8) {
        let cap = ring.len();
        if cap == 0 || (cap & (cap - 1)) != 0 {
            return;
        }
        if self.len() >= cap {
            self.drops = self.drops.wrapping_add(1);
            return;
        }
        let mask = cap - 1;
        ring[self.head & mask] = b;
        self.head = self.head.wrapping_add(1);
    }

    pub fn peek_bytes(&self, ring: &[u8], out: &mut [u8]) -> usize {
        let cap = ring.len();
        if cap == 0 || (cap & (cap - 1)) != 0 {
            return 0;
        }
        let mask = cap - 1;
        let n = self.len().min(out.len());
        for i in 0..n {
            out[i] = ring[self.tail.wrapping_add(i) & mask];
        }
        n
    }

    pub fn pop_matching_event(
        &mut self,
        ring: &[u8],
        out: &mut [u8],
        want_evt: u8,
        want_op: u16,
    ) -> Option<usize> {
        let cap = ring.len();
        if cap == 0 || (cap & (cap - 1)) != 0 {
            return None;
        }
        let mask = cap - 1;
        let peek = |t: usize, idx: usize| ring[t.wrapping_add(idx) & mask];
        while self.len() > 0 {
            let t = self.tail;
            let ty = peek(t, 0);
            match ty {
                0x04 => {
                    if self.len() < 3 {
                        return None;
                    }
                    let evt_code = peek(t, 1);
                    let plen = peek(t, 2) as usize;
                    let full = 3 + plen;
                    if self.len() < full {
                        return None;
                    }
                    let copy_n = full.min(out.len());
                    for i in 0..copy_n {
                        out[i] = peek(t, i);
                    }
                    self.tail = t.wrapping_add(full);
                    if full > out.len() {
                        continue;
                    }
                    let matched = if want_evt == 0x0e {
                        evt_code == 0x0e
                            && plen >= 3
                            && u16::from_le_bytes([out[4], out[5]]) == want_op
                    } else if want_evt != 0 {
                        evt_code == want_evt
                    } else {
                        (evt_code == 0x0e
                            && plen >= 3
                            && u16::from_le_bytes([out[4], out[5]]) == want_op)
                            || evt_code == 0xff
                    };
                    if matched {
                        return Some(full);
                    }
                    if evt_code == 0xff {
                        self.skipped_vse = self.skipped_vse.wrapping_add(1);
                    }
                }
                0x02 => {
                    if self.len() < 5 {
                        return None;
                    }
                    let alen = u16::from_le_bytes([peek(t, 3), peek(t, 4)]) as usize;
                    let full = 5 + alen;
                    if full > 2048 {
                        if self.first_non_h4 == 0 {
                            self.first_non_h4 = u32::from(ty);
                        }
                        self.tail = t.wrapping_add(1);
                        continue;
                    }
                    if self.len() < full {
                        return None;
                    }
                    self.tail = t.wrapping_add(full);
                }
                0x03 => {
                    if self.len() < 4 {
                        return None;
                    }
                    let full = 4 + peek(t, 3) as usize;
                    if self.len() < full {
                        return None;
                    }
                    self.tail = t.wrapping_add(full);
                }
                _ => {
                    if self.first_non_h4 == 0 {
                        self.first_non_h4 = u32::from(ty);
                    }
                    self.tail = t.wrapping_add(1);
                }
            }
        }
        None
    }
}

#[cfg(target_os = "none")]
mod rt {
    use super::*;

    const TX_OFF: usize = 2048;
    const TX_SIZE: u32 = 2048;
    const RX_OFF: usize = 4096;
    const RX_SIZE: u32 = 4096;

    // GENI SE registers (relative to BT_UART_VA = 0x0c03_2000).
    const GENI_FORCE_DEFAULT: usize = 0x20;
    const GENI_OUTPUT_CTRL: usize = 0x24;
    const GENI_CGC_CTRL: usize = 0x28;
    const SE_GENI_STATUS: usize = 0x40;
    const GENI_SER_M_CLK_CFG: usize = 0x48;
    const GENI_SER_S_CLK_CFG: usize = 0x4c;
    const GENI_FW_REVISION_RO: usize = 0x68;
    const SE_GENI_CLK_SEL: usize = 0x7c;
    const SE_UART_LOOPBACK_CFG: usize = 0x22c;
    const SE_GENI_BYTE_GRAN: usize = 0x254;
    const SE_GENI_DMA_MODE_EN: usize = 0x258;
    const SE_UART_TX_TRANS_CFG: usize = 0x25c;
    const SE_GENI_TX_PACKING_CFG0: usize = 0x260;
    const SE_GENI_TX_PACKING_CFG1: usize = 0x264;
    const SE_UART_TX_WORD_LEN: usize = 0x268;
    const SE_UART_TX_STOP_BIT_LEN: usize = 0x26c;
    const SE_UART_TX_TRANS_LEN: usize = 0x270;
    const SE_UART_RX_TRANS_CFG: usize = 0x280;
    const SE_GENI_RX_PACKING_CFG0: usize = 0x284;
    const SE_GENI_RX_PACKING_CFG1: usize = 0x288;
    const SE_UART_RX_WORD_LEN: usize = 0x28c;
    const SE_UART_RX_STALE_CNT: usize = 0x294;
    const SE_UART_TX_PARITY_CFG: usize = 0x2a4;
    const SE_UART_RX_PARITY_CFG: usize = 0x2a8;
    const SE_UART_MANUAL_RFR: usize = 0x2ac;
    const SE_GENI_M_CMD0: usize = 0x600;
    const SE_GENI_M_CMD_CTRL: usize = 0x604;
    const SE_GENI_M_IRQ_STATUS: usize = 0x610;
    const SE_GENI_M_IRQ_EN: usize = 0x614;
    const SE_GENI_M_IRQ_CLEAR: usize = 0x618;
    const SE_GENI_S_CMD0: usize = 0x630;
    const SE_GENI_S_CMD_CTRL: usize = 0x634;
    const SE_GENI_S_IRQ_STATUS: usize = 0x640;
    const SE_GENI_S_IRQ_EN: usize = 0x644;
    const SE_GENI_S_IRQ_CLEAR: usize = 0x648;
    const SE_GENI_TX_FIFO: usize = 0x700;
    const SE_GENI_RX_FIFO: usize = 0x780;
    const SE_GENI_TX_FIFO_STATUS: usize = 0x800;
    const SE_GENI_RX_FIFO_STATUS: usize = 0x804;
    const SE_GENI_TX_WM: usize = 0x80c;
    const SE_GENI_RX_WM: usize = 0x810;
    const SE_GENI_RX_RFR_WM: usize = 0x814;
    const SE_GENI_IOS: usize = 0x908;
    const SE_GSI_EVENT_EN: usize = 0xe18;
    const SE_IRQ_EN: usize = 0xe1c;
    const SE_HW_PARAM_0: usize = 0xe24;
    const SE_HW_PARAM_1: usize = 0xe28;
    const SE_DMA_GENERAL_CFG: usize = 0xe30;

    // Static BSS buffers (never on RADIO's 32 KiB stack).
    static mut BT_NVM_BUF: [u8; 16384] = [0u8; 16384];
    static mut BT_CMD_BUF: [u8; 260] = [0u8; 260];
    static mut BT_PKT_BUF: [u8; 1040] = [0u8; 1040];
    static mut BT_RX_RING: [u8; 4096] = [0u8; 4096];
    static mut BT_LAST_EV: [u8; 300] = [0u8; 300];
    static mut BT_STATE: BtState = BtState::new();

    struct BtState {
        up: bool,
        tx_depth: u32,
        rx_depth: u32,
        rx_bytes: u32,
        tx_bytes: u32,
        rx_drops: u32,
        rx_init_bytes: u32,
        parser: H4Parser,
        hb: u32,
        last_tx_done: u32,
    }

    impl BtState {
        const fn new() -> Self {
            Self {
                up: false,
                tx_depth: 16,
                rx_depth: 16,
                rx_bytes: 0,
                tx_bytes: 0,
                rx_drops: 0,
                rx_init_bytes: 0,
                parser: H4Parser::new(),
                hb: 0,
                last_tx_done: 0,
            }
        }
    }

    #[inline]
    fn bdiag(idx: usize, val: u32) {
        wr32(BT_DIAG_VA + idx * 4, val);
    }

    #[inline]
    fn hci_get(idx: usize) -> u32 {
        rd32(BT_HCI_VA + idx * 4)
    }

    #[inline]
    fn hci_set(idx: usize, val: u32) {
        wr32(BT_HCI_VA + idx * 4, val);
    }

    #[inline]
    fn hci_tx_byte(at: u32) -> u8 {
        unsafe { ((BT_HCI_VA + TX_OFF + (at % TX_SIZE) as usize) as *const u8).read_volatile() }
    }

    #[inline]
    fn uart_rd(off: usize) -> u32 {
        rd32(BT_UART_VA + off)
    }

    #[inline]
    fn uart_wr(off: usize, val: u32) {
        wr32(BT_UART_VA + off, val);
    }

    fn set_s6_rcg(m: u32, n: u32) -> Result<(), u32> {
        let base = GCC_11E_VA + 0x760; // cmd_rcgr = 0x1e760
        let (mr, nr, dr) = rcg2_mnd(m, n);
        wr32(base + 0x08, mr);
        wr32(base + 0x0c, nr);
        wr32(base + 0x10, dr);
        // HW_CLK_CTRL (bit 20) | DUAL_EDGE (2 << 12) | GPLL0_OUT_EVEN (6 << 8) | pre_div=1
        wr32(base + 0x04, (1 << 20) | (2 << 12) | (6 << 8) | 1);
        set32(base, 0, 1);
        until(base, 1, 0, 100).map_err(|_| 0x511u32)?;
        Ok(())
    }

    fn clocks_and_pins() -> Result<(), u32> {
        // Vote wrap2_core (0), s_ahb (1), m_ahb (2), core_2x (3), s6 (10).
        set32(GCC_152_VA + 0x10, 0, (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 10));
        for &(va, err) in &[
            (GCC_123_VA + 0x294, 0x501u32),
            (GCC_123_VA + 0x290, 0x502),
            (GCC_123_VA + 0x28c, 0x503),
            (GCC_123_VA + 0x2a4, 0x504),
            (GCC_11E_VA + 0x754, 0x505),
        ] {
            if rd32(va) & (1 << 31) != 0 {
                until(va, 1 << 31, 0, 200).map_err(|_| err)?;
            }
        }
        // Start at 115200 bps: 7.3728 MHz (M=384, N=15625), clk_div=4, oversampling=16.
        set_s6_rcg(384, 15625)?;

        // TLMM GPIOs 24..27: qup2_se6_l0..l3 (func=1, drive 2mA=0).
        // 24=CTS (no bias), 25=RTS (pull-down=1), 26=TX (pull-up=3), 27=RX (pull-up=3).
        const BIAS: [u32; 4] = [0, 1, 3, 3];
        for i in 0..4usize {
            let p = TLMM_24_VA + i * 0x1000;
            wr32(p, (1 << 2) | BIAS[i]);
            let _ = rd32(p);
        }
        Ok(())
    }

    fn uart_cancel_all() {
        if uart_rd(SE_GENI_STATUS) & 1 != 0 {
            uart_wr(SE_GENI_M_CMD_CTRL, 4);
            if until(BT_UART_VA + SE_GENI_M_IRQ_STATUS, 1 << 4, 1 << 4, 20).is_err() {
                uart_wr(SE_GENI_M_CMD_CTRL, 2);
                let _ = until(BT_UART_VA + SE_GENI_M_IRQ_STATUS, 1 << 5, 1 << 5, 20);
            }
        }
        if uart_rd(SE_GENI_STATUS) & (1 << 12) != 0 {
            uart_wr(SE_GENI_S_CMD_CTRL, 4);
            if until(BT_UART_VA + SE_GENI_S_IRQ_STATUS, 1 << 4, 1 << 4, 20).is_err() {
                uart_wr(SE_GENI_S_CMD_CTRL, 2);
                let _ = until(BT_UART_VA + SE_GENI_S_IRQ_STATUS, 1 << 5, 1 << 5, 20);
            }
        }
        uart_wr(SE_GENI_M_IRQ_CLEAR, u32::MAX);
        uart_wr(SE_GENI_S_IRQ_CLEAR, u32::MAX);
    }

    fn uart_init() -> Result<(), u32> {
        let rev = uart_rd(GENI_FW_REVISION_RO);
        bdiag(4, rev);
        let proto = (rev >> 8) & 0xff;
        if proto != 2 {
            return Err(0x520 | proto);
        }
        let p0 = uart_rd(SE_HW_PARAM_0);
        let p1 = uart_rd(SE_HW_PARAM_1);
        let tx_d = ((p0 >> 16) & 0x3f).max(4);
        let rx_d = ((p1 >> 16) & 0x3f).max(4);
        unsafe {
            BT_STATE.tx_depth = tx_d;
            BT_STATE.rx_depth = rx_d;
        }
        bdiag(5, (tx_d << 16) | rx_d);

        uart_cancel_all();
        uart_wr(SE_GSI_EVENT_EN, 0);
        uart_wr(SE_GENI_DMA_MODE_EN, 0);
        set32(BT_UART_VA + GENI_CGC_CTRL, 0, 0x7f);
        set32(BT_UART_VA + SE_DMA_GENERAL_CFG, 0, 0x0f);
        uart_wr(GENI_OUTPUT_CTRL, 0x7f);
        uart_wr(GENI_FORCE_DEFAULT, 1);

        // 4x8 LSB-first packing (matches geni_se_config_packing(8, 4, false, true, true)).
        uart_wr(SE_GENI_TX_PACKING_CFG0, 0x0004_380e);
        uart_wr(SE_GENI_TX_PACKING_CFG1, 0x000c_3e0e);
        uart_wr(SE_GENI_RX_PACKING_CFG0, 0x0004_380e);
        uart_wr(SE_GENI_RX_PACKING_CFG1, 0x000c_3e0e);
        uart_wr(SE_GENI_BYTE_GRAN, 0);

        uart_wr(SE_GENI_RX_WM, 2);
        uart_wr(SE_GENI_RX_RFR_WM, rx_d.saturating_sub(2));
        uart_wr(SE_GENI_TX_WM, 2);
        uart_wr(SE_GENI_M_IRQ_EN, 0);
        uart_wr(SE_GENI_S_IRQ_EN, 0);
        uart_wr(SE_IRQ_EN, 0);

        uart_wr(SE_GENI_CLK_SEL, 0);
        uart_wr(SE_UART_LOOPBACK_CFG, 0);
        uart_wr(SE_UART_TX_TRANS_CFG, 0); // HW CTS enabled
        uart_wr(SE_UART_RX_TRANS_CFG, 0);
        uart_wr(SE_UART_TX_PARITY_CFG, 0);
        uart_wr(SE_UART_RX_PARITY_CFG, 0);
        uart_wr(SE_UART_TX_WORD_LEN, 8);
        uart_wr(SE_UART_RX_WORD_LEN, 8);
        uart_wr(SE_UART_TX_STOP_BIT_LEN, 0);
        uart_wr(SE_UART_RX_STALE_CNT, 80);
        uart_wr(SE_UART_MANUAL_RFR, 0);
        // 7.3728 MHz / (4 * 16) = 115200 bps
        uart_wr(GENI_SER_M_CLK_CFG, 1 | (4 << 4));
        uart_wr(GENI_SER_S_CLK_CFG, 1 | (4 << 4));

        // Start secondary sequencer continuous RX.
        uart_wr(SE_GENI_S_CMD0, 1 << 27);
        bdiag(23, uart_rd(0x240)); // SE_UART_IO_MACRO_CTRL (RO snapshot)
        bdiag(6, uart_rd(SE_GENI_IOS));
        Ok(())
    }

    fn uart_set_flow(disabled: bool) {
        if disabled {
            uart_wr(SE_UART_MANUAL_RFR, (1 << 31) | (1 << 1));
            set32(BT_UART_VA + SE_UART_TX_TRANS_CFG, 0, 2); // CTS_MASK
        } else {
            set32(BT_UART_VA + SE_UART_TX_TRANS_CFG, 2, 0);
            uart_wr(SE_UART_MANUAL_RFR, 0);
        }
    }

    /// Push incoming bytes from GENI RX FIFO into the shared `HCI1` RX ring.
    fn rx_push_byte(b: u8) {
        let mut head = hci_get(6);
        let tail = hci_get(7);
        if head.wrapping_sub(tail) >= RX_SIZE {
            hci_set(8, hci_get(8).wrapping_add(1));
            unsafe { BT_STATE.rx_drops = BT_STATE.rx_drops.wrapping_add(1); }
            return;
        }
        unsafe {
            ((BT_HCI_VA + RX_OFF + (head % RX_SIZE) as usize) as *mut u8).write_volatile(b);
        }
        head = head.wrapping_add(1);
        dsb();
        hci_set(6, head);
        unsafe { BT_STATE.rx_bytes = BT_STATE.rx_bytes.wrapping_add(1); }
    }

    fn uart_drain_rx(mut sink: impl FnMut(u8)) -> usize {
        let mut count = 0usize;
        for _ in 0..32 {
            let st = uart_rd(SE_GENI_RX_FIFO_STATUS);
            let wc = st & 0x01ff_ffff;
            if wc == 0 {
                break;
            }
            let last = (st >> 31) != 0;
            let last_valid = ((st >> 28) & 7) as usize;
            let words_to_pop = if last || wc > 1 { if last { wc } else { wc - 1 } } else { 0 };
            if words_to_pop == 0 {
                break;
            }
            for i in 0..words_to_pop {
                let w = uart_rd(SE_GENI_RX_FIFO);
                let bytes = w.to_le_bytes();
                let take = if last && i + 1 == words_to_pop && last_valid != 0 {
                    last_valid
                } else {
                    4
                };
                for &b in &bytes[..take] {
                    unsafe {
                        if !BT_STATE.up {
                            BT_STATE.rx_init_bytes = BT_STATE.rx_init_bytes.wrapping_add(1);
                        }
                    }
                    sink(b);
                    count += 1;
                }
            }
            if last {
                uart_wr(SE_GENI_S_IRQ_CLEAR, (1 << 27) | (1 << 26));
            } else {
                uart_wr(SE_GENI_S_IRQ_CLEAR, 1 << 26);
            }
        }
        count
    }

    fn uart_send(data: &[u8], timeout_ms: u64, mut on_rx: impl FnMut(u8)) -> Result<(), u32> {
        if data.is_empty() {
            return Ok(());
        }
        // Wait for previous TX cmd to finish.
        let t0 = counter();
        let timeout = freq() * timeout_ms / 1000;
        while uart_rd(SE_GENI_STATUS) & 1 != 0 {
            let _ = uart_drain_rx(&mut on_rx);
            if counter().wrapping_sub(t0) > timeout {
                return Err(0x530);
            }
        }
        uart_wr(SE_GENI_M_IRQ_CLEAR, (1 << 0) | (1 << 30));
        uart_wr(SE_UART_TX_TRANS_LEN, data.len() as u32);
        uart_wr(SE_GENI_M_CMD0, 1 << 27); // UART_START_TX

        let mut off = 0usize;
        let depth = unsafe { BT_STATE.tx_depth };
        while off < data.len() {
            let _ = uart_drain_rx(&mut on_rx);
            let used = uart_rd(SE_GENI_TX_FIFO_STATUS) & 0x0fff_ffff;
            if used < depth {
                let mut w = [0u8; 4];
                let chunk = (data.len() - off).min(4);
                w[..chunk].copy_from_slice(&data[off..off + chunk]);
                uart_wr(SE_GENI_TX_FIFO, u32::from_le_bytes(w));
                off += chunk;
            } else if counter().wrapping_sub(t0) > timeout {
                return Err(0x531);
            }
        }
        // Wait for TX command done.
        while (uart_rd(SE_GENI_M_IRQ_STATUS) & 1) == 0 {
            let _ = uart_drain_rx(&mut on_rx);
            if counter().wrapping_sub(t0) > timeout {
                return Err(0x532);
            }
        }
        uart_wr(SE_GENI_M_IRQ_CLEAR, 1);
        unsafe { BT_STATE.tx_bytes = BT_STATE.tx_bytes.wrapping_add(data.len() as u32); }
        Ok(())
    }

    fn wait_h4_event(timeout_ms: u64, want_evt: u8, want_op: u16) -> Result<usize, u32> {
        let ring = unsafe { &mut *core::ptr::addr_of_mut!(BT_RX_RING) };
        let last = unsafe { &mut *core::ptr::addr_of_mut!(BT_LAST_EV) };
        let st = unsafe { &mut *core::ptr::addr_of_mut!(BT_STATE) };
        let t0 = counter();
        let timeout = freq() * timeout_ms / 1000;
        loop {
            let _ = uart_drain_rx(|b| st.parser.push(ring, b));
            if let Some(got) = st.parser.pop_matching_event(ring, last, want_evt, want_op) {
                return Ok(got);
            }
            if counter().wrapping_sub(t0) > timeout {
                let mut raw = [0u8; 16];
                let _ = st.parser.peek_bytes(ring, &mut raw);
                for w in 0..4 {
                    bdiag(25 + w, u32::from_le_bytes([raw[4 * w], raw[4 * w + 1], raw[4 * w + 2], raw[4 * w + 3]]));
                }
                bdiag(29, st.parser.len() as u32);
                bdiag(30, uart_rd(SE_GENI_STATUS));
                bdiag(31, uart_rd(SE_GENI_S_IRQ_STATUS));
                return Err(0x540 | u32::from(want_evt));
            }
        }
    }

    fn drain_stale(ms: u64) {
        let t0 = counter();
        let span = freq() * ms / 1000;
        while counter().wrapping_sub(t0) < span {
            let _ = uart_drain_rx(|_| {});
        }
        unsafe { (*core::ptr::addr_of_mut!(BT_STATE)).parser.clear(); }
    }

    fn send_cmd_wait(pkt: &[u8], want_evt: u8, want_op: u16, timeout_ms: u64) -> Result<usize, u32> {
        let ring = unsafe { &mut *core::ptr::addr_of_mut!(BT_RX_RING) };
        let st = unsafe { &mut *core::ptr::addr_of_mut!(BT_STATE) };
        uart_send(pkt, timeout_ms, |b| st.parser.push(ring, b))?;
        wait_h4_event(timeout_ms, want_evt, want_op)
    }

    fn download_tlv(data: &[u8], wait_every_seg: bool) -> Result<(), u32> {
        let cmd = unsafe { &mut *core::ptr::addr_of_mut!(BT_CMD_BUF) };
        let mut off = 0usize;
        let mut segs = 0u32;
        while off < data.len() {
            let seg = (data.len() - off).min(MAX_TLV_SEG);
            let is_last = off + seg >= data.len();
            cmd[0] = 0x01;
            cmd[1] = (EDL_PATCH_CMD_OPCODE & 0xff) as u8;
            cmd[2] = (EDL_PATCH_CMD_OPCODE >> 8) as u8;
            cmd[3] = (seg + 2) as u8;
            cmd[4] = EDL_PATCH_TLV_REQ_CMD;
            cmd[5] = seg as u8;
            cmd[6..6 + seg].copy_from_slice(&data[off..off + seg]);
            if wait_every_seg || is_last {
                let n = send_cmd_wait(&cmd[..6 + seg], 0x0e, EDL_PATCH_CMD_OPCODE, 2000)?;
                if n < 6 {
                    return Err(0x550);
                }
            } else {
                uart_send(&cmd[..6 + seg], 1000, |_| {})?;
            }
            off += seg;
            segs += 1;
        }
        bdiag(22, segs);
        Ok(())
    }

    fn bring_up(bt_fw: &[u8], bt_nvm: &[u8]) -> Result<(), u32> {
        bdiag(1, 1); // clocks & pins
        clocks_and_pins()?;
        bdiag(1, 2); // UART init
        uart_init()?;

        // Pulse BT_EN (GPIO 17) low 50 ms -> high 150 ms (rails are already ON from pcie::bring_up).
        let p_bt_en = TLMM_16_VA + 0x1000;
        let p_sw_ctrl = TLMM_16_VA + 0x2000;
        wr32(p_bt_en + 4, 0);
        wr32(p_bt_en, 1 << 9); // OUT
        let _ = rd32(p_bt_en);
        delay_ms(50);
        wr32(p_bt_en + 4, 1 << 1);
        wr32(p_bt_en, (1 << 9) | 3 | (7 << 6)); // OUT | UP | 16mA
        let _ = rd32(p_bt_en);
        delay_ms(150);
        bdiag(24, uart_rd(SE_GENI_IOS));
        bdiag(7, rd32(p_sw_ctrl + 4) & 1); // SW_CTRL

        drain_stale(20);
        bdiag(1, 3); // EDL version query at 115200

        let ver_cmd = [0x01u8, 0x00, 0xfc, 0x01, EDL_PATCH_VER_REQ_CMD];
        let vlen = send_cmd_wait(&ver_cmd, 0x0e, EDL_PATCH_CMD_OPCODE, 2000)?;
        let ev = unsafe { &*core::ptr::addr_of!(BT_LAST_EV) };
        for w in 0..4 {
            bdiag(16 + w, u32::from_le_bytes([ev[4 * w], ev[4 * w + 1], ev[4 * w + 2], ev[4 * w + 3]]));
        }
        let pay_off = if ev[1] == 0x0e { 9 } else { 5 };
        if vlen >= pay_off + 12 {
            let pid = u32::from_le_bytes([ev[pay_off], ev[pay_off + 1], ev[pay_off + 2], ev[pay_off + 3]]);
            let pver = u16::from_le_bytes([ev[pay_off + 4], ev[pay_off + 5]]);
            let rver = u16::from_le_bytes([ev[pay_off + 6], ev[pay_off + 7]]);
            let sid = u32::from_le_bytes([ev[pay_off + 8], ev[pay_off + 9], ev[pay_off + 10], ev[pay_off + 11]]);
            bdiag(8, pid);
            bdiag(9, u32::from(pver) | (u32::from(rver) << 16));
            bdiag(10, sid);
        }

        // Switch baud to 3,200,000 bps (51.2 MHz, clk_div=1).
        bdiag(1, 4);
        uart_set_flow(true);
        let baud_cmd = [0x01u8, 0x48, 0xfc, 0x01, QCA_BAUDRATE_3200000];
        uart_send(&baud_cmd, 1000, |_| {})?;
        delay_ms(10);
        set_s6_rcg(64, 375)?;
        uart_wr(GENI_SER_M_CLK_CFG, 1 | (1 << 4));
        uart_wr(GENI_SER_S_CLK_CFG, 1 | (1 << 4));
        uart_set_flow(false);
        delay_ms(15);
        drain_stale(10);

        if bt_fw.len() >= 28 {
            bdiag(1, 5); // Download hmtbtfw20.tlv
            let dl_mode = bt_fw[14];
            download_tlv(bt_fw, dl_mode == 0)?;
            delay_ms(20);
        } else {
            return Err(0x551);
        }

        // Best-effort board ID query (upstream Linux 6.12 btqca.c:245).
        let bid_cmd = [0x01u8, 0x00, 0xfc, 0x01, EDL_GET_BID_REQ_CMD];
        if let Ok(blen) = send_cmd_wait(&bid_cmd, 0x0e, EDL_PATCH_CMD_OPCODE, 500) {
            let ev = unsafe { &*core::ptr::addr_of!(BT_LAST_EV) };
            if ev[1] == 0x0e && blen >= 11 {
                bdiag(11, u32::from(u16::from_be_bytes([ev[9], ev[10]])));
            } else if blen >= 8 {
                bdiag(11, u32::from(u16::from_be_bytes([ev[6], ev[7]])));
            }
        }

        if bt_nvm.len() >= 16 && bt_nvm.len() <= 16384 {
            bdiag(1, 6); // Patch & download hmtnv20.bin
            let buf = unsafe { &mut *core::ptr::addr_of_mut!(BT_NVM_BUF) };
            buf[..bt_nvm.len()].copy_from_slice(bt_nvm);
            let _ = patch_nvm_for_h4(&mut buf[..bt_nvm.len()], QCA_BAUDRATE_3200000)?;
            download_tlv(&buf[..bt_nvm.len()], true)?;
            drain_stale(50);
        } else {
            return Err(0x552);
        }

        // Disable SoC logging (best-effort on Hamilton); record result in bdiag(19).
        match send_cmd_wait(&[0x01, 0x17, 0xfc, 0x02, 0x14, 0x00], 0x0e, 0xfc17, 500) {
            Ok(_) => bdiag(19, 1),
            Err(e) => bdiag(19, e),
        }

        bdiag(1, 7); // HCI_Reset (retry once, matching QTI HAL)
        let rlen = match send_cmd_wait(&[0x01, 0x03, 0x0c, 0x00], 0x0e, 0x0c03, 2000) {
            Ok(n) => n,
            Err(_) => {
                delay_ms(50);
                send_cmd_wait(&[0x01, 0x03, 0x0c, 0x00], 0x0e, 0x0c03, 2000)?
            }
        };
        let ev = unsafe { &*core::ptr::addr_of!(BT_LAST_EV) };
        if rlen < 7 || ev[6] != 0 {
            return Err(0x560);
        }

        bdiag(1, 8); // Read BD_ADDR
        let alen = send_cmd_wait(&[0x01, 0x09, 0x10, 0x00], 0x0e, 0x1009, 2000)?;
        let ev = unsafe { &*core::ptr::addr_of!(BT_LAST_EV) };
        if alen >= 13 && ev[6] == 0 {
            let w0 = u32::from_le_bytes([ev[7], ev[8], ev[9], ev[10]]);
            let w1 = u32::from(u16::from_le_bytes([ev[11], ev[12]]));
            hci_set(12, w0);
            hci_set(13, w1);
            bdiag(12, w0);
            bdiag(13, w1);
        }

        bdiag(1, 9); // Read Local Version Information
        let llen = send_cmd_wait(&[0x01, 0x01, 0x10, 0x00], 0x0e, 0x1001, 2000)?;
        let ev = unsafe { &*core::ptr::addr_of!(BT_LAST_EV) };
        if llen >= 15 && ev[6] == 0 {
            let v0 = u32::from_le_bytes([ev[7], ev[8], ev[9], ev[10]]);
            let v1 = u32::from_le_bytes([ev[11], ev[12], ev[13], ev[14]]);
            hci_set(14, v0);
            hci_set(15, v1);
            bdiag(14, v0);
            bdiag(15, v1);
        }
        Ok(())
    }

    pub fn power_on(bt_fw: &[u8], bt_nvm: &[u8]) {
        for i in 0..64 {
            bdiag(i, 0);
        }
        bdiag(0, BT_DIAG_MAGIC);
        for i in 0..16 {
            hci_set(i, 0);
        }
        hci_set(0, HCI1_MAGIC);
        hci_set(1, HCI_STARTING);

        match bring_up(bt_fw, bt_nvm) {
            Ok(()) => {
                // Drop startup bytes before handing RX ring to services/bluetooth.
                hci_set(7, hci_get(6));
                dsb();
                hci_set(1, HCI_ON);
                unsafe { BT_STATE.up = true; }
                bdiag(1, 10); // DONE
            }
            Err(e) => {
                bdiag(2, e);
                hci_set(2, e);
                hci_set(1, HCI_FAILED);
                unsafe { BT_STATE.up = false; }
            }
        }
        snapshot_diag();
    }

    fn pump_tx() -> usize {
        let head = hci_get(4);
        let mut tail = hci_get(5);
        let mut moved = 0usize;
        let pkt = unsafe { &mut *core::ptr::addr_of_mut!(BT_PKT_BUF) };
        while head.wrapping_sub(tail) >= 3 {
            let queued = head.wrapping_sub(tail) as usize;
            let mut hdr = [0u8; 5];
            let hlen = queued.min(5);
            for i in 0..hlen {
                hdr[i] = hci_tx_byte(tail.wrapping_add(i as u32));
            }
            let Some(len) = h4_packet_len(&hdr[..hlen]) else {
                // Unknown type or incomplete ACL header.
                if hdr[0] == 0x02 && queued < 5 {
                    break;
                }
                hci_set(2, 0x30);
                hci_set(5, head);
                return moved;
            };
            if len > pkt.len() || len > TX_SIZE as usize {
                hci_set(2, 0x31);
                hci_set(5, head);
                return moved;
            }
            if queued < len {
                break;
            }
            for i in 0..len {
                pkt[i] = hci_tx_byte(tail.wrapping_add(i as u32));
            }
            if let Err(e) = uart_send(&pkt[..len], 500, rx_push_byte) {
                hci_set(2, e);
            }
            tail = tail.wrapping_add(len as u32);
            hci_set(5, tail);
            moved += len;
        }
        moved
    }

    fn snapshot_diag() {
        let st = unsafe { &*core::ptr::addr_of!(BT_STATE) };
        for i in 0..16 {
            bdiag(32 + i, hci_get(i));
        }
        bdiag(18, st.parser.skipped_vse);
        bdiag(20, st.rx_init_bytes);
        bdiag(21, st.parser.first_non_h4);
        bdiag(48, st.hb);
        bdiag(49, st.rx_bytes);
        bdiag(50, st.tx_bytes);
        bdiag(51, st.rx_drops);
        bdiag(52, uart_rd(SE_GENI_IOS));
    }

    /// Poll GENI UART RX and forward queued HCI1 commands/ACL packets.
    /// Returns the number of bytes transferred in either direction.
    pub fn service() -> usize {
        let st = unsafe { &mut *core::ptr::addr_of_mut!(BT_STATE) };
        st.hb = st.hb.wrapping_add(1);
        if !st.up {
            if st.hb & 0x3ff == 0 {
                snapshot_diag();
            }
            return 0;
        }
        let rx = uart_drain_rx(rx_push_byte);
        let tx = pump_tx();
        if rx > 0 || tx > 0 || (st.hb & 0xff) == 0 {
            snapshot_diag();
        }
        rx + tx
    }
}

#[cfg(target_os = "none")]
pub use rt::{power_on, service};
