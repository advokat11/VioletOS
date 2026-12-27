//! WCN7850 data-path: HAL descriptors, REO queue builder, HTT RX buffer slicing,
//! 802.11 <-> 802.3 Ethernet conversion, and runtime TCL/WBM/REO SRNG engine.
//! Register offsets and descriptor layouts verified against Linux v6.12 ath12k
//! (BSD-3-Clause-Clear: hal.h, hal.c, hal_desc.h, hal_tx.c, hal_rx.c, rx_desc.h).

#[cfg(target_os = "none")]
use super::hw::*;

pub const RX_START_OFF: usize = 144;
pub const RX_HEADER_OFF: usize = 272;
pub const RX_PAYLOAD_OFF: usize = 400;
pub const RX_BUF_COUNT: usize = 512;
pub const RX_BUF_SIZE: usize = 2048;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_EAPOL: u16 = 0x888e;

// Verified ath12k HAL constants (WCN7850).
pub const HAL_RX_BUF_RBM_SW0_BM: u32 = 5;
pub const HAL_RX_BUF_RBM_SW1_BM: u32 = 6;
pub const HAL_TCL_ENCAP_TYPE_ETHERNET: u32 = 2;
pub const HAL_TX_ADDRY_EN: u32 = 1 << 11;
pub const HAL_TX_VDEV_ID_CHECK_EN: u32 = 1 << 14;
/// TCL Bank 0 config for STA Ethernet encap + ADDRY search + VDEV ID check.
pub const TCL_BANK0_CFG_STA_ETH: u32 =
    (HAL_TCL_ENCAP_TYPE_ETHERNET << 1) | HAL_TX_ADDRY_EN | HAL_TX_VDEV_ID_CHECK_EN;

pub const HAL_DESC_REO_OWNED: u32 = 4;
pub const HAL_DESC_REO_QUEUE_DESC: u32 = 8;
pub const HAL_DESC_REO_QUEUE_EXT_DESC: u32 = 9;
pub const HAL_DESC_REO_NON_QOS_TID: u8 = 16;

// `rx_msdu_end_wcn7850.info5` sits at buffer byte 50 (upper 16 bits of word at 48).
pub const RX_MSDU_END_INFO5_WORD_OFF: usize = 48;

// `hal_reo_dest_ring.info0` push reason.
pub const REO_PUSH_ROUTING_INSTRUCTION: u32 = 1;

// `rx_msdu_desc.info0` decap formats.
pub const DECAP_RAW: u8 = 0;
pub const DECAP_NATIVE_WIFI: u8 = 1;
pub const DECAP_ETHERNET2_DIX: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxSlices<'a> {
    pub mpdu_start: &'a [u8],
    pub hdr_copy: &'a [u8],
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReoDestDesc {
    pub cookie: u32,
    pub push_reason: u32,
    pub error_code: u32,
    pub first_msdu: bool,
    pub last_msdu: bool,
    pub continuation: bool,
    pub msdu_drop: bool,
    pub msdu_len: u16,
    pub decap: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WbmTxCompl {
    pub cookie: u32,
    pub rel_src: u8,
    pub tqm_reason: u8,
    pub tx_count: u8,
}

/// Slice a raw WCN7850 2048-byte HTT RX buffer into its metadata, 802.11 header copy, and payload.
pub fn split_rx_buf(buf: &[u8], payload_len: usize) -> Option<RxSlices<'_>> {
    if buf.len() < RX_PAYLOAD_OFF + payload_len {
        return None;
    }
    Some(RxSlices {
        mpdu_start: &buf[RX_START_OFF..RX_HEADER_OFF],
        hdr_copy: &buf[RX_HEADER_OFF..RX_PAYLOAD_OFF],
        payload: &buf[RX_PAYLOAD_OFF..RX_PAYLOAD_OFF + payload_len],
    })
}

/// Build an 802.3 Ethernet frame from an 802.11 LLC/SNAP data payload.
pub fn snap_to_ethernet<'a>(dst: [u8; 6], src: [u8; 6], snap_payload: &[u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
    if snap_payload.len() < 8 || &snap_payload[0..6] != &[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00] {
        return None;
    }
    let body = &snap_payload[8..];
    let total = 14 + body.len();
    if out.len() < total {
        return None;
    }
    out[0..6].copy_from_slice(&dst);
    out[6..12].copy_from_slice(&src);
    out[12..14].copy_from_slice(&snap_payload[6..8]);
    out[14..total].copy_from_slice(body);
    Some(&out[..total])
}

/// Extract an 802.3 Ethernet frame from an RX buffer given parsed REO metadata and `l3_pad`.
/// Handles both HW-decap Ethernet2/DIX (decap=2) and native 802.11 LLC/SNAP (decap=1).
pub fn extract_rx_ethernet<'a>(
    buf: &[u8],
    desc: &ReoDestDesc,
    l3_pad: usize,
    out: &'a mut [u8],
) -> Option<&'a [u8]> {
    if desc.push_reason != REO_PUSH_ROUTING_INSTRUCTION
        || !desc.first_msdu
        || !desc.last_msdu
        || desc.continuation
        || desc.msdu_drop
    {
        return None;
    }
    let msdu_len = desc.msdu_len as usize;
    let start = RX_PAYLOAD_OFF + l3_pad;
    if msdu_len < 14 || start + msdu_len > buf.len() {
        return None;
    }
    let raw = &buf[start..start + msdu_len];
    match desc.decap {
        DECAP_ETHERNET2_DIX => {
            if out.len() < msdu_len {
                return None;
            }
            out[..msdu_len].copy_from_slice(raw);
            Some(&out[..msdu_len])
        }
        DECAP_NATIVE_WIFI => {
            // 802.11 data header (24 B, or 26 B if QoS) + LLC/SNAP.
            if raw.len() < 32 || (raw[0] & 0x0c) != 0x08 {
                return None;
            }
            let hdr_len = if (raw[0] & 0x80) != 0 { 26 } else { 24 };
            let to_from = raw[1] & 3;
            let (dst, src) = if to_from == 2 {
                // FromDS: addr1=DA, addr2=BSSID, addr3=SA
                (raw[4..10].try_into().ok()?, raw[16..22].try_into().ok()?)
            } else if to_from == 1 {
                // ToDS: addr1=BSSID, addr2=SA, addr3=DA
                (raw[16..22].try_into().ok()?, raw[10..16].try_into().ok()?)
            } else {
                (raw[4..10].try_into().ok()?, raw[10..16].try_into().ok()?)
            };
            let snap = raw.get(hdr_len..)?;
            snap_to_ethernet(dst, src, snap, out)
        }
        _ => None,
    }
}

/// Extract ethertype from an 802.3 Ethernet frame.
pub fn eth_type(frame: &[u8]) -> Option<u16> {
    if frame.len() < 14 {
        return None;
    }
    Some(u16::from_be_bytes([frame[12], frame[13]]))
}

/// Read `l3_hdr_padding` (0..3) from `rx_msdu_end_wcn7850` word at byte offset 48.
#[inline]
pub fn rx_l3_pad_from_word48(w48: u32) -> usize {
    // info5 is in bits [31:16]; L3_HDR_PADDING is info5 bits [11:10] => overall [27:26].
    ((w48 >> 26) & 3) as usize
}

/// Build an exact Linux v6.12 `ath12k` `hal_tcl_data_cmd` (32 bytes = 8 words).
#[allow(clippy::too_many_arguments)]
pub fn build_tcl_tx_desc(
    out: &mut [u32; 8],
    buf_pa: u64,
    cookie: u32,
    len: u16,
    bank_id: u8,
    vdev_id: u8,
    pdev_id: u8,
    tid: u8,
    ast_idx: u32,
    ast_hash: u32,
) {
    let tcl_meta = 1u32 | (u32::from(vdev_id) << 2) | (u32::from(pdev_id & 3) << 10);
    out[0] = buf_pa as u32;
    out[1] = ((buf_pa >> 32) as u32 & 0xff)
        | (HAL_RX_BUF_RBM_SW0_BM << 8)
        | ((cookie & 0x000f_ffff) << 12);
    // info0: DESC_TYPE_BUFFER=0 (bit 1), bank_id [7:2]
    out[2] = (u32::from(bank_id) & 0x3f) << 2;
    // info1: cmd_num / tcl_metadata [31:16]
    out[3] = tcl_meta << 16;
    // info2: data_len [15:0], SW checksums (no offload flags)
    out[4] = u32::from(len);
    // info3: TID_OVERWRITE(1) | tid[7:4] | pdev/pmac_id[10:9] | vdev_id[31:24]
    out[5] = 1u32 | ((u32::from(tid) & 0xf) << 4) | (u32::from(vdev_id) << 24);
    // info4: search_index[19:0] | cache_set_num[23:20]
    out[6] = (ast_idx & 0x000f_ffff) | ((ast_hash & 0xf) << 20);
    // info5: ring_id / looping_count filled by HW
    out[7] = 0;
}

/// Parse a 32-byte `hal_reo_dest_ring` descriptor (8 words).
pub fn parse_reo_dest_desc(w: &[u32; 8]) -> ReoDestDesc {
    let msdu_info0 = w[4];
    let info0 = w[7];
    ReoDestDesc {
        cookie: (w[1] >> 12) & 0x000f_ffff,
        push_reason: (info0 >> 1) & 3,
        error_code: (info0 >> 3) & 0x1f,
        first_msdu: (msdu_info0 & 1) != 0,
        last_msdu: (msdu_info0 & 2) != 0,
        continuation: (msdu_info0 & 4) != 0,
        msdu_drop: (msdu_info0 & (1 << 17)) != 0,
        msdu_len: ((msdu_info0 >> 3) & 0x3fff) as u16,
        decap: ((msdu_info0 >> 29) & 3) as u8,
    }
}

/// Parse a 32-byte `hal_wbm_completion_ring_tx` descriptor (8 words).
pub fn parse_wbm_tx_compl(w: &[u32; 8]) -> WbmTxCompl {
    let info0 = w[2];
    let info1 = w[3];
    WbmTxCompl {
        cookie: (info0 >> 18) & 0xfff,
        rel_src: (info0 & 7) as u8,
        tqm_reason: ((info0 >> 13) & 0xf) as u8,
        tx_count: ((info1 >> 24) & 0x7f) as u8,
    }
}

fn tid_to_ac(tid: u8) -> u32 {
    match tid & 7 {
        1 | 2 => 0, // BK
        4 | 5 => 2, // VI
        6 | 7 => 3, // VO
        _ => 1,     // BE
    }
}

/// Build a 512-byte 128B-aligned `hal_rx_reo_queue` (+ 3 ext descriptors for QoS TIDs),
/// matching Linux v6.12 `ath12k_hal_reo_qdesc_setup`.
pub fn build_reo_qdesc(out: &mut [u8; 512], tid: u8, mut ba_win_sz: u32, wpa_pn: bool) {
    out.fill(0);
    if ba_win_sz < 1 {
        ba_win_sz = 1;
    }
    if ba_win_sz == 1 && tid != HAL_DESC_REO_NON_QOS_TID {
        ba_win_sz = 2;
    }
    let desc_hdr = HAL_DESC_REO_OWNED | (HAL_DESC_REO_QUEUE_DESC << 4) | (0x000d_db00 << 8);
    out[0..4].copy_from_slice(&desc_hdr.to_le_bytes());
    out[4..8].copy_from_slice(&u32::from(tid).to_le_bytes());
    let mut info0 = 1u32 // VLD
        | (1u32 << 1) // ASSOC_LNK_DESC_COUNTER = 1
        | (tid_to_ac(tid) << 5)
        | ((ba_win_sz - 1) << 11)
        | (1u32 << 27); // IGNORE_AMPDU_FLG
    if ba_win_sz == 1 {
        info0 |= 1 << 8; // RETRY
    }
    if wpa_pn {
        info0 |= (1 << 21) | (1 << 25); // PN_CHECK | PN_SIZE_48 (1)
    }
    out[8..12].copy_from_slice(&info0.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());

    if tid == HAL_DESC_REO_NON_QOS_TID {
        return;
    }
    for ext in 0..3usize {
        let base = 128 + ext * 128;
        let magic = 0x000d_db11u32 + ext as u32;
        let ehdr = HAL_DESC_REO_OWNED | (HAL_DESC_REO_QUEUE_EXT_DESC << 4) | (magic << 8);
        out[base..base + 4].copy_from_slice(&ehdr.to_le_bytes());
    }
}

#[cfg(target_os = "none")]
mod rt {
    use super::*;

    // UMAC offsets inside BAR0 window `0x00a0_0000` (at BAR_VA + 0x80000 + off).
    const WBM_BASE: usize = BAR_VA + 0x80000 + 0x34000;
    const REO_BASE: usize = BAR_VA + 0x80000 + 0x38000;
    const TCL_BASE: usize = BAR_VA + 0x80000 + 0x44000;
    const TCL_BANK_ADDR: usize = TCL_BASE + 0x008c;

    // R0 (config) and R2 (HP/TP) register bases.
    const TCL1_R0: usize = TCL_BASE + 0x0900;
    const TCL1_R2: usize = TCL_BASE + 0x2000;
    const WBM0_R0: usize = WBM_BASE + 0x0e08;
    const WBM0_R2: usize = WBM_BASE + 0x30c8;
    const WBM3_R0: usize = WBM_BASE + 0x0e08 + 3 * 0x78;
    const WBM3_R2: usize = WBM_BASE + 0x30c8 + 3 * 8;
    const SW2WBM_R0: usize = WBM_BASE + 0x037c;
    const SW2WBM_R2: usize = WBM_BASE + 0x3010;
    const REO1_R0: usize = REO_BASE + 0x04e4;
    const REO1_R2: usize = REO_BASE + 0x3048;
    const REO0_R0: usize = REO_BASE + 0x08a4;
    const REO0_R2: usize = REO_BASE + 0x3088;

    // Shadow pointer slots (64 B stride inside OFF_DP_PTRS).
    const PTR_TCL1_TP: usize = OFF_DP_PTRS;
    const PTR_WBM0_HP: usize = OFF_DP_PTRS + 64;
    const PTR_REO1_HP: usize = OFF_DP_PTRS + 128;
    const PTR_REO0_HP: usize = OFF_DP_PTRS + 192;
    const PTR_WBM3_HP: usize = OFF_DP_PTRS + 256;
    const PTR_SW2WBM_TP: usize = OFF_DP_PTRS + 320;

    const TCL1_ENTRIES: usize = 256;
    const WBM0_ENTRIES: usize = 256;
    const REO1_ENTRIES: usize = 256;
    const REO0_ENTRIES: usize = 128;
    const WBM3_ENTRIES: usize = 128;
    const SW2WBM_ENTRIES: usize = 128;
    const ENTRY_WORDS: u32 = 8;

    static mut RX_SCRATCH: [u8; 2048] = [0u8; 2048];
    static mut ETH_SCRATCH: [u8; 1600] = [0u8; 1600];
    static mut REO_Q_BUF: [u8; 512] = [0u8; 512];

    fn srng_src_init(r0: usize, r2: usize, ring_pa: u64, entries: usize, tp_pa: u64) {
        wr32(r0, ring_pa as u32);
        wr32(r0 + 0x04, ((ring_pa >> 32) as u32 & 0xff) | (((ENTRY_WORDS * entries as u32) << 8)));
        wr32(r0 + 0x08, ENTRY_WORDS);
        wr32(r0 + 0x30, 0);
        wr32(r0 + 0x34, 0);
        wr32(r0 + 0x1c, tp_pa as u32);
        wr32(r0 + 0x20, (tp_pa >> 32) as u32 & 0xff);
        wr32(r2, 0);
        wr32(r2 + 4, 0);
        wr32(r0 + 0x10, (1 << 6) | (1 << 1)); // SRNG_ENABLE | MSI_LOOPCNT_DISABLE
    }

    fn srng_dst_init(r0: usize, r2: usize, ring_pa: u64, entries: usize, hp_pa: u64, ring_id: u32) {
        wr32(r0, ring_pa as u32);
        wr32(r0 + 0x04, ((ring_pa >> 32) as u32 & 0xff) | (((ENTRY_WORDS * entries as u32) << 8)));
        wr32(r0 + 0x08, (ring_id << 8) | ENTRY_WORDS);
        wr32(r0 + 0x24, ((256 >> 3) << 16) | 8);
        wr32(r0 + 0x14, hp_pa as u32);
        wr32(r0 + 0x18, (hp_pa >> 32) as u32 & 0xff);
        wr32(r2, 0);
        wr32(r2 + 4, 0);
        wr32(r0 + 0x10, 1 << 6); // SRNG_ENABLE
    }

    pub struct DataPath {
        ready: bool,
        tcl_head: usize,
        wbm0_tail: usize,
        reo1_tail: usize,
        reo0_tail: usize,
        wbm3_tail: usize,
        rx_refill_hp: usize,
        tx_in_use: u64,
        pub bank_id: u8,
        pub tx_submitted: u32,
        pub tx_compl: u32,
        pub tx_no_ack: u32,
        pub rx_delivered: u32,
        pub rx_replenished: u32,
        pub rx_errors: u32,
        pub ready_bits: u32,
    }

    impl DataPath {
        pub const fn new() -> Self {
            Self {
                ready: false,
                tcl_head: 0,
                wbm0_tail: 0,
                reo1_tail: 0,
                reo0_tail: 0,
                wbm3_tail: 0,
                rx_refill_hp: RX_BUF_COUNT - 1,
                tx_in_use: 0,
                bank_id: 0,
                tx_submitted: 0,
                tx_compl: 0,
                tx_no_ack: 0,
                rx_delivered: 0,
                rx_replenished: 0,
                rx_errors: 0,
                ready_bits: 0,
            }
        }

        /// Initialize all 6 DP SRNGs and TCL Bank 0. Caller must hold or let us switch to BAR_WIN_UMAC.
        pub fn init_umac_rings(&mut self) {
            ensure_window(BAR_WIN_UMAC);
            dma_zero(OFF_DP_PTRS, 0x01_4000); // PTRS + all 6 rings
            dma_zero(OFF_DP_REO_Q, 17 * 512);
            dma_zero(OFF_MGMT_TX, 16 * 512);
            dma_zero(OFF_DP_TX_BUFS, DP_TX_BUF_COUNT * DP_TX_BUF_SIZE);

            // Route all 8 REO hash buckets to SW1 (REO2SW1).
            wr32(REO_BASE + 0x0c, 0x1111_1111);
            wr32(REO_BASE + 0x10, 0x1111_1111);

            srng_src_init(TCL1_R0, TCL1_R2, dma_pa(OFF_DP_TCL1), TCL1_ENTRIES, dma_pa(PTR_TCL1_TP));
            srng_dst_init(WBM0_R0, WBM0_R2, dma_pa(OFF_DP_WBM0), WBM0_ENTRIES, dma_pa(PTR_WBM0_HP), 128);
            srng_dst_init(REO1_R0, REO1_R2, dma_pa(OFF_DP_REO1), REO1_ENTRIES, dma_pa(PTR_REO1_HP), 1);
            srng_dst_init(REO0_R0, REO0_R2, dma_pa(OFF_DP_REO0), REO0_ENTRIES, dma_pa(PTR_REO0_HP), 0);
            srng_dst_init(WBM3_R0, WBM3_R2, dma_pa(OFF_DP_WBM3), WBM3_ENTRIES, dma_pa(PTR_WBM3_HP), 131);
            srng_src_init(SW2WBM_R0, SW2WBM_R2, dma_pa(OFF_DP_SW2WBM), SW2WBM_ENTRIES, dma_pa(PTR_SW2WBM_TP));

            // Configure TCL Bank 0: Ethernet encap + ADDRY search + VDEV ID check.
            wr32(TCL_BANK_ADDR, TCL_BANK0_CFG_STA_ETH);
            self.bank_id = 0;
            self.tcl_head = 0;
            self.wbm0_tail = 0;
            self.reo1_tail = 0;
            self.reo0_tail = 0;
            self.wbm3_tail = 0;
            self.rx_refill_hp = RX_BUF_COUNT - 1;
            self.tx_in_use = 0;
            self.ready = true;
            // Bits: TCL1(0) | WBM0(1) | REO1(2) | REO0(3) | WBM3(4) | SW2WBM(5) | BANK0(6)
            self.ready_bits = 0x7f;
            dsb();
        }

        pub fn set_rx_refill_hp(&mut self, hp: usize) {
            self.rx_refill_hp = hp % RX_BUF_COUNT;
        }

        pub fn prepare_reo_qdesc(&self, tid: u8, ba_win_sz: u32, wpa_pn: bool) -> u64 {
            let slot = (tid as usize).min(16);
            let off = OFF_DP_REO_Q + slot * 512;
            let buf = unsafe { &mut *core::ptr::addr_of_mut!(REO_Q_BUF) };
            build_reo_qdesc(buf, tid, ba_win_sz, wpa_pn);
            dma_write(off, buf);
            dma_pa(off)
        }

        pub fn tx_submit(
            &mut self,
            eth_frame: &[u8],
            vdev_id: u8,
            ast_idx: u32,
            ast_hash: u32,
        ) -> bool {
            if !self.ready || eth_frame.len() < 14 || eth_frame.len() > 1518 {
                return false;
            }
            let slot = (0..DP_TX_BUF_COUNT).find(|&s| (self.tx_in_use & (1u64 << s)) == 0);
            let Some(slot) = slot else {
                return false;
            };
            ensure_window(BAR_WIN_UMAC);
            let tp = (dma_rd32(PTR_TCL1_TP) / ENTRY_WORDS) as usize % TCL1_ENTRIES;
            let next_head = (self.tcl_head + 1) % TCL1_ENTRIES;
            if next_head == tp {
                return false;
            }
            let buf_off = OFF_DP_TX_BUFS + slot * DP_TX_BUF_SIZE;
            dma_write(buf_off, eth_frame);
            let mut desc = [0u32; 8];
            build_tcl_tx_desc(
                &mut desc,
                dma_pa(buf_off),
                (slot + 1) as u32,
                eth_frame.len() as u16,
                self.bank_id,
                vdev_id,
                0,
                0,
                ast_idx,
                ast_hash,
            );
            let d_off = OFF_DP_TCL1 + self.tcl_head * 32;
            for (k, &w) in desc.iter().enumerate() {
                dma_wr32(d_off + 4 * k, w);
            }
            self.tx_in_use |= 1u64 << slot;
            self.tcl_head = next_head;
            wr32(TCL1_R2, ENTRY_WORDS * self.tcl_head as u32);
            self.tx_submitted = self.tx_submitted.wrapping_add(1);
            true
        }

        pub fn poll_tx_compl(&mut self) -> u32 {
            if !self.ready {
                return 0;
            }
            let hp = (dma_rd32(PTR_WBM0_HP) / ENTRY_WORDS) as usize % WBM0_ENTRIES;
            if self.wbm0_tail == hp {
                return 0;
            }
            ensure_window(BAR_WIN_UMAC);
            let mut done = 0u32;
            while self.wbm0_tail != hp {
                let d_off = OFF_DP_WBM0 + self.wbm0_tail * 32;
                let mut w = [0u32; 8];
                for (k, slot) in w.iter_mut().enumerate() {
                    *slot = dma_rd32(d_off + 4 * k);
                }
                let c = parse_wbm_tx_compl(&w);
                if c.cookie >= 1 && (c.cookie as usize) <= DP_TX_BUF_COUNT {
                    self.tx_in_use &= !(1u64 << (c.cookie as usize - 1));
                }
                if c.tqm_reason != 0 {
                    self.tx_no_ack = self.tx_no_ack.wrapping_add(1);
                }
                self.tx_compl = self.tx_compl.wrapping_add(1);
                done += 1;
                self.wbm0_tail = (self.wbm0_tail + 1) % WBM0_ENTRIES;
            }
            wr32(WBM0_R2 + 4, ENTRY_WORDS * self.wbm0_tail as u32);
            done
        }

        fn replenish_rx_buf(&mut self, cookie: u32) {
            if cookie < 1 || (cookie as usize) > RX_BUF_COUNT {
                return;
            }
            let idx = (cookie - 1) as usize;
            let entry_off = OFF_HTT_RINGS + 16 * self.rx_refill_hp;
            dma_wr32(entry_off, dma_pa(OFF_HTT_BUFS + RX_BUF_SIZE * idx) as u32);
            dma_wr32(entry_off + 4, (HAL_RX_BUF_RBM_SW1_BM << 8) | (cookie << 12));
            dma_wr32(entry_off + 8, 0);
            dma_wr32(entry_off + 12, 0);
            self.rx_refill_hp = (self.rx_refill_hp + 1) % RX_BUF_COUNT;
            self.rx_replenished = self.rx_replenished.wrapping_add(1);
        }

        pub fn poll_rx<F: FnMut(&[u8])>(&mut self, mut on_eth: F) -> u32 {
            if !self.ready {
                return 0;
            }
            let mut count = 0u32;
            let mut refilled = false;

            // 1. Primary REO2SW1 destination ring.
            let hp1 = (dma_rd32(PTR_REO1_HP) / ENTRY_WORDS) as usize % REO1_ENTRIES;
            if self.reo1_tail != hp1 {
                ensure_window(BAR_WIN_UMAC);
                let rx_buf = unsafe { &mut *core::ptr::addr_of_mut!(RX_SCRATCH) };
                let eth_buf = unsafe { &mut *core::ptr::addr_of_mut!(ETH_SCRATCH) };
                while self.reo1_tail != hp1 {
                    let d_off = OFF_DP_REO1 + self.reo1_tail * 32;
                    let mut w = [0u32; 8];
                    for (k, slot) in w.iter_mut().enumerate() {
                        *slot = dma_rd32(d_off + 4 * k);
                    }
                    let d = parse_reo_dest_desc(&w);
                    if d.cookie >= 1 && (d.cookie as usize) <= RX_BUF_COUNT {
                        let buf_off = OFF_HTT_BUFS + (d.cookie as usize - 1) * RX_BUF_SIZE;
                        let w48 = dma_rd32(buf_off + RX_MSDU_END_INFO5_WORD_OFF);
                        let l3_pad = rx_l3_pad_from_word48(w48);
                        let need = (RX_PAYLOAD_OFF + l3_pad + d.msdu_len as usize).min(RX_BUF_SIZE);
                        if d.msdu_len >= 14 && need <= RX_BUF_SIZE {
                            dma_read(buf_off, &mut rx_buf[..need]);
                            if let Some(eth) = extract_rx_ethernet(&rx_buf[..need], &d, l3_pad, eth_buf) {
                                on_eth(eth);
                                self.rx_delivered = self.rx_delivered.wrapping_add(1);
                                count += 1;
                            }
                        }
                        self.replenish_rx_buf(d.cookie);
                        refilled = true;
                    } else {
                        self.rx_errors = self.rx_errors.wrapping_add(1);
                    }
                    self.reo1_tail = (self.reo1_tail + 1) % REO1_ENTRIES;
                }
                wr32(REO1_R2 + 4, ENTRY_WORDS * self.reo1_tail as u32);
            }

            // 2. Drain REO2SW0 exception ring so buffers never leak.
            let hp0 = (dma_rd32(PTR_REO0_HP) / ENTRY_WORDS) as usize % REO0_ENTRIES;
            if self.reo0_tail != hp0 {
                ensure_window(BAR_WIN_UMAC);
                while self.reo0_tail != hp0 {
                    let d_off = OFF_DP_REO0 + self.reo0_tail * 32;
                    let w1 = dma_rd32(d_off + 4);
                    let cookie = (w1 >> 12) & 0x000f_ffff;
                    if cookie >= 1 && (cookie as usize) <= RX_BUF_COUNT {
                        self.replenish_rx_buf(cookie);
                        refilled = true;
                    }
                    self.rx_errors = self.rx_errors.wrapping_add(1);
                    self.reo0_tail = (self.reo0_tail + 1) % REO0_ENTRIES;
                }
                wr32(REO0_R2 + 4, ENTRY_WORDS * self.reo0_tail as u32);
            }

            // 3. Drain WBM2SW3 RX error release ring so buffers never leak.
            let hpw3 = (dma_rd32(PTR_WBM3_HP) / ENTRY_WORDS) as usize % WBM3_ENTRIES;
            if self.wbm3_tail != hpw3 {
                ensure_window(BAR_WIN_UMAC);
                while self.wbm3_tail != hpw3 {
                    let d_off = OFF_DP_WBM3 + self.wbm3_tail * 32;
                    let w1 = dma_rd32(d_off + 4);
                    let cookie = (w1 >> 12) & 0x000f_ffff;
                    if cookie >= 1 && (cookie as usize) <= RX_BUF_COUNT {
                        self.replenish_rx_buf(cookie);
                        refilled = true;
                    }
                    self.rx_errors = self.rx_errors.wrapping_add(1);
                    self.wbm3_tail = (self.wbm3_tail + 1) % WBM3_ENTRIES;
                }
                wr32(WBM3_R2 + 4, ENTRY_WORDS * self.wbm3_tail as u32);
            }

            if refilled {
                dma_wr32(OFF_HTT_PTRS, 4 * self.rx_refill_hp as u32);
            }
            count
        }
    }
}

#[cfg(target_os = "none")]
pub use rt::DataPath;
