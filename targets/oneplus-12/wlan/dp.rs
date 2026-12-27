//! WCN7850 data-path helpers: HTT RX buffer slicing (START=144, HEADER=272, PAYLOAD=400),
//! 802.11 <-> 802.3 Ethernet conversion (EAPOL / ARP / IPv4), and TCL TX descriptor builder.

pub const RX_START_OFF: usize = 144;
pub const RX_HEADER_OFF: usize = 272;
pub const RX_PAYLOAD_OFF: usize = 400;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_EAPOL: u16 = 0x888e;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxSlices<'a> {
    pub mpdu_start: &'a [u8],
    pub hdr_copy: &'a [u8],
    pub payload: &'a [u8],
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
    // LLC/SNAP header: AA AA 03 00 00 00 <ethertype: u16 BE>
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

/// Extract ethertype from an 802.3 Ethernet frame.
pub fn eth_type(frame: &[u8]) -> Option<u16> {
    if frame.len() < 14 {
        return None;
    }
    Some(u16::from_be_bytes([frame[12], frame[13]]))
}

/// Build a minimal WCN7850 TCL data TX descriptor (32 bytes = 8 words) pointing at `buf_pa`.
pub fn build_tcl_tx_desc(out: &mut [u8; 32], buf_pa: u64, len: u16, bank_id: u8, vdev_id: u8, is_eapol: bool) {
    out.fill(0);
    // Word 0: buf_addr_lo
    out[0..4].copy_from_slice(&(buf_pa as u32).to_le_bytes());
    // Word 1: buf_addr_hi[7:0] | return_buf_mgr[11:8] (SW=0) | sw_buf_cookie[31:12]
    let w1 = ((buf_pa >> 32) as u32 & 0xff) | ((u32::from(bank_id) & 0x3f) << 12);
    out[4..8].copy_from_slice(&w1.to_le_bytes());
    // Word 2: hlos_tid[2:0] | bank_id[13:8] | length[31:16]
    let w2 = ((u32::from(bank_id) & 0x3f) << 8) | (u32::from(len) << 16);
    out[8..12].copy_from_slice(&w2.to_le_bytes());
    // Word 3: encap_type[1:0] (Ethernet=2) | encrypt_type[5:2] (0=none for EAPOL) | vdev_id[15:8]
    let w3 = 2u32 | (u32::from(vdev_id) << 8) | if is_eapol { 1 << 22 } else { 0 };
    out[12..16].copy_from_slice(&w3.to_le_bytes());
}
