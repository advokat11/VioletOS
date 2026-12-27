//! OnePlus 12 (SM8650 / "waffle") WCN7850 Wi-Fi driver module.

pub mod bt_hci;
pub mod ce_htc_wmi;
pub mod dp;
pub mod hw;
pub mod mhi;
pub mod pcie;
pub mod qmi;
#[cfg(target_os = "none")]
pub mod service;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmddb_lookup_and_reject_bad_magic() {
        let mut db = vec![0u8; 512];
        assert_eq!(pcie::cmddb_find(&db, b"ldob15"), None);
        db[4..8].copy_from_slice(&pcie::CMDDB_MAGIC);
        // Entry 0: slave=3, heads=0, body=64, count=2
        db[8..10].copy_from_slice(&3u16.to_le_bytes());
        db[10..12].copy_from_slice(&0u16.to_le_bytes());
        db[14..16].copy_from_slice(&2u16.to_le_bytes());
        let base = 8 + 8 * 16 + 8;
        db[base..base + 6].copy_from_slice(b"ldob15");
        db[base + 16..base + 20].copy_from_slice(&0x40120u32.to_le_bytes());
        db[base + 24..base + 27].copy_from_slice(b"SN4");
        db[base + 24 + 16..base + 24 + 20].copy_from_slice(&0x50200u32.to_le_bytes());
        assert_eq!(pcie::cmddb_find(&db, b"ldob15"), Some(0x40120));
        assert_eq!(pcie::cmddb_find(&db, b"SN4"), Some(0x50200));
        assert_eq!(pcie::cmddb_find(&db, b"nope"), None);
    }

    #[test]
    fn qrtr_v1_v3_and_qmi_mem_rsp_17bytes() {
        let mut pkt = [0u8; 64];
        let body = [1u8, 2, 3, 4, 5];
        let n = qmi::qrtr_encode(&mut pkt, qmi::QRTR_DATA, qmi::QRTR_PORT, 0, 12, &body);
        assert_eq!(n, 40); // padded to 4 bytes
        let dec = qmi::qrtr_decode(&pkt[..n]).unwrap();
        assert_eq!(dec.kind, qmi::QRTR_DATA);
        assert_eq!(dec.node, qmi::QRTR_ME);
        assert_eq!(dec.port, qmi::QRTR_PORT);
        assert_eq!(dec.to_port, 12);
        assert_eq!(dec.body, &body);

        // QRTR v3 packet
        let v3 = [3u8, 4, 1, 0, 2, 0, 0, 0, 7, 0, 9, 0, 0, 0, 10, 0, 0xaa, 0xbb];
        let d3 = qmi::qrtr_decode(&v3).unwrap();
        assert_eq!(d3.kind, 4);
        assert!(d3.confirm);
        assert_eq!(d3.node, 7);
        assert_eq!(d3.port, 9);
        assert_eq!(d3.to_port, 10);
        assert_eq!(d3.body, &[0xaa, 0xbb]);

        // QMI builder + TLV find
        let mut qbuf = [0u8; 64];
        let mut b = qmi::QmiBuilder::new(&mut qbuf, 0x42, 0x36);
        let mut seg = [0u8; 1 + 17];
        seg[0] = 1;
        qmi::qmi_pack_mem_rsp_seg(&mut seg[1..18], 0xb0a0_0000, 0x20000, 4, 0);
        b.tlv(1, &seg);
        let ql = b.finish();
        assert_eq!(&qbuf[1..3], &0x42u16.to_le_bytes());
        let found = qmi::qmi_tlv_find(&qbuf[7..ql], 1).unwrap();
        assert_eq!(found.len(), 18);
        assert_eq!(&found[1..9], &0xb0a0_0000u64.to_le_bytes());
        assert_eq!(&found[9..13], &0x20000u32.to_le_bytes());
        assert_eq!(&found[13..17], &4u32.to_le_bytes());
        assert_eq!(found[17], 0);
    }

    #[test]
    fn wmi_builders_and_beacon_parser() {
        let mut out = [0u8; 128];
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let n = ce_htc_wmi::build_vdev_create(&mut out, 0, mac);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_VDEV_CREATE_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..n], 0x56).unwrap().len(), 44);

        let n2 = ce_htc_wmi::build_vdev_install_key(&mut out, 0, mac, 0, 4, &[0xab; 16]);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_VDEV_INSTALL_KEY_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..n2], 0x11).unwrap(), &[0xab; 16]);

        let n3 = ce_htc_wmi::build_peer_assoc(&mut out, 0, mac, 3, 0x431);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_PEER_ASSOC_CMDID.to_le_bytes());
        assert!(n3 > 8);

        let mut beacon = vec![0u8; 36];
        beacon[0] = 0x80; // Beacon
        beacon[16..22].copy_from_slice(&mac);
        beacon.extend_from_slice(&[0, 6]); // SSID IE
        beacon.extend_from_slice(b"Violet");
        beacon.extend_from_slice(&[48, 4, 1, 0, 0, 0]); // RSN IE
        let ap = ce_htc_wmi::parse_beacon_frame(&beacon, 5180, -54, 38).unwrap();
        assert_eq!(ap.bssid, mac);
        assert_eq!(ap.channel(), 36);
        assert_eq!(ap.rssi, -54);
        assert_eq!(ap.snr, 38);
        assert!(ap.safe);
        assert_eq!(&ap.ssid[..ap.ssid_len as usize], b"Violet");
    }

    #[test]
    fn dp_rx_slicing_snap_and_tcl() {
        let mut buf = vec![0u8; 2048];
        buf[dp::RX_PAYLOAD_OFF..dp::RX_PAYLOAD_OFF + 12].copy_from_slice(&[
            0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e, 0x02, 0x03, 0x00, 0x00,
        ]);
        let s = dp::split_rx_buf(&buf, 12).unwrap();
        assert_eq!(s.mpdu_start.len(), 128);
        assert_eq!(s.hdr_copy.len(), 128);
        let mut eth = [0u8; 64];
        let frame = dp::snap_to_ethernet([1; 6], [2; 6], s.payload, &mut eth).unwrap();
        assert_eq!(frame.len(), 18);
        assert_eq!(dp::eth_type(frame), Some(dp::ETHERTYPE_EAPOL));

        let mut desc = [0u8; 32];
        dp::build_tcl_tx_desc(&mut desc, 0xb0a0_1000, 117, 2, 0, true);
        assert_eq!(&desc[0..4], &0xb0a0_1000u32.to_le_bytes());
        let w3 = u32::from_le_bytes([desc[12], desc[13], desc[14], desc[15]]);
        assert_eq!(w3 & 3, 2);
        assert_ne!(w3 & (1 << 22), 0);
    }

    #[test]
    fn htc_credit_trailer_parsing() {
        let t4 = [1u8, 4, 0, 0, 2, 3, 0, 0];
        assert_eq!(ce_htc_wmi::parse_htc_credits(&t4, 2), 3);
        assert_eq!(ce_htc_wmi::parse_htc_credits(&t4, 1), 0);
        assert_eq!(ce_htc_wmi::parse_htc_credits(&t4, 0), 0);

        let t2 = [1u8, 2, 0, 0, 2, 5];
        assert_eq!(ce_htc_wmi::parse_htc_credits(&t2, 2), 5);

        let multi = [
            2u8, 4, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd,
            1u8, 8, 0, 0, 1, 9, 0, 0, 2, 4, 0, 0,
            1u8, 4, 0, 0, 2, 2, 0, 0,
        ];
        assert_eq!(ce_htc_wmi::parse_htc_credits(&multi, 2), 6);

        assert_eq!(ce_htc_wmi::parse_htc_credits(&[1u8, 8, 0, 0, 2, 7], 2), 0);
        assert_eq!(ce_htc_wmi::parse_htc_credits(&[1u8, 0, 0, 0, 2, 7], 2), 0);
        assert_eq!(ce_htc_wmi::parse_htc_credits(&[], 2), 0);
    }

    #[test]
    fn bt_rcg2_nvm_patch_and_h4_len() {
        // 7.3728 MHz (384 / 15625) and 51.2 MHz (64 / 375)
        let (m, n, d) = bt_hci::rcg2_mnd(384, 15625);
        assert_eq!(m, 384);
        assert_eq!(n, (!(15625 - 384u32)) & 0xffff);
        assert_eq!(d, (!15625u32) & 0xffff);

        let (m2, n2, d2) = bt_hci::rcg2_mnd(64, 375);
        assert_eq!(m2, 64);
        assert_eq!(n2, (!(375 - 64u32)) & 0xffff);
        assert_eq!(d2, (!375u32) & 0xffff);

        // Synthetic TLV type 2 NVM containing tag 17 (HCI, IBS=1), legacy 1-byte tag 27,
        // and Hamilton 12-byte tag 27 (where byte 1 bit 0 is SIBS/deep-sleep enable).
        let mut nvm = Vec::new();
        let body_len = (12 + 4 + 12 + 12) as u32;
        nvm.extend_from_slice(&((body_len << 8) | 2).to_le_bytes());
        // Tag 17
        nvm.extend_from_slice(&17u16.to_le_bytes());
        nvm.extend_from_slice(&4u16.to_le_bytes());
        nvm.extend_from_slice(&[0u8; 8]);
        nvm.extend_from_slice(&[0x83, 0x00, 0x00, 0x00]);
        // Tag 27 (Hamilton 12-byte format from real hmtnv20.bin)
        nvm.extend_from_slice(&27u16.to_le_bytes());
        nvm.extend_from_slice(&12u16.to_le_bytes());
        nvm.extend_from_slice(&[0u8; 8]);
        nvm.extend_from_slice(&[0x01, 0x01, 0x0a, 0x28, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01]);

        assert!(bt_hci::patch_nvm_for_h4(&mut nvm, bt_hci::QCA_BAUDRATE_3200000).unwrap());
        assert_eq!(nvm[4 + 12], 0x03); // IBS cleared
        assert_eq!(nvm[4 + 13], bt_hci::QCA_BAUDRATE_3200000);
        assert_eq!(nvm[4 + 16 + 12], 0x01); // Hamilton byte 0 preserved
        assert_eq!(nvm[4 + 16 + 13], 0x00); // Hamilton byte 1 bit 0 (SIBS) cleared

        // Legacy 1-byte tag 27 still clears byte 0 bit 0
        let mut legacy = Vec::new();
        let legacy_len = (12 + 4 + 12 + 1) as u32;
        legacy.extend_from_slice(&((legacy_len << 8) | 2).to_le_bytes());
        legacy.extend_from_slice(&17u16.to_le_bytes());
        legacy.extend_from_slice(&4u16.to_le_bytes());
        legacy.extend_from_slice(&[0u8; 8]);
        legacy.extend_from_slice(&[0x83, 0x00, 0x00, 0x00]);
        legacy.extend_from_slice(&27u16.to_le_bytes());
        legacy.extend_from_slice(&1u16.to_le_bytes());
        legacy.extend_from_slice(&[0u8; 8]);
        legacy.push(0x01);
        assert!(bt_hci::patch_nvm_for_h4(&mut legacy, bt_hci::QCA_BAUDRATE_3200000).unwrap());
        assert_eq!(legacy[4 + 16 + 12], 0x00);

        // H4 packet length decoder
        assert_eq!(bt_hci::h4_packet_len(&[0x01, 0x03, 0x0c, 0x00]), Some(4));
        assert_eq!(bt_hci::h4_packet_len(&[0x01, 0x00, 0xfc, 0x05]), Some(9));
        assert_eq!(bt_hci::h4_packet_len(&[0x02, 0x01, 0x00, 0x0a, 0x00]), Some(15));
        assert_eq!(bt_hci::h4_packet_len(&[0x04, 0x0e, 0x04]), Some(7));
        assert_eq!(bt_hci::h4_packet_len(&[0x02, 0x01, 0x00]), None);
        assert_eq!(bt_hci::h4_packet_len(&[0x00, 0x01, 0x02, 0x03]), None);
    }

    #[test]
    fn bt_h4_parser_skips_vse_logs_and_resyncs() {
        let mut ring = [0u8; 4096];
        let mut p = bt_hci::H4Parser::new();
        // Push two large 0x04 0xff debug VSE packets (>350 bytes total, exceeding the old 300B buffer).
        for fill in [0xaa_u8, 0xbb_u8] {
            p.push(&mut ring, 0x04);
            p.push(&mut ring, 0xff);
            p.push(&mut ring, 190);
            for _ in 0..190 {
                p.push(&mut ring, fill);
            }
        }
        // Stray non-H4 byte before the real HCI_Reset Command Complete.
        p.push(&mut ring, 0x00);
        let reset_cc = [0x04u8, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00];
        for &b in &reset_cc {
            p.push(&mut ring, b);
        }
        let mut out = [0u8; 300];
        let got = p.pop_matching_event(&ring, &mut out, 0x0e, 0x0c03).unwrap();
        assert_eq!(got, reset_cc.len());
        assert_eq!(&out[..got], &reset_cc);
        assert!(p.skipped_vse >= 2);
        assert_eq!(p.first_non_h4, 0x00);
    }
}
