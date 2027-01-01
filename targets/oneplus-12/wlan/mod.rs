//! OnePlus 12 (SM8650 / "waffle") WCN7850 Wi-Fi driver module.

pub mod bt_hci;
pub mod ce_htc_wmi;
pub mod dp;
pub mod hw;
pub mod mhi;
pub mod mpss;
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
        let mut out = [0u8; 512];
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let n = ce_htc_wmi::build_vdev_create(&mut out, 0, mac, 2);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_VDEV_CREATE_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..n], 0x56).unwrap().len(), 44);
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..n], 0x12).unwrap().len(), 32);

        let ns = ce_htc_wmi::build_vdev_set_param(&mut out, 0, ce_htc_wmi::WMI_VDEV_PARAM_TX_ENCAP_TYPE, 2);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_VDEV_SET_PARAM_CMDID.to_le_bytes());
        assert_eq!(ns, 4 + 4 + 12);

        let nst = ce_htc_wmi::build_vdev_start(&mut out, 0, 5180, b"TestNet");
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_VDEV_START_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..nst], 0x58).unwrap().len(), 112);
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..nst], 0x50).unwrap().len(), 24);
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..nst], 0x12).unwrap().len(), 0);

        let nu = ce_htc_wmi::build_vdev_up(&mut out, 0, 7, mac);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_VDEV_UP_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..nu], 0x5c).unwrap().len(), 32);

        assert_eq!(ce_htc_wmi::build_vdev_stop(&mut out, 0), 12);
        assert_eq!(ce_htc_wmi::build_vdev_down(&mut out, 0), 12);
        assert_eq!(ce_htc_wmi::build_peer_create(&mut out, 0, mac), 4 + 4 + 16);
        assert_eq!(ce_htc_wmi::build_peer_delete(&mut out, 0, mac), 4 + 4 + 12);
        assert_eq!(ce_htc_wmi::build_peer_set_param(&mut out, 0, mac, ce_htc_wmi::WMI_PEER_AUTHORIZE, 1), 4 + 4 + 20);

        let nq = ce_htc_wmi::build_peer_reorder_queue_setup(&mut out, 0, mac, 16, 0xb1f1_4000, 1);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_PEER_REORDER_QUEUE_SETUP_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..nq], 0x227).unwrap().len(), 36);

        let n2 = ce_htc_wmi::build_vdev_install_key(
            &mut out, 0, mac, 0, ce_htc_wmi::WMI_KEY_PAIRWISE,
            ce_htc_wmi::WMI_CIPHER_AES_CCM, &[1, 2, 3, 4, 5, 6], &[0xab; 16],
        );
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_VDEV_INSTALL_KEY_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..n2], 0x60).unwrap().len(), 100);
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..n2], 0x11).unwrap(), &[0xab; 16]);
        assert_eq!(n2, 4 + 104 + 4 + 16);

        let n3 = ce_htc_wmi::build_peer_assoc(&mut out, 0, mac, 3, 0x431, 5180, &[0x8c, 0x12, 0x18], false);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_PEER_ASSOC_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..n3], 0x65).unwrap().len(), 244);
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..n3], 0x66).unwrap().len(), 20);
        assert!(n3 == 4 + 248 + (4 + 4) + 4 + 24 + 4 + 4 + 4 + 4);

        let nm = ce_htc_wmi::build_mgmt_tx(&mut out, 0, 5, 5180, 0xb1f1_8000, &[0xb0; 30]);
        assert_eq!(&out[0..4], &ce_htc_wmi::WMI_MGMT_TX_CMDID.to_le_bytes());
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..nm], 0x1a6).unwrap().len(), 32);
        assert_eq!(ce_htc_wmi::wmi_tlv_find(&out[4..nm], 0x11).unwrap().len(), 32);

        // HTT PEER_MAP3 parser
        let pm3 = [0x2bu8, 0x00, 0x07, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00];
        assert_eq!(ce_htc_wmi::parse_htt_peer_map(&pm3), Some((0, 7, 10)));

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

        // Exact ath12k TCL TX descriptor
        let mut desc = [0u32; 8];
        dp::build_tcl_tx_desc(&mut desc, 0xb1f2_0000, 3, 117, 0, 0, 0, 0, 7, 10);
        assert_eq!(desc[0], 0xb1f2_0000);
        assert_eq!((desc[1] >> 8) & 0xf, dp::HAL_RX_BUF_RBM_SW0_BM);
        assert_eq!((desc[1] >> 12) & 0xfffff, 3);
        assert_eq!(desc[3] >> 16, 1); // HTT_TCL_META_DATA_TYPE = 1, vdev = 0
        assert_eq!(desc[4] & 0xffff, 117);
        assert_eq!(desc[5] & 1, 1); // TID_OVERWRITE
        assert_eq!(desc[6] & 0xfffff, 7);
        assert_eq!((desc[6] >> 20) & 0xf, 10);
        assert_eq!(dp::TCL_BANK0_CFG_STA_ETH, 0x4804);

        // WBM TX completion parser (cookie=5 in info0[29:18])
        let wbm = [0, 0, (5 << 18) | (1 << 13), 2 << 24, 0, 0, 0, 0];
        let wc = dp::parse_wbm_tx_compl(&wbm);
        assert_eq!(wc.cookie, 5);
        assert_eq!(wc.tqm_reason, 1);
        assert_eq!(wc.tx_count, 2);

        // REO dest parser + Ethernet2 decap with l3_pad=2
        let msdu_info0 = 1u32 | 2u32 | (18u32 << 3) | (u32::from(dp::DECAP_ETHERNET2_DIX) << 29);
        let reo_w = [0, 42 << 12, 0, 0, msdu_info0, 0, 0, 1 << 1];
        let rd = dp::parse_reo_dest_desc(&reo_w);
        assert_eq!(rd.cookie, 42);
        assert_eq!(rd.msdu_len, 18);
        assert_eq!(rd.decap, dp::DECAP_ETHERNET2_DIX);
        assert_eq!(dp::rx_l3_pad_from_word48(2u32 << 26), 2);
        let mut rx_eth = vec![0u8; 2048];
        rx_eth[dp::RX_PAYLOAD_OFF + 2 + 12..dp::RX_PAYLOAD_OFF + 2 + 14].copy_from_slice(&[0x08, 0x06]);
        let mut out_eth = [0u8; 64];
        let got = dp::extract_rx_ethernet(&rx_eth, &rd, 2, &mut out_eth).unwrap();
        assert_eq!(got.len(), 18);
        assert_eq!(dp::eth_type(got), Some(dp::ETHERTYPE_ARP));

        // REO queue descriptor (NON_QOS and QoS TID 0)
        let mut q = [0u8; 512];
        dp::build_reo_qdesc(&mut q, dp::HAL_DESC_REO_NON_QOS_TID, 1, true);
        let hdr = u32::from_le_bytes([q[0], q[1], q[2], q[3]]);
        assert_eq!(hdr & 0xf, dp::HAL_DESC_REO_OWNED);
        assert_eq!((hdr >> 4) & 0xf, dp::HAL_DESC_REO_QUEUE_DESC);
        let info0 = u32::from_le_bytes([q[8], q[9], q[10], q[11]]);
        assert_ne!(info0 & 1, 0); // VLD
        assert_ne!(info0 & (1 << 8), 0); // RETRY for win==1
        assert_ne!(info0 & (1 << 21), 0); // PN_CHECK
        assert_eq!((info0 >> 25) & 3, 1); // PN_SIZE_48
        dp::build_reo_qdesc(&mut q, 0, 2, false);
        let ehdr1 = u32::from_le_bytes([q[128], q[129], q[130], q[131]]);
        assert_eq!(ehdr1 & 0xf, dp::HAL_DESC_REO_OWNED);
        assert_eq!((ehdr1 >> 4) & 0xf, dp::HAL_DESC_REO_QUEUE_EXT_DESC);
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

    #[test]
    fn mpss_smem_glink_ipcrtr_and_qrtr_discovery() {
        struct MockSmem {
            mem: Vec<u8>,
            kicks: u32,
        }
        impl mpss::MpssIo for MockSmem {
            fn len(&self) -> usize { self.mem.len() }
            fn rd8(&self, off: usize) -> u8 { self.mem[off] }
            fn wr8(&mut self, off: usize, v: u8) { self.mem[off] = v; }
            fn rd16(&self, off: usize) -> u16 { u16::from_le_bytes([self.mem[off], self.mem[off + 1]]) }
            fn rd32(&self, off: usize) -> u32 {
                u32::from_le_bytes([self.mem[off], self.mem[off + 1], self.mem[off + 2], self.mem[off + 3]])
            }
            fn wr32(&mut self, off: usize, v: u32) { self.mem[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
            fn kick_ipcc(&mut self) { self.kicks += 1; }
            fn fence(&self) {}
        }

        let mut io = MockSmem { mem: vec![0u8; 0x20000], kicks: 0 };
        let pt = io.mem.len() - 4096;
        io.mem[pt..pt + 4].copy_from_slice(&mpss::PTABLE_MAGIC.to_le_bytes());
        io.mem[pt + 8..pt + 12].copy_from_slice(&1u32.to_le_bytes());
        let e = pt + 32;
        let poff = 0x1000usize;
        let psize = 0x10000usize;
        io.mem[e..e + 4].copy_from_slice(&(poff as u32).to_le_bytes());
        io.mem[e + 4..e + 8].copy_from_slice(&(psize as u32).to_le_bytes());
        io.mem[e + 12..e + 14].copy_from_slice(&0u16.to_le_bytes()); // APPS
        io.mem[e + 14..e + 16].copy_from_slice(&1u16.to_le_bytes()); // MPSS
        io.mem[e + 16..e + 20].copy_from_slice(&64u32.to_le_bytes());
        io.mem[poff..poff + 4].copy_from_slice(&mpss::PART_MAGIC.to_le_bytes());
        io.mem[poff + 16..poff + 20].copy_from_slice(&(psize as u32).to_le_bytes());

        let mut cur = 32usize;
        let mut add_item = |io: &mut MockSmem, item: u16, sz: usize| -> usize {
            let aligned = (sz + 7) & !7;
            let h = poff + cur;
            io.mem[h..h + 2].copy_from_slice(&mpss::PRIVATE_CANARY.to_le_bytes());
            io.mem[h + 2..h + 4].copy_from_slice(&item.to_le_bytes());
            io.mem[h + 4..h + 8].copy_from_slice(&(aligned as u32).to_le_bytes());
            cur += 16 + aligned;
            io.mem[poff + 12..poff + 16].copy_from_slice(&(cur as u32).to_le_bytes());
            h + 16
        };
        let desc = add_item(&mut io, mpss::ITEM_GLINK_DESC, 32);
        let _tx = add_item(&mut io, mpss::ITEM_GLINK_TX_FIFO, 4096);
        let rx = add_item(&mut io, mpss::ITEM_GLINK_RX_FIFO, 4096);

        let mut rx_head = 0usize;
        let mut push_rx = |io: &mut MockSmem, cmd: u16, p1: u16, p2: u32, body: &[u8]| {
            let total = (8 + body.len() + 7) & !7;
            let mut f = vec![0u8; total];
            f[0..2].copy_from_slice(&cmd.to_le_bytes());
            f[2..4].copy_from_slice(&p1.to_le_bytes());
            f[4..8].copy_from_slice(&p2.to_le_bytes());
            f[8..8 + body.len()].copy_from_slice(body);
            for b in f {
                io.mem[rx + rx_head] = b;
                rx_head = (rx_head + 1) % 4096;
            }
            io.mem[desc + 12..desc + 16].copy_from_slice(&(rx_head as u32).to_le_bytes());
        };

        struct MockBacking {
            dma: Vec<u8>,
            efs: Vec<u8>,
        }
        impl mpss::RmtfsBacking for MockBacking {
            fn rmtfs_ready(&self) -> bool { true }
            fn memshare_ready(&self) -> bool { true }
            fn rmtfs_dma_pa(&self) -> u64 { 0xb800_0000 }
            fn rmtfs_dma_len(&self) -> usize { self.dma.len() }
            fn memshare_c1_pa(&self) -> u64 { 0xb840_0000 }
            fn memshare_c1_len(&self) -> u32 { 0x0050_0000 }
            fn memshare_c6_pa(&self) -> u64 { 0xb8a0_0000 }
            fn memshare_c6_len(&self) -> u32 { 0x0040_0000 }
            fn file_size(&self, id: u32) -> usize { if (1..=4).contains(&id) { self.efs.len() } else { 0 } }
            fn copy_iovec(&mut self, _id: u32, file_off: usize, dma_off: usize, bytes: usize, write: bool) -> bool {
                if write {
                    self.efs[file_off..file_off + bytes].copy_from_slice(&self.dma[dma_off..dma_off + bytes]);
                } else {
                    self.dma[dma_off..dma_off + bytes].copy_from_slice(&self.efs[file_off..file_off + bytes]);
                }
                true
            }
        }
        let mut backing = MockBacking { dma: vec![0u8; 4096], efs: vec![0x5a; 4096] };

        let mut link = mpss::MpssLink::new();
        assert!(link.poll(&mut io, &mut backing, 10)); // sends CMD_VERSION
        assert_eq!(link.state_code(), 1);
        assert_eq!(io.kicks, 1);

        // Simulate MPSS VERSION_ACK + OPEN("IPCRTR", rcid=7) + OPEN_ACK(1) + 6 INTENTs(512)
        push_rx(&mut io, mpss::CMD_VERSION_ACK, 1, mpss::GLINK_FEATURE_INTENT_REUSE, &[]);
        push_rx(&mut io, mpss::CMD_OPEN, 7, 7, b"IPCRTR\0");
        push_rx(&mut io, mpss::CMD_OPEN_ACK, mpss::CH_IPCRTR, 0, &[]);
        for iid in 9..15u32 {
            let mut intent_body = [0u8; 8];
            intent_body[0..4].copy_from_slice(&512u32.to_le_bytes());
            intent_body[4..8].copy_from_slice(&iid.to_le_bytes());
            push_rx(&mut io, mpss::CMD_INTENT, 7, 1, &intent_body);
        }
        assert!(link.poll(&mut io, &mut backing, 20));
        assert!(link.hello_sent);
        assert!(link.servers_announced);
        assert_eq!(link.state_code(), 4);

        // Test RMTFS OPEN + ALLOC_BUFF + RW_IOVEC read
        let mut rmt = mpss::RmtfsState::new();
        let mut req = [0u8; 64];
        let mut rsp = [0u8; 64];
        let mut off = mpss::qmi_init_msg(&mut req, 0, 1, 1);
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 1, b"/boot/modem_fs1\0"));
        let rlen = mpss::qmi_finish(&mut req, off);
        let n = rmt.handle(&mut backing, &req[..rlen], &mut rsp);
        assert_eq!(mpss::qmi_parse_result(&rsp[..n]), Some((0, 0)));
        assert_eq!(rmt.last_id, 1);

        let mut off = mpss::qmi_init_msg(&mut req, 0, 2, 4);
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 1, &1u32.to_le_bytes()));
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 2, &4096u32.to_le_bytes()));
        let rlen = mpss::qmi_finish(&mut req, off);
        let n = rmt.handle(&mut backing, &req[..rlen], &mut rsp);
        assert_eq!(mpss::qmi_parse_result(&rsp[..n]), Some((0, 0)));
        assert_eq!(&rsp[17..25], &0xb800_0000u64.to_le_bytes());

        let mut off = mpss::qmi_init_msg(&mut req, 0, 3, 3);
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 1, &1u32.to_le_bytes()));
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 2, &[0u8])); // READ
        let mut iov = [0u8; 13];
        iov[0] = 1;
        iov[1..5].copy_from_slice(&0u32.to_le_bytes());
        iov[5..9].copy_from_slice(&0xb800_0000u32.to_le_bytes());
        iov[9..13].copy_from_slice(&2u32.to_le_bytes()); // 2 sectors = 1024 B
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 3, &iov));
        let rlen = mpss::qmi_finish(&mut req, off);
        let n = rmt.handle(&mut backing, &req[..rlen], &mut rsp);
        assert_eq!(mpss::qmi_parse_result(&rsp[..n]), Some((0, 0)));
        assert_eq!(rmt.bytes_read, 1024);
        assert!(backing.dma[..1024].iter().all(|&b| b == 0x5a));

        // Test MEMSHARE QUERY + ALLOC for client 1
        let mut ms = mpss::MemshareState::new();
        let mut off = mpss::qmi_init_msg(&mut req, 0, 1, 0x24);
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 1, &1u32.to_le_bytes()));
        let rlen = mpss::qmi_finish(&mut req, off);
        let n = ms.handle(&backing, &req[..rlen], &mut rsp);
        assert_eq!(mpss::qmi_parse_result(&rsp[..n]), Some((0, 0)));
        assert_eq!(&rsp[17..21], &0x0050_0000u32.to_le_bytes());

        let mut off = mpss::qmi_init_msg(&mut req, 0, 2, 0x22);
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 1, &0x0020_0000u32.to_le_bytes()));
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 2, &1u32.to_le_bytes()));
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 3, &0u32.to_le_bytes()));
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 4, &7u32.to_le_bytes()));
        let rlen = mpss::qmi_finish(&mut req, off);
        let n = ms.handle(&backing, &req[..rlen], &mut rsp);
        assert_eq!(mpss::qmi_parse_result(&rsp[..n]), Some((0, 0)));
        assert_eq!(ms.alloc_ok, 1);

        // Test PD_MAPPER gps/gps_service -> msm/modem/root_pd
        let mut pd_rsp = [0u8; 128];
        let mut off = mpss::qmi_init_msg(&mut req, 0, 1, 0x21);
        assert!(mpss::qmi_add_tlv(&mut req, &mut off, 1, b"gps/gps_service"));
        let rlen = mpss::qmi_finish(&mut req, off);
        let n = mpss::pd_mapper_handle(&req[..rlen], &mut pd_rsp);
        assert_eq!(mpss::qmi_parse_result(&pd_rsp[..n]), Some((0, 0)));

        // Simulate MPSS QRTR NEW_SERVER(DMS=0x02, inst=1, node=0, port=42) + NEW_LOOKUP(RMTFS=0x0e)
        let make_ctrl = |qtype: u32, svc: u32, inst: u32, node: u32, port: u32| -> Vec<u8> {
            let mut pkt = vec![0u8; 56];
            pkt[0..4].copy_from_slice(&1u32.to_le_bytes());
            pkt[4..8].copy_from_slice(&qtype.to_le_bytes());
            pkt[20..24].copy_from_slice(&20u32.to_le_bytes());
            pkt[32..36].copy_from_slice(&qtype.to_le_bytes());
            pkt[36..40].copy_from_slice(&svc.to_le_bytes());
            pkt[40..44].copy_from_slice(&inst.to_le_bytes());
            pkt[44..48].copy_from_slice(&node.to_le_bytes());
            pkt[48..52].copy_from_slice(&port.to_le_bytes());
            let mut tx = vec![0u8; 8 + pkt.len()];
            tx[0..4].copy_from_slice(&(pkt.len() as u32).to_le_bytes());
            tx[8..].copy_from_slice(&pkt);
            tx
        };
        let dms = make_ctrl(mpss::QRTR_TYPE_NEW_SERVER, mpss::QMI_SVC_DMS, 1, 0, 42);
        push_rx(&mut io, mpss::CMD_TX_DATA, 7, 101, &dms);
        let rmt_lkp = make_ctrl(mpss::QRTR_TYPE_NEW_LOOKUP, mpss::QMI_SVC_RMTFS, 0, 0, 77);
        push_rx(&mut io, mpss::CMD_TX_DATA, 7, 102, &rmt_lkp);

        assert!(link.poll(&mut io, &mut backing, 30));
        assert_eq!(link.state_code(), 6);
        assert_eq!(link.server_count, 1);
        assert_eq!(link.servers[0], mpss::QrtrService { service: 0x02, instance: 1, node: 0, port: 42 });
        assert_eq!(link.lookup_count, 1);
        assert_eq!(link.lookups[0].service, mpss::QMI_SVC_RMTFS);
        assert_eq!(link.known_svc_mask, (1 << 0) | (1 << 1));

        // Verify GSM-7 PLMN decoder ("T-Mobile" in 7 packed bytes)
        let raw_tmo = b"T-Mobile";
        let mut packed = [0u8; 7];
        for (i, &c) in raw_tmo.iter().enumerate() {
            let bit = i * 7;
            let idx = bit >> 3;
            let sh = bit & 7;
            packed[idx] |= (c & 0x7f) << sh;
            if sh > 1 && idx + 1 < packed.len() {
                packed[idx + 1] |= (c & 0x7f) >> (8 - sh);
            }
        }
        let mut plmn = [0u8; 24];
        mpss::decode_plmn_name(&packed, &mut plmn);
        assert_eq!(&plmn[..8], b"T-Mobile");
    }
}
