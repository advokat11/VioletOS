//! In-OS WCN7850 Wi-Fi service for OnePlus 12 (`services/radio`).
//! Brings up PCIe0 -> SMMU CB=40 -> MHI AMSS -> QRTR/QMI WLFW -> CE/HTC/HTT/WMI
//! -> passive 2.4+5 GHz scan, writes compact diagnostics to `WLAN_DIAG` (0x4912_7000),
//! and serves VioletOS `RADIO` IPC so `Settings -> Wi-Fi` lists real nearby networks.

use super::{bt_hci, ce_htc_wmi, hw::*, mhi::Mhi, pcie, qmi::Qmi};
use crate::protocol::*;

extern "C" {
    static waffle_bdwlan_start: u8;
    static waffle_bdwlan_end: u8;
    static waffle_regdb_start: u8;
    static waffle_regdb_end: u8;
}

static mut MHI_STATE: Option<Mhi> = None;
static mut QMI_STATE: Option<Qmi> = None;
static mut WMI_STATE: ce_htc_wmi::Wmi = ce_htc_wmi::Wmi::new();

fn embedded_slice(start: *const u8, end: *const u8) -> &'static [u8] {
    let len = (end as usize).saturating_sub(start as usize);
    unsafe { core::slice::from_raw_parts(start, len) }
}

struct FwStage {
    amss: &'static [u8],
    phy: &'static [u8],
    bt_fw: &'static [u8],
    bt_nvm: &'static [u8],
}

fn wait_fw_stage() -> Result<FwStage, u32> {
    let t0 = counter();
    let timeout = freq() * 5;
    loop {
        civac(FW_STAGE_VA, 128);
        let magic = rd32(FW_STAGE_VA);
        let ready = rd32(FW_STAGE_VA + 4);
        if magic == FW_STAGE_MAGIC && ready == 1 {
            let amss_off = rd32(FW_STAGE_VA + 8) as usize;
            let amss_len = rd32(FW_STAGE_VA + 12) as usize;
            let phy_off = rd32(FW_STAGE_VA + 16) as usize;
            let phy_len = rd32(FW_STAGE_VA + 20) as usize;
            let bt_fw_off = rd32(FW_STAGE_VA + 64) as usize;
            let bt_fw_len = rd32(FW_STAGE_VA + 68) as usize;
            let bt_nvm_off = rd32(FW_STAGE_VA + 72) as usize;
            let bt_nvm_len = rd32(FW_STAGE_VA + 76) as usize;
            if amss_off + amss_len > 0x80_0000 || phy_off + phy_len > 0x80_0000 || amss_len < 0x80000 || phy_len == 0 {
                return Err(0x011);
            }
            civac(FW_STAGE_VA + amss_off, amss_len);
            civac(FW_STAGE_VA + phy_off, phy_len);
            let amss = unsafe { core::slice::from_raw_parts((FW_STAGE_VA + amss_off) as *const u8, amss_len) };
            let phy = unsafe { core::slice::from_raw_parts((FW_STAGE_VA + phy_off) as *const u8, phy_len) };
            let bt_fw = if bt_fw_len > 0 && bt_fw_off + bt_fw_len <= 0x80_0000 {
                civac(FW_STAGE_VA + bt_fw_off, bt_fw_len);
                unsafe { core::slice::from_raw_parts((FW_STAGE_VA + bt_fw_off) as *const u8, bt_fw_len) }
            } else {
                &[]
            };
            let bt_nvm = if bt_nvm_len > 0 && bt_nvm_off + bt_nvm_len <= 0x80_0000 {
                civac(FW_STAGE_VA + bt_nvm_off, bt_nvm_len);
                unsafe { core::slice::from_raw_parts((FW_STAGE_VA + bt_nvm_off) as *const u8, bt_nvm_len) }
            } else {
                &[]
            };
            return Ok(FwStage { amss, phy, bt_fw, bt_nvm });
        }
        if counter().wrapping_sub(t0) > timeout {
            return Err(0x010);
        }
        super::hw::delay_ms(10);
    }
}

fn fnv1a(b: &[u8]) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &x in b {
        h ^= u32::from(x);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn bring_up_wlan(rails_up: &mut bool) -> Result<(usize, &'static [u8], &'static [u8]), u32> {
    let t_start = counter();
    for i in 0..320 {
        diag(i, 0);
    }
    diag(0, WLAN_DIAG_MAGIC);
    diag(1, 1); // waiting for FW_STAGE

    let stage = wait_fw_stage()?;
    let (amss, phy_ucode) = (stage.amss, stage.phy);
    let bdwlan = embedded_slice(core::ptr::addr_of!(waffle_bdwlan_start), core::ptr::addr_of!(waffle_bdwlan_end));
    let regdb = embedded_slice(core::ptr::addr_of!(waffle_regdb_start), core::ptr::addr_of!(waffle_regdb_end));
    if bdwlan.is_empty() || regdb.is_empty() {
        return Err(0x012);
    }
    diag(308, fnv1a(phy_ucode));
    diag(309, fnv1a(bdwlan));
    diag(310, fnv1a(regdb));
    diag(312, fnv1a(amss));
    diag(1, 2); // PCIe bring-up

    let ids = pcie::bring_up()?;
    *rails_up = true;
    diag(3, ids);
    diag(1, 3); // MHI boot AMSS

    let mhi_slot = unsafe { &mut *core::ptr::addr_of_mut!(MHI_STATE) };
    *mhi_slot = Some(Mhi::new());
    let mhi = mhi_slot.as_mut().unwrap();
    let res = mhi.boot_amss(amss);
    diag(4, mhi.ee());
    pcie::snapshot_smmu_faults();
    res?;
    diag(1, 4); // MHI IPCR + QMI WLFW

    mhi.open_ipcr()?;
    let qmi_slot = unsafe { &mut *core::ptr::addr_of_mut!(QMI_STATE) };
    *qmi_slot = Some(Qmi::new());
    let qmi = qmi_slot.as_mut().unwrap();
    qmi.wait_wlfw(mhi)?;
    diag(1, 5); // QMI configure

    qmi.configure(mhi, regdb, bdwlan, phy_ucode)?;
    for w in 0..8 {
        let word = u32::from_le_bytes([
            qmi.fw_ver[4 * w], qmi.fw_ver[4 * w + 1], qmi.fw_ver[4 * w + 2], qmi.fw_ver[4 * w + 3],
        ]);
        diag(20 + w, word);
    }
    diag(1, 6); // CE + HTC + WMI + HTT

    let wmi = unsafe { &mut *core::ptr::addr_of_mut!(WMI_STATE) };
    let htt_ver = wmi.init(qmi, mhi)?;
    diag(5, htt_ver);
    diag(13, 1); // wmi_ready
    diag(18, u32::from_le_bytes([wmi.mac[0], wmi.mac[1], wmi.mac[2], wmi.mac[3]]));
    diag(19, u32::from_le_bytes([wmi.mac[4], wmi.mac[5], 0, 0]));
    diag(1, 7); // Passive scan

    let (ap_count, beacons) = wmi.scan(qmi, mhi, 12)?;
    let mut ap_2g = 0u32;
    let mut ap_5g = 0u32;
    unsafe {
        for i in 0..ap_count {
            let ap = ce_htc_wmi::AP_TABLE[i];
            if ap.freq < 5000 { ap_2g += 1; } else { ap_5g += 1; }
            if i < 32 {
                let w0 = u32::from(ap.freq)
                    | (u32::from(ap.ssid_len) << 16)
                    | (u32::from(ap.safe) << 24);
                let w1 = (ap.rssi as u16 as u32) | (u32::from(ap.snr) << 16);
                diag(32 + 2 * i, w0);
                diag(33 + 2 * i, w1);
            }
        }
    }
    diag(8, ap_count as u32);
    diag(9, beacons);
    diag(10, ap_2g);
    diag(11, ap_5g);
    let f = freq();
    diag(12, if f > 0 { ((counter().wrapping_sub(t_start)) * 1000 / f) as u32 } else { 0 });
    diag(4, mhi.ee());
    pcie::snapshot_smmu_faults();
    diag(1, 10); // DONE
    Ok((ap_count, stage.bt_fw, stage.bt_nvm))
}

pub fn run() -> ! {
    extern "C" {
        fn ipc_try_receive(slot: u32, m: *mut Message) -> u32;
        fn ipc_reply(m: &mut Message);
        fn yield_cpu();
    }
    let mut rails_up = false;
    let (ap_count, bt_fw, bt_nvm) = match bring_up_wlan(&mut rails_up) {
        Ok(v) => v,
        Err(e) => {
            diag(2, e);
            if let Some(mhi) = unsafe { (*core::ptr::addr_of!(MHI_STATE)).as_ref() } {
                diag(4, mhi.ee());
                if mhi.ee() == 3 {
                    mhi.harvest_rddm();
                }
            }
            pcie::snapshot_smmu_faults();
            let (bf, bn): (&[u8], &[u8]) = if rails_up {
                wait_fw_stage().map(|s| (s.bt_fw, s.bt_nvm)).unwrap_or((&[], &[]))
            } else {
                (&[], &[])
            };
            (0, bf, bn)
        }
    };
    if rails_up {
        bt_hci::power_on(bt_fw, bt_nvm);
    }
    let mut enabled = ap_count > 0 || diag_rd(13) == 1;
    let mut m = Message::default();
    loop {
        let bt_moved = bt_hci::service();
        if unsafe { ipc_try_receive(SERVER, &mut m) } != 0 {
            let count = unsafe { (*core::ptr::addr_of!(WMI_STATE)).ap_count };
            let mut reply = match (m.op, m.key) {
                (GET, RADIO) => Message::result(u32::from(enabled)),
                (EXECUTE, RADIO) if m.value <= 1 => {
                    enabled = m.value == 1;
                    Message::result(m.value)
                }
                (GET, SCAN) if enabled => {
                    let idx = m.value as usize;
                    if idx >= count {
                        Message::result(0)
                    } else {
                        let ap = unsafe { ce_htc_wmi::AP_TABLE[idx] };
                        let flags = if ap.safe { SCAN_WPA2 } else { SCAN_OPEN };
                        let signal = if ap.rssi < 0 { (128 + i32::from(ap.rssi)).clamp(0, 127) as u32 } else { 0 };
                        let mut r = Message::result(ap.profile_id())
                            .with_arg(u32::from(ap.channel()) | (signal << 8) | flags);
                        r.put_text(&ap.ssid[..ap.ssid_len as usize]);
                        r
                    }
                }
                (GET, NETWORK | PROFILE) => {
                    let mut r = Message::result(0);
                    r.arg = u32::from(enabled);
                    r
                }
                (EXECUTE, WIFI_SECRET) => Message::result(0),
                (GET | EXECUTE, CELLULAR) => Message::error(OFFLINE),
                _ => Message::error(OFFLINE),
            };
            unsafe { ipc_reply(&mut reply) };
        } else if bt_moved == 0 {
            unsafe { yield_cpu() };
        }
    }
}
