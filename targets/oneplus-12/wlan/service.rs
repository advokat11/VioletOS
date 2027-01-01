//! In-OS WCN7850 Wi-Fi service for OnePlus 12 (`services/radio`).
//! Brings up PCIe0 -> SMMU CB=40 -> MHI AMSS -> QRTR/QMI WLFW -> CE/HTC/HTT/WMI
//! -> UMAC DP SRNGs (TCL/WBM/REO) + STA vdev 0 -> passive 2.4+5 GHz scan,
//! serves full VioletOS `RADIO` IPC (WPA2-PSK via hostap, lwIP DHCP/DNS/TCP/UDP,
//! BearSSL HTTPS `RADIO_TEST`, `NET2` socket bridge for `services/net`),
//! keeps BT 5.4 HCI1 (`bt_hci::service()`) alive on every pass, and publishes
//! compact diagnostics to `WLAN_DIAG` (0x4912_7000).

#[path = "../../moto-g-play-2024/wlan/scan.rs"]
mod scan;
#[path = "../../moto-g-pure/station.rs"]
mod station;

use super::{bt_hci, ce_htc_wmi, dp, hw::*, mhi::Mhi, mpss, pcie, qmi::Qmi};
use crate::protocol::*;
use core::ptr::addr_of_mut;
use scan::passive_scan::{self, AccessPoint};
use scan::{scan_entry, select, Results};

extern "C" {
    static waffle_bdwlan_start: u8;
    static waffle_bdwlan_end: u8;
    static waffle_regdb_start: u8;
    static waffle_regdb_end: u8;
    static waffle_build_epoch: u32;

    fn waffle_rng_init(seed: *const u8, len: usize);
    fn waffle_rng_mix(seed: *const u8, len: usize);

    fn station_wpa_open(
        radio: *mut u8,
        mac: *const u8,
        ap: *const u8,
        ssid: *const u8,
        ssid_len: usize,
        ap_ie: *const u8,
        ie_len: usize,
        assoc_ie: *const u8,
        assoc_len: usize,
        pmk: *const u8,
        akm: i32,
        mfp: i32,
        pmkid: *const u8,
        pmksa: i32,
        ap_rsnxe: *const u8,
        ap_rsnxe_len: usize,
        own_rsnxe: *const u8,
        own_rsnxe_len: usize,
    ) -> i32;
    fn station_wpa_rx(eapol: *const u8, n: usize) -> i32;
    fn station_wpa_poll();
    fn station_wpa_close();

    fn open_sockets_poll(base: *mut u8, online: u32);
    fn open_sockets_active() -> u32;
    fn station_net_begin_join(mac: *const u8) -> i32;
    fn station_net_join_step() -> i32;
    fn station_net_close();
    fn station_net_has_address() -> i32;
    fn station_net_link(out: *mut u8) -> i32;
    fn station_net_poll();
    fn station_net_frames() -> u32;
    fn station_net_uuid(out: *mut u8) -> i32;
    fn radio_monotonic_ms() -> u32;

    fn ipc_try_receive(slot: u32, m: *mut Message) -> u32;
    fn ipc_reply(m: &mut Message);
    fn yield_cpu();
}

static mut MHI_STATE: Option<Mhi> = None;
static mut QMI_STATE: Option<Qmi> = None;
static mut WMI_STATE: ce_htc_wmi::Wmi = ce_htc_wmi::Wmi::new();

static mut RESULTS: Results = unsafe { core::mem::zeroed() };
static mut PREVIOUS: [scan::ScanIdentity; 64] = unsafe { core::mem::zeroed() };
static mut PREVIOUS_COUNT: usize = 0;
static mut SELECTED: AccessPoint = unsafe { core::mem::zeroed() };

// Ethernet RX queue (32 frames x 1536 B) fed by WCN7850 REO2SW1, drained by lwIP.
const ETH_RX_DEPTH: usize = 32;
static mut ETH_RX_DATA: [[u8; 1536]; ETH_RX_DEPTH] = [[0u8; 1536]; ETH_RX_DEPTH];
static mut ETH_RX_LEN: [u16; ETH_RX_DEPTH] = [0u16; ETH_RX_DEPTH];
static mut ETH_RX_HEAD: usize = 0;
static mut ETH_RX_TAIL: usize = 0;

// Pending EAPOL frame queued by hostap's `radio_send_eapol`.
static mut EAPOL_OUT: [u8; 768] = [0u8; 768];
static mut EAPOL_OUT_LEN: usize = 0;

// Pending WMI key installs queued by hostap's `radio_set_ccmp`.
#[derive(Clone, Copy)]
struct PendingKey {
    pair: bool,
    idx: u32,
    key: [u8; 16],
    rsc: [u8; 8],
    rsc_len: u8,
}
static mut KEY_QUEUE: [PendingKey; 4] = [PendingKey {
    pair: false,
    idx: 0,
    key: [0; 16],
    rsc: [0; 8],
    rsc_len: 0,
}; 4];
static mut KEY_HEAD: usize = 0;
static mut KEY_TAIL: usize = 0;
static mut KEY_SENT: usize = 0;
static mut KEY_BASE_DONE: u32 = 0;

// Offered RSN IE captured from our Association Request (for hostap 4-way handshake).
static mut OFFERED_RSN: [u8; 32] = [0u8; 32];
static mut OFFERED_RSN_LEN: usize = 0;

// Active join low-level state.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DriverStage {
    Idle,
    StoppingScan,
    VdevStartWait,
    PeerCreate,
    ReoNonQos,
    ReoQos0,
    AuthTx,
    AuthWait,
    AssocTx,
    AssocWait,
    PeerAssoc,
    VdevUp,
    WpaHandshake,
    Authorizing,
    Authorized,
    Failed(i32),
    LeavingDown,
    LeavingPeer,
    LeavingStop,
}

static mut DRV_STAGE: DriverStage = DriverStage::Idle;
static mut DRV_SINCE_MS: u32 = 0;
static mut DRV_TRIES: u8 = 0;
static mut DRV_AID: u16 = 0;
static mut DRV_CAPS: u16 = 0;
static mut DRV_FREQ: u32 = 0;
static mut DRV_OPEN: bool = false;
static mut DRV_PMK: [u8; 32] = [0u8; 32];
static mut DRV_WPA_STATE: i32 = 0; // 0=idle, 1=running, 2=complete, 3=failed
static mut DRV_PEER_AUTH: bool = false;
static mut DRV_DEAUTH: bool = false;
static mut DRV_LINK_LOST: bool = false;
static mut DRV_SCAN_ACTIVE: bool = false;
static mut DRV_WIFI_UP: bool = false;
static mut DRV_TX_ERR: u32 = 0;
static mut DRV_REKEYS: u32 = 0;
static mut DRV_REASON: u32 = 0;

fn wipe_bytes(buf: &mut [u8]) {
    for b in buf {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

fn freq_to_channel(freq: u16) -> u8 {
    if (2412..=2472).contains(&freq) {
        ((freq - 2407) / 5) as u8
    } else if freq == 2484 {
        14
    } else if (5000..6000).contains(&freq) {
        ((freq - 5000) / 5) as u8
    } else {
        0
    }
}

fn beacon_hook(frame: &[u8], freq: u16, rssi: i16) {
    if !(36..=768).contains(&frame.len()) {
        return;
    }
    let rssi_i8 = rssi.clamp(-127, 0) as i8;
    let active = unsafe {
        if DRV_STAGE == DriverStage::Authorized {
            Some(SELECTED.bssid)
        } else {
            None
        }
    };
    unsafe {
        let res = &mut *addr_of_mut!(RESULTS);
        res.frame_with_signal(frame, rssi_i8, active);
        let bssid = &frame[16..22];
        let ch = freq_to_channel(freq);
        if ch != 0 {
            for ap in &mut res.aps[..res.ap_count] {
                if ap.bssid == bssid && ap.channel == 0 {
                    ap.channel = ch;
                }
            }
        }
    }
}

fn mgmt_hook(frame: &[u8], _freq: u16) {
    if frame.len() < 26 {
        return;
    }
    let stage = unsafe { DRV_STAGE };
    let ap = unsafe { *addr_of_mut!(SELECTED) };
    let mac = unsafe { (*addr_of_mut!(WMI_STATE)).mac };

    // Deauth (0xc0) / Disassoc (0xa0) from our AP while linked.
    if matches!(
        stage,
        DriverStage::WpaHandshake | DriverStage::Authorizing | DriverStage::Authorized
    ) && (frame[0] == 0xc0 || frame[0] == 0xa0)
    {
        if frame[10..16] == ap.bssid && frame[16..22] == ap.bssid {
            let bcast = frame[4..10] == [0xff; 6];
            let ours = frame[4..10] == mac;
            if bcast || ours {
                unsafe {
                    DRV_REASON = u32::from(frame[24]) | (u32::from(frame[25]) << 8);
                    DRV_LINK_LOST = true;
                    DRV_DEAUTH = true;
                }
            }
        }
        return;
    }

    if stage == DriverStage::AuthWait || stage == DriverStage::AssocWait {
        let assoc = stage == DriverStage::AssocWait;
        match station::response(frame, &ap, mac, assoc) {
            Some(Ok(aid)) => unsafe {
                if assoc {
                    DRV_CAPS = u16::from_le_bytes([frame[24], frame[25]]);
                    DRV_AID = aid;
                    DRV_STAGE = DriverStage::PeerAssoc;
                } else {
                    DRV_TRIES = 0;
                    DRV_STAGE = DriverStage::AssocTx;
                }
            },
            Some(Err(_)) => unsafe {
                DRV_STAGE = DriverStage::Failed(-1);
            },
            None => {}
        }
    }
}

fn on_rx_eth(eth: &[u8]) {
    if eth.len() < 14 || eth.len() > 1536 {
        return;
    }
    let et = dp::eth_type(eth);
    unsafe {
        if et == Some(dp::ETHERTYPE_EAPOL) {
            if !DRV_OPEN && DRV_WPA_STATE == 1 && eth.len() > 14 {
                let ap = *addr_of_mut!(SELECTED);
                if eth[6..12] == ap.bssid {
                    let rc = station_wpa_rx(eth[14..].as_ptr(), eth.len() - 14);
                    if rc == 1 {
                        DRV_WPA_STATE = 2;
                    } else if rc == -1 {
                        DRV_WPA_STATE = 3;
                    }
                }
            }
            return;
        }
        if DRV_STAGE != DriverStage::Authorized {
            return;
        }
        let mac = (*addr_of_mut!(WMI_STATE)).mac;
        if (eth[0] & 1) == 0 && eth[0..6] != mac {
            return;
        }
        if ETH_RX_TAIL.wrapping_sub(ETH_RX_HEAD) >= ETH_RX_DEPTH {
            return;
        }
        let slot = ETH_RX_TAIL % ETH_RX_DEPTH;
        ETH_RX_DATA[slot][..eth.len()].copy_from_slice(eth);
        ETH_RX_LEN[slot] = eth.len() as u16;
        ETH_RX_TAIL = ETH_RX_TAIL.wrapping_add(1);
    }
}

fn send_eapol_eth(payload: &[u8]) -> bool {
    let mut frame = [0u8; 800];
    if 14 + payload.len() > frame.len() {
        return false;
    }
    let ap = unsafe { *addr_of_mut!(SELECTED) };
    let wmi = unsafe { &mut *addr_of_mut!(WMI_STATE) };
    frame[0..6].copy_from_slice(&ap.bssid);
    frame[6..12].copy_from_slice(&wmi.mac);
    frame[12..14].copy_from_slice(&dp::ETHERTYPE_EAPOL.to_be_bytes());
    frame[14..14 + payload.len()].copy_from_slice(payload);
    wmi.dp.tx_submit(&frame[..14 + payload.len()], 0, u32::from(wmi.peer_id), u32::from(wmi.ast_hash))
}

// ============================================================================
// C FFI callbacks for hostap (supplicant.c), lwIP (client.c/sockets.c), BearSSL
// ============================================================================

#[no_mangle]
extern "C" fn radio_l2_send(buf: *const u8, len: usize) -> i32 {
    if buf.is_null() || len < 14 || len > 1518 {
        return -1;
    }
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    let wmi = unsafe { &mut *addr_of_mut!(WMI_STATE) };
    if unsafe { DRV_STAGE } != DriverStage::Authorized {
        return -1;
    }
    if wmi.dp.tx_submit(slice, 0, u32::from(wmi.peer_id), u32::from(wmi.ast_hash)) {
        0
    } else {
        unsafe { DRV_TX_ERR = DRV_TX_ERR.wrapping_add(1) };
        -1
    }
}

#[no_mangle]
extern "C" fn radio_l2_recv(out: *mut u8, cap: usize) -> i32 {
    if out.is_null() || cap == 0 {
        return 0;
    }
    unsafe {
        if ETH_RX_HEAD == ETH_RX_TAIL {
            return 0;
        }
        let slot = ETH_RX_HEAD % ETH_RX_DEPTH;
        let n = ETH_RX_LEN[slot] as usize;
        ETH_RX_HEAD = ETH_RX_HEAD.wrapping_add(1);
        if n == 0 || n > cap {
            return 0;
        }
        core::ptr::copy_nonoverlapping(ETH_RX_DATA[slot].as_ptr(), out, n);
        n as i32
    }
}

#[no_mangle]
extern "C" fn radio_send_eapol(_ctx: *mut u8, data: *const u8, count: usize) -> i32 {
    if data.is_null() || count < 4 || count > 768 {
        return -1;
    }
    unsafe {
        if EAPOL_OUT_LEN != 0 {
            return -1;
        }
        core::ptr::copy_nonoverlapping(data, core::ptr::addr_of_mut!(EAPOL_OUT) as *mut u8, count);
        EAPOL_OUT_LEN = count;
    }
    0
}

#[no_mangle]
extern "C" fn radio_set_ccmp(
    _ctx: *mut u8,
    pair: i32,
    idx: i32,
    key: *const u8,
    seq: *const u8,
    seq_len: usize,
) -> i32 {
    if key.is_null() || !(0..=3).contains(&idx) || seq_len > 8 {
        return -1;
    }
    unsafe {
        if KEY_TAIL.wrapping_sub(KEY_HEAD) >= 4 {
            return -1;
        }
        let slot = &mut KEY_QUEUE[KEY_TAIL % 4];
        slot.pair = pair != 0;
        slot.idx = idx as u32;
        core::ptr::copy_nonoverlapping(key, slot.key.as_mut_ptr(), 16);
        slot.rsc = [0; 8];
        if !seq.is_null() && seq_len > 0 {
            core::ptr::copy_nonoverlapping(seq, slot.rsc.as_mut_ptr(), seq_len);
        }
        slot.rsc_len = seq_len as u8;
        KEY_TAIL = KEY_TAIL.wrapping_add(1);
    }
    0
}

#[no_mangle]
extern "C" fn radio_set_igtk(_ctx: *mut u8, _idx: i32, _key: *const u8, _pn: *const u8) -> i32 {
    -1
}

#[no_mangle]
extern "C" fn radio_unix_time() -> u32 {
    let rtc = rd32(POWER_DIAG_RO_VA + 10 * 4);
    if rtc >= 1_700_000_000 {
        rtc
    } else {
        unsafe { waffle_build_epoch.wrapping_add(radio_monotonic_ms() / 1000) }
    }
}

// ============================================================================
// EL0-safe entropy seeding (no ID_AA64* / RNDR reads from EL0)
// ============================================================================

fn seed_rng(mac: [u8; 6], beacon_count: u32, ap_count: usize) -> u32 {
    let mut seed = [0u8; 64];
    let mut acc = 0x9e37_79b9_7f4a_7c15u64;
    for slot in 0..4usize {
        let t0 = counter();
        for k in 0..16u64 {
            acc = acc
                .rotate_left(13)
                .wrapping_mul(0xbf58_476d_1ce4_e5b9)
                ^ counter()
                ^ k
                ^ (slot as u64);
        }
        let sample = t0 ^ acc ^ counter().rotate_left(7);
        seed[slot * 8..slot * 8 + 8].copy_from_slice(&sample.to_le_bytes());
    }
    seed[32..38].copy_from_slice(&mac);
    seed[38..42].copy_from_slice(&rd32(POWER_DIAG_RO_VA + 10 * 4).to_le_bytes());
    seed[42..46].copy_from_slice(&beacon_count.to_le_bytes());
    seed[46..54].copy_from_slice(&counter().to_le_bytes());
    seed[54..58].copy_from_slice(&diag_rd(308).to_le_bytes());
    seed[58..62].copy_from_slice(&diag_rd(309).to_le_bytes());
    let h_extra = diag_rd(310) ^ diag_rd(312).rotate_left(11);
    seed[62..64].copy_from_slice(&h_extra.to_le_bytes()[..2]);
    unsafe { waffle_rng_init(seed.as_ptr(), seed.len()) };
    wipe_bytes(&mut seed);

    let mut mix = [0u8; 18];
    let count = ap_count.min(32);
    for i in 0..count {
        let (bssid, ap_freq, ap_rssi) = unsafe {
            let ap = ce_htc_wmi::AP_TABLE[i];
            (ap.bssid, ap.freq, ap.rssi)
        };
        mix[0..6].copy_from_slice(&bssid);
        mix[6..8].copy_from_slice(&ap_freq.to_le_bytes());
        mix[8..10].copy_from_slice(&(ap_rssi as i16).to_le_bytes());
        mix[10..18].copy_from_slice(&counter().to_le_bytes());
        unsafe { waffle_rng_mix(mix.as_ptr(), mix.len()) };
    }
    wipe_bytes(&mut mix);
    1
}

// ============================================================================
// Bring-up & low-level driver stepping
// ============================================================================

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
    diag(1, 1);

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
    diag(1, 2);

    let ids = pcie::bring_up()?;
    *rails_up = true;
    diag(3, ids);
    diag(1, 3);

    let mhi_slot = unsafe { &mut *addr_of_mut!(MHI_STATE) };
    *mhi_slot = Some(Mhi::new());
    let mhi = mhi_slot.as_mut().unwrap();
    let res = mhi.boot_amss(amss);
    diag(4, mhi.ee());
    pcie::snapshot_smmu_faults();
    res?;
    diag(1, 4);

    mhi.open_ipcr()?;
    let qmi_slot = unsafe { &mut *addr_of_mut!(QMI_STATE) };
    *qmi_slot = Some(Qmi::new());
    let qmi = qmi_slot.as_mut().unwrap();
    qmi.wait_wlfw(mhi)?;
    diag(1, 5);

    qmi.configure(mhi, regdb, bdwlan, phy_ucode)?;
    for w in 0..8 {
        let word = u32::from_le_bytes([
            qmi.fw_ver[4 * w], qmi.fw_ver[4 * w + 1], qmi.fw_ver[4 * w + 2], qmi.fw_ver[4 * w + 3],
        ]);
        diag(20 + w, word);
    }
    diag(1, 6);

    ce_htc_wmi::set_hooks(Some(beacon_hook), Some(mgmt_hook));
    let wmi = unsafe { &mut *addr_of_mut!(WMI_STATE) };
    let htt_ver = wmi.init(qmi, mhi)?;
    diag(5, htt_ver);
    diag(13, 1);
    diag(18, u32::from_le_bytes([wmi.mac[0], wmi.mac[1], wmi.mac[2], wmi.mac[3]]));
    diag(19, u32::from_le_bytes([wmi.mac[4], wmi.mac[5], 0, 0]));
    diag(1, 7);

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
    let rng_flags = seed_rng(wmi.mac, beacons, ap_count);
    diag(153, rng_flags);
    diag(1, 10);
    Ok((ap_count, stage.bt_fw, stage.bt_nvm))
}

fn driver_stage_code(st: DriverStage) -> u32 {
    match st {
        DriverStage::Idle => 0,
        DriverStage::StoppingScan => 1,
        DriverStage::VdevStartWait => 2,
        DriverStage::PeerCreate => 3,
        DriverStage::ReoNonQos | DriverStage::ReoQos0 => 4,
        DriverStage::AuthTx | DriverStage::AuthWait => 5,
        DriverStage::AssocTx | DriverStage::AssocWait => 6,
        DriverStage::PeerAssoc => 7,
        DriverStage::VdevUp => 8,
        DriverStage::WpaHandshake => 9,
        DriverStage::Authorizing => 10,
        DriverStage::Authorized => 11,
        DriverStage::Failed(_) => 12,
        DriverStage::LeavingDown | DriverStage::LeavingPeer | DriverStage::LeavingStop => 13,
    }
}

fn save_offered_rsn(frame: &[u8]) {
    unsafe {
        OFFERED_RSN_LEN = 0;
        let mut i = 28usize;
        while i + 2 <= frame.len() {
            let sz = frame[i + 1] as usize + 2;
            if i + sz > frame.len() {
                break;
            }
            if frame[i] == 48 && sz <= 32 {
                OFFERED_RSN[..sz].copy_from_slice(&frame[i..i + sz]);
                OFFERED_RSN_LEN = sz;
                break;
            }
            i += sz;
        }
    }
}

fn driver_reset_keys_and_queues() {
    unsafe {
        station_wpa_close();
        wipe_bytes(&mut *core::ptr::addr_of_mut!(DRV_PMK));
        wipe_bytes(&mut *core::ptr::addr_of_mut!(EAPOL_OUT));
        EAPOL_OUT_LEN = 0;
        KEY_HEAD = 0;
        KEY_TAIL = 0;
        KEY_SENT = 0;
        KEY_BASE_DONE = 0;
        OFFERED_RSN_LEN = 0;
        ETH_RX_HEAD = 0;
        ETH_RX_TAIL = 0;
        DRV_WPA_STATE = 0;
        DRV_PEER_AUTH = false;
        DRV_DEAUTH = false;
        DRV_LINK_LOST = false;
    }
}

fn driver_poll() {
    let wmi = unsafe { &mut *addr_of_mut!(WMI_STATE) };
    if !unsafe { DRV_WIFI_UP } {
        return;
    }
    if let (Some(qmi), Some(mhi)) = unsafe {
        ((*addr_of_mut!(QMI_STATE)).as_mut(), (*addr_of_mut!(MHI_STATE)).as_mut())
    } {
        if mhi.ee() != 3 {
            let _ = wmi.ce_poll(qmi, mhi);
            wmi.dp.poll_tx_compl();
            wmi.dp.poll_rx(on_rx_eth);
        }
    }
    let now_ms = unsafe { radio_monotonic_ms() };
    unsafe {
        if DRV_SCAN_ACTIVE && wmi.scan_done {
            DRV_SCAN_ACTIVE = false;
        }
        let ap = *addr_of_mut!(SELECTED);
        match DRV_STAGE {
            DriverStage::StoppingScan => {
                if wmi.cmd_stop_scan() {
                    DRV_SCAN_ACTIVE = false;
                    DRV_STAGE = DriverStage::VdevStartWait;
                    DRV_SINCE_MS = now_ms;
                    let _ = wmi.cmd_vdev_start(DRV_FREQ, &ap.ssid[..ap.ssid_len]);
                }
            }
            DriverStage::VdevStartWait => {
                if wmi.vdev_start_resp {
                    if wmi.vdev_start_status == 0 {
                        DRV_STAGE = DriverStage::PeerCreate;
                        DRV_SINCE_MS = now_ms;
                    } else {
                        DRV_STAGE = DriverStage::Failed(-1);
                    }
                } else if now_ms.wrapping_sub(DRV_SINCE_MS) >= 2500 {
                    DRV_STAGE = DriverStage::Failed(-1);
                }
            }
            DriverStage::PeerCreate => {
                if wmi.cmd_peer_create(ap.bssid) {
                    DRV_STAGE = DriverStage::ReoNonQos;
                    DRV_SINCE_MS = now_ms;
                }
            }
            DriverStage::ReoNonQos => {
                if wmi.cmd_reo_setup(ap.bssid, dp::HAL_DESC_REO_NON_QOS_TID, 1, !DRV_OPEN) {
                    DRV_STAGE = DriverStage::ReoQos0;
                    DRV_SINCE_MS = now_ms;
                }
            }
            DriverStage::ReoQos0 => {
                if wmi.cmd_reo_setup(ap.bssid, 0, 2, !DRV_OPEN) {
                    DRV_STAGE = DriverStage::AuthTx;
                    DRV_TRIES = 0;
                    DRV_SINCE_MS = now_ms;
                }
            }
            DriverStage::AuthTx => {
                let mut frame = [0u8; station::REQUEST_MAX];
                let n = station::request(&ap, wmi.mac, false, &mut frame);
                if n > 0 && wmi.cmd_mgmt_tx(DRV_FREQ, &frame[..n]) {
                    DRV_TRIES += 1;
                    DRV_STAGE = DriverStage::AuthWait;
                    DRV_SINCE_MS = now_ms;
                }
            }
            DriverStage::AuthWait => {
                if now_ms.wrapping_sub(DRV_SINCE_MS) >= 500 {
                    if DRV_TRIES >= 3 {
                        DRV_STAGE = DriverStage::Failed(-1);
                    } else {
                        DRV_STAGE = DriverStage::AuthTx;
                    }
                }
            }
            DriverStage::AssocTx => {
                let mut frame = [0u8; station::REQUEST_MAX];
                let mut ap_legacy = ap;
                ap_legacy.wmm = false;
                let n = station::request(&ap_legacy, wmi.mac, true, &mut frame);
                if n > 0 {
                    save_offered_rsn(&frame[..n]);
                    if wmi.cmd_mgmt_tx(DRV_FREQ, &frame[..n]) {
                        DRV_TRIES += 1;
                        DRV_STAGE = DriverStage::AssocWait;
                        DRV_SINCE_MS = now_ms;
                    }
                }
            }
            DriverStage::AssocWait => {
                if now_ms.wrapping_sub(DRV_SINCE_MS) >= 500 {
                    if DRV_TRIES >= 3 {
                        DRV_STAGE = DriverStage::Failed(-1);
                    } else {
                        DRV_STAGE = DriverStage::AssocTx;
                    }
                }
            }
            DriverStage::PeerAssoc => {
                if wmi.cmd_peer_assoc(
                    ap.bssid,
                    u32::from(DRV_AID),
                    u32::from(DRV_CAPS),
                    DRV_FREQ,
                    &ap.rates[..ap.rate_count],
                    DRV_OPEN,
                ) {
                    DRV_STAGE = DriverStage::VdevUp;
                    DRV_SINCE_MS = now_ms;
                }
            }
            DriverStage::VdevUp => {
                if wmi.cmd_vdev_up(u32::from(DRV_AID), ap.bssid) {
                    DRV_SINCE_MS = now_ms;
                    if DRV_OPEN {
                        DRV_STAGE = DriverStage::Authorizing;
                    } else {
                        KEY_BASE_DONE = wmi.key_install_done;
                        let rc = station_wpa_open(
                            addr_of_mut!(DRV_WPA_STATE) as *mut u8,
                            wmi.mac.as_ptr(),
                            ap.bssid.as_ptr(),
                            ap.ssid.as_ptr(),
                            ap.ssid_len,
                            ap.rsne.as_ptr(),
                            ap.rsne_len,
                            core::ptr::addr_of!(OFFERED_RSN) as *const u8,
                            OFFERED_RSN_LEN,
                            core::ptr::addr_of!(DRV_PMK) as *const u8,
                            2,
                            0,
                            core::ptr::null(),
                            0,
                            ap.rsnxe.as_ptr(),
                            ap.rsnxe_len,
                            core::ptr::null(),
                            0,
                        );
                        wipe_bytes(&mut *core::ptr::addr_of_mut!(DRV_PMK));
                        DRV_WPA_STATE = if rc == 0 { 1 } else { 3 };
                        DRV_STAGE = if rc == 0 {
                            DriverStage::WpaHandshake
                        } else {
                            DriverStage::Failed(-2)
                        };
                    }
                }
            }
            DriverStage::WpaHandshake => {
                if DRV_LINK_LOST {
                    DRV_STAGE = DriverStage::Failed(-1);
                } else if DRV_WPA_STATE == 3 {
                    DRV_STAGE = DriverStage::Failed(-3);
                } else if now_ms.wrapping_sub(DRV_SINCE_MS) >= 8000 {
                    DRV_STAGE = DriverStage::Failed(-2);
                } else {
                    station_wpa_poll();
                    if EAPOL_OUT_LEN > 0 && send_eapol_eth(&EAPOL_OUT[..EAPOL_OUT_LEN]) {
                        wipe_bytes(&mut EAPOL_OUT[..EAPOL_OUT_LEN]);
                        EAPOL_OUT_LEN = 0;
                    }
                    if KEY_HEAD < KEY_TAIL {
                        let k = KEY_QUEUE[KEY_HEAD % 4];
                        if wmi.cmd_install_key(ap.bssid, k.pair, k.idx, &k.rsc[..k.rsc_len as usize], &k.key) {
                            wipe_bytes(&mut KEY_QUEUE[KEY_HEAD % 4].key);
                            KEY_HEAD = KEY_HEAD.wrapping_add(1);
                            KEY_SENT = KEY_SENT.wrapping_add(1);
                        }
                    }
                    let keys_done = wmi.key_install_done.wrapping_sub(KEY_BASE_DONE) as usize;
                    if DRV_WPA_STATE == 2 && EAPOL_OUT_LEN == 0 && KEY_SENT >= 2 && KEY_HEAD == KEY_TAIL && keys_done >= KEY_SENT {
                        DRV_STAGE = DriverStage::Authorizing;
                    }
                }
            }
            DriverStage::Authorizing => {
                if wmi.cmd_peer_authorize(ap.bssid) {
                    DRV_PEER_AUTH = true;
                    DRV_STAGE = DriverStage::Authorized;
                }
            }
            DriverStage::Authorized => {
                if DRV_LINK_LOST {
                    DRV_STAGE = DriverStage::Failed(-1);
                    return;
                }
                if !DRV_OPEN {
                    station_wpa_poll();
                    if EAPOL_OUT_LEN > 0 {
                        let is_gtk = EAPOL_OUT_LEN >= 7 && EAPOL_OUT[1] == 3 && (EAPOL_OUT[6] & 8) == 0;
                        if send_eapol_eth(&EAPOL_OUT[..EAPOL_OUT_LEN]) {
                            if is_gtk {
                                DRV_REKEYS = DRV_REKEYS.wrapping_add(1);
                            }
                            wipe_bytes(&mut EAPOL_OUT[..EAPOL_OUT_LEN]);
                            EAPOL_OUT_LEN = 0;
                        }
                    }
                    if KEY_HEAD < KEY_TAIL {
                        let k = KEY_QUEUE[KEY_HEAD % 4];
                        if wmi.cmd_install_key(ap.bssid, k.pair, k.idx, &k.rsc[..k.rsc_len as usize], &k.key) {
                            wipe_bytes(&mut KEY_QUEUE[KEY_HEAD % 4].key);
                            KEY_HEAD = KEY_HEAD.wrapping_add(1);
                            KEY_SENT = KEY_SENT.wrapping_add(1);
                        }
                    }
                }
            }
            DriverStage::LeavingDown => {
                if wmi.cmd_vdev_down() {
                    DRV_STAGE = DriverStage::LeavingPeer;
                    DRV_SINCE_MS = now_ms;
                } else if now_ms.wrapping_sub(DRV_SINCE_MS) >= 1000 {
                    DRV_STAGE = DriverStage::Idle;
                }
            }
            DriverStage::LeavingPeer => {
                if wmi.cmd_peer_delete(ap.bssid) {
                    DRV_STAGE = DriverStage::LeavingStop;
                    DRV_SINCE_MS = now_ms;
                } else if now_ms.wrapping_sub(DRV_SINCE_MS) >= 1000 {
                    DRV_STAGE = DriverStage::Idle;
                }
            }
            DriverStage::LeavingStop => {
                if wmi.peer_deleted || now_ms.wrapping_sub(DRV_SINCE_MS) >= 500 {
                    let _ = wmi.cmd_vdev_stop();
                    DRV_STAGE = DriverStage::Idle;
                }
            }
            DriverStage::Idle | DriverStage::Failed(_) => {}
        }
    }
}

fn driver_begin_join(ap: &AccessPoint, pmk: &[u8; 32]) -> bool {
    let Some(freq_mhz) = scan::frequency(ap) else {
        return false;
    };
    driver_reset_keys_and_queues();
    unsafe {
        *addr_of_mut!(SELECTED) = *ap;
        DRV_FREQ = freq_mhz;
        DRV_OPEN = ap.open;
        DRV_PMK = *pmk;
        DRV_AID = 0;
        DRV_CAPS = 0;
        DRV_TRIES = 0;
        DRV_SINCE_MS = radio_monotonic_ms();
        DRV_STAGE = if DRV_SCAN_ACTIVE {
            DriverStage::StoppingScan
        } else {
            let wmi = &mut *addr_of_mut!(WMI_STATE);
            if wmi.cmd_vdev_start(freq_mhz, &ap.ssid[..ap.ssid_len]) {
                DriverStage::VdevStartWait
            } else {
                DriverStage::Idle
            }
        };
        DRV_STAGE != DriverStage::Idle
    }
}

fn driver_start_leave() {
    driver_reset_keys_and_queues();
    unsafe {
        DRV_STAGE = if DRV_PEER_AUTH || DRV_AID != 0 {
            DRV_PEER_AUTH = false;
            DRV_AID = 0;
            DRV_SINCE_MS = radio_monotonic_ms();
            DriverStage::LeavingDown
        } else {
            DriverStage::Idle
        };
    }
}

fn driver_link_status() -> i32 {
    unsafe {
        match DRV_STAGE {
            DriverStage::Authorized => 1,
            DriverStage::Failed(code) => code,
            DriverStage::Idle => -1,
            _ => 0,
        }
    }
}

// ============================================================================
// High-level Moto-parity Radio IPC state machine
// ============================================================================

struct ActiveKey([u8; 32]);
impl Drop for ActiveKey {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

struct Profile {
    id: u32,
    ap: AccessPoint,
    key: ActiveKey,
}

enum Purpose {
    Switch { previous: Option<Profile>, attempts: u8 },
    Rollback(Message),
    Recover(usize),
}

enum Phase {
    Drain,
    Link,
    Address,
}

enum Operation {
    Leave,
    Scan { started: bool },
    Join { profile: Profile, purpose: Purpose, phase: Phase },
}

struct Job {
    op: Operation,
    since_ms: u32,
}

struct Radio {
    available: bool,
    enabled: bool,
    connected: u32,
    key: Option<ActiveKey>,
    recovery: Option<(Profile, usize, u32)>,
    job: Option<Job>,
    token: u32,
    waiting: bool,
    result: Option<Message>,
}

fn join_error(op: u32, reason: u32) -> Message {
    let mut r = Message::error(op);
    r.value = reason;
    r
}

impl Radio {
    fn close_link(&mut self) {
        self.connected = 0;
        self.key = None;
        driver_start_leave();
        unsafe {
            station_net_close();
            open_sockets_poll(NET2_VA as *mut u8, 0);
        }
    }

    fn active_profile(&mut self) -> Option<Profile> {
        self.key.take().map(|key| Profile {
            id: self.connected,
            ap: unsafe { *addr_of_mut!(SELECTED) },
            key,
        })
    }

    fn lost_link(&mut self, now_ms: u32) {
        self.recovery = self.active_profile().map(|p| (p, 0, now_ms));
        self.close_link();
    }

    fn schedule(&mut self, op: Operation, now_ms: u32) {
        self.job = Some(Job { op, since_ms: now_ms });
    }

    fn start(&mut self, op: Operation) -> Message {
        self.token = self.token.wrapping_add(1).max(1);
        self.waiting = true;
        self.result = None;
        self.schedule(op, unsafe { radio_monotonic_ms() });
        Message::new(RADIO_PENDING, 0, self.token)
    }

    fn finish(&mut self, reply: Message) {
        if self.waiting {
            self.result = Some(reply);
        }
    }

    fn preempt_recovery(&mut self) {
        if matches!(&self.job, Some(Job { op: Operation::Join { purpose: Purpose::Recover(_), .. }, .. })) {
            if let Some(Job { op: Operation::Join { profile, purpose: Purpose::Recover(n), .. }, .. }) = self.job.take() {
                self.recovery = Some((profile, n, unsafe { radio_monotonic_ms() }));
                self.close_link();
            }
        }
    }

    fn join(&mut self, id: u32, pmk: &[u8; 32]) -> Message {
        let (results, previous) = unsafe { (&*addr_of_mut!(RESULTS), &(&*addr_of_mut!(PREVIOUS))[..PREVIOUS_COUNT]) };
        let Some((ap, id)) = select(results, previous, id) else {
            return join_error(OFFLINE, JOIN_NOT_FOUND);
        };
        if ap.open != (*pmk == [0; 32]) {
            return join_error(INVALID, JOIN_NO_KEY);
        }
        self.preempt_recovery();
        let previous = self.active_profile().or_else(|| self.recovery.take().map(|r| r.0));
        self.close_link();
        self.start(Operation::Join {
            profile: Profile { id, ap, key: ActiveKey(*pmk) },
            purpose: Purpose::Switch { previous, attempts: 1 },
            phase: Phase::Drain,
        })
    }

    fn retry_recovery(&mut self, mut profile: Profile, attempt: usize, now_ms: u32) {
        let results = unsafe { &*addr_of_mut!(RESULTS) };
        if let Some(ap) = scan::relink_candidate(results, &profile.ap) {
            profile.ap = ap;
        }
        self.recovery = Some((profile, attempt, now_ms));
    }

    fn failed_attempt(&mut self, mut profile: Profile, purpose: Purpose, code: u32, now_ms: u32) {
        self.close_link();
        let error = join_error(OFFLINE, code);
        let results = unsafe { &*addr_of_mut!(RESULTS) };
        match purpose {
            Purpose::Switch { previous, attempts } => {
                if attempts < 3 && matches!(code, JOIN_NO_ANSWER | JOIN_HANDSHAKE_TIMEOUT | JOIN_NO_ADDRESS) {
                    if let Some(ap) = scan::next_candidate(results, &profile.ap, Some(&profile.ap)) {
                        profile.ap = ap;
                        self.schedule(
                            Operation::Join {
                                profile,
                                purpose: Purpose::Switch { previous, attempts: attempts + 1 },
                                phase: Phase::Drain,
                            },
                            now_ms,
                        );
                        return;
                    }
                }
                if let Some(prev) = previous {
                    self.schedule(
                        Operation::Join { profile: prev, purpose: Purpose::Rollback(error), phase: Phase::Drain },
                        now_ms,
                    );
                } else {
                    self.finish(error);
                }
            }
            Purpose::Rollback(orig) => {
                if code != JOIN_AUTH {
                    self.retry_recovery(profile, 1, now_ms);
                }
                self.finish(orig);
            }
            Purpose::Recover(n) if n < 2 && code != JOIN_AUTH => {
                self.retry_recovery(profile, n + 1, now_ms);
            }
            Purpose::Recover(_) => {}
        }
    }

    fn advance(&mut self, now_ms: u32) {
        if self.job.is_none() && !self.waiting && self.available {
            if let Some((_, n, since)) = &self.recovery {
                if now_ms.wrapping_sub(*since) >= [500u32, 2000, 4000][*n] {
                    let (profile, n, _) = self.recovery.take().unwrap();
                    self.schedule(
                        Operation::Join { profile, purpose: Purpose::Recover(n), phase: Phase::Drain },
                        now_ms,
                    );
                }
            }
        }
        let Some(Job { op, mut since_ms }) = self.job.take() else {
            return;
        };
        let next = match op {
            Operation::Leave => {
                if unsafe { DRV_STAGE } == DriverStage::Idle || now_ms.wrapping_sub(since_ms) >= 2000 {
                    return self.finish(Message::result(0));
                }
                Operation::Leave
            }
            Operation::Scan { mut started } => {
                let wmi = unsafe { &mut *addr_of_mut!(WMI_STATE) };
                if !started && unsafe { DRV_STAGE } == DriverStage::Idle {
                    unsafe {
                        let res = &mut *addr_of_mut!(RESULTS);
                        PREVIOUS_COUNT = res.ap_count;
                        for (slot, ap) in (*addr_of_mut!(PREVIOUS)).iter_mut().zip(&res.aps[..res.ap_count]) {
                            *slot = scan::ScanIdentity::from_ap(ap);
                        }
                        res.clear();
                        DRV_SCAN_ACTIVE = wmi.start_scan_async();
                        started = DRV_SCAN_ACTIVE;
                        since_ms = now_ms;
                    }
                } else if started && wmi.scan_done {
                    unsafe { DRV_SCAN_ACTIVE = false };
                    return self.finish(Message::result(1));
                }
                if !self.available || now_ms.wrapping_sub(since_ms) >= 15000 {
                    unsafe { DRV_SCAN_ACTIVE = false };
                    return self.finish(Message::error(OFFLINE));
                }
                Operation::Scan { started }
            }
            Operation::Join { mut profile, purpose, phase } => {
                let phase = match phase {
                    Phase::Drain => {
                        if matches!(unsafe { DRV_STAGE }, DriverStage::LeavingDown | DriverStage::LeavingPeer | DriverStage::LeavingStop) {
                            if now_ms.wrapping_sub(since_ms) >= 2000 {
                                return self.failed_attempt(profile, purpose, JOIN_NO_ANSWER, now_ms);
                            }
                            Phase::Drain
                        } else {
                            profile.ap.mfp = 0;
                            if !driver_begin_join(&profile.ap, &profile.key.0) {
                                return self.failed_attempt(profile, purpose, JOIN_NO_ANSWER, now_ms);
                            }
                            since_ms = now_ms;
                            Phase::Link
                        }
                    }
                    Phase::Link => {
                        let link = driver_link_status();
                        if link == 1 {
                            let mac = unsafe { (*addr_of_mut!(WMI_STATE)).mac };
                            if unsafe { station_net_begin_join(mac.as_ptr()) } == 0 {
                                return self.failed_attempt(profile, purpose, JOIN_NO_ADDRESS, now_ms);
                            }
                            since_ms = now_ms;
                            Phase::Address
                        } else if link < 0 || now_ms.wrapping_sub(since_ms) >= 16000 {
                            let code = match link {
                                -3 => JOIN_AUTH,
                                -1 => JOIN_NO_ANSWER,
                                _ => JOIN_HANDSHAKE_TIMEOUT,
                            };
                            return self.failed_attempt(profile, purpose, code, now_ms);
                        } else {
                            Phase::Link
                        }
                    }
                    Phase::Address => {
                        let status = unsafe { station_net_join_step() };
                        let link = driver_link_status();
                        if link != 1 {
                            let code = match link {
                                -3 => JOIN_AUTH,
                                -2 => JOIN_HANDSHAKE_TIMEOUT,
                                _ => JOIN_NO_ANSWER,
                            };
                            return self.failed_attempt(profile, purpose, code, now_ms);
                        }
                        if status == 1 {
                            self.connected = profile.id;
                            self.key = Some(profile.key);
                            let mut reply = Message::result(self.connected);
                            reply.data[0] = if profile.ap.open { 0 } else { 2 };
                            return self.finish(match purpose {
                                Purpose::Rollback(orig) => orig,
                                _ => reply,
                            });
                        }
                        if status < 0 || now_ms.wrapping_sub(since_ms) >= 30000 {
                            return self.failed_attempt(profile, purpose, JOIN_NO_ADDRESS, now_ms);
                        }
                        Phase::Address
                    }
                };
                Operation::Join { profile, purpose, phase }
            }
        };
        self.schedule(next, since_ms);
    }

    fn dispatch(&mut self, m: &Message) -> Message {
        if matches!(m.op, RADIO_PENDING | RADIO_CANCEL) {
            if !self.waiting || m.value != self.token {
                return Message::error(INVALID);
            }
            if let Some(reply) = self.result.take() {
                self.waiting = false;
                return reply;
            }
            if m.op == RADIO_CANCEL {
                if !matches!(&self.job, Some(Job { op: Operation::Join { .. }, .. })) {
                    return Message::error(INVALID);
                }
                if let Some(Job { op: Operation::Join { profile, purpose, .. }, .. }) = self.job.take() {
                    let now_ms = unsafe { radio_monotonic_ms() };
                    self.recovery = match purpose {
                        Purpose::Switch { previous, .. } => previous.map(|p| (p, 0, now_ms)),
                        Purpose::Rollback(_) => Some((profile, 0, now_ms)),
                        Purpose::Recover(n) => Some((profile, n, now_ms)),
                    };
                }
                self.close_link();
                self.waiting = false;
                return Message::error(OFFLINE);
            }
            return Message::new(RADIO_PENDING, 0, self.token);
        }
        if m.op == EXECUTE && self.waiting {
            return Message::error(OFFLINE);
        }
        match (m.op, m.key) {
            (GET, RADIO) => {
                let mut r = Message::result(u32::from(self.available && self.enabled));
                let label: &[u8] = match self.job.as_ref().map(|j| &j.op) {
                    _ if !self.available => b"WIFI UNAVAILABLE",
                    Some(Operation::Leave) => b"WIFI DISCONNECTING",
                    _ if !self.enabled => b"WIFI OFF",
                    Some(Operation::Scan { .. }) => b"WIFI SCANNING",
                    Some(Operation::Join { purpose: Purpose::Recover(_) | Purpose::Rollback(_), .. }) => b"WIFI RECONNECTING",
                    Some(Operation::Join { phase: Phase::Address, .. }) => b"WIFI ACQUIRING ADDRESS",
                    Some(Operation::Join { .. }) => b"WIFI CONNECTING",
                    None if self.recovery.is_some() => b"WIFI RECONNECTING",
                    None if self.connected != 0 => b"WIFI CONNECTED",
                    None => b"WIFI IDLE",
                };
                r.put_text(label);
                r
            }
            (GET, PROFILE) => {
                let mut r = Message::result(self.connected).with_arg(u32::from(self.enabled) | PROFILE_SWITCH);
                let ap = unsafe { *addr_of_mut!(SELECTED) };
                r.data[0] = if self.connected != 0 { ap.channel } else { 0 };
                r.data[1] = if self.connected != 0 { ap.rssi as u8 } else { 0 };
                r.data[2] = u8::from(self.recovery.is_some());
                r.data[3] = u8::from(self.available);
                let (rekeys, reason) = unsafe { (DRV_REKEYS, DRV_REASON) };
                r.data[4..8].copy_from_slice(&rekeys.to_le_bytes());
                r.data[8..12].copy_from_slice(&reason.to_le_bytes());
                let mut net = [0u8; 19];
                if self.connected != 0 && unsafe { station_net_link(net.as_mut_ptr()) } == 1 {
                    r = r.with_link(&net, &[0; 6], [0; 2]);
                }
                r
            }
            (GET, NETWORK) => Message::result(u32::from(self.connected != 0)).with_arg(u32::from(self.enabled)),
            (EXECUTE, RADIO | PROFILE) if m.value == 0 => {
                self.preempt_recovery();
                self.recovery = None;
                self.close_link();
                if m.key == RADIO {
                    self.enabled = false;
                }
                self.start(Operation::Leave)
            }
            (EXECUTE, RADIO) if m.value == 1 && self.available => {
                self.preempt_recovery();
                self.enabled = true;
                self.start(Operation::Scan { started: false })
            }
            (GET, SCAN) if self.available && self.enabled => {
                let results = unsafe { &*addr_of_mut!(RESULTS) };
                scan_entry(results, m.value as usize)
            }
            (EXECUTE, PROFILE) if self.enabled && m.value == self.connected && self.connected != 0 => {
                Message::result(self.connected)
            }
            (EXECUTE, PROFILE) if self.available && self.enabled => self.join(m.value, &m.data),
            (EXECUTE, WIFI_SECRET) => Message::result(0),
            (EXECUTE, RADIO_TEST) if self.connected != 0 => {
                let mut uuid = [0u8; 36];
                if unsafe { station_net_uuid(uuid.as_mut_ptr()) } == 0 {
                    return Message::result(2);
                }
                let mut reply = Message::result(1);
                reply.put_text(&uuid);
                reply
            }
            (GET, LOCATION_FIX) => {
                let mut fix = Message::result(0);
                let mut coords = [0u8; 16];
                let now_ms = unsafe { radio_monotonic_ms() };
                match mpss::location_query(m.value, &mut coords, now_ms) {
                    1 => {
                        fix.value = 1;
                        fix.data[0..16].copy_from_slice(&coords);
                        fix
                    }
                    0 => fix,
                    _ => Message::error(OFFLINE),
                }
            }
            (GET, CELLULAR) => {
                if !mpss::modem_available() {
                    return Message::error(OFFLINE);
                }
                let st = mpss::cell_status();
                match m.value {
                    0 => {
                        let flags = u32::from(st.sim_state & 0xf)
                            | (u32::from(st.signal_bars.min(4)) << 4)
                            | CELL_FLAG_AVAILABLE
                            | CELL_FLAG_PROBE_ONLY
                            | if st.nas_registered == 1 { CELL_FLAG_NAS_REG } else { 0 }
                            | if st.ps_attached != 0 { CELL_FLAG_PS } else { 0 }
                            | (u32::from(st.rat & 0xf) << 22)
                            | if st.roaming != 0 { 1 << 26 } else { 0 }
                            | if st.sim_state != 0 { 1 << 27 } else { 0 }
                            | if st.card_known { CELL_FLAG_SIM_KNOWN } else { 0 };
                        let mut r = Message::result(flags);
                        r.arg = u32::from(st.rsrp_dbm as u16);
                        r.data[0..3].copy_from_slice(&st.mcc[0..3]);
                        r.data[3] = st.mnc_len;
                        r.data[4..7].copy_from_slice(&st.mnc[0..3]);
                        r.data[7] = st.nas_registered;
                        r.data[8..32].copy_from_slice(&st.operator_name[0..24]);
                        r.tail[4..6].copy_from_slice(&st.rssi_dbm.to_le_bytes());
                        r
                    }
                    1 => Message::result(u32::from(st.dms_mode) | (u32::from(st.pin_retries as u8) << 8)),
                    2 => {
                        let v = u32::from(st.iccid_valid)
                            | (u32::from(st.imei_valid) << 2)
                            | (u32::from(st.sim_state) << 8);
                        let mut r = Message::result(v);
                        r.data[0..24].copy_from_slice(&st.iccid);
                        r
                    }
                    _ => Message::result(0),
                }
            }
            _ => Message::error(OFFLINE),
        }
    }
}

fn update_m7_diag(connected: bool) {
    let net2 = NET2_VA as *const u32;
    let wmi = unsafe { &*addr_of_mut!(WMI_STATE) };
    unsafe {
        diag(140, wmi.dp.ready_bits);
        diag(141, net2.add(0).read_volatile());
        diag(142, net2.add(2).read_volatile());
        diag(143, net2.add(5).read_volatile());
        diag(144, net2.add(1).read_volatile());
        diag(145, driver_stage_code(DRV_STAGE));
        diag(146, (driver_link_status() + 10) as u32);
        diag(147, wmi.dp.tx_submitted);
        diag(148, wmi.dp.tx_compl);
        diag(149, wmi.dp.rx_delivered);
        diag(150, wmi.dp.rx_replenished);
        if connected {
            let mut net = [0u8; 19];
            if station_net_link(net.as_mut_ptr()) == 1 {
                diag(151, u32::from_le_bytes([net[1], net[2], net[3], net[4]]));
            }
        }
        diag(152, radio_unix_time());
    }
}

pub fn run() -> ! {
    // Initialize BearSSL DRBG immediately so it is ready even if WLAN bring-up fails early.
    unsafe { waffle_rng_init(core::ptr::null(), 0) };
    // Advertise mapped NET2 extent (0xd0000) before lwIP initializes page 0.
    unsafe {
        (NET2_VA as *mut u32).add(5).write_volatile(NET2_EXTENT);
        open_sockets_poll(NET2_VA as *mut u8, 0);
    }

    let mut rails_up = false;
    let (ap_count, bt_fw, bt_nvm) = match bring_up_wlan(&mut rails_up) {
        Ok(v) => v,
        Err(e) => {
            diag(2, e);
            if let Some(mhi) = unsafe { (*addr_of_mut!(MHI_STATE)).as_ref() } {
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
    let available = ap_count > 0 || diag_rd(13) == 1;
    unsafe { DRV_WIFI_UP = available };
    let mut state = Radio {
        available,
        enabled: available,
        connected: 0,
        key: None,
        recovery: None,
        job: None,
        token: 0,
        waiting: false,
        result: None,
    };
    update_m7_diag(false);

    let mut diag_tick = 0u32;
    let mut m = Message::default();
    loop {
        let bt_moved = bt_hci::service();
        let now_ms = unsafe { radio_monotonic_ms() };
        let mpss_moved = mpss::poll(now_ms);
        driver_poll();
        if state.connected != 0 {
            if driver_link_status() == 1 {
                unsafe {
                    station_net_poll();
                    if station_net_has_address() == 0 {
                        state.lost_link(now_ms);
                    }
                }
            } else {
                state.lost_link(now_ms);
            }
        }
        state.advance(now_ms);
        let online = u32::from(state.available && state.connected != 0);
        unsafe { open_sockets_poll(NET2_VA as *mut u8, online) };

        diag_tick = diag_tick.wrapping_add(1);
        if (diag_tick & 0x3ff) == 0 {
            update_m7_diag(state.connected != 0);
        }

        if unsafe { ipc_try_receive(SERVER, &mut m) } != 0 {
            let mut reply = state.dispatch(&m);
            wipe_bytes(&mut m.data);
            unsafe { ipc_reply(&mut reply) };
        } else {
            let busy = bt_moved != 0
                || mpss_moved
                || (state.connected != 0 && unsafe { station_net_frames() != 0 })
                || unsafe { open_sockets_active() != 0 };
            if busy {
                unsafe { yield_cpu() };
            } else {
                unsafe { crate::protocol::delay_ms(1) };
            }
        }
    }
}
