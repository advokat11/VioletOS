//! OnePlus 12 (SM8650 / "waffle") power backend:
//!   - SPMI PMIC Arbiter v7 (`qcom,spmi@c42d000`, EE 0, bus 0) dynamic APID discovery
//!   - PMK8550 PON keys (Power bit 7, VolDown bit 6), PM8550 GPIO6 VolUp (active-low)
//!   - PMK8550 RTC read (`0x6148..0x614b`) and SDAM reboot-reason (`0x7148`, bits 7:1)
//!   - PM8550B HV-Haptics (`0x7f0`) probe + bounded pulse (owner/PPID verified before write)
//!   - TSENS v2 (`tsens0..2` TM banks: 15 + 16 + 13 sensors, deciCelsius -> milliCelsius)
//!   - EPSS CPUfreq HW LUT (`0x17d91000..0x17d94000`, 4 domains) DVFS
//!   - PSCI shutdown (`0x84000008`) / reboot (`0x84000009`)
//!   - `battery_percent() = -1` until ADSP `battmgr` (Milestone 7).

#[cfg(not(test))]
use crate::process::policy::{Board, DvfsStep, Opp, Reading, Snapshot, Zone};
#[cfg(not(test))]
use crate::protocol::*;
#[cfg(not(test))]
#[path = "adsp.rs"]
pub mod adsp;
#[cfg(all(not(test), daily_audio))]
#[path = "tfa9874.rs"]
pub mod tfa9874;

/// SPMI PMIC Arbiter v7 helpers (from YAAP `drivers/spmi/spmi-pmic-arb.c`).
pub mod spmi_v7 {
    pub const OP_EXT_WRITEL: u8 = 0;
    pub const OP_EXT_READL: u8 = 1;
    pub const STATUS_DONE: u32 = 1 << 0;
    pub const STATUS_MASK: u32 = 0xf;
    pub const CMD_OFF: usize = 0x00;
    pub const STATUS_OFF: usize = 0x08;
    pub const WDATA0_OFF: usize = 0x10;
    pub const RDATA0_OFF: usize = 0x18;

    #[inline]
    pub const fn ppid(sid: u8, addr: u16) -> u16 {
        ((sid as u16) << 8) | (addr >> 8)
    }

    #[inline]
    pub const fn parse_apid_map(raw: u32) -> Option<u16> {
        if raw == 0 {
            None
        } else {
            Some(((raw >> 8) & 0xfff) as u16)
        }
    }

    #[inline]
    pub const fn parse_owner(raw: u32) -> u8 {
        (raw & 0x7) as u8
    }

    #[inline]
    pub const fn obs_offset(ee: u32, apid: u16) -> usize {
        (0x8000 * ee as usize) + (0x20 * apid as usize)
    }

    #[inline]
    pub const fn chnl_offset(apid: u16) -> usize {
        0x1000 * apid as usize
    }

    #[inline]
    pub const fn fmt_cmd(opc: u8, reg: u8, bc: u8) -> u32 {
        ((opc as u32) << 27) | ((reg as u32) << 4) | ((bc & 0x7) as u32)
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Entry {
        pub apid: u16,
        pub owner: u8,
        pub ppid: u16,
    }
}

/// TSENS v2 register decoding (from YAAP `drivers/thermal/qcom/tsens-v2.c` & `tsens.c`).
pub mod tsens {
    pub const TM_STATUS_OFF: usize = 0x00a0;
    pub const VALID_BIT: u32 = 1 << 21;
    pub const TEMP_MASK: u32 = 0xfff;

    /// Converts a TSENS v2 `TM_Sn_STATUS` register value to milli-degrees C.
    #[inline]
    pub const fn decode_status(raw: u32) -> Option<i32> {
        if (raw & VALID_BIT) == 0 {
            return None;
        }
        let code = (raw & TEMP_MASK) as i32;
        // Sign-extend 12-bit two's complement deciCelsius value.
        let deci = (code << 20) >> 20;
        let mc = deci * 100;
        if mc < -40_000 || mc > 150_000 {
            None
        } else {
            Some(mc)
        }
    }
}

/// EPSS CPUfreq HW LUT helpers (from YAAP `drivers/cpufreq/qcom-cpufreq-hw.c`).
pub mod epss {
    pub const REG_ENABLE: usize = 0x000;
    pub const REG_FREQ_LUT: usize = 0x100;
    pub const REG_VOLT_LUT: usize = 0x200;
    pub const REG_PERF_STATE: usize = 0x320;
    pub const LUT_MAX_ENTRIES: usize = 40;
    pub const XO_KHZ: u32 = 19_200;
    pub const ALT_KHZ: u32 = 300_000;

    #[inline]
    pub const fn decode_freq_khz(raw: u32) -> u32 {
        let src = (raw >> 30) & 3;
        let lval = raw & 0xff;
        if src != 0 {
            XO_KHZ * lval
        } else {
            ALT_KHZ
        }
    }

    #[inline]
    pub const fn decode_volt_mv(raw: u32) -> u32 {
        raw & 0xfff
    }

    /// Maps a coarse 0..=max_level governor index proportionally into `0..count`.
    #[inline]
    pub const fn scale_index(level: usize, max_level: usize, count: usize) -> usize {
        if count <= 1 || max_level == 0 {
            return 0;
        }
        let clamped = if level > max_level { max_level } else { level };
        (clamped * (count - 1)) / max_level
    }
}

/// Key bit masks from PMK8550 `pon_hlos@1300` and PM8550 `gpio@8800` (GPIO6).
pub mod keys {
    pub const PON_PWRKEY_BIT: u8 = 1 << 7;
    pub const PON_RESIN_BIT: u8 = 1 << 6;
    pub const GPIO_ACTIVE_LOW_BIT: u8 = 1 << 0;

    #[inline]
    pub const fn decode_pon(rt_sts: u8) -> (bool, bool) {
        ((rt_sts & PON_PWRKEY_BIT) != 0, (rt_sts & PON_RESIN_BIT) != 0)
    }

    #[inline]
    pub const fn decode_vol_up(rt_sts: u8) -> bool {
        (rt_sts & GPIO_ACTIVE_LOW_BIT) == 0
    }

    #[inline]
    pub const fn sdam_reason_byte(old: u8, reason: u8) -> u8 {
        (old & !0xfe) | ((reason & 0x7f) << 1)
    }
}

pub mod haptics {
    pub const REG_FAULT_STATUS: u8 = 0x0c;
    pub const REG_EN_CTL: u8 = 0x46;
    pub const REG_VMAX: u8 = 0x48;
    pub const REG_DRV_WF_SEL: u8 = 0x49;
    pub const REG_SPMI_PLAY: u8 = 0x4c;

    pub const EN_ON: u8 = 0x80;
    pub const WF_SINE: u8 = 0x01;
    pub const PLAY_ON: u8 = 0x88; // PLAY_EN | BRAKE_EN | DIRECT
    pub const PLAY_OFF: u8 = 0x00;

    pub const DEFAULT_VMAX_MV: u32 = 2400; // 0x30 (50 mV/LSB)
    pub const MAX_VMAX_MV: u32 = 5000; // safe clamp

    pub fn encode_vmax(mv: u32) -> u8 {
        (mv.min(MAX_VMAX_MV) / 50) as u8
    }

    pub fn is_valid_hv_haptics(ty: u8, sub: u8) -> bool {
        ty == 0x15 && sub == 0x0a
    }
}

#[cfg(not(test))]
mod hw {
    use super::*;

    // Mapped by system/supervisor/supervisor.c in strictly ascending PA order.
    const TSENS_TM: [usize; 3] = [0x0901_0000, 0x0901_1000, 0x0901_2000];
    const TSENS_COUNT: [usize; 3] = [15, 16, 13];

    const SPMI_CORE_HDR: usize = 0x0902_0000; // 0x0c400000 (4 KiB RO)
    const SPMI_CORE_MAP: usize = 0x0902_1000; // 0x0c402000 (4 KiB RO)
    const SPMI_CNFG: usize = 0x0902_3000; // 0x0c42d000 (4 KiB RO)
    const SPMI_OBSRVR: usize = 0x0903_0000; // 0x0c440000 (32 KiB RW, EE 0)
    const SPMI_CHNLS: usize = 0x0940_0000; // 0x0c500000 (4 MiB RW)

    const EPSS_DOM: [usize; 4] = [0x0904_0000, 0x0904_1000, 0x0904_2000, 0x0904_3000];
    pub const DIAG_VA: usize = 0x0905_0000; // shared RO with USB_DIAG at 0x4912e000
    const DIAG_MAGIC: u32 = 0x504f_5752; // "POWR"

    const PPID_PON_HLOS: u16 = spmi_v7::ppid(0, 0x1300);
    const PPID_RTC: u16 = spmi_v7::ppid(0, 0x6100);
    const PPID_SDAM_7100: u16 = spmi_v7::ppid(0, 0x7100);
    const PPID_VOL_UP: u16 = spmi_v7::ppid(1, 0x8d00); // PM8550 GPIO6
    const PPID_HV_HAPTICS: u16 = spmi_v7::ppid(7, 0xf000);

    const PERPH_TYPE: u8 = 0x04;
    const PERPH_SUBTYPE: u8 = 0x05;
    const RT_STS: u8 = 0x10;
    const RTC_READ_OFF: u8 = 0x48;
    const SDAM_RESTART_OFF: u8 = 0x48;
    const REBOOT_REASON_BOOTLOADER: u8 = 0x02;
    const HAP_CFG_EN_CTL: u8 = 0x46;
    const HAP_CFG_SPMI_PLAY: u8 = 0x4c;

    #[inline(always)]
    fn rd32(a: usize) -> u32 {
        unsafe { (a as *const u32).read_volatile() }
    }
    #[inline(always)]
    fn wr32(a: usize, v: u32) {
        unsafe {
            (a as *mut u32).write_volatile(v);
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        }
    }
    #[inline(always)]
    pub fn diag_wr(word: usize, val: u32) {
        unsafe { ((DIAG_VA as *mut u32).add(word)).write_volatile(val) };
    }
    #[inline(always)]
    pub fn diag_rd(word: usize) -> u32 {
        unsafe { ((DIAG_VA as *const u32).add(word)).read_volatile() }
    }

    extern "C" {
        pub fn waffle_power_off();
        pub fn waffle_reboot();
    }

    #[derive(Clone, Copy)]
    pub struct SpMiTable {
        pub ver: u32,
        pub count: u32,
        pub pon: Option<spmi_v7::Entry>,
        pub rtc: Option<spmi_v7::Entry>,
        pub sdam: Option<spmi_v7::Entry>,
        pub vol_up: Option<spmi_v7::Entry>,
        pub hap: Option<spmi_v7::Entry>,
    }

    pub static mut SPMI: SpMiTable = SpMiTable {
        ver: 0,
        count: 0,
        pon: None,
        rtc: None,
        sdam: None,
        vol_up: None,
        hap: None,
    };

    pub fn discover() {
        let ver = rd32(SPMI_CORE_HDR);
        let raw_count = rd32(SPMI_CORE_HDR + 4) & 0x7ff;
        let count = raw_count.min(1024);
        let mut table = SpMiTable {
            ver,
            count,
            pon: None,
            rtc: None,
            sdam: None,
            vol_up: None,
            hap: None,
        };
        if ver >= 0x7000_0000 {
            for apid in 0..count as u16 {
                let Some(ppid) = spmi_v7::parse_apid_map(rd32(SPMI_CORE_MAP + 4 * apid as usize)) else {
                    continue;
                };
                let owner = spmi_v7::parse_owner(rd32(SPMI_CNFG + 4 * apid as usize));
                let entry = spmi_v7::Entry { apid, owner, ppid };
                match ppid {
                    PPID_PON_HLOS => table.pon = Some(entry),
                    PPID_RTC => table.rtc = Some(entry),
                    PPID_SDAM_7100 => table.sdam = Some(entry),
                    PPID_VOL_UP => table.vol_up = Some(entry),
                    PPID_HV_HAPTICS => table.hap = Some(entry),
                    _ => {}
                }
            }
        }
        unsafe { SPMI = table };
        diag_wr(0, DIAG_MAGIC);
        diag_wr(2, ver);
        diag_wr(3, count);
        for (i, e) in [table.pon, table.rtc, table.sdam, table.vol_up, table.hap].into_iter().enumerate() {
            let packed = e.map_or(0xffff, |x| ((x.owner as u32) << 16) | x.apid as u32);
            diag_wr(4 + i, packed);
        }
    }

    pub fn obs_read(entry: spmi_v7::Entry, reg: u8) -> Option<u8> {
        let base = SPMI_OBSRVR + spmi_v7::obs_offset(0, entry.apid);
        if base + 0x20 > SPMI_OBSRVR + 0x8000 {
            return None;
        }
        wr32(base + spmi_v7::CMD_OFF, spmi_v7::fmt_cmd(spmi_v7::OP_EXT_READL, reg, 0));
        for _ in 0..2048 {
            let st = rd32(base + spmi_v7::STATUS_OFF) & spmi_v7::STATUS_MASK;
            if st != 0 {
                return (st == spmi_v7::STATUS_DONE).then(|| rd32(base + spmi_v7::RDATA0_OFF) as u8);
            }
        }
        None
    }

    pub fn chnl_write(entry: spmi_v7::Entry, expected_ppid: u16, reg: u8, byte: u8) -> bool {
        if entry.ppid != expected_ppid || entry.owner != 0 {
            return false;
        }
        let base = SPMI_CHNLS + spmi_v7::chnl_offset(entry.apid);
        if base + 0x20 > SPMI_CHNLS + 0x40_0000 {
            return false;
        }
        wr32(base + spmi_v7::WDATA0_OFF, u32::from(byte));
        wr32(base + spmi_v7::CMD_OFF, spmi_v7::fmt_cmd(spmi_v7::OP_EXT_WRITEL, reg, 0));
        for _ in 0..2048 {
            let st = rd32(base + spmi_v7::STATUS_OFF) & spmi_v7::STATUS_MASK;
            if st != 0 {
                return st == spmi_v7::STATUS_DONE && obs_read(entry, reg) == Some(byte);
            }
        }
        false
    }

    pub fn chnl_write_raw(entry: spmi_v7::Entry, expected_ppid: u16, reg: u8, byte: u8) -> bool {
        if entry.ppid != expected_ppid || entry.owner != 0 {
            return false;
        }
        let base = SPMI_CHNLS + spmi_v7::chnl_offset(entry.apid);
        if base + 0x20 > SPMI_CHNLS + 0x40_0000 {
            return false;
        }
        wr32(base + spmi_v7::WDATA0_OFF, u32::from(byte));
        wr32(base + spmi_v7::CMD_OFF, spmi_v7::fmt_cmd(spmi_v7::OP_EXT_WRITEL, reg, 0));
        for _ in 0..2048 {
            let st = rd32(base + spmi_v7::STATUS_OFF) & spmi_v7::STATUS_MASK;
            if st != 0 {
                return st == spmi_v7::STATUS_DONE;
            }
        }
        false
    }

    pub fn spin_us(us: u64) {
        let freq: u64;
        let start: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack, preserves_flags));
            core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) start, options(nomem, nostack, preserves_flags));
        }
        let wait = (freq.max(1) * us) / 1_000_000;
        loop {
            let now: u64;
            unsafe {
                core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack, preserves_flags));
            }
            if now.wrapping_sub(start) >= wait {
                break;
            }
        }
    }

    pub fn init_haptics() -> (bool, u8, u8) {
        let Some(hap) = (unsafe { SPMI.hap }) else {
            return (false, 0xff, 0);
        };
        if hap.ppid != PPID_HV_HAPTICS || hap.owner != 0 {
            return (false, 0xfe, 0);
        }
        let ty = obs_read(hap, PERPH_TYPE).unwrap_or(0);
        let sub = obs_read(hap, PERPH_SUBTYPE).unwrap_or(0);
        if !haptics::is_valid_hv_haptics(ty, sub) {
            return (false, 0xfd, 0);
        }
        let vmax = haptics::encode_vmax(haptics::DEFAULT_VMAX_MV);
        let ok = chnl_write_raw(hap, PPID_HV_HAPTICS, haptics::REG_SPMI_PLAY, haptics::PLAY_OFF)
            && chnl_write_raw(hap, PPID_HV_HAPTICS, haptics::REG_VMAX, vmax)
            && chnl_write_raw(hap, PPID_HV_HAPTICS, haptics::REG_DRV_WF_SEL, haptics::WF_SINE)
            && chnl_write_raw(hap, PPID_HV_HAPTICS, haptics::REG_EN_CTL, haptics::EN_ON);
        let fault = obs_read(hap, haptics::REG_FAULT_STATUS).unwrap_or(0xff);
        (ok && (fault & 0x07) == 0, fault, vmax)
    }

    pub fn haptics_set(on: bool) -> bool {
        let Some(hap) = (unsafe { SPMI.hap }) else { return false };
        let val = if on { haptics::PLAY_ON } else { haptics::PLAY_OFF };
        chnl_write_raw(hap, PPID_HV_HAPTICS, haptics::REG_SPMI_PLAY, val)
    }

    pub fn haptics_fault() -> u8 {
        let Some(hap) = (unsafe { SPMI.hap }) else { return 0xff };
        obs_read(hap, haptics::REG_FAULT_STATUS).unwrap_or(0xff)
    }

    pub fn read_rtc_epoch() -> Option<u32> {
        let rtc = unsafe { SPMI.rtc }?;
        let read4 = || -> Option<u32> {
            let b0 = obs_read(rtc, RTC_READ_OFF)? as u32;
            let b1 = obs_read(rtc, RTC_READ_OFF + 1)? as u32;
            let b2 = obs_read(rtc, RTC_READ_OFF + 2)? as u32;
            let b3 = obs_read(rtc, RTC_READ_OFF + 3)? as u32;
            Some(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
        };
        for _ in 0..3 {
            let a = read4()?;
            let b = read4()?;
            if a == b {
                return Some(a);
            }
        }
        None
    }

    pub fn set_reboot_bootloader() -> bool {
        let Some(sdam) = (unsafe { SPMI.sdam }) else { return false };
        let Some(old) = obs_read(sdam, SDAM_RESTART_OFF) else { return false };
        let next = keys::sdam_reason_byte(old, REBOOT_REASON_BOOTLOADER);
        chnl_write(sdam, PPID_SDAM_7100, SDAM_RESTART_OFF, next)
    }

    pub fn read_keys() -> (bool, bool, bool) {
        let (pon, vol_up_entry) = unsafe { (SPMI.pon, SPMI.vol_up) };
        let pon_sts = pon.and_then(|e| obs_read(e, RT_STS)).unwrap_or(0);
        let pon_sub = pon.and_then(|e| obs_read(e, PERPH_SUBTYPE)).unwrap_or(0);
        let up_sts = vol_up_entry.and_then(|e| obs_read(e, RT_STS)).unwrap_or(1);
        let (pwr, down) = keys::decode_pon(pon_sts);
        let up = vol_up_entry.is_some() && keys::decode_vol_up(up_sts);
        diag_wr(9, pon_sub as u32 | ((pon_sts as u32) << 8) | ((up_sts as u32) << 16));
        #[cfg(daily_audio)]
        unsafe {
            ((0x0905_4000usize + 20 * 4) as *mut u32)
                .write_volatile(u32::from(up) | (u32::from(down) << 1) | 4);
        }
        (pwr, down, up)
    }

    pub fn probe_aux_diag() {
        if let Some(sdam) = unsafe { SPMI.sdam } {
            if let Some(v) = obs_read(sdam, SDAM_RESTART_OFF) {
                diag_wr(29, v as u32);
            }
        }
        if let Some(hap) = unsafe { SPMI.hap } {
            let ty = obs_read(hap, PERPH_TYPE).unwrap_or(0) as u32;
            let sub = obs_read(hap, PERPH_SUBTYPE).unwrap_or(0) as u32;
            let en = obs_read(hap, HAP_CFG_EN_CTL).unwrap_or(0) as u32;
            let play = obs_read(hap, HAP_CFG_SPMI_PLAY).unwrap_or(0) as u32;
            diag_wr(28, ty | (sub << 8) | (en << 16) | (play << 24));
        }
    }

    pub fn read_tsens_max() -> Option<i32> {
        let mut best: Option<i32> = None;
        let mut valid_total = 0u32;
        for d in 0..3 {
            let mut dom_best: Option<i32> = None;
            for s in 0..TSENS_COUNT[d] {
                let raw = rd32(TSENS_TM[d] + tsens::TM_STATUS_OFF + 4 * s);
                if let Some(mc) = tsens::decode_status(raw) {
                    valid_total += 1;
                    dom_best = Some(dom_best.map_or(mc, |b| b.max(mc)));
                    best = Some(best.map_or(mc, |b| b.max(mc)));
                }
            }
            diag_wr(13 + d, dom_best.unwrap_or(-1) as u32);
        }
        diag_wr(11, best.unwrap_or(-1) as u32);
        diag_wr(12, valid_total);
        best
    }

    #[derive(Clone, Copy)]
    pub struct Domain {
        pub base: usize,
        pub count: usize,
        pub cur: usize,
        pub freqs: [u32; epss::LUT_MAX_ENTRIES],
    }

    pub fn probe_epss() -> [Domain; 4] {
        let mut out = [Domain { base: 0, count: 0, cur: 0, freqs: [0; epss::LUT_MAX_ENTRIES] }; 4];
        for (i, &base) in EPSS_DOM.iter().enumerate() {
            let mut d = Domain { base, count: 0, cur: 0, freqs: [0; epss::LUT_MAX_ENTRIES] };
            let enabled = rd32(base + epss::REG_ENABLE) & 1 != 0;
            if enabled {
                let mut prev = 0u32;
                for idx in 0..epss::LUT_MAX_ENTRIES {
                    let f = epss::decode_freq_khz(rd32(base + epss::REG_FREQ_LUT + 4 * idx));
                    if idx > 0 && f == prev {
                        break;
                    }
                    d.freqs[idx] = f;
                    d.count = idx + 1;
                    prev = f;
                }
                let cur = (rd32(base + epss::REG_PERF_STATE) & 0xff) as usize;
                d.cur = cur.min(d.count.saturating_sub(1));
            }
            let cur_khz = if d.count > 0 { d.freqs[d.cur] } else { 0 };
            let max_khz = if d.count > 0 { d.freqs[d.count - 1] } else { 0 };
            diag_wr(16 + i, ((d.count as u32) << 16) | d.cur as u32);
            diag_wr(20 + i, cur_khz);
            diag_wr(24 + i, max_khz);
            out[i] = d;
        }
        out
    }

    pub fn apply_epss(domains: &mut [Domain; 4], level: usize, max_level: usize) -> bool {
        let mut changed = false;
        for (i, d) in domains.iter_mut().enumerate() {
            if d.count == 0 {
                continue;
            }
            let idx = epss::scale_index(level, max_level, d.count);
            wr32(d.base + epss::REG_PERF_STATE, idx as u32);
            let got = (rd32(d.base + epss::REG_PERF_STATE) & 0xff) as usize;
            if got < d.count {
                d.cur = got;
                diag_wr(16 + i, ((d.count as u32) << 16) | d.cur as u32);
                diag_wr(20 + i, d.freqs[d.cur]);
                changed = true;
            }
        }
        changed
    }

    pub fn bump_hb() {
        let n = diag_rd(1).wrapping_add(1);
        diag_wr(1, n);
    }
}

#[cfg(not(test))]
pub const ZONE: Zone = Zone {
    warm: 75_000,
    hot: 85_000,
    critical: 105_000,
    hysteresis: 5_000,
};

#[cfg(not(test))]
static OPPS: [Opp; 4] = [
    Opp { khz: 600_000, uv: 650_000 },
    Opp { khz: 1_500_000, uv: 750_000 },
    Opp { khz: 2_300_000, uv: 850_000 },
    Opp { khz: 3_148_800, uv: 950_000 },
];

#[cfg(not(test))]
pub fn battery_percent() -> i32 {
    adsp::battery_percent()
}

#[cfg(not(test))]
pub fn read() -> Message {
    hw::bump_hb();
    adsp::battery_reading_full().map_or_else(
        || Message::error(OFFLINE),
        |(soc, mv, ma)| Message::result(soc).with_arg(mv).with_battery_current(Some(ma)),
    )
}

#[cfg(all(not(test), daily_audio))]
#[inline]
fn publish_audio_keys(up: bool, down: bool) {
    // Shared AUDIO_CTRL[20] (0x0905_4050): bit 2 = valid, bit 0 = VolUp, bit 1 = VolDown.
    let v = 4u32 | u32::from(up) | (u32::from(down) << 1);
    unsafe { ((0x0905_4000usize + 20 * 4) as *mut u32).write_volatile(v) };
}

#[cfg(not(test))]
pub fn key() -> Message {
    hw::bump_hb();
    let (pwr, down, up) = hw::read_keys();
    #[cfg(daily_audio)]
    publish_audio_keys(up, down);
    let bits = u32::from(pwr) | (u32::from(down) << 1) | (u32::from(up) << 2);
    Message::result(u32::from(pwr)).with_arg(bits)
}

#[cfg(not(test))]
pub fn command(value: u32) -> Message {
    match value {
        0 | 1 => Message::result(value),
        2 => {
            unsafe { hw::waffle_power_off() };
            Message::error(OFFLINE)
        }
        3 => {
            unsafe { hw::waffle_reboot() };
            Message::error(OFFLINE)
        }
        _ => Message::error(INVALID),
    }
}

#[cfg(not(test))]
#[allow(dead_code)]
pub fn prepare_bootloader() -> Message {
    if hw::set_reboot_bootloader() {
        Message::result(1)
    } else {
        Message::error(OFFLINE)
    }
}

#[cfg(not(test))]
pub fn radio_rails(_: bool) -> Message {
    Message::error(OFFLINE)
}

#[cfg(not(test))]
pub struct WaffleMotor {
    pub ready: bool,
    pub player: crate::process::motor::Player,
    pub plays: u32,
    pub fault: u8,
    pub vmax_reg: u8,
    pub stuck: u8,
}

#[cfg(not(test))]
impl WaffleMotor {
    fn write_diag(&self) {
        hw::diag_wr(32, u32::from(self.ready));
        hw::diag_wr(33, self.plays);
        hw::diag_wr(34, u32::from(self.fault));
        hw::diag_wr(35, u32::from(self.vmax_reg));
    }

    fn set(&mut self, on: bool) {
        if !self.ready {
            return;
        }
        if hw::haptics_set(on) {
            if on {
                self.plays = self.plays.wrapping_add(1);
            } else {
                self.stuck = 0;
            }
        } else if !on {
            self.stuck = 1;
        }
        self.fault = hw::haptics_fault();
        self.write_diag();
    }
}

#[cfg(not(test))]
pub struct Hardware {
    domains: [hw::Domain; 4],
    cur_level: usize,
    motor: WaffleMotor,
}

#[cfg(not(test))]
impl Hardware {
    pub fn start() -> Self {
        hw::discover();
        hw::probe_aux_diag();
        if let Some(ep) = hw::read_rtc_epoch() {
            hw::diag_wr(10, ep);
        }
        let _ = hw::read_tsens_max();
        let _ = hw::read_keys();
        hw::diag_wr(31, battery_percent() as u32);
        adsp::init();
        let domains = hw::probe_epss();
        hw::diag_wr(30, 2);

        let (ready, fault, vmax_reg) = hw::init_haptics();
        let mut motor = WaffleMotor {
            ready,
            player: crate::process::motor::Player::new(),
            plays: 0,
            fault,
            vmax_reg,
            stuck: 0,
        };
        if motor.ready {
            // Single crisp 12 ms startup confirmation tick.
            motor.set(true);
            hw::spin_us(12_000);
            motor.set(false);
        } else {
            motor.write_diag();
        }
        Self { domains, cur_level: 2, motor }
    }

    pub fn start_point(&self) -> usize {
        self.cur_level
    }

    pub fn haptic(&mut self, count: u32, data: &[u8], now_us: u64, live: bool) -> Message {
        if self.motor.ready {
            if let Some(p) = crate::process::motor::Pattern::decode(count, data).map(|p| p.rendered(crate::process::motor::Render::EXACT)) {
                if live {
                    let on = self.motor.player.start(p, now_us);
                    self.motor.set(on);
                } else {
                    let mut left = crate::process::motor::SYNC_MAX_MS * 1000;
                    for (i, &ms) in p.steps().iter().enumerate() {
                        if left == 0 { break; }
                        let us = (u32::from(ms) * 1000).min(left);
                        self.motor.set(i & 1 == 0);
                        hw::spin_us(u64::from(us));
                        left -= us;
                    }
                    self.motor.set(false);
                }
            }
        }
        key()
    }

    pub fn motor_tick(&mut self, now_us: u64) {
        if let Some(on) = self.motor.player.advance(now_us) {
            self.motor.set(on);
        }
        if self.motor.stuck > 0 {
            self.motor.set(false);
        }
    }

    pub fn motor_wake_ms(&self, now_us: u64) -> Option<u64> {
        self.motor.player.wake_in_ms(now_us).or((self.motor.stuck > 0).then_some(5))
    }

    pub fn motor_playing(&self) -> bool {
        self.motor.player.playing()
    }

    pub fn adsp_tick(&mut self, now_ms: u64) {
        adsp::poll(now_ms);
        #[cfg(daily_audio)]
        {
            static mut LAST_KEY_MS: u64 = 0;
            if now_ms.wrapping_sub(unsafe { LAST_KEY_MS }) >= 20 {
                unsafe { LAST_KEY_MS = now_ms };
                let (_, down, up) = hw::read_keys();
                publish_audio_keys(up, down);
            }
        }
    }

    pub fn adsp_wake_ms(&self) -> Option<u64> {
        adsp::wake_ms()
    }

    pub fn motor_status(&self) -> Message {
        let mut r = Message::result(u32::from(self.motor.ready));
        r.arg = self.motor.plays;
        r.data[0] = self.motor.fault;
        r.data[1] = self.motor.vmax_reg;
        r.data[2] = self.motor.stuck;
        r
    }

    pub fn motor_table(&self) -> Message {
        let mut r = Message::result(0x7001_0000);
        r.arg = 0x7f0 | (0x24f << 16);
        r
    }
}

#[cfg(not(test))]
impl Board for Hardware {
    fn temperature(&mut self) -> Reading {
        hw::bump_hb();
        match hw::read_tsens_max() {
            Some(mc) => Reading::Ok(mc),
            None => Reading::Absent,
        }
    }

    fn charge(&mut self, _battery_mc: Option<i32>, now: u64) -> [u32; 2] {
        adsp::poll(now);
        if let Some(ep) = hw::read_rtc_epoch() {
            hw::diag_wr(10, ep);
        }
        adsp::charge_words()
    }

    fn load_percent(&mut self) -> Option<u32> {
        None
    }

    fn opps(&self) -> &'static [Opp] {
        &OPPS
    }

    fn apply(&mut self, step: DvfsStep) -> bool {
        let level = match step {
            DvfsStep::Frequency(khz) => match OPPS.iter().position(|o| o.khz == khz) {
                Some(i) => i,
                None => return false,
            },
            DvfsStep::Voltage(_) => return true,
        };
        if level >= OPPS.len() {
            return false;
        }
        let ok = hw::apply_epss(&mut self.domains, level, OPPS.len() - 1);
        if ok {
            self.cur_level = level;
            hw::diag_wr(30, level as u32);
        }
        ok
    }

    fn power(&mut self, value: u32) -> bool {
        command(value).op == OK
    }

    fn screen_peripherals(&mut self, _: bool) {}

    fn publish(&mut self, _: &Snapshot) {}

    fn accel_sample(&mut self) -> Option<crate::process::policy::AccelSample> {
        adsp::accel_sample()
    }
}

#[cfg(all(not(test), daily_audio))]
pub fn speakers(enable: bool) -> Message {
    if tfa9874::set_speakers(enable) {
        Message::result(1)
    } else {
        Message::error(OFFLINE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spmi_v7_decoding_and_offsets() {
        assert_eq!(spmi_v7::ppid(0, 0x1300), 0x013);
        assert_eq!(spmi_v7::ppid(1, 0x8d00), 0x18d);
        assert_eq!(spmi_v7::ppid(7, 0xf000), 0x7f0);
        assert_eq!(spmi_v7::parse_apid_map(0), None);
        assert_eq!(spmi_v7::parse_apid_map((0x013 << 8) | (1 << 24)), Some(0x013));
        assert_eq!(spmi_v7::parse_owner(0x10), 0);
        assert_eq!(spmi_v7::parse_owner(0x13), 3);
        assert_eq!(spmi_v7::obs_offset(0, 5), 0xa0);
        assert_eq!(spmi_v7::obs_offset(1, 2), 0x8040);
        assert_eq!(spmi_v7::chnl_offset(7), 0x7000);
        assert_eq!(spmi_v7::fmt_cmd(spmi_v7::OP_EXT_READL, 0x10, 0), (1 << 27) | (0x10 << 4));
    }

    #[test]
    fn tsens_v2_sign_and_validity() {
        assert_eq!(tsens::decode_status(654), None); // VALID bit missing
        assert_eq!(tsens::decode_status(tsens::VALID_BIT | 654), Some(65_400));
        // Negative deciCelsius: -15.2 C = -152 -> 12-bit two's complement
        let neg = ((-152i32) as u32) & 0xfff;
        assert_eq!(tsens::decode_status(tsens::VALID_BIT | neg), Some(-15_200));
        // Out-of-range rejected
        assert_eq!(tsens::decode_status(tsens::VALID_BIT | 2000), None);
    }

    #[test]
    fn epss_lut_decode_and_scaling() {
        assert_eq!(epss::decode_freq_khz((1 << 30) | 118), 2_265_600);
        assert_eq!(epss::decode_freq_khz((1 << 30) | 164), 3_148_800);
        assert_eq!(epss::decode_freq_khz(0), 300_000);
        assert_eq!(epss::decode_volt_mv(0x10000 | 748), 748);
        assert_eq!(epss::scale_index(0, 3, 18), 0);
        assert_eq!(epss::scale_index(3, 3, 18), 17);
        assert_eq!(epss::scale_index(1, 3, 31), 10);
        assert_eq!(epss::scale_index(2, 3, 31), 20);
        assert_eq!(epss::scale_index(5, 3, 18), 17);
    }

    #[test]
    fn keys_and_sdam_reason() {
        assert_eq!(keys::decode_pon(0x00), (false, false));
        assert_eq!(keys::decode_pon(0x80), (true, false));
        assert_eq!(keys::decode_pon(0x40), (false, true));
        assert_eq!(keys::decode_pon(0xc0), (true, true));
        assert!(keys::decode_vol_up(0));
        assert!(!keys::decode_vol_up(1));
        assert_eq!(keys::sdam_reason_byte(0x01, 0x02), 0x05);
        assert_eq!(keys::sdam_reason_byte(0xfe, 0x02), 0x04);
    }

    #[test]
    fn haptics_vmax_and_identity() {
        assert_eq!(haptics::encode_vmax(0), 0);
        assert_eq!(haptics::encode_vmax(2400), 0x30);
        assert_eq!(haptics::encode_vmax(5000), 0x64);
        assert_eq!(haptics::encode_vmax(9999), 0x64); // clamped <= 5000 mV
        assert!(haptics::is_valid_hv_haptics(0x15, 0x0a));
        assert!(!haptics::is_valid_hv_haptics(0x15, 0x09));
        assert!(!haptics::is_valid_hv_haptics(0x10, 0x0a));
        assert_eq!(haptics::PLAY_ON, 0x88);
        assert_eq!(haptics::PLAY_OFF, 0x00);
    }
}
