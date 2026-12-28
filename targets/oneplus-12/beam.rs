//! OnePlus 12 (SM8650 / "waffle") CMD-mode display beam tracker.
//!
//! Reads MDSS INTF_1 (PA `0x0ae3_6000`) strictly read-only.
//! M5PR verified on PJD110 that while `TIMING_ENGINE_EN (+0x00)` reads 0 in
//! command mode, `FRAME_COUNT (+0xac)` and `LINE_COUNT (+0xb0)` run live at
//! ~120.7 Hz (~452 lines/ms, ~3745 total lines/frame across 3168 active rows).
//!
//! Self-calibrates via a 14 ms burst (>= 1 full 8.285 ms wrap) followed by
//! three confirmation reads 100 ms..1 s later within 25,000 ppm (2.5%).
//! Scales hardware lines to VioletOS's virtual 1600-row coordinate space.
#![allow(dead_code)]

pub const PAGE_PA: u32 = 0x0ae3_6000;
pub const HW_ACTIVE_ROWS: u32 = 3168;
pub const VIRT_ACTIVE_ROWS: u32 = 1600;

pub const REG_TIMING_EN: usize = 0x000;
pub const REG_CONFIG: usize = 0x004;
pub const REG_FRAME_COUNT: usize = 0x0ac;
pub const REG_LINE_COUNT: usize = 0x0b0;

pub const BURST_NS: u64 = 22_000_000;
pub const BURST_MAX_GAP_NS: u64 = 500_000;
pub const CONFIRM_MIN_NS: u64 = 100_000_000;
pub const CONFIRM_MAX_NS: u64 = 1_000_000_000;
pub const CONFIRM_GAP_NS: u64 = 40_000_000;
pub const CONFIRM_PPM: u64 = 25_000;
pub const CONFIRMS_NEEDED: u32 = 3;
pub const STALLED_NS: u64 = 5_000_000;
pub const RETRY_NS: u64 = 1_000_000_000;
const MAX_TRIES: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Stuck { line: u32 },
    VtotalRange { vtotal: u32 },
    RateRange { period_ns: u64 },
    Drift { ppm: u64, burst_ps: u64, meas_ps: u64, vtotal: u32 },
    Clock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Calib {
    pub t0: u64,
    pub f0: u32,
    pub l0: u32,
    pub vtotal: u32,
    pub line_ps: u64,
    pub lines: u64,
    pub samples: u32,
    pub wraps: u32,
    pub frames_moved: bool,
}

impl Calib {
    pub fn period_ns(&self) -> u64 {
        self.vtotal as u64 * self.line_ps / 1000
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pos {
    pub line: u32,
    pub vtotal: u32,
    pub hw_line: u32,
    pub hw_vtotal: u32,
    pub period_ns: u64,
    pub frame_start: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Nothing,
    On { calib: Calib },
    Off(Refused),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Unprobed { tries: u8, next_ns: u64 },
    Probing { c: Calib, line_ps: u64, good: u32, last_good_ns: u64 },
    On { vtotal: u32, line_ps: u64, period_ns: u64, last_hw: u32, moved_ns: u64 },
    Off,
}

#[inline]
pub fn scale_vtotal(hw_vtotal: u32) -> u32 {
    ((hw_vtotal as u64 * VIRT_ACTIVE_ROWS as u64) / HW_ACTIVE_ROWS as u64).max(VIRT_ACTIVE_ROWS as u64 + 1) as u32
}

#[inline]
pub fn scale_line(hw_line: u32, hw_vtotal: u32) -> u32 {
    ((hw_line.min(hw_vtotal) as u64 * VIRT_ACTIVE_ROWS as u64) / HW_ACTIVE_ROWS as u64) as u32
}

#[derive(Clone, Copy, Debug)]
pub struct WaffleScanner {
    state: State,
    pub config: u32,
    pub timing_en: u32,
}

impl WaffleScanner {
    pub const fn new() -> Self {
        Self {
            state: State::Unprobed { tries: 0, next_ns: 0 },
            config: 0,
            timing_en: 0,
        }
    }

    pub fn on(&self) -> bool {
        matches!(self.state, State::On { .. })
    }

    pub fn probing(&self) -> bool {
        !matches!(self.state, State::On { .. } | State::Off)
    }

    fn burst(r: &mut impl FnMut(usize) -> u32, now: &mut impl FnMut() -> u64) -> Result<Calib, Refused> {
        let t0 = now();
        let f0 = r(REG_FRAME_COUNT);
        let l0 = r(REG_LINE_COUNT);
        let mut prev_t = t0;
        let mut prev_f = f0;
        let mut prev_l = l0;
        let mut max_line = l0;
        let mut mono_dt = 0u64;
        let mut mono_lines = 0u64;
        let mut line_wraps = 0u32;
        let mut frame_edges = 0u32;
        let mut edge0: Option<(u64, u32, u32)> = None;
        let mut edge1: Option<(u64, u32, u32)> = None;
        let mut samples = 1u32;
        let deadline = t0.saturating_add(BURST_NS * 3);

        loop {
            let a = now();
            let cur_f = r(REG_FRAME_COUNT);
            let cur_l = r(REG_LINE_COUNT);
            let b = now();
            let t = a.saturating_add(b.saturating_sub(a) / 2);
            let dt_step = t.saturating_sub(prev_t);
            samples = samples.saturating_add(1);

            if cur_l > max_line {
                max_line = cur_l;
            }
            if cur_f == prev_f && cur_l >= prev_l && dt_step <= BURST_MAX_GAP_NS {
                mono_dt = mono_dt.saturating_add(dt_step);
                mono_lines = mono_lines.saturating_add((cur_l - prev_l) as u64);
            } else if prev_l > cur_l.saturating_add(1000) {
                line_wraps = line_wraps.saturating_add(1);
            }
            if cur_f.wrapping_sub(prev_f) == 1 && cur_l < 1000 && dt_step <= 150_000 {
                if edge0.is_none() {
                    edge0 = Some((t, cur_f, cur_l));
                }
                edge1 = Some((t, cur_f, cur_l));
                frame_edges = frame_edges.saturating_add(1);
            }

            prev_t = t;
            prev_f = cur_f;
            prev_l = cur_l;

            if t.saturating_sub(t0) >= BURST_NS {
                break;
            }
            if t >= deadline || samples >= 4_000_000 {
                if t.saturating_sub(t0) >= BURST_NS / 2 {
                    break;
                }
                return Err(Refused::Clock);
            }
        }

        if (line_wraps == 0 && frame_edges == 0) || mono_lines < 1000 || mono_dt == 0 {
            return Err(Refused::Stuck { line: l0 });
        }
        let line_ps = (mono_dt as u128 * 1000 / mono_lines as u128) as u64;
        if line_ps == 0 {
            return Err(Refused::Clock);
        }
        let vtotal = if let (Some((t_a, f_a, _)), Some((t_b, f_b, _))) = (edge0, edge1) {
            if frame_edges >= 2 && f_b != f_a {
                let df = f_b.wrapping_sub(f_a) as u64;
                let period_ns = t_b.saturating_sub(t_a) / df;
                let est_vtotal = ((period_ns as u128 * 1000 + (line_ps as u128 / 2)) / line_ps as u128) as u32;
                est_vtotal.max(max_line.saturating_add(1))
            } else {
                max_line.saturating_add(1)
            }
        } else {
            max_line.saturating_add(1)
        };
        if !(HW_ACTIVE_ROWS..=4500).contains(&vtotal) {
            return Err(Refused::VtotalRange { vtotal });
        }
        let period_ns = vtotal as u64 * line_ps / 1000;
        if !(6_000_000..=18_000_000).contains(&period_ns) {
            return Err(Refused::RateRange { period_ns });
        }
        let f1 = r(REG_FRAME_COUNT);
        let (anchor_t, anchor_f, anchor_l) = edge0.unwrap_or((t0, f0, l0));
        Ok(Calib {
            t0: anchor_t,
            f0: anchor_f,
            l0: anchor_l,
            vtotal,
            line_ps,
            lines: mono_lines,
            samples,
            wraps: line_wraps.max(frame_edges),
            frames_moved: f1 != f0,
        })
    }

    fn check_confirm(c: &Calib, t: u64, f: u32, raw: u32) -> Result<Option<u64>, Refused> {
        let dt = t.saturating_sub(c.t0);
        if dt < CONFIRM_MIN_NS {
            return Ok(None);
        }
        if dt > CONFIRM_MAX_NS {
            return Err(Refused::Clock);
        }
        let vt = c.vtotal as i64;
        let raw_i = raw.min(c.vtotal) as i64;
        let lines = if c.frames_moved && f != c.f0 {
            let df = f.wrapping_sub(c.f0) as i64;
            df * vt + raw_i - c.l0 as i64
        } else {
            let expected = (dt as u128 * 1000 / c.line_ps.max(1) as u128) as i64;
            let x = expected + c.l0 as i64 - raw_i;
            let k = (x + vt / 2).div_euclid(vt);
            k * vt + raw_i - c.l0 as i64
        };
        if lines <= 0 {
            return Err(Refused::Drift {
                ppm: 1_000_000,
                burst_ps: c.line_ps,
                meas_ps: 0,
                vtotal: c.vtotal,
            });
        }
        let measured_ps = (dt as u128 * 1000 / lines as u128) as u64;
        let ppm = measured_ps.abs_diff(c.line_ps) * 1_000_000 / c.line_ps.max(1);
        if ppm > CONFIRM_PPM {
            Err(Refused::Drift {
                ppm,
                burst_ps: c.line_ps,
                meas_ps: measured_ps,
                vtotal: c.vtotal,
            })
        } else {
            Ok(Some(measured_ps))
        }
    }

    pub fn step(&mut self, r: &mut impl FnMut(usize) -> u32, now: &mut impl FnMut() -> u64) -> (Option<Pos>, Event) {
        match self.state {
            State::Off => (None, Event::Nothing),
            State::Unprobed { tries, next_ns } => {
                let t = now();
                if t < next_ns {
                    return (None, Event::Nothing);
                }
                self.timing_en = r(REG_TIMING_EN);
                self.config = r(REG_CONFIG);
                match Self::burst(r, now) {
                    Ok(c) => {
                        self.state = State::Probing { c, line_ps: c.line_ps, good: 0, last_good_ns: c.t0 };
                        (None, Event::Nothing)
                    }
                    Err(Refused::Clock) if tries + 1 < MAX_TRIES => {
                        self.state = State::Unprobed { tries: tries + 1, next_ns: t.saturating_add(RETRY_NS) };
                        (None, Event::Nothing)
                    }
                    Err(why) => {
                        self.state = State::Off;
                        (None, Event::Off(why))
                    }
                }
            }
            State::Probing { mut c, mut line_ps, mut good, mut last_good_ns } => {
                let t = now();
                let f = r(REG_FRAME_COUNT);
                let raw = r(REG_LINE_COUNT);
                if good > 0 && t.saturating_sub(last_good_ns) < CONFIRM_GAP_NS {
                    return (None, Event::Nothing);
                }
                match Self::check_confirm(&c, t, f, raw) {
                    Ok(None) => (None, Event::Nothing),
                    Ok(Some(measured_ps)) => {
                        good += 1;
                        line_ps = measured_ps;
                        last_good_ns = t;
                        if good >= CONFIRMS_NEEDED {
                            c.line_ps = line_ps;
                            let period_ns = c.period_ns();
                            self.state = State::On {
                                vtotal: c.vtotal,
                                line_ps,
                                period_ns,
                                last_hw: raw,
                                moved_ns: t,
                            };
                            let pos = Pos {
                                line: scale_line(raw, c.vtotal),
                                vtotal: scale_vtotal(c.vtotal),
                                hw_line: raw,
                                hw_vtotal: c.vtotal,
                                period_ns,
                                frame_start: t.saturating_sub(raw.min(c.vtotal) as u64 * line_ps / 1000),
                            };
                            (Some(pos), Event::On { calib: c })
                        } else {
                            self.state = State::Probing { c, line_ps, good, last_good_ns };
                            (None, Event::Nothing)
                        }
                    }
                    Err(Refused::Clock) => {
                        // Too late after burst: retry burst cleanly once.
                        self.state = State::Unprobed { tries: 0, next_ns: t };
                        (None, Event::Nothing)
                    }
                    Err(why) => {
                        self.state = State::Off;
                        (None, Event::Off(why))
                    }
                }
            }
            State::On { vtotal, line_ps, period_ns, last_hw, moved_ns } => {
                let t = now();
                let raw = r(REG_LINE_COUNT);
                if raw > vtotal.saturating_add(64) {
                    return (None, Event::Nothing);
                }
                let new_moved = if raw != last_hw { t } else { moved_ns };
                self.state = State::On { vtotal, line_ps, period_ns, last_hw: raw, moved_ns: new_moved };
                if t.saturating_sub(new_moved) >= STALLED_NS {
                    return (None, Event::Nothing);
                }
                let clamped = raw.min(vtotal);
                let pos = Pos {
                    line: scale_line(clamped, vtotal),
                    vtotal: scale_vtotal(vtotal),
                    hw_line: clamped,
                    hw_vtotal: vtotal,
                    period_ns,
                    frame_start: t.saturating_sub(clamped as u64 * line_ps / 1000),
                };
                (Some(pos), Event::Nothing)
            }
        }
    }
}

/// OnePlus 12 (SM8650) DSI0 (`0x0ae9_4000`, DSI 6G v2.8) register offsets
/// from YAAP `dsi_ctrl_reg.h` for zero-DMA TPG-FIFO DCS `0x51` (WRDISBV) backlight.
pub const DSI0_PA: u32 = 0x0ae9_4000;
pub const DSI_HW_VERSION: usize = 0x0000;
pub const DSI_CTRL: usize = 0x0004;
pub const DSI_STATUS: usize = 0x0008;
pub const DSI_COMMAND_MODE_DMA_CTRL: usize = 0x003c;
pub const DSI_DMA_CMD_LENGTH: usize = 0x004c;
pub const DSI_ACK_ERR_STATUS: usize = 0x0068;
pub const DSI_TRIG_CTRL: usize = 0x0084;
pub const DSI_CMD_MODE_DMA_SW_TRIGGER: usize = 0x0090;
pub const DSI_INT_CTRL: usize = 0x0110;
pub const DSI_TEST_PATTERN_GEN_CTRL: usize = 0x015c;
pub const DSI_TEST_PATTERN_GEN_CMD_DMA_INIT_VAL: usize = 0x017c;
pub const DSI_TPG_DMA_FIFO_RESET: usize = 0x01ec;

/// AA545 P 3 A0005 OLED panel backlight bounds from live PJD110 DT & dmesg:
/// `qcom,mdss-dsi-bl-min-level = 1`, `brightness_normal_max_level = 3332 (0x0d04)`,
/// `qcom,mdss-dsi-bl-inverted-dbv` (MSB first).
pub const AA545_BL_MIN: u32 = 1;
pub const AA545_BL_NORMAL_MAX: u32 = 3332;

/// Maps brightness percentage `0..=100` to AA545 DBV (`0` = OLED off, `1..=3332`).
#[inline]
pub const fn aa545_bl_level(percent: u32) -> u32 {
    if percent == 0 {
        0
    } else {
        let p = if percent > 100 { 100 } else { percent };
        let lvl = AA545_BL_MIN + (p * (AA545_BL_NORMAL_MAX - AA545_BL_MIN) + 50) / 100;
        if lvl > AA545_BL_NORMAL_MAX {
            AA545_BL_NORMAL_MAX
        } else {
            lvl
        }
    }
}

/// Builds the 2-dword MSM embedded-mode DSI packet for DCS Long Write (`0x39`)
/// `0x51` (WRDISBV) with 2-byte big-endian DBV (`bl_inverted_dbv`).
#[inline]
pub const fn dcs_wrdisbv_packet(lvl: u32) -> [u32; 2] {
    let w0 = 3u32 | (0x39u32 << 16) | (0xc0u32 << 24);
    let hi = (lvl >> 8) & 0xff;
    let lo = lvl & 0xff;
    let w1 = 0x51u32 | (hi << 8) | (lo << 16) | (0xffu32 << 24);
    [w0, w1]
}

/// Pure register-level SM8650 DSI0 TPG-FIFO DCS `0x51` transfer (zero DMA / zero SMMU).
/// Matches YAAP `dsi_ctrl_hw_cmn_kickoff_fifo_command` + `dsi_ctrl_hw_cmn_reset_cmd_fifo`.
/// Returns `lvl | (sent << 12) | (done << 13) | (ack << 16)`.
pub fn dsi_fifo_send_dcs_brightness(
    percent: u32,
    r: &mut impl FnMut(usize) -> u32,
    w: &mut impl FnMut(usize, u32),
) -> u32 {
    let ver = r(DSI_HW_VERSION);
    let ctrl = r(DSI_CTRL);
    if ver == 0 || ver == 0xffff_ffff || (ctrl & 1) == 0 {
        return 0;
    }
    // Wait briefly for CMD_MODE_ENGINE_BUSY | CMD_MODE_DMA_BUSY | CMD_MODE_MDP_BUSY to clear.
    let mut idle = false;
    for _ in 0..100_000 {
        if (r(DSI_STATUS) & 0x7) == 0 {
            idle = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !idle {
        return (aa545_bl_level(percent) & 0xfff) | (0xeeee << 16);
    }

    let lvl = aa545_bl_level(percent);
    let [w0, w1] = dcs_wrdisbv_packet(lvl);

    let trig = r(DSI_TRIG_CTRL);
    let dma = r(DSI_COMMAND_MODE_DMA_CTRL);
    let ic = r(DSI_INT_CTRL);

    // Clear stale CMD_MODE_DMA_DONE (bit 0) while preserving interrupt enable bits.
    w(DSI_INT_CTRL, (ic & 0x0222_0202) | 1);
    // Ensure controller + command mode engine enabled.
    w(DSI_CTRL, ctrl | (1 << 2) | 1);
    // Software DMA trigger (bits 2:0 = 4), keeping MDP trigger (bits 6:4) and TE (bit 31).
    w(DSI_TRIG_CTRL, (trig & !7) | 4);
    // Reset TPG DMA FIFO cleanly before loading.
    w(DSI_TEST_PATTERN_GEN_CTRL, 0);
    w(DSI_TPG_DMA_FIFO_RESET, 1);
    let _ = r(DSI_TPG_DMA_FIFO_RESET);
    w(DSI_TPG_DMA_FIFO_RESET, 0);
    // Select CMD_DMA_TPG_EN (bit 1) | TPG_DMA_FIFO_MODE (bit 2) | custom FIFO pattern (3 << 16).
    w(DSI_TEST_PATTERN_GEN_CTRL, (1 << 1) | (1 << 2) | (3 << 16));
    // Load the 2-dword embedded packet (even dword count, no trailing 0 dword needed).
    w(DSI_TEST_PATTERN_GEN_CMD_DMA_INIT_VAL, w0);
    w(DSI_TEST_PATTERN_GEN_CMD_DMA_INIT_VAL, w1);
    // Embedded mode (bit 28), master (bit 30), high-speed (bit 26 = 0), no broadcast (bit 31 = 0).
    let dma_cfg = (dma & !((1 << 31) | (1 << 26) | (1 << 29) | (1 << 24))) | (1 << 30) | (1 << 28);
    w(DSI_COMMAND_MODE_DMA_CTRL, dma_cfg);
    w(DSI_DMA_CMD_LENGTH, 8);
    w(DSI_CMD_MODE_DMA_SW_TRIGGER, 1);

    let mut done = false;
    for _ in 0..80_000 {
        if (r(DSI_INT_CTRL) & 1) != 0 {
            done = true;
            break;
        }
        core::hint::spin_loop();
    }
    let ack = r(DSI_ACK_ERR_STATUS);
    let ic2 = r(DSI_INT_CTRL);
    w(DSI_INT_CTRL, (ic2 & 0x0222_0202) | 1);
    // Disable TPG and reset FIFO so MDP/controller returns to clean bootloader state.
    w(DSI_TEST_PATTERN_GEN_CTRL, 0);
    w(DSI_TPG_DMA_FIFO_RESET, 1);
    let _ = r(DSI_TPG_DMA_FIFO_RESET);
    w(DSI_TPG_DMA_FIFO_RESET, 0);
    w(DSI_COMMAND_MODE_DMA_CTRL, dma);
    w(DSI_TRIG_CTRL, trig);
    w(DSI_CTRL, ctrl);

    (lvl & 0xfff) | (1 << 12) | (u32::from(done) << 13) | ((ack & 0xffff) << 16)
}

/// Live MMIO wrapper for `services/display/process.rs` on OnePlus 12 (`WAFFLE_DSI0`).
pub fn dcs_brightness(dsi0_base: usize, percent: u32) -> u32 {
    let mut r = |off: usize| unsafe { ((dsi0_base + off) as *const u32).read_volatile() };
    let mut w = |off: usize, val: u32| unsafe {
        ((dsi0_base + off) as *mut u32).write_volatile(val);
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    };
    dsi_fifo_send_dcs_brightness(percent, &mut r, &mut w)
}

/// Read-only live diagnostic snapshot of `DSI0` (`HW_VERSION`, `CTRL`, `STATUS`).
pub fn dsi_diag(dsi0_base: usize) -> (u32, u32, u32) {
    unsafe {
        (
            ((dsi0_base + DSI_HW_VERSION) as *const u32).read_volatile(),
            ((dsi0_base + DSI_CTRL) as *const u32).read_volatile(),
            ((dsi0_base + DSI_STATUS) as *const u32).read_volatile(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aa545_brightness_scaling_and_packet() {
        assert_eq!(aa545_bl_level(0), 0);
        assert_eq!(aa545_bl_level(1), 34);
        assert_eq!(aa545_bl_level(50), 1667);
        assert_eq!(aa545_bl_level(100), AA545_BL_NORMAL_MAX);
        assert_eq!(aa545_bl_level(250), AA545_BL_NORMAL_MAX);
        assert_eq!(dcs_wrdisbv_packet(0x0599), [0xc039_0003, 0xff99_0551]);
        assert_eq!(dcs_wrdisbv_packet(0x0000), [0xc039_0003, 0xff00_0051]);
    }

    #[test]
    fn dsi_fifo_dcs_brightness_writes_and_restores() {
        use core::cell::Cell;
        let ctrl = Cell::new(0x0000_01f5u32);
        let trig = Cell::new(0x8000_0040u32);
        let dma = Cell::new(0x4000_0000u32);
        let int_ctrl = Cell::new(0x0002_0000u32);
        let tpg = Cell::new(0u32);
        let len = Cell::new(0u32);
        let fifo = [Cell::new(0u32), Cell::new(0u32), Cell::new(0u32), Cell::new(0u32)];
        let fifo_n = Cell::new(0usize);
        let triggered = Cell::new(false);
        let mut r = |off: usize| -> u32 {
            match off {
                DSI_HW_VERSION => 0x2008_0000,
                DSI_CTRL => ctrl.get(),
                DSI_STATUS => 0,
                DSI_TRIG_CTRL => trig.get(),
                DSI_COMMAND_MODE_DMA_CTRL => dma.get(),
                DSI_INT_CTRL => int_ctrl.get(),
                DSI_ACK_ERR_STATUS => 0,
                DSI_TPG_DMA_FIFO_RESET => 0,
                _ => 0,
            }
        };
        let mut w = |off: usize, val: u32| match off {
            DSI_CTRL => ctrl.set(val),
            DSI_TRIG_CTRL => trig.set(val),
            DSI_COMMAND_MODE_DMA_CTRL => dma.set(val),
            DSI_INT_CTRL => {
                let mut cur = int_ctrl.get();
                if val & 1 != 0 {
                    cur &= !1;
                }
                int_ctrl.set((cur & 1) | (val & 0x0222_0202));
            }
            DSI_TEST_PATTERN_GEN_CTRL => tpg.set(val),
            DSI_TEST_PATTERN_GEN_CMD_DMA_INIT_VAL => {
                let idx = fifo_n.get();
                fifo[idx].set(val);
                fifo_n.set(idx + 1);
            }
            DSI_DMA_CMD_LENGTH => len.set(val),
            DSI_CMD_MODE_DMA_SW_TRIGGER => {
                assert_eq!(val, 1);
                assert_eq!(tpg.get(), 0x0003_0006);
                assert_eq!(len.get(), 8);
                assert_eq!(fifo_n.get(), 2);
                triggered.set(true);
                int_ctrl.set(int_ctrl.get() | 1);
            }
            _ => {}
        };
        let res = dsi_fifo_send_dcs_brightness(50, &mut r, &mut w);
        assert!(triggered.get());
        assert_eq!(fifo[0].get(), 0xc039_0003);
        assert_eq!(fifo[1].get(), dcs_wrdisbv_packet(1667)[1]);
        assert_eq!(res, (1667 & 0xfff) | (1 << 12) | (1 << 13));
        // Original controller registers restored cleanly.
        assert_eq!(ctrl.get(), 0x0000_01f5);
        assert_eq!(trig.get(), 0x8000_0040);
        assert_eq!(dma.get(), 0x4000_0000);
        assert_eq!(tpg.get(), 0);
        assert_eq!(int_ctrl.get(), 0x0002_0000);
    }

    const VTOTAL: u32 = 3745;
    const PERIOD_NS: u64 = 8_285_500; // ~120.69 Hz

    fn sim_line(t_ns: u64) -> u32 {
        let phase = t_ns % PERIOD_NS;
        ((phase as u128 * VTOTAL as u128) / PERIOD_NS as u128) as u32
    }

    #[test]
    fn scaling_geometry_matches_waffle_to_1600() {
        assert_eq!(scale_line(0, 3745), 0);
        assert_eq!(scale_line(3168, 3745), 1600);
        assert_eq!(scale_line(3745, 3745), 1891);
        assert_eq!(scale_vtotal(3745), 1891);
    }

    #[test]
    fn calibrates_and_confirms_120hz_cmd_mode() {
        use core::cell::Cell;
        let mut sc = WaffleScanner::new();
        let t = Cell::new(1_000_000u64);
        let mut read = |off: usize| -> u32 {
            let now = t.get();
            match off {
                REG_CONFIG => 0x0080_0000,
                REG_TIMING_EN => 0,
                REG_FRAME_COUNT => 0x410 + (now / PERIOD_NS) as u32,
                REG_LINE_COUNT => sim_line(now),
                _ => 0,
            }
        };
        let mut clock = || -> u64 {
            let next = t.get() + 1_000;
            t.set(next);
            next
        };

        // Initial burst enters Probing.
        let (pos, ev) = sc.step(&mut read, &mut clock);
        assert!(pos.is_none());
        assert_eq!(ev, Event::Nothing);
        assert!(sc.probing());

        // Three confirmations >= 100 ms after burst, >= 40 ms apart.
        t.set(t.get() + 120_000_000);
        assert_eq!(sc.step(&mut read, &mut clock).1, Event::Nothing);
        t.set(t.get() + 50_000_000);
        assert_eq!(sc.step(&mut read, &mut clock).1, Event::Nothing);
        t.set(t.get() + 50_000_000);
        let (pos, ev) = sc.step(&mut read, &mut clock);
        assert!(matches!(ev, Event::On { .. }));
        assert!(sc.on());
        let p = pos.unwrap();
        assert!((3740..=3746).contains(&p.hw_vtotal));
        assert!((8_200_000..=8_400_000).contains(&p.period_ns));
        assert_eq!(p.vtotal, scale_vtotal(p.hw_vtotal));
    }

    #[test]
    fn survives_preemption_stall_across_frame_wrap() {
        use core::cell::Cell;
        let mut sc = WaffleScanner::new();
        // Start just before the first frame wrap (~0.54 ms before wrap 1), so wrap 2 and wrap 3
        // remain cleanly inside the 22 ms burst window.
        let t = Cell::new(PERIOD_NS - 540_000);
        let stalled = Cell::new(false);
        let mut read = |off: usize| -> u32 {
            let now = t.get();
            match off {
                REG_CONFIG => 0x0080_0000,
                REG_TIMING_EN => 0,
                REG_FRAME_COUNT => 0x410 + (now / PERIOD_NS) as u32,
                REG_LINE_COUNT => sim_line(now),
                _ => 0,
            }
        };
        let mut clock = || -> u64 {
            let cur = t.get();
            let step = if !stalled.get() && cur >= PERIOD_NS - 180_000 {
                stalled.set(true);
                350_000
            } else {
                1_000
            };
            let next = cur + step;
            t.set(next);
            next
        };

        let (pos, ev) = sc.step(&mut read, &mut clock);
        assert!(pos.is_none());
        assert_eq!(ev, Event::Nothing);
        assert!(stalled.get());
        assert!(sc.probing());

        t.set(t.get() + 120_000_000);
        assert_eq!(sc.step(&mut read, &mut clock).1, Event::Nothing);
        t.set(t.get() + 50_000_000);
        assert_eq!(sc.step(&mut read, &mut clock).1, Event::Nothing);
        t.set(t.get() + 50_000_000);
        let (pos, ev) = sc.step(&mut read, &mut clock);
        assert!(matches!(ev, Event::On { .. }), "unexpected event: {ev:?}");
        let p = pos.unwrap();
        assert!((3740..=3750).contains(&p.hw_vtotal), "hw_vtotal={}", p.hw_vtotal);
        assert!((8_250_000..=8_320_000).contains(&p.period_ns), "period_ns={}", p.period_ns);
    }

    #[test]
    fn refuses_stalled_counter() {
        let mut sc = WaffleScanner::new();
        let mut t = 0u64;
        let mut read = |off: usize| -> u32 {
            if off == REG_LINE_COUNT { 0x321 } else { 0 }
        };
        let mut clock = || -> u64 {
            t += 100_000;
            t
        };
        let (pos, ev) = sc.step(&mut read, &mut clock);
        assert!(pos.is_none());
        assert!(matches!(ev, Event::Off(Refused::Stuck { line: 0x321 })));
        assert!(!sc.on());
        assert!(!sc.probing());
    }
}
