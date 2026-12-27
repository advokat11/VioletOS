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

#[cfg(test)]
mod tests {
    use super::*;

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
