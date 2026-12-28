//! OnePlus 12 (SM8650 / "waffle") dual NXP TFA9874 (rev `0x0c74`) smart Class-D
//! amplifier driver via clock-free open-drain TLMM bit-banged I2C on gpio78/79
//! (`i2chub0_se7`, `i2c@99c000`) plus TLMM pin control for `SECONDARY_MI2S`
//! (`i2s1`, gpio121..124) and active-high amp resets (gpio173 = `0x34` left
//! slot 0, gpio178 = `0x35` right slot 1).
//!
//! All register/bitfield tables are declarative constants verified from YAAP
//! `tfa_init_v6.c` and PJD110's `tfa98xx.cnt` (no firmware blob embedded).
//! `ctrl_attr` (`0x61[9:6]`) is clamped to `0x7` (matching PJD110's quiet
//! `MMI_Test_Q` preset) for safe bring-up.
#![allow(dead_code)]

pub const TFA_ADDR_LEFT: u8 = 0x34;
pub const TFA_ADDR_RIGHT: u8 = 0x35;
pub const TFA_REV_MASK: u16 = 0x00ff;
pub const TFA_REV_EXPECTED: u16 = 0x0074;
pub const SAFE_CTRL_ATTR: u16 = 0x7;

pub const REG_SYS_CTRL: u8 = 0x00;
pub const REG_SYS_CTRL2: u8 = 0x01;
pub const REG_AUD_FS: u8 = 0x02;
pub const REG_REV: u8 = 0x03;
pub const REG_KEY1: u8 = 0x0f;
pub const REG_STATUS0: u8 = 0x10;
pub const REG_STATUS1: u8 = 0x11;
pub const REG_STATUS3: u8 = 0x13;
pub const REG_KEY2: u8 = 0xa0;
pub const REG_KEY1_PROT: u8 = 0xa1;
pub const REG_FB: u8 = 0xfb;

// Bit masks in REG_SYS_CTRL (0x00)
pub const SYS_PWDN: u16 = 1 << 0;
pub const SYS_AMPE: u16 = 1 << 3;
// Bit masks in REG_SYS_CTRL2 (0x01)
pub const SYS2_MANSCONF: u16 = 1 << 2;
// Bit masks in REG_STATUS1 (0x11)
pub const ST1_PLLS: u16 = 1 << 6;
pub const ST1_CLKS: u16 = 1 << 7;
pub const ST1_AMPS: u16 = 1 << 14;
pub const ST1_AREFS: u16 = 1 << 15;
pub const ST1_CLOCKS_READY: u16 = ST1_AREFS | ST1_CLKS | ST1_PLLS;

/// Decodes a 16-bit NXP TFA bitfield descriptor (`0xRRPL`: reg, bit pos, len-1)
/// into `(reg, shift, mask)`.
#[inline]
pub const fn bf_decode(code: u16) -> (u8, u8, u16) {
    let reg = (code >> 8) as u8;
    let shift = ((code >> 4) & 0xf) as u8;
    let len = ((code & 0xf) + 1) as u32;
    let mask = (((1u32 << len) - 1) << (shift as u32)) as u16;
    (reg, shift, mask)
}

/// Applies a single bitfield update to an existing 16-bit register value.
#[inline]
pub const fn bf_apply(old: u16, code: u16, val: u16) -> u16 {
    let (_, shift, mask) = bf_decode(code);
    (old & !mask) | ((val << shift) & mask)
}

/// Chip-specific `0x0c74` register defaults from YAAP `tfa_init_v6.c:1734-1746`.
pub const REV_0C74_DEFAULTS: [(u8, u16); 13] = [
    (0x02, 0x22c8),
    (0x52, 0x57dc),
    (0x53, 0x003e),
    (0x56, 0x0400),
    (0x61, 0x0110),
    (0x6f, 0x00a5),
    (0x70, 0x07f8),
    (0x73, 0x0047),
    (0x74, 0x5098),
    (0x75, 0x8d28),
    (0x80, 0x0000),
    (0x83, 0x0799),
    (0x84, 0x0081),
];

/// PJD110 `tfa98xx.cnt` device init + `speaker` profile bitfields:
/// `(field_code, val_left_0x34, val_right_0x35)`.
/// `ctrl_attr` (`0x6163`) is clamped to `SAFE_CTRL_ATTR` (`0x7`).
pub const PJD110_SPEAKER_BFS: [(u16, u16, u16); 54] = [
    // TDM framing & slot routing (32-bit slots, left=slot 0, right=slot 1)
    (0x20c3, 0x2, 0x2),   // tdm_nbck
    (0x2144, 0x1f, 0x1f), // tdm_slot_length = 32 bits
    (0x2224, 0x1f, 0x1f), // tdm_sample_size = 32 bits
    (0x2330, 0x1, 0x1),   // tdm_source0_enable
    (0x2340, 0x0, 0x0),   // tdm_source1_enable
    (0x26c3, 0x0, 0x1),   // tdm_source0_slot (L=0, R=1)
    (0x2703, 0x1, 0x0),   // tdm_source1_slot (L=1, R=0)
    (0x6802, 0x3, 0x3),   // tdm_source_mapping
    (0x0401, 0x0, 0x0),   // pll_clkin_sel (BCK)
    (0x2603, 0x0, 0x1),   // tdm_sink0_slot (L=0, R=1)
    (0x2643, 0x1, 0x0),   // tdm_sink1_slot (L=1, R=0)
    (0x2310, 0x1, 0x1),   // tdm_sink1_enable
    (0x0240, 0x0, 0x0),   // input_level
    (0x6163, SAFE_CTRL_ATTR, SAFE_CTRL_ATTR), // ctrl_attr (safe clamp 0x7 vs factory 0x5)
    (0x6123, 0xf, 0xf),   // ctrl_attl
    (0x6831, 0x1, 0x1),   // tdm_sourcea_frame_sel
    (0x6851, 0x2, 0x2),   // tdm_sourceb_frame_sel
    // Analog / boost / current-sense / PWM trim from PJD110 tfa98xx.cnt
    (0x0255, 0x16, 0x16), // cs_frac_delay
    (0x5257, 0xbe, 0xbe), // gain
    (0x8790, 0x0, 0x0),   // enbl_dc_filter
    (0x6505, 0x1, 0x1),   // lpm1_threshold_lvl
    (0x5350, 0x1, 0x1),   // bypass_lp
    (0x64e1, 0x0, 0x0),   // lpm1_mode
    (0x5690, 0x0, 0x0),   // sel_pwm_delay_src
    (0x6f02, 0x5, 0x5),   // cursense_comp_delay
    (0x6f72, 0x1, 0x1),   // pwms_clip_lvl
    (0x7071, 0x3, 0x3),   // bst_slpcmplvl
    (0x7430, 0x1, 0x1),   // boost_track
    (0x7494, 0x8, 0x8),   // boost_hold_time
    (0x75f0, 0x1, 0x1),   // enbl_trip_hyst
    (0x74f0, 0x0, 0x0),   // ignore_flag_voutcomp86
    (0x8001, 0x0, 0x0),   // sel_clk_cs
    (0x8305, 0x19, 0x19), // cs_ktemp
    (0x8364, 0x1e, 0x1e), // cs_ktemp2
    (0x8453, 0x4, 0x4),   // cs_adc_offset
    (0x5150, 0x0, 0x0),   // bypass_hp
    (0x5844, 0x1, 0x1),   // pwm_delay
    (0x6f50, 0x1, 0x1),   // enbl_cursense_comp
    (0x8510, 0x1, 0x1),   // cs_classd_tran_skip
    (0x8530, 0x0, 0x0),   // cs_inn_short
    (0x8540, 0x0, 0x0),   // cs_inp_short
    (0x8801, 0x2, 0x2),   // volsense_pwm_sel
    (0x8440, 0x0, 0x0),   // cs_adc_nortz
    (0xc4d0, 0x0, 0x0),   // test_bst_ocp
    (0xb050, 0x0, 0x0),   // bypass_otp
    (0x7033, 0xa, 0xb),   // boost_cur (L=0xa, R=0xb)
    (0x7444, 0xa, 0xa),   // boost_trip_lvl_1st
    (0x7534, 0x5, 0x5),   // boost_trip_lvl_2nd
    (0x7584, 0x10, 0x10), // boost_trip_lvl_track
    (0x7635, 0x1e, 0x1e), // frst_boost_voltage
    (0x7695, 0x37, 0x37), // scnd_boost_voltage
    // Speaker profile overrides
    (0x0040, 0x1, 0x1),   // enbl_boost
    (0x62e1, 0x0, 0x0),   // lownoisegain_mode
    (0x0203, 0x8, 0x8),   // audio_fs = 48 kHz
];

/// Pure open-drain pin interface for clock-free ~100 kHz bit-banged I2C.
pub trait OpenDrainPins {
    fn sda_low(&mut self);
    fn sda_high(&mut self);
    fn sda_read(&mut self) -> bool;
    fn scl_low(&mut self);
    fn scl_high(&mut self);
    fn scl_read(&mut self) -> bool;
    fn delay_us(&mut self, us: u64);
}

const I2C_HALF_US: u64 = 5;

fn i2c_release_scl<P: OpenDrainPins>(p: &mut P) {
    p.scl_high();
    for _ in 0..200 {
        if p.scl_read() {
            break;
        }
        p.delay_us(5);
    }
}

fn i2c_start<P: OpenDrainPins>(p: &mut P) {
    p.sda_high();
    i2c_release_scl(p);
    p.delay_us(I2C_HALF_US);
    p.sda_low();
    p.delay_us(I2C_HALF_US);
    p.scl_low();
    p.delay_us(I2C_HALF_US);
}

fn i2c_stop<P: OpenDrainPins>(p: &mut P) {
    p.sda_low();
    p.delay_us(I2C_HALF_US);
    i2c_release_scl(p);
    p.delay_us(I2C_HALF_US);
    p.sda_high();
    p.delay_us(I2C_HALF_US);
}

fn i2c_write_byte<P: OpenDrainPins>(p: &mut P, byte: u8) -> bool {
    for bit in (0..8).rev() {
        if (byte >> bit) & 1 != 0 {
            p.sda_high();
        } else {
            p.sda_low();
        }
        p.delay_us(I2C_HALF_US);
        i2c_release_scl(p);
        p.delay_us(I2C_HALF_US);
        p.scl_low();
    }
    p.sda_high(); // release for ACK
    p.delay_us(I2C_HALF_US);
    i2c_release_scl(p);
    let ack = !p.sda_read();
    p.delay_us(I2C_HALF_US);
    p.scl_low();
    ack
}

fn i2c_read_byte<P: OpenDrainPins>(p: &mut P, ack: bool) -> u8 {
    let mut val = 0u8;
    p.sda_high();
    for bit in (0..8).rev() {
        p.delay_us(I2C_HALF_US);
        i2c_release_scl(p);
        if p.sda_read() {
            val |= 1 << bit;
        }
        p.delay_us(I2C_HALF_US);
        p.scl_low();
    }
    if ack {
        p.sda_low();
    } else {
        p.sda_high();
    }
    p.delay_us(I2C_HALF_US);
    i2c_release_scl(p);
    p.delay_us(I2C_HALF_US);
    p.scl_low();
    p.sda_high();
    val
}

pub fn i2c_bus_recover<P: OpenDrainPins>(p: &mut P) {
    p.sda_high();
    i2c_release_scl(p);
    p.delay_us(I2C_HALF_US);
    for _ in 0..9 {
        if p.sda_read() && p.scl_read() {
            break;
        }
        p.scl_low();
        p.delay_us(I2C_HALF_US);
        i2c_release_scl(p);
        p.delay_us(I2C_HALF_US);
    }
    i2c_stop(p);
}

pub fn i2c_bb_write_be_word<P: OpenDrainPins>(p: &mut P, addr: u8, reg: u8, val: u16) -> bool {
    let [hi, lo] = val.to_be_bytes();
    i2c_start(p);
    let ok = i2c_write_byte(p, addr << 1)
        && i2c_write_byte(p, reg)
        && i2c_write_byte(p, hi)
        && i2c_write_byte(p, lo);
    i2c_stop(p);
    ok
}

pub fn i2c_bb_read_be_word<P: OpenDrainPins>(p: &mut P, addr: u8, reg: u8) -> Option<u16> {
    i2c_start(p);
    if !i2c_write_byte(p, addr << 1) || !i2c_write_byte(p, reg) {
        i2c_stop(p);
        return None;
    }
    i2c_start(p); // repeated start
    if !i2c_write_byte(p, (addr << 1) | 1) {
        i2c_stop(p);
        return None;
    }
    let hi = i2c_read_byte(p, true);
    let lo = i2c_read_byte(p, false);
    i2c_stop(p);
    Some(u16::from_be_bytes([hi, lo]))
}

#[cfg(not(test))]
mod hw {
    use super::*;

    // POWER virtual addresses mapped by system/supervisor/supervisor.c & waffle_supervisor.h.
    // Clock-free TLMM bit-banged I2C on gpio78/79 (no GCC/GENI MMIO dependencies).
    const AUDIO_CTRL_VA: usize = 0x0905_4000;
    const TLMM_SDA_VA: usize = 0x0906_4000; // gpio78 (i2chub0_se7_l0, PA 0x0f14_e000)
    const TLMM_SCL_VA: usize = 0x0906_5000; // gpio79 (i2chub0_se7_l1, PA 0x0f14_f000)
    const TLMM_I2S1_VA: [usize; 4] = [0x0906_6000, 0x0906_7000, 0x0906_8000, 0x0906_9000]; // gpio121..124
    const TLMM_RST_L_VA: usize = 0x0906_a000; // gpio173 (0x34)
    const TLMM_RST_R_VA: usize = 0x0906_b000; // gpio178 (0x35)

    // True open-drain TLMM config: egpio_enable(12)=0, drv=4mA(1<<6), func=0, pull=UP(3).
    const CFG_HIZ: u32 = 0x043;
    const CFG_LOW: u32 = (1 << 9) | CFG_HIZ;

    // Shared AUDIO_CTRL diag word offsets (0x0905_4000).
    const DIAG_I2C4: usize = 78;
    const DIAG_REV: usize = 79;
    const DIAG_STAT_L: usize = 80;
    const DIAG_STAT_R: usize = 81;
    const DIAG_STAT3: usize = 82;
    const DIAG_SPK_CNT: usize = 83;
    const DIAG_MI2S_GPIO: usize = 84;
    const DIAG_TLMM_SDA: usize = 87;
    const DIAG_TLMM_SCL: usize = 88;
    const DIAG_TLMM_RST_L: usize = 89;
    const DIAG_TLMM_RST_R: usize = 90;
    const DIAG_INIT_FAIL: usize = 91;
    const DIAG_ACTIVE_STAT_L: usize = 92;
    const DIAG_ACTIVE_STAT_R: usize = 93;
    const DIAG_ACTIVE_TDM: usize = 94;

    static mut I2C_READY: bool = false;
    static mut INIT_OK: bool = false;
    static mut SPK_ON: bool = false;
    static mut SPK_CNT: u32 = 0;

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
    fn ctrl_wr(word: usize, v: u32) {
        unsafe { ((AUDIO_CTRL_VA as *mut u32).add(word)).write_volatile(v) };
    }
    #[inline(always)]
    fn cntvct() -> u64 {
        let t: u64;
        unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) t, options(nostack, preserves_flags)) };
        t
    }
    #[inline(always)]
    fn cntfrq() -> u64 {
        let f: u64;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nostack, preserves_flags)) };
        f
    }
    fn delay_us(us: u64) {
        let start = cntvct();
        let span = cntfrq() * us / 1_000_000;
        while cntvct().wrapping_sub(start) < span {}
    }
    fn wait_mask(reg: usize, mask: u32, want: u32, max_us: u64) -> bool {
        let start = cntvct();
        let span = cntfrq() * max_us / 1_000_000;
        while cntvct().wrapping_sub(start) < span {
            if rd32(reg) & mask == want {
                return true;
            }
        }
        false
    }

    pub fn configure_mi2s_pins(enable: bool) {
        for (i, &base) in TLMM_I2S1_VA.iter().enumerate() {
            let cfg = if enable {
                // func=1 (i2s1_*), drv=8mA (3<<6), pull=NONE (0) for sck/data0/ws, pull=PD (1) for data1
                if i == 3 { 0x0c5 } else { 0x0c4 }
            } else {
                // sleep: func=0, drv=2mA, pull=PD
                0x001
            };
            wr32(base, cfg);
        }
        ctrl_wr(DIAG_MI2S_GPIO, rd32(TLMM_I2S1_VA[0]));
    }

    struct TlmmI2c;

    impl OpenDrainPins for TlmmI2c {
        #[inline(always)]
        fn sda_low(&mut self) {
            wr32(TLMM_SDA_VA + 4, 0);
            wr32(TLMM_SDA_VA, CFG_LOW);
        }
        #[inline(always)]
        fn sda_high(&mut self) {
            wr32(TLMM_SDA_VA, CFG_HIZ);
        }
        #[inline(always)]
        fn sda_read(&mut self) -> bool {
            (rd32(TLMM_SDA_VA + 4) & 1) != 0
        }
        #[inline(always)]
        fn scl_low(&mut self) {
            wr32(TLMM_SCL_VA + 4, 0);
            wr32(TLMM_SCL_VA, CFG_LOW);
        }
        #[inline(always)]
        fn scl_high(&mut self) {
            wr32(TLMM_SCL_VA, CFG_HIZ);
        }
        #[inline(always)]
        fn scl_read(&mut self) -> bool {
            (rd32(TLMM_SCL_VA + 4) & 1) != 0
        }
        #[inline(always)]
        fn delay_us(&mut self, us: u64) {
            delay_us(us);
        }
    }

    pub fn configure_i2c4() -> bool {
        wr32(TLMM_SDA_VA + 4, 0);
        wr32(TLMM_SCL_VA + 4, 0);
        wr32(TLMM_SDA_VA, CFG_HIZ);
        wr32(TLMM_SCL_VA, CFG_HIZ);
        delay_us(20);
        let mut bus = TlmmI2c;
        i2c_bus_recover(&mut bus);
        delay_us(20);
        let sda_in = u32::from(bus.sda_read());
        let scl_in = u32::from(bus.scl_read());
        ctrl_wr(DIAG_TLMM_SDA, rd32(TLMM_SDA_VA));
        ctrl_wr(DIAG_TLMM_SCL, rd32(TLMM_SCL_VA));
        ctrl_wr(DIAG_TLMM_RST_L, rd32(TLMM_RST_L_VA));
        ctrl_wr(DIAG_TLMM_RST_R, rd32(TLMM_RST_R_VA));
        if sda_in == 0 || scl_in == 0 {
            ctrl_wr(DIAG_I2C4, 0xe006 | (sda_in << 8) | (scl_in << 9));
            return false;
        }
        unsafe { I2C_READY = true };
        ctrl_wr(DIAG_I2C4, 1 | (sda_in << 8) | (scl_in << 9));
        true
    }

    fn i2c_write_be_word(addr: u8, reg: u8, val: u16) -> bool {
        if !unsafe { I2C_READY } && !configure_i2c4() {
            return false;
        }
        let mut bus = TlmmI2c;
        i2c_bb_write_be_word(&mut bus, addr, reg, val)
    }

    fn i2c_read_be_word(addr: u8, reg: u8) -> Option<u16> {
        if !unsafe { I2C_READY } && !configure_i2c4() {
            return None;
        }
        let mut bus = TlmmI2c;
        i2c_bb_read_be_word(&mut bus, addr, reg)
    }

    fn reg_update(addr: u8, reg: u8, mask: u16, val: u16) -> bool {
        i2c_read_be_word(addr, reg)
            .is_some_and(|old| i2c_write_be_word(addr, reg, (old & !mask) | (val & mask)))
    }

    fn bf_write(addr: u8, code: u16, val: u16) -> bool {
        let (reg, shift, mask) = bf_decode(code);
        reg_update(addr, reg, mask, val << shift)
    }

    fn reset_pulse() {
        for base in [TLMM_RST_L_VA, TLMM_RST_R_VA] {
            wr32(base, 1 << 9); // egpio_enable=0, OE=1, func=0, 2mA, no pull
            wr32(base + 4, 2);  // active-high reset asserted
        }
        delay_us(5_000);
        for base in [TLMM_RST_L_VA, TLMM_RST_R_VA] {
            wr32(base + 4, 0);  // release reset
        }
        delay_us(5_000);
        ctrl_wr(DIAG_TLMM_RST_L, rd32(TLMM_RST_L_VA));
        ctrl_wr(DIAG_TLMM_RST_R, rd32(TLMM_RST_R_VA));
    }

    fn init_one(addr: u8, right: bool) -> Option<u16> {
        let mut rev = None;
        for _ in 0..5 {
            if let Some(r) = i2c_read_be_word(addr, REG_REV) {
                if (r & TFA_REV_MASK) == TFA_REV_EXPECTED {
                    rev = Some(r);
                    break;
                }
            }
            delay_us(2_000);
        }
        let Some(rev) = rev else {
            ctrl_wr(DIAG_INIT_FAIL, 0x0100 | u32::from(addr));
            return None;
        };
        // Unlock key 1 and key 2
        if !i2c_write_be_word(addr, REG_KEY1, 0x5a6b) {
            ctrl_wr(DIAG_INIT_FAIL, 0x0200 | u32::from(addr));
            return None;
        }
        let Some(fb) = i2c_read_be_word(addr, REG_FB) else {
            ctrl_wr(DIAG_INIT_FAIL, 0x0300 | u32::from(addr));
            return None;
        };
        if !i2c_write_be_word(addr, REG_KEY2, fb ^ 0x005a)
            || !i2c_write_be_word(addr, REG_KEY1_PROT, 0x005a)
        {
            ctrl_wr(DIAG_INIT_FAIL, 0x0400 | u32::from(addr));
            return None;
        }
        for &(reg, val) in &REV_0C74_DEFAULTS {
            if !i2c_write_be_word(addr, reg, val) {
                ctrl_wr(DIAG_INIT_FAIL, 0x0500 | u32::from(addr) | (u32::from(reg) << 16));
                return None;
            }
        }
        for &(code, vl, vr) in &PJD110_SPEAKER_BFS {
            if !bf_write(addr, code, if right { vr } else { vl }) {
                ctrl_wr(DIAG_INIT_FAIL, 0x0600 | u32::from(addr) | (u32::from(code) << 16));
                return None;
            }
        }
        // Leave muted and powered down until explicitly enabled.
        if !reg_update(addr, REG_SYS_CTRL, SYS_AMPE | SYS_PWDN, SYS_PWDN) {
            ctrl_wr(DIAG_INIT_FAIL, 0x0700 | u32::from(addr));
            return None;
        }
        Some(rev)
    }

    pub fn update_status_diag() {
        let l0 = i2c_read_be_word(TFA_ADDR_LEFT, REG_STATUS0).unwrap_or(0xffff);
        let l1 = i2c_read_be_word(TFA_ADDR_LEFT, REG_STATUS1).unwrap_or(0xffff);
        let l3 = i2c_read_be_word(TFA_ADDR_LEFT, REG_STATUS3).unwrap_or(0xffff);
        let r0 = i2c_read_be_word(TFA_ADDR_RIGHT, REG_STATUS0).unwrap_or(0xffff);
        let r1 = i2c_read_be_word(TFA_ADDR_RIGHT, REG_STATUS1).unwrap_or(0xffff);
        let r3 = i2c_read_be_word(TFA_ADDR_RIGHT, REG_STATUS3).unwrap_or(0xffff);
        ctrl_wr(DIAG_STAT_L, u32::from(l0) | (u32::from(l1) << 16));
        ctrl_wr(DIAG_STAT_R, u32::from(r0) | (u32::from(r1) << 16));
        ctrl_wr(DIAG_STAT3, u32::from(l3) | (u32::from(r3) << 16));
    }

    pub fn probe_and_init() -> bool {
        if unsafe { INIT_OK } {
            return true;
        }
        if !configure_i2c4() {
            return false;
        }
        reset_pulse();
        let rev_l = init_one(TFA_ADDR_LEFT, false);
        let rev_r = init_one(TFA_ADDR_RIGHT, true);
        let rl = rev_l.unwrap_or(0);
        let rr = rev_r.unwrap_or(0);
        ctrl_wr(DIAG_REV, u32::from(rl) | (u32::from(rr) << 16));
        if rev_l.is_some() && rev_r.is_some() {
            unsafe { INIT_OK = true };
            ctrl_wr(DIAG_I2C4, (rd32(AUDIO_CTRL_VA + DIAG_I2C4 * 4) & !0xf) | 3);
            update_status_diag();
            true
        } else {
            ctrl_wr(DIAG_I2C4, 0xe005_0000 | (u32::from(rev_l.is_some()) << 1) | u32::from(rev_r.is_some()));
            false
        }
    }

    pub fn set_speakers(enable: bool) -> bool {
        if !enable {
            if unsafe { INIT_OK } {
                let _ = reg_update(TFA_ADDR_LEFT, REG_SYS_CTRL, SYS_AMPE, 0);
                let _ = reg_update(TFA_ADDR_RIGHT, REG_SYS_CTRL, SYS_AMPE, 0);
                let _ = reg_update(TFA_ADDR_LEFT, REG_SYS_CTRL, SYS_PWDN, SYS_PWDN);
                let _ = reg_update(TFA_ADDR_RIGHT, REG_SYS_CTRL, SYS_PWDN, SYS_PWDN);
                update_status_diag();
            }
            unsafe {
                SPK_ON = false;
                ctrl_wr(DIAG_SPK_CNT, SPK_CNT);
            }
            return true;
        }
        if !probe_and_init() {
            return false;
        }
        let ok_cfg = reg_update(TFA_ADDR_LEFT, REG_SYS_CTRL2, SYS2_MANSCONF, SYS2_MANSCONF)
            && reg_update(TFA_ADDR_RIGHT, REG_SYS_CTRL2, SYS2_MANSCONF, SYS2_MANSCONF)
            && reg_update(TFA_ADDR_LEFT, REG_SYS_CTRL, SYS_PWDN, 0)
            && reg_update(TFA_ADDR_RIGHT, REG_SYS_CTRL, SYS_PWDN, 0);
        if !ok_cfg {
            let _ = set_speakers(false);
            return false;
        }
        let mut clks_ok = false;
        let t0 = cntvct();
        let timeout = cntfrq() / 20; // 50 ms
        while cntvct().wrapping_sub(t0) < timeout {
            let sl = i2c_read_be_word(TFA_ADDR_LEFT, REG_STATUS1).unwrap_or(0);
            let sr = i2c_read_be_word(TFA_ADDR_RIGHT, REG_STATUS1).unwrap_or(0);
            if (sl & ST1_CLOCKS_READY) == ST1_CLOCKS_READY
                && (sr & ST1_CLOCKS_READY) == ST1_CLOCKS_READY
            {
                clks_ok = true;
                break;
            }
            delay_us(1_000);
        }
        let snap_active = || {
            let l0 = i2c_read_be_word(TFA_ADDR_LEFT, REG_STATUS0).unwrap_or(0xffff);
            let l1 = i2c_read_be_word(TFA_ADDR_LEFT, REG_STATUS1).unwrap_or(0xffff);
            let r0 = i2c_read_be_word(TFA_ADDR_RIGHT, REG_STATUS0).unwrap_or(0xffff);
            let r1 = i2c_read_be_word(TFA_ADDR_RIGHT, REG_STATUS1).unwrap_or(0xffff);
            ctrl_wr(DIAG_ACTIVE_STAT_L, u32::from(l0) | (u32::from(l1) << 16));
            ctrl_wr(DIAG_ACTIVE_STAT_R, u32::from(r0) | (u32::from(r1) << 16));
        };
        if !clks_ok {
            snap_active();
            update_status_diag();
            let _ = set_speakers(false);
            return false;
        }
        // Clear sticky wake-up/PLL-lock flags in STATUS0 before enabling Class-D stage.
        let _ = i2c_read_be_word(TFA_ADDR_LEFT, REG_STATUS0);
        let _ = i2c_read_be_word(TFA_ADDR_RIGHT, REG_STATUS0);
        let ok_amp = reg_update(TFA_ADDR_LEFT, REG_SYS_CTRL, SYS_AMPE, SYS_AMPE)
            && reg_update(TFA_ADDR_RIGHT, REG_SYS_CTRL, SYS_AMPE, SYS_AMPE);
        let mut amps_ok = false;
        if ok_amp {
            let t1 = cntvct();
            let t_amp = cntfrq() / 50; // 20 ms
            while cntvct().wrapping_sub(t1) < t_amp {
                let sl = i2c_read_be_word(TFA_ADDR_LEFT, REG_STATUS1).unwrap_or(0);
                let sr = i2c_read_be_word(TFA_ADDR_RIGHT, REG_STATUS1).unwrap_or(0);
                if (sl & ST1_AMPS) != 0 && (sr & ST1_AMPS) != 0 {
                    amps_ok = true;
                    break;
                }
                delay_us(1_000);
            }
        }
        if amps_ok {
            delay_us(5_000); // observe steady-state TDM/PLL/AMP flags across ~240 frames
        }
        let tdm0 = i2c_read_be_word(TFA_ADDR_LEFT, 0x20).unwrap_or(0xffff);
        let tdm1 = i2c_read_be_word(TFA_ADDR_LEFT, 0x21).unwrap_or(0xffff);
        ctrl_wr(DIAG_ACTIVE_TDM, u32::from(tdm0) | (u32::from(tdm1) << 16));
        snap_active();
        update_status_diag();
        if !amps_ok {
            let _ = set_speakers(false);
            return false;
        }
        unsafe {
            SPK_ON = true;
            SPK_CNT = SPK_CNT.wrapping_add(1);
            ctrl_wr(DIAG_SPK_CNT, SPK_CNT | (1 << 31));
        }
        true
    }
}

#[cfg(not(test))]
pub use hw::{configure_mi2s_pins, probe_and_init, set_speakers};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitfield_decode_and_apply() {
        assert_eq!(bf_decode(0x6163), (0x61, 6, 0x03c0));
        assert_eq!(bf_decode(0x2310), (0x23, 1, 0x0002));
        assert_eq!(bf_decode(0x75f0), (0x75, 15, 0x8000));
        assert_eq!(bf_decode(0x0203), (0x02, 0, 0x000f));
        assert_eq!(bf_apply(0x0110, 0x6163, 0x7), 0x01d0);
        assert_eq!(bf_apply(0x22c8, 0x0203, 0x8), 0x22c8);
    }

    #[test]
    fn tables_have_safe_gain_and_stereo_slots() {
        let attr = PJD110_SPEAKER_BFS.iter().find(|x| x.0 == 0x6163).unwrap();
        assert_eq!(attr.1, 0x7);
        assert_eq!(attr.2, 0x7);
        assert!(attr.1 > 0x5); // quieter than factory speaker (0x5)
        let s0 = PJD110_SPEAKER_BFS.iter().find(|x| x.0 == 0x2603).unwrap();
        assert_eq!((s0.1, s0.2), (0, 1));
        let s1 = PJD110_SPEAKER_BFS.iter().find(|x| x.0 == 0x2643).unwrap();
        assert_eq!((s1.1, s1.2), (1, 0));
        let fs = PJD110_SPEAKER_BFS.iter().find(|x| x.0 == 0x0203).unwrap();
        assert_eq!((fs.1, fs.2), (8, 8));
        assert_eq!(REV_0C74_DEFAULTS.len(), 13);
        assert_eq!(REV_0C74_DEFAULTS[0], (0x02, 0x22c8));
    }

    #[test]
    fn bitbang_i2c_write_and_read_be16() {
        #[derive(PartialEq, Eq)]
        enum State { Idle, Addr, Reg, WrHi, WrLo, RdHi, RdLo }
        struct MockSlave {
            master_sda: bool,
            master_scl: bool,
            slave_sda: bool,
            prev_sda: bool,
            prev_scl: bool,
            state: State,
            bit: u8,
            shift: u8,
            ack_drive: bool,
            ack_clock: bool,
            master_ack_phase: bool,
            addr_rw: u8,
            reg: u8,
            wr_hi: u8,
            regs: [u16; 256],
        }
        impl MockSlave {
            fn line_sda(&self) -> bool { self.master_sda && self.slave_sda }
            fn update_bus(&mut self) {
                let sda = self.line_sda();
                let scl = self.master_scl;
                if self.prev_scl && scl {
                    if self.prev_sda && !sda {
                        self.state = State::Addr;
                        self.bit = 0;
                        self.shift = 0;
                        self.ack_drive = false;
                        self.ack_clock = false;
                        self.master_ack_phase = false;
                        self.slave_sda = true;
                    } else if !self.prev_sda && sda {
                        self.state = State::Idle;
                        self.ack_drive = false;
                        self.ack_clock = false;
                        self.master_ack_phase = false;
                        self.slave_sda = true;
                    }
                } else if !self.prev_scl && scl {
                    if self.ack_clock {
                        // ACK bit is being clocked right now; sample nothing
                    } else if self.master_ack_phase {
                        self.state = if self.state == State::RdHi && !sda {
                            State::RdLo
                        } else {
                            State::Idle
                        };
                        self.master_ack_phase = false;
                        self.bit = 0;
                    } else if matches!(self.state, State::Addr | State::Reg | State::WrHi | State::WrLo) {
                        self.shift = (self.shift << 1) | u8::from(sda);
                        self.bit += 1;
                        if self.bit == 8 {
                            self.bit = 0;
                            self.ack_drive = true;
                        }
                    }
                } else if self.prev_scl && !scl {
                    if self.ack_clock {
                        self.ack_clock = false;
                        self.slave_sda = true;
                        if self.state == State::RdHi {
                            self.bit = 0;
                            self.shift = (self.regs[self.reg as usize] >> 8) as u8;
                            self.slave_sda = ((self.shift >> 7) & 1) != 0;
                            self.bit = 1;
                        }
                    } else if self.ack_drive {
                        self.ack_drive = false;
                        match self.state {
                            State::Addr => {
                                self.addr_rw = self.shift;
                                self.shift = 0;
                                if (self.addr_rw >> 1) == TFA_ADDR_LEFT {
                                    self.slave_sda = false;
                                    self.ack_clock = true;
                                    self.state = if self.addr_rw & 1 != 0 { State::RdHi } else { State::Reg };
                                } else {
                                    self.slave_sda = true;
                                    self.state = State::Idle;
                                }
                            }
                            State::Reg => {
                                self.reg = self.shift;
                                self.shift = 0;
                                self.slave_sda = false;
                                self.ack_clock = true;
                                self.state = State::WrHi;
                            }
                            State::WrHi => {
                                self.wr_hi = self.shift;
                                self.shift = 0;
                                self.slave_sda = false;
                                self.ack_clock = true;
                                self.state = State::WrLo;
                            }
                            State::WrLo => {
                                self.regs[self.reg as usize] = u16::from_be_bytes([self.wr_hi, self.shift]);
                                self.shift = 0;
                                self.slave_sda = false;
                                self.ack_clock = true;
                                self.state = State::Idle;
                            }
                            _ => {}
                        }
                    } else if matches!(self.state, State::RdHi | State::RdLo) {
                        if self.bit == 0 && self.state == State::RdLo {
                            self.shift = self.regs[self.reg as usize] as u8;
                        }
                        if self.bit < 8 {
                            self.slave_sda = ((self.shift >> (7 - self.bit)) & 1) != 0;
                            self.bit += 1;
                        } else {
                            self.slave_sda = true;
                            self.master_ack_phase = true;
                        }
                    } else {
                        self.slave_sda = true;
                    }
                }
                self.prev_sda = self.line_sda();
                self.prev_scl = scl;
            }
        }
        impl OpenDrainPins for MockSlave {
            fn sda_low(&mut self) { self.master_sda = false; self.update_bus(); }
            fn sda_high(&mut self) { self.master_sda = true; self.update_bus(); }
            fn sda_read(&mut self) -> bool { self.line_sda() }
            fn scl_low(&mut self) { self.master_scl = false; self.update_bus(); }
            fn scl_high(&mut self) { self.master_scl = true; self.update_bus(); }
            fn scl_read(&mut self) -> bool { self.master_scl }
            fn delay_us(&mut self, _: u64) {}
        }
        let mut bus = MockSlave {
            master_sda: true,
            master_scl: true,
            slave_sda: true,
            prev_sda: true,
            prev_scl: true,
            state: State::Idle,
            bit: 0,
            shift: 0,
            ack_drive: false,
            ack_clock: false,
            master_ack_phase: false,
            addr_rw: 0,
            reg: 0,
            wr_hi: 0,
            regs: [0u16; 256],
        };
        bus.regs[REG_REV as usize] = 0x0c74;
        i2c_bus_recover(&mut bus);
        assert_eq!(i2c_bb_read_be_word(&mut bus, TFA_ADDR_LEFT, REG_REV), Some(0x0c74));
        assert!(i2c_bb_write_be_word(&mut bus, TFA_ADDR_LEFT, REG_KEY1, 0x5a6b));
        assert_eq!(bus.regs[REG_KEY1 as usize], 0x5a6b);
        assert_eq!(i2c_bb_read_be_word(&mut bus, TFA_ADDR_RIGHT, REG_REV), None);
    }
}
