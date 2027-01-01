//! OnePlus 12 (SM8650 / "waffle") `services/audio` backend.
//!
//! Stereo s16 at 48 kHz over the zero-copy 64 KiB uncached DMA ring
//! (`0x0905_0000`, backed by PA `0xb2a8_0000..0xb2a9_0000` mapped into ADSP
//! SMMU CB=42 at IOVA `0x1000_0000`). Control/status/telemetry sit on the
//! shared page at `0x0904_0000` (owned by `POWER`, RO to `USB_DIAG` at
//! `0x4919_0000`). Speaker amp power/mute runs through `POWER` (`EXECUTE
//! AUDIO_SPEAKERS` on slot 6).
use crate::protocol::*;

/// Conservative bring-up default (safe level with `services/audio/protect.rs` active).
pub const INITIAL_VOLUME: u32 = 8;

/// Perceptual Q15 volume curve matching Fogona's smooth dB taper.
pub const GAIN: [i32; 16] = [
    0, 654, 924, 1305, 1843, 2603, 3471, 4629,
    6173, 8231, 10976, 14637, 18426, 22668, 27571, 32767,
];

const READY_MAGIC: u32 = 0x3141_4746; // "FGA1"
const CONTROL: *mut u32 = 0x0904_0000 as _;
const PCM: *mut u32 = 0x0905_0000 as _;
const BLOCK: usize = 1024;
const SLOTS: u32 = 8;
const SLOT_FRAMES_BASE: usize = 32;
const SLOT_PEAK_BASE: usize = 40;
const POWER_SLOT: u32 = 6;

static mut PEAK: u32 = 0;
static mut AMPS_ON: bool = false;
static mut USED: usize = 0;
static mut PLAYS: (u32, u32) = (0, 0);

#[inline]
fn plays() -> u32 {
    let tail = read(2);
    unsafe {
        if PLAYS.0 != tail {
            PLAYS = (tail, ticks());
        }
    }
    tail
}

#[inline]
fn read(i: usize) -> u32 {
    unsafe { CONTROL.add(i).read_volatile() }
}

#[inline]
fn write_word(i: usize, n: u32) {
    unsafe { CONTROL.add(i).write_volatile(n) }
}

#[inline]
fn barrier() {
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) }
}

fn flush() {
    unsafe {
        if USED == 0 {
            return;
        }
        let head = read(1);
        let slot = (head % SLOTS) as usize;
        write_word(SLOT_FRAMES_BASE + slot, USED as u32);
        write_word(SLOT_PEAK_BASE + slot, PEAK);
        PEAK = 0;
        barrier();
        write_word(1, head.wrapping_add(1));
        USED = 0;
    }
}

pub struct Inputs {
    pub up: bool,
    pub down: bool,
    pub headphones: bool,
    pub headset_mic: bool,
}

/// Always report speakers + hardware buttons at service startup because `STORAGE`
/// boots ADSP asynchronously after `AUDIO` enters its loop; `start()` gates on
/// `READY_MAGIC` so early playback attempts fail cleanly without hanging.
pub fn init() -> u32 {
    AUDIO_SPEAKER_OUT | AUDIO_BUTTONS
}

pub fn inputs() -> Inputs {
    let keys = read(20);
    Inputs {
        up: (keys & 5) == 5,
        down: (keys & 6) == 6,
        headphones: false,
        headset_mic: false,
    }
}

pub fn set_volume(level: u32, _: bool) {
    write_word(13, level);
}

pub fn route(_headphones: bool) -> bool {
    let _ = Message::new(EXECUTE, AUDIO_SPEAKERS, 0).call(POWER_SLOT);
    write_word(15, 0);
    Message::new(EXECUTE, AUDIO_SPEAKERS, 1).call(POWER_SLOT).op == OK
}

pub fn start(headphones: bool) -> bool {
    let enabled = read(0) == READY_MAGIC && read(3) == 0 && route(headphones);
    unsafe {
        AMPS_ON = enabled;
        PLAYS = (read(2), ticks());
    }
    enabled
}

/// Smoothly fade queued samples not yet played by the ADSP.
pub fn fade(to: fn(i16, i32) -> i16) {
    flush();
    let (tail, head) = (plays(), read(1));
    if head.wrapping_sub(tail) > SLOTS {
        return;
    }
    barrier();
    let mut at = -((unsafe { ticks().wrapping_sub(PLAYS.1) / (ticks_per_ms / 48).max(1) }).min(BLOCK as u32) as i32);
    for block in 0..head.wrapping_sub(tail) {
        let slot = (tail.wrapping_add(block) % SLOTS) as usize;
        for i in 0..(read(SLOT_FRAMES_BASE + slot) as usize).min(BLOCK) {
            if at >= 0 {
                unsafe {
                    let sample = PCM.add(slot * BLOCK + i);
                    let old = sample.read_volatile();
                    let (l, r) = (to(old as i16, at), to((old >> 16) as i16, at));
                    sample.write_volatile(u32::from(l as u16) | (u32::from(r as u16) << 16));
                }
            }
            at += 1;
        }
    }
    barrier();
}

pub fn stop() {
    unsafe {
        USED = 0;
        PEAK = 0;
        AMPS_ON = false;
    }
    write_word(15, 0);
    write_word(8, read(1));
    barrier();
    let _ = Message::new(EXECUTE, AUDIO_SPEAKERS, 0).call(POWER_SLOT);
}

pub fn writable() -> usize {
    if read(0) != READY_MAGIC {
        return 0;
    }
    let tail = plays();
    let queued = read(1).wrapping_sub(tail);
    barrier();
    if read(3) != 0 && unsafe { AMPS_ON } {
        stop();
    }
    if queued >= SLOTS || read(3) != 0 {
        return 0;
    }
    (SLOTS - queued) as usize * BLOCK - unsafe { USED }
}

pub fn write(frames: &[[i16; 2]]) {
    for sample in frames.iter().take(writable()) {
        unsafe {
            let offset = (read(1) % SLOTS) as usize * BLOCK + USED;
            let [l, r] = *sample;
            PEAK = PEAK
                .max(l.unsigned_abs() as u32)
                .max(r.unsigned_abs() as u32);
            PCM.add(offset)
                .write_volatile(u32::from(l as u16) | (u32::from(r as u16) << 16));
            USED += 1;
            if USED == BLOCK {
                flush();
            }
        }
    }
}

pub fn drained() -> bool {
    flush();
    read(1) == plays() || read(3) != 0
}

pub fn publish(_: u32, _: u32, _: u32, _: u32) {}
pub fn mic_start(_headset: bool) -> bool { false }
pub fn mic_stop() {}
pub fn mic_read(_: &mut [i16]) -> usize { 0 }
pub fn publish_mic(_: u32, _: u32) {}
pub fn reference() -> i16 { 0 }

pub fn request() -> Option<u32> {
    static mut SEEN: u32 = 0;
    unsafe {
        let serial = read(24);
        if serial == SEEN {
            return None;
        }
        SEEN = serial;
    }
    barrier();
    Some(read(25))
}

pub fn debug(_: u32, _: u32) {}

/// Keep `services/audio/protect.rs` (200 Hz Butterworth HPF + peak-hold limiter) active.
pub fn full_range() -> bool {
    false
}
