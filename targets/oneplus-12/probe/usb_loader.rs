//! The USB device in the loader: does the computer see the phone before VioletOS starts?
use crate::usb::{Port, Regs, Usb, DMA_BYTES, PAGE};

#[repr(C, align(4096))]
struct Dma([u8; DMA_BYTES]);
static mut DMA: Dma = Dma([0; DMA_BYTES]);
static mut USB: Usb = Usb::new(Regs { core: 0x0a60_0000, gcc: 0x0013_9000 });
static mut ACTION: u32 = 0;

extern "C" {
    fn delay_ms(ms: u32);
    fn wdt_pet();
}
/// A second of a TLMM pin: rising edges, the shortest and longest time between them, the first
/// high time (in 1/19.2 us) and the pin's configuration.
fn pin_edges(pin: usize) -> [u32; 5] {
    let now = || {
        let v: u64;
        unsafe { core::arch::asm!("isb", "mrs {0}, cntvct_el0", out(reg) v) };
        v
    };
    let reg = |off: usize| unsafe { ((0x0f10_0000 + pin * 0x1000 + off) as *const u32).read_volatile() };
    let (start, mut was, mut last) = (now(), reg(4) & 1, 0);
    let mut r = [0, u32::MAX, 0, 0, reg(0)];
    loop {
        let (t, v) = (now(), reg(4) & 1);
        if t - start > 19_200_000 { return r; }
        if v > was {
            r[0] += 1;
            if last != 0 { (r[1], r[2]) = (r[1].min((t - last) as u32), r[2].max((t - last) as u32)); }
            last = t;
        } else if v < was && r[3] == 0 && last != 0 {
            r[3] = (t - last) as u32;
        }
        was = v;
    }
}
struct Loader;
impl Port for Loader {
    fn rd(&self, a: usize) -> u32 {
        unsafe { (a as *const u32).read_volatile() }
    }
    fn wr(&mut self, a: usize, v: u32) {
        unsafe {
            core::arch::asm!("dsb sy");
            (a as *mut u32).write_volatile(v)
        }
    }
    fn dma(&mut self) -> &mut [u8] {
        unsafe { &mut *(&raw mut DMA.0) }
    }
    fn dma_pa(&self) -> u64 {
        (&raw const DMA) as u64
    }
    fn sync(&mut self, off: usize, len: usize, _: bool) {
        // The MMU is off here; lines the bootloader left behind must still go.
        let base = (&raw const DMA) as usize;
        let mut a = (base + off) & !63;
        while a < base + off + len {
            unsafe { core::arch::asm!("dc civac, {0}", in(reg) a) };
            a += 64;
        }
        unsafe { core::arch::asm!("dsb sy") };
    }
    fn delay_us(&mut self, us: u32) {
        let now = || {
            let v: u64;
            unsafe { core::arch::asm!("isb", "mrs {0}, cntvct_el0", out(reg) v) };
            v
        };
        let end = now() + u64::from(us) * 20;
        while now() < end {}
    }
    fn read(&mut self, addr: u32, len: usize) -> bool {
        // Address 0: a pattern that proves the path. 0xfff000NN: a second of pin NN. Else registers.
        if addr >> 8 == 0xff_f000 {
            let edges = pin_edges(addr as usize & 0xff);
            for (o, v) in self.dma()[2 * PAGE..2 * PAGE + len].chunks_exact_mut(4).zip(edges) { o.copy_from_slice(&v.to_le_bytes()); }
            return len <= 20;
        }
        if addr != 0 {
            if (addr as usize | len) & 3 != 0 { return false; }
            for i in (0..len).step_by(4) {
                let v = self.rd(addr as usize + i);
                self.dma()[2 * PAGE + i..2 * PAGE + i + 4].copy_from_slice(&v.to_le_bytes());
            }
            return true;
        }
        for (i, b) in self.dma()[2 * PAGE..2 * PAGE + len].iter_mut().enumerate() { *b = (i * 7) as u8; }
        true
    }
    fn write(&mut self, addr: u32, len: usize) -> bool {
        // Bring-up of new hardware is tried from the computer (violet_pcie.py): registers, a word at a time.
        if addr != 0 {
            if (addr as usize | len) & 3 != 0 { return false; }
            // 0xfff00100: address and length of RAM whose cache lines must go (left by the bootloader).
            if addr == 0xfff0_0100 {
                let w = |i: usize, d: &[u8]| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as usize;
                let d = &self.dma()[2 * PAGE..];
                let (mut a, end) = (w(0, d) & !63, w(0, d) + w(4, d));
                while a < end {
                    unsafe { core::arch::asm!("dc civac, {0}", in(reg) a) };
                    a += 64;
                }
                unsafe { core::arch::asm!("dsb sy") };
                return len == 8;
            }
            for i in (0..len).step_by(4) {
                let b = &self.dma()[2 * PAGE + i..2 * PAGE + i + 4];
                let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                self.wr(addr as usize + i, v);
            }
            unsafe { core::arch::asm!("dsb sy") };
            return true;
        }
        self.dma()[2 * PAGE..2 * PAGE + len].iter().enumerate().all(|(i, b)| *b == (i * 5) as u8)
    }
    fn action(&mut self, what: u16) -> bool {
        unsafe { ACTION = u32::from(what) };
        true
    }
}

/// Runs the device until the computer has been silent for `seconds`; its report goes to `out`. The result is the action the
/// computer asked for, or 0.
#[no_mangle]
pub extern "C" fn usb_try(seconds: u32, out: &mut [u32; 21]) -> u32 {
    let u = unsafe { &mut *(&raw mut USB) };
    let mut p = Loader;
    if u.start(&mut p) {
        let (mut ms, mut left, mut seen) = (0u32, seconds * 1000, u.setups);
        while left > 0 {
            if ms % 1000 == 0 { unsafe { wdt_pet() }; }
            (ms, left) = (ms.wrapping_add(1), left - 1);
            if u.setups != seen { (left, seen) = (seconds * 1000, u.setups); }
            for _ in 0..20 { u.poll(&mut p); p.delay_us(50); }
            if unsafe { ACTION } != 0 { break; }
        }
        unsafe { delay_ms(5) };
        u.stop(&mut p);
    }
    let head = [u.stage, u.resets, u.setups, u.events, u.error, p.rd(0x0a60_0000 + 0xc40c)];
    for (o, v) in out.iter_mut().zip(head.iter().chain(&u.found)) { *o = *v; }
    unsafe { ACTION }
}
