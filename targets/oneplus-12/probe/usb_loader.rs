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
    fn read(&mut self, _: u32, len: usize) -> bool {
        // Nothing to show yet: a pattern proves the path.
        for (i, b) in self.dma()[2 * PAGE..2 * PAGE + len].iter_mut().enumerate() { *b = (i * 7) as u8; }
        true
    }
    fn write(&mut self, _: u32, len: usize) -> bool {
        self.dma()[2 * PAGE..2 * PAGE + len].iter().enumerate().all(|(i, b)| *b == (i * 5) as u8)
    }
    fn action(&mut self, what: u16) -> bool {
        unsafe { ACTION = u32::from(what) };
        true
    }
}

/// Runs the device for up to `seconds`; its report goes to `out`. The result is the action the
/// computer asked for, or 0.
#[no_mangle]
pub extern "C" fn usb_try(seconds: u32, out: &mut [u32; 21]) -> u32 {
    let u = unsafe { &mut *(&raw mut USB) };
    let mut p = Loader;
    if u.start(&mut p) {
        for ms in 0..seconds * 1000 {
            if ms % 1000 == 0 { unsafe { wdt_pet() }; }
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
