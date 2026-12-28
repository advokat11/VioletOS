//! OnePlus 12, developer builds only (build_violet.py --usb): a computer reads and writes the
//! pieces of memory in WINDOWS over USB, and nothing else is mapped here. They are the emulator's
//! mailboxes, so violet_usb.py does what the emulator's tools do: the log, the screen, installs,
//! commands and touches. In QEMU, which has no such USB controller, a page of memory carries the
//! same requests (`usb_mailbox`).
use crate::protocol::delay_ms;
#[path = "usb.rs"]
mod usb;
use usb::PAGE;

/// Address, length, whether the computer may write (system/supervisor/supervisor.c maps them).
pub const WINDOWS: [(u32, u32, bool); 18] = [
    (0x4910_0000, 0x1_1000, true),   // installs (tools/emulator_push.py)
    (0x4912_0000, 0x2000, true),     // touches for Display
    (0x4912_2000, 0x1000, false),    // what Display took
    (0x4912_3000, 0x1000, false),    // M8 ADSP PAS/SMEM/GLINK/battmgr diagnostics (WAFFLE_ADSP)
    (0x4912_4000, 0x1000, true),     // commands for the Open Runtime: the header
    (0x4912_5000, 0x1000, false),    // M6 WCN7850 BT HCI1 diagnostics (WAFFLE_BT)
    (0x4912_6000, 0x1000, false),    // M3 read-only UFS/GPT/FAT diagnostics (WAFFLE_UFS)
    (0x4912_7000, 0x1000, false),    // M4 WCN7850 Wi-Fi diagnostics (WAFFLE_WLAN)
    (0x4912_8000, 0x5000, false),    // its state and answers
    (0x4912_d000, 0x1000, false),    // supervisor/fault diagnostics (WAFFLE_DIAG)
    (0x4912_e000, 0x1000, false),    // power/SPMI/TSENS/EPSS diagnostics
    (0x4912_f000, 0x1000, false),    // M3 Gunyah/UFS/SMMU read-only probe
    (0x4913_0000, 0x1_0000, false),  // its log and long answers
    (0x4914_0000, 0x1_0000, true),   // the commands
    (0x4919_0000, 0x1000, false),    // M8B-2 Audio control/GPR/TFA9874 diagnostics (WAFFLE_AUDIO)
    (0x4919_1000, 0x1000, false),    // M9A Display status/brightness/DSI0 diagnostics (WAFFLE_BEAM)
    (0x4919_2000, 0x1000, false),    // M10A Modem MPSS PAS/SMEM/GLINK/QRTR diagnostics (WAFFLE_MPSS)
    (0x7945_0000, 720 * 1600 * 4, false), // the screen
];
pub fn allowed(addr: u32, len: usize, write: bool) -> bool {
    len > 0 && WINDOWS.iter().any(|&(at, size, change)| {
        addr >= at && (change || !write) && (addr - at) as usize + len <= size as usize
    })
}

const DMA: usize = 0x491e_0000;
/// Serials and heads are single words: they go in one access, after everything before them.
unsafe fn copy(from: usize, to: usize, len: usize) {
    core::arch::asm!("dmb sy");
    if (from | to | len) & 3 == 0 {
        for i in (0..len).step_by(4) {
            ((to + i) as *mut u32).write_volatile(((from + i) as *const u32).read_volatile());
        }
    } else {
        for i in 0..len { ((to + i) as *mut u8).write_volatile(((from + i) as *const u8).read_volatile()); }
    }
    core::arch::asm!("dmb sy");
}
fn read(addr: u32, len: usize) -> bool {
    let ok = allowed(addr, len, false);
    if ok { unsafe { copy(addr as usize, DMA + 2 * PAGE, len) }; }
    ok
}
fn write(addr: u32, len: usize) -> bool {
    let ok = allowed(addr, len, true);
    if ok { unsafe { copy(DMA + 2 * PAGE, addr as usize, len) }; }
    ok
}
/// 1: restart. The supervisor knows this address.
fn action(what: u16) -> bool {
    if what == 1 { unsafe { (0xdead_0000usize as *mut u32).write_volatile(0) }; }
    false
}

#[cfg(usb_mailbox)]
pub fn run() -> ! {
    // Words: request serial, answered serial, 1 read / 2 write / 4 action, address, length, done.
    let word = |i: usize| (DMA + 4 * i) as *mut u32;
    loop {
        unsafe {
            let serial = word(0).read_volatile();
            if serial != word(1).read_volatile() {
                core::arch::asm!("dmb sy");
                let (addr, len) = (word(3).read_volatile(), word(4).read_volatile() as usize);
                let ok = len <= PAGE && match word(2).read_volatile() {
                    1 => read(addr, len),
                    2 => write(addr, len),
                    4 => action(addr as u16),
                    _ => false,
                };
                word(5).write_volatile(u32::from(ok));
                core::arch::asm!("dmb sy");
                word(1).write_volatile(serial);
            }
        }
        unsafe { delay_ms(1) };
    }
}

#[cfg(not(usb_mailbox))]
pub fn run() -> ! {
    /// targets/oneplus-12/waffle.h WAFFLE_SHIFT: where the board's memory is in the phone's.
    const SHIFT: u64 = 0x8_8000_0000;
    let per_ms = unsafe { crate::protocol::ticks_per_ms };
    fn now() -> u32 { unsafe { crate::protocol::ticks() } }
    struct Phone(u32);
    impl usb::Port for Phone {
        fn rd(&self, a: usize) -> u32 { unsafe { (a as *const u32).read_volatile() } }
        fn wr(&mut self, a: usize, v: u32) {
            unsafe {
                core::arch::asm!("dsb sy");
                (a as *mut u32).write_volatile(v)
            }
        }
        fn dma(&mut self) -> &mut [u8] { unsafe { core::slice::from_raw_parts_mut(DMA as *mut u8, usb::DMA_BYTES) } }
        fn dma_pa(&self) -> u64 { DMA as u64 + SHIFT }
        fn sync(&mut self, off: usize, len: usize, _: bool) {
            // Written out before the controller has it, dropped after: the lines are clean then.
            let mut a = (DMA + off) & !63;
            while a < DMA + off + len {
                unsafe { core::arch::asm!("dc civac, {0}", in(reg) a) };
                a += 64;
            }
            unsafe { core::arch::asm!("dsb sy") };
        }
        fn delay_us(&mut self, us: u32) {
            let (start, span) = (now(), us * self.0 / 1000 + 1);
            while now().wrapping_sub(start) < span {}
        }
        fn read(&mut self, addr: u32, len: usize) -> bool { read(addr, len) }
        fn write(&mut self, addr: u32, len: usize) -> bool { write(addr, len) }
        fn action(&mut self, what: u16) -> bool { action(what) }
    }
    extern "C" {
        fn yield_cpu();
        fn irq_ack(cap: u32) -> i32;
        fn worker_wait_badge(cap: u32) -> u32;
        fn worker_poll_badge(cap: u32) -> u32;
    }
    const USB_SLOT_IRQ: u32 = 2;
    const USB_SLOT_NOTE: u32 = 3;
    let mut p = Phone(per_ms);
    let mut u = usb::Usb::new(usb::Regs { core: 0x0a60_0000, gcc: 0x0a63_9000 });
    while !u.start(&mut p) { unsafe { delay_ms(1000) } }
    // Self-prove bound DWC3 IRQ (GIC SPI 0x85 / INTID 165, waffle_supervisor.h) on real traffic
    // before blocking on it; fall back to polling if the line never delivers.
    let irq_cap = unsafe { irq_ack(USB_SLOT_IRQ) == 0 };
    let mut irq_live = false;
    u.found[14] = u32::from(irq_cap);
    let (mut seen, mut last) = (0, now());
    loop {
        u.poll(&mut p);
        if u.events != seen { (seen, last) = (u.events, now()); }
        if irq_live {
            unsafe {
                let _ = irq_ack(USB_SLOT_IRQ);
                let _ = worker_wait_badge(USB_SLOT_NOTE);
            }
        } else {
            if irq_cap && unsafe { worker_poll_badge(USB_SLOT_NOTE) } != 0 {
                irq_live = true;
                u.found[14] = u32::from(irq_cap) | (1 << 1);
            }
            if now().wrapping_sub(last) < 20 * per_ms {
                // In the middle of something: only let others run. Else look every 2 ms.
                unsafe { yield_cpu() }
            } else {
                unsafe { delay_ms(2) }
            }
        }
    }
}
