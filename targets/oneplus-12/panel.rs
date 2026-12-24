//! OnePlus 12: Display's 720x1600 frame on the bootloader's 1440x3168 ARGB scanout.
//! Two pixels across; down, 1600 rows become 3168 (32 rows are shown once, not twice).
//! The display engine refreshes from memory by itself: rows are cleaned there, no register is touched.
const PANEL: usize = 0x2000_0000;
const W: usize = 720;
const PW: usize = 1440;

/// The first panel row that shows source row `y`: rows Y with Y * 50 / 99 == y.
fn first(y: u32) -> usize {
    (y as usize * 99).div_ceil(50)
}

pub fn present(scanout: usize, y0: u32, y1: u32) {
    if y0 >= y1 {
        return;
    }
    let (top, bottom) = (first(y0), first(y1));
    unsafe {
        for y in top..bottom {
            let src = (scanout + y * 50 / 99 * W * 4) as *const u32;
            let dst = (PANEL + y * PW * 4) as *mut u64;
            for x in 0..W {
                let p = src.add(x).read_volatile() as u64 | 0xff00_0000;
                dst.add(x).write(p << 32 | p);
            }
        }
        let ctr: u64;
        core::arch::asm!("mrs {0}, ctr_el0", out(reg) ctr);
        let line = 4usize << ((ctr >> 16) & 0xf);
        let (mut a, end) = (PANEL + top * PW * 4, PANEL + bottom * PW * 4);
        while a < end {
            core::arch::asm!("dc cvac, {0}", in(reg) a);
            a += line;
        }
        core::arch::asm!("dsb sy");
    }
}
