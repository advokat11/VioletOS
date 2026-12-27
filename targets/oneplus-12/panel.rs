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
        let mut prev_sy = usize::MAX;
        let mut dst_row = (PANEL + top * PW * 4) as *mut u64;
        for y in top..bottom {
            let sy = y * 50 / 99;
            if sy == prev_sy {
                // Duplicate row directly inside panel memory instead of re-expanding.
                let src_prev = dst_row.sub(W);
                core::ptr::copy_nonoverlapping(src_prev, dst_row, W);
            } else {
                let src = core::slice::from_raw_parts((scanout + sy * W * 4) as *const u32, W);
                let mut x = 0usize;
                while x + 4 <= W {
                    let p0 = u64::from(src[x]) | 0xff00_0000;
                    let p1 = u64::from(src[x + 1]) | 0xff00_0000;
                    let p2 = u64::from(src[x + 2]) | 0xff00_0000;
                    let p3 = u64::from(src[x + 3]) | 0xff00_0000;
                    dst_row.add(x).write(p0 << 32 | p0);
                    dst_row.add(x + 1).write(p1 << 32 | p1);
                    dst_row.add(x + 2).write(p2 << 32 | p2);
                    dst_row.add(x + 3).write(p3 << 32 | p3);
                    x += 4;
                }
                while x < W {
                    let p = u64::from(src[x]) | 0xff00_0000;
                    dst_row.add(x).write(p << 32 | p);
                    x += 1;
                }
                prev_sy = sy;
            }
            dst_row = dst_row.add(W);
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
