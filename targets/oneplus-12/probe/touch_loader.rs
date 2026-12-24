//! The touch driver in the loader: shows that the controller answers before VioletOS starts.
#![no_std]
#![no_main]
#[path = "../touch.rs"]
mod touch;
#[cfg(usb)]
#[path = "../usb.rs"]
mod usb;
#[cfg(usb)]
mod usb_loader;

/// Copies the report format; returns its length, with the size and tail flags in `info`.
#[no_mangle]
pub extern "C" fn touch_describe(info: &mut [u32; 3], out: &mut [u8; 256]) -> u32 {
    let t = touch::touch();
    let (flags, format) = t.format();
    *info = [t.max_x, t.max_y, flags];
    for (a, b) in out.iter_mut().zip(format) {
        *a = *b;
    }
    format.len() as u32
}
/// The bus pins must be idle, chip select high, before the controller leaves reset.
#[no_mangle]
pub extern "C" fn touch_pins() {
    touch::pins::Pins::new();
}
#[no_mangle]
pub extern "C" fn touch_trace(out: &mut [[u8; 12]; 16]) -> u32 {
    let t = unsafe { &*(&raw const touch::pins::TRACE) };
    for (a, b) in out.iter_mut().flatten().zip(t.0.iter().flatten()) {
        *a = *b;
    }
    t.1 as u32
}
/// Eight bytes as they come from the bus.
#[no_mangle]
pub extern "C" fn touch_raw(out: &mut [u8; 8]) {
    touch::Wire::transfer(&mut touch::pins::Pins, &[], out, 8);
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    extern "C" {
        fn probe_fault(esr: u64, elr: u64, far: u64) -> !;
    }
    // The red screen of a fault, with the line of the panic; nothing is formatted here.
    unsafe { probe_fault(0xbad, info.location().map_or(0, |l| l.line().into()), 0) }
}
