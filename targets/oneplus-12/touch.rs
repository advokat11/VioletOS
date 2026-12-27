//! OnePlus 12 touch: Synaptics S3910, TouchComm v1 over SPI.
//!
//! The SPI pins are driven as plain GPIOs, so the service needs neither the serial engine
//! nor its clocks and DMA: its only hardware is five TLMM pages, one per pin. The loader
//! powers and resets the controller (probe/probe.c) and runs this same file to show on the
//! screen that it answers (probe/touch_loader.rs).
//!
//! Protocol: a read clocks out 0xff. A message starts { 0xa5, code, length le16 }; its payload
//! comes from a second read, { 0xa5, 3, payload, 0x5a, [crc16 le], [rc], [0x5a] }. A command is
//! { code, length le16, payload, [crc16 le] }. The controller holds the interrupt pin low while
//! it has a message. Touch reports are packed bits, laid out by a list it hands out.

const PAYLOAD: usize = 512;
const OBJECTS: usize = 10;
const W: u32 = 720;
const H: u32 = 1600;

pub trait Wire {
    /// One chip-select: sends `out` (0xff past its end), fills `input`, clocks `len` bytes in all.
    fn transfer(&mut self, out: &[u8], input: &mut [u8], len: usize);
    fn pending(&self) -> bool;
    fn wait(&mut self, ms: u32);
}

#[derive(Clone, Copy, Default)]
struct Object {
    kind: u32,
    x: u32,
    y: u32,
}

pub struct Touch {
    crc: bool,
    rc: bool,
    code: u8,
    len: usize,
    buf: [u8; PAYLOAD + 8],
    config: [u8; 256],
    config_len: usize,
    pub max_x: u32,
    pub max_y: u32,
    objects: usize,
    primary: usize,
    bad: u32,
    pub down: bool,
    pub x: u32,
    pub y: u32,
}

fn crc16(bytes: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for &b in bytes {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { crc << 1 ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

/// `n` bits at bit `at`, lowest first; 0 past the end of the report.
fn bits(report: &[u8], at: usize, n: usize) -> u32 {
    let mut out = 0;
    for i in 0..n.min(32) {
        let bit = at + i;
        if let Some(b) = report.get(bit / 8) {
            out |= u32::from(b >> (bit % 8) & 1) << i;
        }
    }
    out
}

impl Touch {
    pub const fn new() -> Self {
        Self {
            crc: false, rc: false, code: 0, len: 0, buf: [0; PAYLOAD + 8], config: [0; 256], config_len: 0,
            max_x: 0, max_y: 0, objects: 0, primary: 0, bad: 0, down: false, x: 0, y: 0,
        }
    }
    /// Checksum and status byte flags, then the report format: for the loader's screen.
    pub fn format(&self) -> (u32, &[u8]) {
        (u32::from(self.crc) << 1 | u32::from(self.rc), &self.config[..self.config_len])
    }
    pub fn payload(&self) -> &[u8] {
        &self.buf[2..2 + self.len.min(PAYLOAD)]
    }
    fn u16_at(&self, at: usize) -> u32 {
        let p = self.payload();
        if at + 2 <= p.len() { u32::from(p[at]) | u32::from(p[at + 1]) << 8 } else { 0 }
    }
    /// Reads one message; false when the controller does not answer in its format.
    fn read(&mut self, w: &mut impl Wire, tries: u32) -> bool {
        let mut head = [0; 4];
        for i in 0..tries {
            w.transfer(&[], &mut head, 4);
            if head[0] == 0xa5 { break; }
            if i + 1 < tries { w.wait(1); }
        }
        if head[0] != 0xa5 { return false; }
        self.code = head[1];
        self.len = usize::from(head[2]) | usize::from(head[3]) << 8;
        if self.len == 0 { return true; }
        let tail = if self.crc || self.rc { 2 + 2 * usize::from(self.crc) + usize::from(self.rc) } else { 1 };
        w.transfer(&[], &mut self.buf, self.len + 2 + tail);
        // A longer message is clocked out whole and dropped.
        self.buf[0] == 0xa5 && self.buf[1] == 3 && self.len <= PAYLOAD
    }
    fn send(&mut self, w: &mut impl Wire, code: u8, data: &[u8]) {
        let mut p = [0; 8];
        let mut n = 3 + data.len();
        p[0] = code;
        p[1] = data.len() as u8;
        p[3..n].copy_from_slice(data);
        if self.crc {
            let c = crc16(&p[..n]).to_le_bytes();
            p[n..n + 2].copy_from_slice(&c);
            n += 2;
        }
        w.transfer(&p[..n], &mut [], n);
    }
    /// Sends a command and waits for its answer: an identify report (0x10) after a reset (4) or
    /// a firmware start (0x14), status 1 after the rest. Touch reports in between are dropped.
    fn command(&mut self, w: &mut impl Wire, code: u8, data: &[u8], ms: u32) -> bool {
        self.send(w, code, data);
        let mut waited = 0;
        while waited < ms {
            w.wait(5);
            waited += 5;
            if !self.read(w, 1) || self.code == 0 { continue; }
            if self.code == 0x10 && matches!(code, 4 | 0x14) { return true; }
            if self.code < 0x10 { return self.code == 1; }
        }
        false
    }
    fn identify(&mut self, w: &mut impl Wire) -> bool {
        // Straight after the loader's reset the report is already waiting.
        self.crc = true;
        self.rc = true;
        let mut found = false;
        for _ in 0..20 {
            if self.read(w, 1) && self.code == 0x10 { found = true; break; }
            w.wait(5);
        }
        if !found {
            // It was read before: ask for another, without and then with a checksum. A reset
            // command's answer is read as if both tail fields were there.
            for crc in [false, true] {
                self.crc = crc;
                self.send(w, 4, &[]);
                self.crc = true;
                for _ in 0..100 {
                    w.wait(5);
                    if self.read(w, 1) && self.code == 0x10 { found = true; break; }
                }
                if found { break; }
            }
        }
        if !found || self.len < 22 || self.len > PAYLOAD { return false; }
        // Firmware that adds no checksum or status pads their places with 0x5a.
        let tail = &self.buf[2 + self.len..];
        self.crc = tail[2..4] != [0x5a, 0x5a];
        self.rc = if self.crc { tail[3] != 0x5a } else { tail[1] != 0x5a };
        true
    }
    pub fn start(&mut self, w: &mut impl Wire) -> Result<(), &'static str> {
        *self = Self::new();
        if !self.identify(w) { return Err("TOUCH: NO IDENTIFY"); }
        // Mode 1 is the application; any other is a bootloader that can start it.
        if self.payload()[1] != 1 && (!self.command(w, 0x14, &[], 1000) || self.payload().get(1) != Some(&1)) {
            return Err("TOUCH: NO APPLICATION");
        }
        if !self.command(w, 0x20, &[], 1000) || self.len < 38 { return Err("TOUCH: NO INFO"); }
        (self.max_x, self.max_y) = (self.u16_at(32), self.u16_at(34));
        self.objects = (self.u16_at(36) as usize).clamp(1, OBJECTS);
        if self.max_x == 0 || self.max_y == 0 { return Err("TOUCH: NO SIZE"); }
        if !self.command(w, 0x25, &[], 1000) || self.len == 0 || self.len > self.config.len() {
            return Err("TOUCH: NO REPORT FORMAT");
        }
        self.config_len = self.len;
        self.config[..self.len].copy_from_slice(&self.buf[2..2 + self.len]);
        // Touch reports are normally on already; an old state may have turned them off.
        self.command(w, 5, &[0x11], 300);
        Ok(())
    }
    fn parse(&self) -> [Object; OBJECTS] {
        let (report, config) = (self.payload(), &self.config[..self.config_len]);
        let mut out = [Object::default(); OBJECTS];
        let (mut i, mut at, mut slot, mut body) = (0, 0, 0, 0);
        let (mut active_only, mut active, mut seen) = (false, None, 0);
        // Every pass of a loop consumes bits or a slot; the bound also ends a malformed list.
        for _ in 0..4096 {
            let Some(&code) = config.get(i) else { break };
            i += 1;
            match code {
                0 => break,
                1 | 2 => {
                    (slot, body, seen, active_only) = (0, i, 0, code == 1);
                    // No finger: skip the block, not one pass of it.
                    if active_only && active == Some(0) {
                        while i < config.len() && config[i] != 3 {
                            i += if config[i] == 4 { 1 } else { 2 };
                        }
                        i += 1;
                    }
                }
                3 => {
                    slot += 1;
                    seen += 1;
                    let more = match (active_only, active) {
                        (true, Some(n)) => seen < n,
                        (true, None) => at < report.len() * 8,
                        _ => slot < self.objects,
                    };
                    if more { i = body; }
                }
                4 => at = (at + 7) & !7,
                _ => {
                    let Some(&n) = config.get(i) else { break };
                    i += 1;
                    let v = bits(report, at, n.into());
                    at += usize::from(n);
                    match code {
                        6 => slot = v as usize,
                        0x18 => active = Some(v),
                        _ => {}
                    }
                    if let Some(o) = out.get_mut(slot) {
                        match code {
                            7 => o.kind = v,
                            8 => o.x = v,
                            9 => o.y = v,
                            _ => {}
                        }
                    }
                }
            }
        }
        out
    }
    /// Takes the waiting reports; `down`, `x` and `y` follow one finger until it lifts.
    pub fn poll(&mut self, w: &mut impl Wire) {
        for _ in 0..4 {
            if !w.pending() { return; }
            if !self.read(w, 2) {
                // A finger must not stay down for ever on a bus that stopped answering.
                self.bad += 1;
                if self.bad > 20 { self.down = false; }
                return;
            }
            self.bad = 0;
            // The controller reset itself: its fingers are gone.
            if self.code == 0x10 { self.down = false; }
            if self.code != 0x11 { continue; }
            let objects = self.parse();
            // 1 is a finger, 2 a gloved one.
            let touching = |o: &Object| matches!(o.kind, 1 | 2);
            if !(self.down && touching(&objects[self.primary])) {
                let was_down = self.down;
                self.down = false;
                // The followed finger lifted: report that before following another.
                if was_down { return; }
                let Some(i) = objects.iter().position(touching) else { continue };
                self.primary = i;
                self.down = true;
            }
            let o = objects[self.primary];
            self.x = (o.x * W / (self.max_x + 1)).min(W - 1);
            self.y = (o.y * H / (self.max_y + 1)).min(H - 1);
            return;
        }
    }
}

#[cfg(not(test))]
pub mod pins {
    //! TLMM: a 4 KiB page a pin, control at 0 and value at 4.
    #[cfg(touch_loader)]
    const PAGES: [usize; 5] = [0x0f13_0000, 0x0f13_1000, 0x0f13_2000, 0x0f13_3000, 0x0f1a_2000];
    #[cfg(not(touch_loader))]
    const PAGES: [usize; 5] = [0x0901_0000, 0x0901_1000, 0x0901_2000, 0x0901_3000, 0x0901_4000];
    const MISO: usize = PAGES[0];
    const MOSI: usize = PAGES[1];
    const CLK: usize = PAGES[2];
    const CS: usize = PAGES[3];
    const IRQ: usize = PAGES[4];

    extern "C" {
        fn delay_ms(ms: u32);
    }
    /// The 19.2 MHz counter.
    fn ticks() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("isb", "mrs {0}, cntvct_el0", out(reg) v) };
        v
    }
    fn set(pin: usize, high: bool) {
        unsafe { ((pin + 4) as *mut u32).write_volatile(u32::from(high) << 1) }
    }
    fn get(pin: usize) -> bool {
        unsafe { ((pin + 4) as *const u32).read_volatile() & 1 != 0 }
    }
    /// GPIO function; bits: pull 1:0 (1 is down), function 5:2, drive 8:6 (2 is 6 mA), output 9.
    fn mode(pin: usize, value: u32) {
        let ctl = pin as *mut u32;
        unsafe { ctl.write_volatile(ctl.read_volatile() & !0x3ff | value) }
    }
    /// The first exchanges, for the loader's screen: length, first byte sent, first bytes read.
    #[cfg(touch_loader)]
    pub static mut TRACE: ([[u8; 12]; 16], usize) = ([[0; 12]; 16], 0);
    pub struct Pins;
    impl Pins {
        pub fn new() -> Self {
            set(CS, true);
            set(CLK, false);
            set(MOSI, true);
            for pin in [CS, CLK, MOSI] { mode(pin, 1 << 9 | 2 << 6); }
            mode(MISO, 1);
            mode(IRQ, 0);
            Pins
        }
    }
    impl super::Wire for Pins {
        fn transfer(&mut self, out: &[u8], input: &mut [u8], len: usize) {
            set(CS, false);
            get(CS); // the read makes the write reach the pin
            for i in 0..len {
                let tx = out.get(i).copied().unwrap_or(0xff);
                let mut rx = 0;
                for bit in (0..8).rev() {
                    set(MOSI, tx >> bit & 1 != 0);
                    set(CLK, false);
                    get(CLK);
                    set(CLK, true);
                    get(CLK);
                    rx = rx << 1 | u8::from(get(MISO));
                }
                if let Some(b) = input.get_mut(i) { *b = rx; }
            }
            set(CLK, false);
            get(CLK);
            set(CS, true);
            get(CS);
            // The controller prepares a payload after its header was read.
            let start = ticks();
            while ticks().wrapping_sub(start) < 19200 / 5 {}
            #[cfg(touch_loader)]
            unsafe {
                let t = &mut *(&raw mut TRACE);
                // Only exchanges that say something: a command, or an answer that is not idle.
                if t.1 < 16 && (!out.is_empty() || input.get(1) != Some(&0) || input[0] != 0xa5) {
                    let e = &mut t.0[t.1];
                    e[0] = len as u8;
                    e[1] = out.first().copied().unwrap_or(0xff);
                    for (a, b) in e[2..].iter_mut().zip(input.iter()) { *a = *b; }
                    t.1 += 1;
                }
            }
        }
        fn pending(&self) -> bool {
            !get(IRQ)
        }
        fn wait(&mut self, ms: u32) {
            unsafe { delay_ms(ms) }
        }
    }
}

#[cfg(not(test))]
static mut TOUCH: Touch = Touch::new();
#[cfg(not(test))]
pub fn touch() -> &'static mut Touch {
    // One thread, in the loader and in the service.
    unsafe { &mut *(&raw mut TOUCH) }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn touch_initialize(status: &mut [u8; 40]) {
    status.fill(0);
    if let Err(text) = touch().start(&mut pins::Pins::new()) {
        status[..text.len()].copy_from_slice(text.as_bytes());
    }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn touch_sample(x: &mut u32, y: &mut u32, down: &mut bool) -> bool {
    let t = touch();
    t.poll(&mut pins::Pins);
    (*x, *y, *down) = (t.x, t.y, t.down);
    true
}

/// TLMM GPIO 162 interrupt configuration (pinctrl-pineapple.c / pinctrl-msm.c):
///   +0x08 INTR_CFG: TARGET_PROC(7:5)=3 APSS (7 NONE), RAW_STATUS_EN(4)=1,
///                   INTR_DECT_CTL(3:2)=2 falling-edge, POL_CTL(1)=1, INTR_ENABLE(0)=1.
///   +0x0c INTR_STATUS: bit 0 latched interrupt (write 0 to clear).
#[cfg(all(not(test), not(touch_loader)))]
mod irq {
    const IRQ_PIN: usize = 0x0901_4000;
    const INTR_CFG: usize = IRQ_PIN + 0x08;
    const INTR_STATUS: usize = IRQ_PIN + 0x0c;
    const CFG_MASKED: u32 = (3 << 5) | (1 << 4) | (2 << 2) | (1 << 1); // 0x7a
    const CFG_ARMED: u32 = CFG_MASKED | 1;                             // 0x7b
    const CFG_OFF: u32 = 7 << 5;                                       // 0xe0

    #[inline(always)]
    fn rd(a: usize) -> u32 {
        unsafe { (a as *const u32).read_volatile() }
    }
    #[inline(always)]
    fn wr(a: usize, v: u32) {
        unsafe {
            (a as *mut u32).write_volatile(v);
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        }
    }

    #[no_mangle]
    pub extern "C" fn touch_irq_start() -> bool {
        wr(INTR_CFG, CFG_MASKED);
        wr(INTR_STATUS, 0);
        wr(INTR_CFG, CFG_ARMED);
        (rd(INTR_CFG) & CFG_ARMED) == CFG_ARMED
    }

    #[no_mangle]
    pub extern "C" fn touch_irq_take() -> bool {
        let latched = (rd(INTR_STATUS) & 1) != 0;
        if latched {
            wr(INTR_STATUS, 0);
        }
        latched
    }

    #[no_mangle]
    pub extern "C" fn touch_irq_stop() {
        wr(INTR_CFG, CFG_OFF);
        wr(INTR_STATUS, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A controller that answers as TouchComm does, with or without the tail fields.
    struct Chip {
        crc: bool,
        rc: bool,
        out: VecDeque<(u8, Vec<u8>)>,
        body: bool,
        commands: Vec<u8>,
        mode: u8,
        dead: bool,
    }
    // Android's S3910 list has more fields; these are the kinds that steer the parser.
    const LIST: [u8; 20] = [0x18, 4, 4, 1, 6, 4, 7, 4, 8, 16, 9, 16, 0x0a, 8, 3, 0x0d, 8, 0, 0, 0];
    impl Chip {
        fn new(crc: bool, rc: bool) -> Self {
            let mut c = Chip { crc, rc, out: VecDeque::new(), body: false, commands: vec![], mode: 1, dead: false };
            c.identify();
            c
        }
        fn identify(&mut self) {
            let mut p = vec![0; 24];
            (p[0], p[1]) = (1, self.mode);
            self.out.push_back((0x10, p));
        }
        fn touch(&mut self, fingers: &[(u8, u16, u16)]) {
            let mut p = vec![fingers.len() as u8];
            for &(id, x, y) in fingers {
                p.push(id | 1 << 4);
                p.extend(x.to_le_bytes());
                p.extend(y.to_le_bytes());
                p.push(30);
            }
            p.push(0);
            self.out.push_back((0x11, p));
        }
        fn run(&mut self, cmd: &[u8]) {
            let n = 3 + usize::from(cmd[1]);
            if self.crc {
                if cmd.len() != n + 2 || cmd[n..] != crc16(&cmd[..n]).to_le_bytes() { return; }
            } else if cmd.len() != n { return; }
            self.commands.push(cmd[0]);
            match cmd[0] {
                4 => { self.out.clear(); self.identify(); }
                0x14 => { self.mode = 1; self.identify(); }
                0x20 => {
                    let mut p = vec![0; 46];
                    p[32..34].copy_from_slice(&23039u16.to_le_bytes());
                    p[34..36].copy_from_slice(&50687u16.to_le_bytes());
                    p[36] = 10;
                    self.out.push_back((1, p));
                }
                0x25 => self.out.push_back((1, LIST.to_vec())),
                5 => self.out.push_back((1, vec![])),
                _ => self.out.push_back((0x0f, vec![])),
            }
        }
    }
    impl Wire for Chip {
        fn transfer(&mut self, out: &[u8], input: &mut [u8], len: usize) {
            if self.dead { input.fill(0); return; }
            if !out.is_empty() { self.run(out); return; }
            let mut reply = vec![0xa5];
            if self.body {
                let (_, p) = self.out.pop_front().unwrap();
                self.body = false;
                reply.push(3);
                reply.extend(&p);
                reply.push(0x5a);
                if self.crc { reply.extend([0x12, 0x34]); }
                if self.rc { reply.push(0); }
            } else if let Some((code, p)) = self.out.front() {
                reply.extend([*code, p.len() as u8, (p.len() >> 8) as u8]);
                if p.is_empty() { self.out.pop_front(); } else { self.body = true; }
            } else {
                reply.extend([0, 0, 0]);
            }
            reply.resize(len.max(reply.len()), 0x5a);
            for (a, b) in input.iter_mut().zip(reply) { *a = b; }
        }
        fn pending(&self) -> bool { !self.dead && !self.out.is_empty() }
        fn wait(&mut self, _: u32) {}
    }

    #[test]
    fn starts_with_every_tail() {
        for (crc, rc) in [(false, false), (true, false), (true, true), (false, true)] {
            for consumed in [false, true] {
                let mut c = Chip::new(crc, rc);
                if consumed { c.out.clear(); } // the loader read the first report
                let mut t = Touch::new();
                assert_eq!(t.start(&mut c), Ok(()), "crc {crc} rc {rc} consumed {consumed}");
                assert_eq!((t.crc, t.max_x, t.max_y, t.objects), (crc, 23039, 50687, 10));
                assert!(c.commands.ends_with(&[0x20, 0x25, 5]));
            }
        }
    }
    #[test]
    fn starts_the_application_from_the_bootloader() {
        let mut c = Chip::new(false, false);
        c.out.clear();
        c.mode = 0x0b;
        c.identify();
        assert_eq!(Touch::new().start(&mut c), Ok(()));
        assert!(c.commands.contains(&0x14));
    }
    #[test]
    fn silent_chip_is_an_error() {
        let mut c = Chip::new(false, false);
        c.dead = true;
        assert_eq!(Touch::new().start(&mut c), Err("TOUCH: NO IDENTIFY"));
    }
    fn started() -> (Chip, Touch) {
        let (mut c, mut t) = (Chip::new(true, true), Touch::new());
        t.start(&mut c).unwrap();
        (c, t)
    }
    #[test]
    fn follows_one_finger() {
        let (mut c, mut t) = started();
        t.poll(&mut c);
        assert!(!t.down);
        c.touch(&[(3, 11520, 25344)]);
        t.poll(&mut c);
        assert_eq!((t.down, t.x, t.y), (true, 360, 800));
        // A second finger with a lower number does not take over.
        c.touch(&[(0, 0, 0), (3, 23039, 50687)]);
        t.poll(&mut c);
        assert_eq!((t.down, t.x, t.y), (true, 719, 1599));
        // The first lifts: up, and only then the other one goes down.
        c.touch(&[(0, 32, 0)]);
        t.poll(&mut c);
        assert!(!t.down);
        c.touch(&[(0, 64, 0)]);
        t.poll(&mut c);
        assert_eq!((t.down, t.x, t.y), (true, 2, 0));
        c.touch(&[]);
        t.poll(&mut c);
        assert!(!t.down);
    }
    #[test]
    fn lifts_when_the_bus_dies() {
        struct Stuck;
        impl Wire for Stuck {
            fn transfer(&mut self, _: &[u8], input: &mut [u8], _: usize) { input.fill(0xff); }
            fn pending(&self) -> bool { true }
            fn wait(&mut self, _: u32) {}
        }
        let (mut c, mut t) = started();
        c.touch(&[(1, 100, 100)]);
        t.poll(&mut c);
        assert!(t.down);
        for _ in 0..21 { t.poll(&mut Stuck); }
        assert!(!t.down);
    }
    #[test]
    fn malformed_lists_and_reports_end() {
        let (_, mut t) = started();
        let mut seed = 1u32;
        for _ in 0..20000 {
            let mut next = || { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; seed };
            t.config_len = next() as usize % 257;
            t.len = next() as usize % 700;
            for b in t.config.iter_mut() { *b = (next() % 27) as u8; }
            for b in t.buf.iter_mut() { *b = next() as u8; }
            t.parse();
        }
    }
}
