//! OnePlus 12 USB: a high-speed device on the DWC3 controller, endpoint 0 only.
//!
//! The computer reads and writes pieces of memory its caller allows (`Port::window`), up to
//! 4 KiB a request: `violet_usb.py` builds logs, screen shots and installs on that. The
//! order of the start is Linux's (dwc3) and this repository's Moto G Play port's. The PHY, its
//! repeater in the PMIC and the rails stay as the bootloader left them: running.
//!
//! Vendor requests: 1 read (IN) and 2 write (OUT) at address wValue | wIndex << 16;
//! 3 the start's report (IN); 4 the caller's action wValue (no data).

pub const PAGE: usize = 4096;
/// One page of events, one of TRBs and SETUP, one of data.
pub const DMA_BYTES: usize = 3 * PAGE;

const GCTL: usize = 0xc110;
const GUSB2PHYCFG: usize = 0xc200;
const GUSB3PIPECTL: usize = 0xc2c0;
const GEVNTADRLO: usize = 0xc400;
const GEVNTSIZ: usize = 0xc408;
const GEVNTCOUNT: usize = 0xc40c;
const DCFG: usize = 0xc700;
const DCTL: usize = 0xc704;
const DEVTEN: usize = 0xc708;
const DSTS: usize = 0xc70c;
const DALEPENA: usize = 0xc720;
const DEPCMD: usize = 0xc80c;
const QSCRATCH: usize = 0xf8800;

/// Where the caller has the registers: the controller (pages 0xc000 and 0xf8000 of its 1 MiB)
/// and the USB page of the clock controller.
#[derive(Clone, Copy)]
pub struct Regs {
    pub core: usize,
    pub gcc: usize,
}

pub trait Port {
    fn rd(&self, a: usize) -> u32;
    fn wr(&mut self, a: usize, v: u32);
    /// Bytes at `off` of the DMA memory, and its address for the controller.
    fn dma(&mut self) -> &mut [u8];
    fn dma_pa(&self) -> u64;
    /// Before the controller reads (`false`) or the processor reads (`true`) that memory.
    fn sync(&mut self, off: usize, len: usize, from_device: bool);
    fn delay_us(&mut self, us: u32);
    fn read(&mut self, addr: u32, len: usize) -> bool; // into dma()[2 * PAGE..]
    fn write(&mut self, addr: u32, len: usize) -> bool; // from dma()[2 * PAGE..]
    fn action(&mut self, what: u16) -> bool;
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Setup,
    DataIn,
    DataOut,
    /// The status stage, 2 (no data), IN after data OUT, OUT after data IN; true once started.
    Status2(bool),
    StatusIn(bool),
    StatusOut(bool),
}

pub struct Usb {
    r: Regs,
    state: State,
    event: usize,
    resource: [Option<u32>; 2],
    asked: usize,
    sent: usize,
    early: bool,
    out: (u32, usize),
    act: Option<u16>,
    /// 0 idle; how far the start got; then errors. Shown by the loader and request 3.
    pub stage: u32,
    pub resets: u32,
    pub setups: u32,
    pub events: u32,
    pub error: u32,
    pub found: [u32; 15],
}

fn setup_u16(s: &[u8], at: usize) -> usize {
    usize::from(s[at]) | usize::from(s[at + 1]) << 8
}

const DEVICE: [u8; 18] = [18, 1, 0, 2, 0xff, 0x56, 1, 64, 0x09, 0x12, 1, 0, 0, 1, 1, 2, 3, 1];
/// Interface 1 is this protocol. Interface 0 has no endpoint: its class (Android's) makes
/// systemd's udev rules give the person at the computer access, and no tool can use it.
/// It comes first because udev's usb_id left out the last one.
const CONFIG: [u8; 27] = [
    9, 2, 27, 0, 2, 1, 0, 0x80, 250, //
    9, 4, 0, 0, 0, 0xff, 0x42, 3, 0, //
    9, 4, 1, 0, 0, 0xff, 0x56, 1, 0,
];
/// Bytes in place, no table of pointers: the loader runs away from its link address, and
/// nothing there moves pointers.
const STRINGS: [[u8; 19]; 3] = [*b"VioletOS\0\0\0\0\0\0\0\0\0\0\0", *b"VioletOS OnePlus 12", *b"violet-dev\0\0\0\0\0\0\0\0\0"];

impl Usb {
    pub const fn new(r: Regs) -> Self {
        Self {
            r, state: State::Setup, event: 0, resource: [None; 2], asked: 0, sent: 0, early: false, out: (0, 0), act: None,
            stage: 0, resets: 0, setups: 0, events: 0, error: 0, found: [0; 15],
        }
    }
    fn set(&self, p: &mut impl Port, a: usize, mask: u32, value: u32) {
        let v = p.rd(a) & !mask | value;
        p.wr(a, v);
        p.rd(a);
    }
    fn until(&self, p: &mut impl Port, a: usize, mask: u32, value: u32) -> bool {
        for _ in 0..2000 {
            if p.rd(a) & mask == value { return true; }
            p.delay_us(10);
        }
        false
    }
    /// Turns the controller on as a device. `stage` stays at the step that failed.
    pub fn start(&mut self, p: &mut impl Port) -> bool {
        let (c, g) = (self.r.core, self.r.gcc);
        *self = Self { found: self.found, ..Self::new(self.r) };
        self.stage = 1; // power domain
        self.found[0] = p.rd(g + 4);
        self.set(p, g + 4, 1, 0);
        if !self.until(p, g + 4, 1 << 31, 1 << 31) { return false; }
        self.stage = 2; // clocks: master, sleep, UTMI, configuration and system buses
        for (i, reg) in [0x18, 0x24, 0x28, 0x88, 0x8c].into_iter().enumerate() {
            self.found[1 + i] = p.rd(g + reg);
            self.set(p, g + reg, 1, 1);
            if !self.until(p, g + reg, 1 << 31, 0) { return false; }
        }
        self.stage = 3;
        for (i, a) in [
            c + 0xc120, c + GCTL, c + GUSB2PHYCFG, c + GUSB3PIPECTL, c + DCFG, c + DCTL, c + DSTS, c + QSCRATCH + 8,
            c + QSCRATCH + 0x10,
        ].into_iter().enumerate() {
            self.found[6 + i] = p.rd(a);
        }
        if self.found[6] >> 16 != 0x5533 && self.found[6] >> 16 != 0x3331 { return false; } // "U3", "31"
        self.stage = 4; // stopped
        self.set(p, c + DCTL, 1 << 31, 0);
        let left = p.rd(c + GEVNTCOUNT) & 0xffff;
        p.wr(c + GEVNTCOUNT, left);
        self.until(p, c + DSTS, 1 << 22, 1 << 22);
        self.stage = 5;
        // High speed only: the pipe clock comes from UTMI.
        let mux = c + QSCRATCH + 8;
        self.set(p, mux, 1 << 8, 1 << 8);
        p.delay_us(100);
        self.set(p, mux, 9, 9);
        p.delay_us(100);
        self.set(p, mux, 1 << 8, 0);
        p.wr(c + DCTL, 1 << 30);
        if !self.until(p, c + DCTL, 1 << 30, 0) { return false; }
        p.delay_us(1000);
        self.stage = 6;
        self.set(p, c + GCTL, 3 << 12, 2 << 12 | 1);
        self.set(p, c + GUSB2PHYCFG, 1 << 6 | 1 << 8, 0);
        self.set(p, c + GUSB3PIPECTL, 1 << 17, 0);
        self.set(p, c + QSCRATCH + 0x10, 0, 1 << 20 | 1 << 28); // VBUS is there
        self.set(p, c + QSCRATCH + 0x30, 0, 1 << 24);
        p.dma().fill(0);
        p.sync(0, DMA_BYTES, false);
        let pa = p.dma_pa();
        p.wr(c + GEVNTADRLO, pa as u32);
        p.wr(c + GEVNTADRLO + 4, (pa >> 32) as u32);
        p.wr(c + GEVNTSIZ, PAGE as u32);
        p.wr(c + DCFG, 1 << 17);
        p.wr(c + DEVTEN, 7 | 1 << 9);
        self.command(p, 0, 9, [0; 3]);
        self.configure(p, 0);
        self.command(p, 0, 2, [1, 0, 0]);
        self.command(p, 1, 2, [1, 0, 0]);
        p.wr(c + DALEPENA, 3);
        self.setup(p);
        if self.error != 0 { return false; }
        self.stage = 7; // running
        self.set(p, c + DCTL, 0xf << 9, 1 << 31);
        true
    }
    /// An endpoint command with its parameters 0..2; the first failure is kept in `error`.
    fn command(&mut self, p: &mut impl Port, ep: usize, cmd: u32, par: [u32; 3]) -> Option<u32> {
        let a = self.r.core + DEPCMD + ep * 16;
        for (i, v) in par.into_iter().enumerate() { p.wr(a - 4 - 4 * i, v); }
        p.wr(a, cmd | 1 << 10);
        let mut v = 0;
        for _ in 0..5000 {
            v = p.rd(a);
            if v & 1 << 10 == 0 { break; }
            p.delay_us(1);
        }
        if v & (0xf << 12 | 1 << 10) == 0 { return Some(v >> 16 & 0x7f); }
        if self.error == 0 { self.error = 1 << 31 | (ep as u32) << 24 | (cmd & 0xf) << 16 | v & 0xf400; }
        None
    }
    fn configure(&mut self, p: &mut impl Port, action: u32) {
        for ep in 0..2 {
            self.command(p, ep, 1, [64 << 3 | action << 30, (ep as u32) << 25 | 1 << 8 | 1 << 10, 0]);
        }
    }
    fn transfer(&mut self, p: &mut impl Port, ep: usize, buf: usize, len: usize, kind: u32) {
        let (at, pa) = (PAGE + ep * 16, p.dma_pa());
        let b = pa + buf as u64;
        let words = [b as u32, (b >> 32) as u32, len as u32, kind << 4 | 1 << 11 | 1 << 10 | 1 << 1 | 1];
        for (i, w) in words.into_iter().enumerate() {
            p.dma()[at + 4 * i..at + 4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        p.sync(at, 16, false);
        p.sync(buf, len.max(64), false);
        let t = pa + at as u64;
        self.resource[ep] = self.command(p, ep, 6, [(t >> 32) as u32, t as u32, 0]);
    }
    fn end(&mut self, p: &mut impl Port, ep: usize) {
        if let Some(r) = self.resource[ep].take() {
            self.command(p, ep, 8 | 1 << 11 | r << 16, [0; 3]);
            p.delay_us(100);
        }
    }
    fn setup(&mut self, p: &mut impl Port) {
        self.state = State::Setup;
        self.act = None;
        self.transfer(p, 0, PAGE + 64, 8, 2);
    }
    fn stall(&mut self, p: &mut impl Port) {
        self.end(p, 1);
        self.end(p, 0);
        self.command(p, 0, 4, [0; 3]);
        self.setup(p);
    }
    fn answer(&mut self, p: &mut impl Port, bytes: &[u8]) {
        p.dma()[2 * PAGE..2 * PAGE + bytes.len()].copy_from_slice(bytes);
        self.reply(p, bytes.len());
    }
    /// `len` bytes of the data page go to the computer.
    fn reply(&mut self, p: &mut impl Port, len: usize) {
        self.sent = len.min(self.asked);
        self.state = State::DataIn;
        self.early = false;
        self.transfer(p, 1, 2 * PAGE, self.sent, 5);
    }
    fn request(&mut self, p: &mut impl Port) {
        p.sync(PAGE + 64, 8, true);
        let mut s = [0; 8];
        s.copy_from_slice(&p.dma()[PAGE + 64..PAGE + 72]);
        self.setups += 1;
        let (value, index) = (setup_u16(&s, 2), setup_u16(&s, 4));
        self.asked = setup_u16(&s, 6);
        let addr = value as u32 | (index as u32) << 16;
        match (s[0], s[1]) {
            (0x80, 6) => match (value >> 8, value & 0xff) {
                (1, _) => self.answer(p, &DEVICE),
                (2, 0) => self.answer(p, &CONFIG),
                (3, 0) => self.answer(p, &[4, 3, 9, 4]),
                (3, n @ 1..=3) => {
                    let mut b = [0; 64];
                    let text = &STRINGS[n - 1];
                    let len = text.iter().position(|c| *c == 0).unwrap_or(text.len());
                    for (i, c) in text[..len].iter().enumerate() { b[2 + 2 * i] = *c; }
                    (b[0], b[1]) = (2 + 2 * len as u8, 3);
                    self.answer(p, &b[..2 + 2 * len]);
                }
                _ => self.stall(p),
            },
            (0x80..=0x82, 0) => self.answer(p, &[0, 0]),
            (0x80, 8) => self.answer(p, &[1]),
            (0x81, 10) => self.answer(p, &[0]),
            (0, 5) => {
                self.set(p, self.r.core + DCFG, 0x7f << 3, (value as u32 & 0x7f) << 3);
                self.state = State::Status2(false);
            }
            (0, 9) | (1, 11) | (0..=2, 1) => self.state = State::Status2(false),
            (0xc0, 1) if (1..=PAGE).contains(&self.asked) && p.read(addr, self.asked) => self.reply(p, self.asked),
            (0x40, 2) if (1..=PAGE).contains(&self.asked) => {
                self.out = (addr, self.asked);
                self.state = State::DataOut;
                // An OUT stage fills whole packets.
                self.transfer(p, 0, 2 * PAGE, (self.asked + 63) & !63, 5);
            }
            (0xc0, 3) => {
                let mut b = [0; 80];
                let head = [self.stage, self.resets, self.setups, self.events, self.error];
                for (o, v) in b.chunks_exact_mut(4).zip(head.iter().chain(&self.found)) { o.copy_from_slice(&v.to_le_bytes()); }
                self.answer(p, &b);
            }
            (0x40, 4) if self.asked == 0 => {
                self.state = State::Status2(false);
                self.act = Some(value as u16);
            }
            _ => self.stall(p),
        }
    }
    fn complete(&mut self, p: &mut impl Port, ep: usize) {
        // One that was ended may still report that it had completed.
        if self.resource[ep].take().is_none() { return; }
        match (self.state, ep) {
            (State::Setup, 0) => self.request(p),
            (State::DataIn, 1) => {
                // A short answer that fills whole packets ends with an empty one.
                if self.sent > 0 && self.sent < self.asked && self.sent % 64 == 0 {
                    self.sent = 0;
                    self.transfer(p, 1, 2 * PAGE, 0, 5);
                } else if self.early {
                    self.state = State::StatusOut(true);
                    self.transfer(p, 0, 2 * PAGE, 0, 4);
                } else {
                    self.state = State::StatusOut(false);
                }
            }
            (State::DataOut, 0) => {
                p.sync(2 * PAGE, PAGE, true);
                let (addr, len) = self.out;
                if p.write(addr, len) { self.state = State::StatusIn(false) } else { self.stall(p) }
            }
            (State::Status2(true) | State::StatusIn(true), 1) | (State::StatusOut(true), 0) => {
                let act = self.act.take();
                self.setup(p);
                if let Some(a) = act { p.action(a); }
            }
            _ => self.stall(p),
        }
    }
    /// The computer has reached a stage (`status`: 1 data, 2 status) nothing was started for.
    fn wanted(&mut self, p: &mut impl Port, ep: usize, status: u32) {
        match (self.state, ep, status) {
            (State::Status2(false), 1, 2) => {
                self.state = State::Status2(true);
                self.transfer(p, 1, 2 * PAGE, 0, 3);
            }
            (State::StatusIn(false), 1, 2) => {
                self.state = State::StatusIn(true);
                self.transfer(p, 1, 2 * PAGE, 0, 4);
            }
            (State::DataIn, 0, 2) => {
                // After a short answer this can come before that answer's own completion,
                // which follows when the controller has given the TRB back.
                p.sync(PAGE + 16, 16, true);
                if p.dma()[PAGE + 16 + 12] & 1 == 0 {
                    self.early = true;
                } else {
                    self.end(p, 1); // it took less than it asked for
                    self.state = State::StatusOut(true);
                    self.transfer(p, 0, 2 * PAGE, 0, 4);
                }
            }
            (State::StatusOut(false), 0, 2) => {
                self.state = State::StatusOut(true);
                self.transfer(p, 0, 2 * PAGE, 0, 4);
            }
            (_, _, 1 | 2) if self.resource[ep].is_none() => self.stall(p),
            _ => {}
        }
    }
    pub fn poll(&mut self, p: &mut impl Port) {
        if self.stage < 7 { return; }
        let c = self.r.core;
        let mut left = p.rd(c + GEVNTCOUNT) & 0xfffc;
        while left >= 4 {
            p.sync(self.event, 4, true);
            let e = &p.dma()[self.event..self.event + 4];
            let e = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            self.event = (self.event + 4) % PAGE;
            p.wr(c + GEVNTCOUNT, 4);
            left -= 4;
            self.events += 1;
            if e & 1 != 0 {
                match e >> 8 & 0xf {
                    0 | 9 => {
                        self.end(p, 1);
                        self.end(p, 0);
                        self.setup(p);
                    }
                    1 => {
                        self.resets += 1;
                        self.end(p, 1);
                        if self.state != State::Setup { self.end(p, 0); }
                        self.set(p, c + DCFG, 0x7f << 3, 0);
                        self.command(p, 0, 5, [0; 3]);
                        if self.resource[0].is_none() { self.setup(p); }
                    }
                    2 => self.configure(p, 2),
                    _ => {}
                }
            } else {
                let (ep, status) = ((e >> 1 & 0x1f) as usize, e >> 12 & 3);
                if ep < 2 {
                    match e >> 6 & 0xf {
                        1 => self.complete(p, ep),
                        3 => self.wanted(p, ep, status),
                        _ => {}
                    }
                }
            }
        }
    }
    pub fn stop(&mut self, p: &mut impl Port) {
        self.set(p, self.r.core + DCTL, 1 << 31, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};

    const PA: u64 = 0x8_c000_0000;
    const R: Regs = Regs { core: 0x100_0000, gcc: 0x1000 };
    /// The controller as the driver sees it: registers, events, TRBs, one transfer an endpoint.
    struct Model {
        reg: HashMap<usize, u32>,
        mem: Vec<u8>,
        events: RefCell<VecDeque<u32>>,
        at: usize,
        trb: [Option<usize>; 2],
        stalls: u32,
        ram: Vec<u8>,
        acted: Vec<u16>,
    }
    impl Model {
        fn event(&mut self, e: u32) {
            let at = self.at;
            self.mem[at..at + 4].copy_from_slice(&e.to_le_bytes());
            self.at = (at + 4) % PAGE;
            self.events.get_mut().push_back(e);
        }
        fn ep(&mut self, ep: usize, kind: u32, status: u32) { self.event(status << 12 | kind << 6 | (ep as u32) << 1); }
        fn word(&self, at: usize) -> u32 { u32::from_le_bytes(self.mem[at..at + 4].try_into().unwrap()) }
        /// The running transfer of an endpoint: where, how long, which kind. It is given back.
        fn take(&mut self, ep: usize) -> (usize, usize, u32) {
            let t = self.trb[ep].take().expect("a transfer");
            let ctrl = self.word(t + 12);
            assert_eq!(ctrl & 1, 1);
            self.mem[t + 12] &= !1;
            let buf = (u64::from(self.word(t)) | u64::from(self.word(t + 4)) << 32) - PA;
            (buf as usize, self.word(t + 8) as usize, ctrl >> 4 & 0x3f)
        }
    }
    impl Port for Model {
        fn rd(&self, a: usize) -> u32 {
            if a == R.core + GEVNTCOUNT { return 4 * self.events.borrow().len() as u32; }
            *self.reg.get(&a).unwrap_or(&0)
        }
        fn wr(&mut self, a: usize, mut v: u32) {
            if a == R.core + GEVNTCOUNT { for _ in 0..v / 4 { self.events.get_mut().pop_front(); } return; }
            if a == R.core + DCTL { v &= !(1 << 30); }
            if a == R.gcc + 4 { v |= 1 << 31; }
            for ep in 0..2 {
                if a != R.core + DEPCMD + 16 * ep { continue; }
                v &= !(1 << 10);
                match v & 0xf {
                    6 => {
                        assert!(self.trb[ep].is_none(), "one transfer an endpoint");
                        let t = u64::from(self.reg[&(a - 8)]) | u64::from(self.reg[&(a - 4)]) << 32;
                        self.trb[ep] = Some((t - PA) as usize);
                        v |= (ep as u32) << 16;
                    }
                    8 => self.trb[ep] = None,
                    4 => self.stalls += 1,
                    _ => {}
                }
            }
            self.reg.insert(a, v);
        }
        fn dma(&mut self) -> &mut [u8] { &mut self.mem }
        fn dma_pa(&self) -> u64 { PA }
        fn sync(&mut self, _: usize, _: usize, _: bool) {}
        fn delay_us(&mut self, _: u32) {}
        fn read(&mut self, a: u32, n: usize) -> bool {
            let Some(s) = self.ram.get(a as usize..a as usize + n) else { return false };
            self.mem[2 * PAGE..2 * PAGE + n].copy_from_slice(s);
            true
        }
        fn write(&mut self, a: u32, n: usize) -> bool {
            let Some(s) = self.ram.get_mut(a as usize..a as usize + n) else { return false };
            s.copy_from_slice(&self.mem[2 * PAGE..2 * PAGE + n]);
            true
        }
        fn action(&mut self, a: u16) -> bool { self.acted.push(a); true }
    }
    struct Host { u: Usb, m: Model, early: bool }
    impl Host {
        fn new(early: bool) -> Self {
            let mut m = Model {
                reg: HashMap::from([(R.core + 0xc120, 0x3331_0000)]), mem: vec![0; DMA_BYTES], events: Default::default(), at: 0,
                trb: [None; 2], stalls: 0, ram: (0..20000).map(|i| (i % 251) as u8).collect(), acted: vec![],
            };
            let mut u = Usb::new(R);
            m.reg.insert(R.core + DSTS, 1 << 22);
            assert!(u.start(&mut m), "stage {}", u.stage);
            m.event(1 | 1 << 8);
            m.event(1 | 2 << 8);
            u.poll(&mut m);
            Host { u, m, early }
        }
        fn poll(&mut self) { self.u.poll(&mut self.m); }
        /// A control transfer as a computer does it: the data, or None for a stall.
        fn control(&mut self, kind: u8, req: u8, addr: u32, len: usize, data: &[u8]) -> Option<Vec<u8>> {
            let (buf, n, trb) = self.m.take(0);
            assert_eq!((n, trb), (8, 2));
            let mut s = vec![kind, req];
            s.extend(addr.to_le_bytes());
            s.extend((len as u16).to_le_bytes());
            self.m.mem[buf..buf + 8].copy_from_slice(&s);
            let stalls = self.m.stalls;
            self.m.ep(0, 1, 0);
            self.poll();
            let mut got = vec![];
            if len > 0 && kind & 0x80 != 0 {
                loop {
                    if self.m.stalls != stalls { return None; }
                    let (buf, n, trb) = self.m.take(1);
                    assert_eq!(trb, 5);
                    got.extend_from_slice(&self.m.mem[buf..buf + n]);
                    let last = got.len() == len || n % 64 != 0 || n == 0;
                    if last && self.early && got.len() < len {
                        self.m.ep(0, 3, 2);
                        self.m.ep(1, 1, 0);
                        self.poll();
                        break;
                    }
                    self.m.ep(1, 1, 0);
                    if last { self.m.ep(0, 3, 2); }
                    self.poll();
                    if last { break; }
                }
                assert_eq!(self.m.take(0).2, 4);
                self.m.ep(0, 1, 0);
            } else {
                if self.m.stalls != stalls { return None; }
                if len > 0 {
                    let (buf, n, _) = self.m.take(0);
                    assert!(n >= len && n % 64 == 0);
                    self.m.mem[buf..buf + len].copy_from_slice(data);
                    self.m.ep(0, 1, 0);
                    self.poll();
                    if self.m.stalls != stalls { return None; }
                }
                self.m.ep(1, 3, 2);
                self.poll();
                assert_eq!(self.m.take(1).2, if len > 0 { 4 } else { 3 });
                self.m.ep(1, 1, 0);
            }
            self.poll();
            assert_eq!(self.u.error, 0);
            Some(got)
        }
    }
    #[test]
    fn a_computer_sets_it_up_and_moves_memory() {
        for early in [false, true] {
            let mut h = Host::new(early);
            assert_eq!(h.control(0x80, 6, 0x100, 64, &[]).unwrap(), DEVICE);
            assert_eq!(h.control(0, 5, 7, 0, &[]), Some(vec![]));
            assert_eq!(h.m.reg[&(R.core + DCFG)] >> 3 & 0x7f, 7);
            assert_eq!(h.control(0x80, 6, 0x200, 9, &[]).unwrap(), CONFIG[..9]);
            assert_eq!(h.control(0x80, 6, 0x200, 255, &[]).unwrap(), CONFIG);
            let name = h.control(0x80, 6, 0x0409_0302, 255, &[]).unwrap();
            assert_eq!(name[2..].iter().step_by(2).copied().collect::<Vec<u8>>(), STRINGS[1]);
            let maker = h.control(0x80, 6, 0x0409_0301, 255, &[]).unwrap();
            assert_eq!(maker, b"\x12\x03V\0i\0o\0l\0e\0t\0O\0S\0");
            assert_eq!(h.control(0x80, 6, 0x600, 10, &[]), None);
            assert_eq!(h.control(0, 9, 1, 0, &[]), Some(vec![]));
            for n in [1, 63, 64, 65, 4095, 4096] {
                assert_eq!(h.control(0xc0, 1, 4096, n, &[]).unwrap(), h.m.ram[4096..4096 + n]);
                let data: Vec<u8> = (0..n).map(|i| (i * 5) as u8).collect();
                assert!(h.control(0x40, 2, 8192, n, &data).is_some());
                assert_eq!(h.m.ram[8192..8192 + n], data);
            }
            // Refused addresses and sizes stall, and the next request works.
            assert_eq!(h.control(0xc0, 1, 19999, 2, &[]), None);
            assert_eq!(h.control(0x40, 2, 19999, 2, &[1, 2]), None);
            assert_eq!(h.control(0xc0, 1, 0, 4097, &[]), None);
            assert_eq!(h.control(0xc0, 3, 0, 255, &[]).unwrap().len(), 80);
            assert!(h.control(0x40, 4, 9, 0, &[]).is_some());
            assert_eq!(h.m.acted, [9]);
        }
    }
    #[test]
    fn an_answer_of_whole_packets_ends_with_an_empty_one() {
        let mut h = Host::new(false);
        h.u.asked = 255;
        h.u.end(&mut h.m, 0);
        h.u.answer(&mut h.m, &[7; 128]);
        assert_eq!(h.m.take(1).1, 128);
        h.m.ep(1, 1, 0);
        h.poll();
        assert_eq!(h.m.take(1).1, 0);
    }
    #[test]
    fn a_reset_in_any_stage_starts_over() {
        let mut h = Host::new(false);
        for stop in 0..4 {
            let (buf, ..) = h.m.take(0);
            h.m.mem[buf..buf + 8].copy_from_slice(if stop < 2 { &[0xc0, 1, 0, 0, 0, 0, 0, 16] } else { &[0x40, 2, 0, 0, 0, 0, 0, 16] });
            h.m.ep(0, 1, 0);
            h.poll();
            if stop == 1 { h.m.take(1); h.m.ep(1, 1, 0); h.poll(); }
            if stop == 3 { h.m.take(0); h.m.ep(0, 1, 0); h.poll(); }
            h.m.event(1 | 1 << 8);
            h.m.event(1 | 2 << 8);
            h.poll();
            assert_eq!(h.control(0x80, 6, 0x100, 18, &[]).unwrap(), DEVICE);
        }
    }
}
