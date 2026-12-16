//! GUI console: a retro RTOS / embedded-HMI panel drawn by our own
//! init directly on the Linux framebuffer (/dev/fb0). No X11/Wayland,
//! no compositor, no external crates.
//!
//! Visual identity (deliberately unlike both the rust-os flight-control
//! console and the short-lived modern indigo dashboard): classic
//! industrial touch-panel HMI — beige/gray (#D4D0C8) desktop, beveled
//! raised/sunken frames, square corners, navy title bar, LED lamps,
//! segmented bar meters, sunken readout fields and list box, status
//! bar. Think VxWorks/QNX/Windows CE-era equipment panels.
//!
//! The display comes from the firmware framebuffer (efifb / simpledrm,
//! built into the Alpine linux-lts kernel) or a DRM fbdev device
//! (bochs/virtio-gpu/... autoloaded by modalias). Input is evdev
//! (/dev/input/event*): PS/2 or USB keyboard, PS/2/USB mouse, USB tablet.
//!
//! The GUI runs in its own thread and only reads snapshots from
//! crate::state. Any failure here falls back to the text console; the
//! HTTP server is never blocked or taken down by the GUI.
//!
//! Every control on screen is wired to a real action (v0.3.2; cursor layer + rename in v0.3.3): the
//! menu bar opens classic dropdown menus (ファイル/表示/ツール/ヘルプ),
//! the title-bar icon opens a system menu, and the minimize /
//! maximize-restore / close buttons minimize to the desktop, toggle
//! windowed mode, and open the shutdown confirm. The face is a
//! classic Windows Server-era desktop (teal desktop, desktop icons,
//! Start button/menu, taskbar with tray clock) plus a Server
//! Manager-style management window (tree pane + pages + toolbar).
//! Original artwork only; no Microsoft assets. There are no
//! decorative controls.
//!
//! Geometry mirrored by scripts/test-gui.py is documented at each
//! layout helper (menu titles, title buttons, toolbar, tree, pages,
//! desktop icons, Start menu, taskbar).

use crate::font;
use crate::jpfont;
use crate::state::{self, Shared};
use std::ffi::CString;
use std::io::{self, Read};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

// ------------------------------------------------------------------ FFI ----

#[allow(non_camel_case_types)]
type c_int = i32;
#[allow(non_camel_case_types)]
type c_ulong = u64;
#[allow(non_camel_case_types)]
type c_void = std::ffi::c_void;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn statvfs(path: *const u8, buf: *mut c_void) -> c_int;
}

const FBIOGET_VSCREENINFO: u64 = 0x4600;
const FBIOPUT_VSCREENINFO: u64 = 0x4601;
const FBIOGET_FSCREENINFO: u64 = 0x4602;
const FBIOBLANK: u64 = 0x4611;
const KDSETMODE: u64 = 0x4B3A;
const KD_TEXT: u64 = 0x00;
const KD_GRAPHICS: u64 = 0x01;
const EVIOCGABS: u64 = 0x8018_4540; // _IOR('E', 0x40+axis, input_absinfo[24])

fn errno() -> io::Error {
    io::Error::last_os_error()
}

// ------------------------------------------------------------- colours -----

// Classic HMI palette: beige equipment gray, navy title bar, LED lamps.
const FACE: u32 = 0xd4d0_c8; // panel face / desktop
const FACE_LIGHT: u32 = 0xe4e0_d8;
const HILIGHT: u32 = 0xff_ff_ff; // bevel light edge
const SHADOW: u32 = 0x80_80_80; // bevel shadow edge
const DKSHADOW: u32 = 0x40_40_40; // bevel dark edge
const TEXT: u32 = 0x00_00_00;
const MUTED: u32 = 0x40_40_40;
const DISABLED: u32 = 0x80_80_80;
const NAVY: u32 = 0x00_00_80; // active title bar
const NAVY_END: u32 = 0x10_84_d0; // title bar gradient end (classic)
const TITLE_TEXT: u32 = 0xff_ff_ff;
const FIELD_BG: u32 = 0xff_ff_ff; // sunken readout / list box
const PLOT_BG: u32 = 0x00_00_00; // sunken graph plot
const PLOT_GRID: u32 = 0x00_40_00;
const LED_GREEN: u32 = 0x00_c0_00;
const LED_GREEN_HI: u32 = 0x80_ff_80;
const LED_AMBER: u32 = 0xff_c0_00;
const LED_RED: u32 = 0xe0_00_00;
const LED_OFF: u32 = 0x60_60_60;
const SEG_GREEN: u32 = 0x00_b0_00;
const SEG_YELLOW: u32 = 0xd8_c0_00;
const SEG_RED: u32 = 0xd8_00_00;
const DESKTOP: u32 = 0x00_80_80; // classic teal desktop (windowed/minimized)
const OK_TEXT: u32 = 0x00_70_00;
const WARN_TEXT: u32 = 0x9a_5b_00;
const ERR_TEXT: u32 = 0xb0_00_00;

// Mouse cursor sprite (classic arrow), composited as its own layer
// directly on the framebuffer so mouse motion never re-renders the
// scene (v0.3.3). 'X' = black outline, 'o' = white fill.
const CURSOR_W: i32 = 9;
const CURSOR_H: i32 = 16;
const CURSOR_SHAPE: [&str; 16] = [
    "X........",
    "XX.......",
    "XoX......",
    "XooX.....",
    "XoooX....",
    "XooooX...",
    "XoooooX..",
    "XooooooX.",
    "XoooooooX",
    "XooooXXXX",
    "XooXoX...",
    "XoX.XoX..",
    "XX..XoX..",
    "X....XoX.",
    ".....XoX.",
    "......XX.",
];

fn lerp_color(a: u32, b: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let ch = |shift: u32| {
        let (x, y) = (((a >> shift) & 0xff) as f32, ((b >> shift) & 0xff) as f32);
        (x + (y - x) * t) as u32
    };
    (ch(16) << 16) | (ch(8) << 8) | ch(0)
}

// ---------------------------------------------------------- framebuffer ----

struct Fb {
    _file: std::fs::File,
    ptr: *mut u8,
    map_len: usize,
    w: usize,
    h: usize,
    stride: usize, // bytes per line
    bpp: usize,
    red: (u32, u32),   // (offset, length)
    green: (u32, u32),
    blue: (u32, u32),
}

// The GUI thread owns the Fb exclusively; raw pointer never leaves it.
unsafe impl Send for Fb {}

impl Fb {
    fn open() -> io::Result<Fb> {
        // The fb device may appear a moment after module autoload.
        let deadline = Instant::now() + Duration::from_secs(8);
        let file = loop {
            match std::fs::OpenOptions::new().read(true).write(true).open("/dev/fb0") {
                Ok(f) => break f,
                Err(e) => {
                    if Instant::now() > deadline {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        };
        let fd = file.as_raw_fd();
        // struct fb_var_screeninfo is 160 bytes; fb_fix_screeninfo 80.
        let mut var = [0u8; 160];
        let mut fix = [0u8; 80];
        if unsafe { ioctl(fd, FBIOGET_VSCREENINFO, var.as_mut_ptr()) } < 0 {
            return Err(errno());
        }
        if unsafe { ioctl(fd, FBIOGET_FSCREENINFO, fix.as_mut_ptr()) } < 0 {
            return Err(errno());
        }
        let u32at = |b: &[u8], off: usize| u32::from_ne_bytes(b[off..off + 4].try_into().unwrap());
        let w = u32at(&var, 0) as usize;
        let h = u32at(&var, 4) as usize;
        let bpp = u32at(&var, 24) as usize;
        let field = |off: usize| (u32at(&var, off), u32at(&var, off + 4));
        let red = field(32);
        let green = field(44);
        let blue = field(56);
        let smem_len = u32at(&fix, 24) as usize;
        let stride = u32at(&fix, 48) as usize;
        if w == 0 || h == 0 || stride == 0 || !matches!(bpp, 16 | 24 | 32) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported framebuffer {w}x{h} {bpp}bpp"),
            ));
        }
        let map_len = smem_len.max(stride * h);
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                map_len,
                0x1 | 0x2,       // PROT_READ | PROT_WRITE
                0x01,            // MAP_SHARED
                fd,
                0,
            )
        };
        if ptr as isize == -1 || ptr.is_null() {
            return Err(errno());
        }
        // Unblank and re-activate the current mode: some fbdev drivers
        // (and deferred fbcon takeover) leave the display dark until
        // the mode is explicitly put back.
        unsafe {
            ioctl(fd, FBIOBLANK, 0u64); // FB_BLANK_UNBLANK
            ioctl(fd, FBIOPUT_VSCREENINFO, var.as_mut_ptr());
        }
        println!("[gui] framebuffer /dev/fb0: {w}x{h} {bpp}bpp stride {stride}");
        Ok(Fb {
            _file: file,
            ptr: ptr as *mut u8,
            map_len,
            w,
            h,
            stride,
            bpp,
            red,
            green,
            blue,
        })
    }

    /// Pack one canvas pixel (0x00RRGGBB) into the framebuffer format,
    /// applying the screensaver dim factor.
    fn pack(&self, px: u32, dim: f32) -> u32 {
        let scale = |v: u32, len: u32| -> u32 {
            if len >= 8 {
                v << (len - 8)
            } else {
                (v >> (8 - len)) & ((1u32 << len) - 1)
            }
        };
        let (mut r, mut g, mut b) = ((px >> 16) & 0xff, (px >> 8) & 0xff, px & 0xff);
        if dim < 0.999 {
            r = (r as f32 * dim) as u32;
            g = (g as f32 * dim) as u32;
            b = (b as f32 * dim) as u32;
        }
        (scale(r, self.red.1) << self.red.0)
            | (scale(g, self.green.1) << self.green.0)
            | (scale(b, self.blue.1) << self.blue.0)
    }

    fn put_pixel(&mut self, x: i32, y: i32, px: u32, dim: f32) {
        if x < 0 || y < 0 || x as usize >= self.w || y as usize >= self.h {
            return;
        }
        let bytes_pp = self.bpp / 8;
        let value = self.pack(px, dim);
        let dst = unsafe { self.ptr.add(y as usize * self.stride + x as usize * bytes_pp) };
        for i in 0..bytes_pp {
            unsafe { *dst.add(i) = (value >> (8 * i)) as u8 };
        }
    }

    fn blit(&mut self, canvas: &Canvas, dim: f32) {
        self.blit_rect(canvas, 0, 0, self.w as i32, self.h as i32, dim);
    }

    /// Copy a rectangle of the back buffer to the framebuffer. Used
    /// for the full-screen scene blit and for restoring the small
    /// rectangle under the old cursor position (cursor layer).
    fn blit_rect(&mut self, canvas: &Canvas, x: i32, y: i32, w: i32, h: i32, dim: f32) {
        let bytes_pp = self.bpp / 8;
        let x0 = x.max(0) as usize;
        let y0 = y.max(0) as usize;
        let x1 = (x + w).min(self.w as i32).min(canvas.w as i32).max(0) as usize;
        let y1 = (y + h).min(self.h as i32).min(canvas.h as i32).max(0) as usize;
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let fast = self.bpp == 32
            && dim >= 0.999
            && self.red.0 == 16
            && self.green.0 == 8
            && self.blue.0 == 0;
        for yy in y0..y1 {
            let row = unsafe { self.ptr.add(yy * self.stride + x0 * bytes_pp) };
            let src = &canvas.px[yy * canvas.w + x0..yy * canvas.w + x1];
            if fast {
                // Fast path: xrgb8888, our canvas format already matches.
                unsafe {
                    std::ptr::copy_nonoverlapping(src.as_ptr() as *const u8, row, src.len() * 4);
                }
                continue;
            }
            for (i, &px) in src.iter().enumerate() {
                let value = self.pack(px, dim);
                let dst = unsafe { row.add(i * bytes_pp) };
                for b in 0..bytes_pp {
                    unsafe { *dst.add(b) = (value >> (8 * b)) as u8 };
                }
            }
        }
    }

    /// Cursor-layer update: restore the scene under the old cursor
    /// rectangle from the back buffer, then draw the cursor at the
    /// new position directly on the framebuffer. The scene itself
    /// never contains the cursor, so pure mouse motion costs two
    /// ~9x16 rect operations instead of a full render + blit.
    /// Positions are screen coords (pixel-orbit offset included).
    fn update_cursor(
        &mut self,
        canvas: &Canvas,
        old: Option<(i32, i32)>,
        new: Option<(i32, i32)>,
        dim: f32,
    ) {
        if let Some((ox, oy)) = old {
            self.blit_rect(canvas, ox, oy, CURSOR_W, CURSOR_H, dim);
        }
        if let Some((nx, ny)) = new {
            for (row, line) in CURSOR_SHAPE.iter().enumerate() {
                for (col, ch) in line.chars().enumerate() {
                    let color = match ch {
                        'X' => TEXT,
                        'o' => HILIGHT,
                        _ => continue,
                    };
                    self.put_pixel(nx + col as i32, ny + row as i32, color, dim);
                }
            }
        }
    }
}

impl Drop for Fb {
    fn drop(&mut self) {
        unsafe { munmap(self.ptr as *mut c_void, self.map_len) };
    }
}

/// Switch the VT to graphics mode so fbcon text does not overwrite the
/// GUI. Returns a handle whose drop restores text mode.
struct VtGraphics {
    file: Option<std::fs::File>,
}

impl VtGraphics {
    fn acquire() -> VtGraphics {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty0")
            .ok();
        if let Some(f) = &file {
            let rc = unsafe { ioctl(f.as_raw_fd(), KDSETMODE, KD_GRAPHICS) };
            if rc < 0 {
                eprintln!("[gui] KD_GRAPHICS failed: {} (continuing anyway)", errno());
            }
        }
        VtGraphics { file }
    }
    fn restore(&self) {
        if let Some(f) = &self.file {
            unsafe { ioctl(f.as_raw_fd(), KDSETMODE, KD_TEXT) };
        }
    }
}

impl Drop for VtGraphics {
    fn drop(&mut self) {
        self.restore();
    }
}

// --------------------------------------------------------------- canvas ----

struct Canvas {
    w: usize,
    h: usize,
    px: Vec<u32>,
    ox: i32, // pixel-orbit offset
    oy: i32,
    tx: i32, // translation (window position in windowed mode)
    ty: i32,
}

impl Canvas {
    fn new(w: usize, h: usize) -> Canvas {
        Canvas { w, h, px: vec![FACE; w * h], ox: 0, oy: 0, tx: 0, ty: 0 }
    }


    fn set(&mut self, x: i32, y: i32, color: u32) {
        let (x, y) = (x + self.ox + self.tx, y + self.oy + self.ty);
        if x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h {
            self.px[y as usize * self.w + x as usize] = color;
        }
    }

    fn fill(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        // Clip once, then fill row slices (much faster than per-pixel
        // set() under QEMU TCG; scene render is mostly big fills).
        let x0 = (x + self.ox + self.tx).max(0);
        let y0 = (y + self.oy + self.ty).max(0);
        let x1 = (x + w + self.ox + self.tx).min(self.w as i32);
        let y1 = (y + h + self.oy + self.ty).min(self.h as i32);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        for yy in y0..y1 {
            let start = yy as usize * self.w + x0 as usize;
            self.px[start..start + (x1 - x0) as usize].fill(color);
        }
    }

    /// Checkerboard dither over the whole canvas (modal dialog dim),
    /// written directly into the pixel buffer.
    fn dither(&mut self, color: u32) {
        for y in 0..self.h {
            let start = y * self.w;
            let row = &mut self.px[start..start + self.w];
            let mut x = (y + self.oy as usize) % 2;
            // Pattern parity is in logical coords; orbit offset shifts it.
            if self.ox % 2 != 0 {
                x = 1 - x;
            }
            while x < self.w {
                row[x] = color;
                x += 2;
            }
        }
    }

    fn border(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        self.fill(x, y, w, 1, color);
        self.fill(x, y + h - 1, w, 1, color);
        self.fill(x, y, 1, h, color);
        self.fill(x + w - 1, y, 1, h, color);
    }

    /// Raised 3D frame (classic bevel): white/light top-left edges,
    /// gray/black bottom-right edges. `thick` = 2px double bevel.
    fn bevel_raised(&mut self, x: i32, y: i32, w: i32, h: i32, thick: bool) {
        // outer edge
        self.fill(x, y, w, 1, HILIGHT);
        self.fill(x, y, 1, h, HILIGHT);
        self.fill(x, y + h - 1, w, 1, DKSHADOW);
        self.fill(x + w - 1, y, 1, h, DKSHADOW);
        if thick && w > 4 && h > 4 {
            self.fill(x + 1, y + 1, w - 2, 1, FACE_LIGHT);
            self.fill(x + 1, y + 1, 1, h - 2, FACE_LIGHT);
            self.fill(x + 1, y + h - 2, w - 2, 1, SHADOW);
            self.fill(x + w - 2, y + 1, 1, h - 2, SHADOW);
        }
    }

    /// Sunken 3D frame (inverse bevel) around an inset field.
    fn bevel_sunken(&mut self, x: i32, y: i32, w: i32, h: i32, thick: bool) {
        self.fill(x, y, w, 1, SHADOW);
        self.fill(x, y, 1, h, SHADOW);
        self.fill(x, y + h - 1, w, 1, HILIGHT);
        self.fill(x + w - 1, y, 1, h, HILIGHT);
        if thick && w > 4 && h > 4 {
            self.fill(x + 1, y + 1, w - 2, 1, DKSHADOW);
            self.fill(x + 1, y + 1, 1, h - 2, DKSHADOW);
            self.fill(x + 1, y + h - 2, w - 2, 1, FACE_LIGHT);
            self.fill(x + w - 2, y + 1, 1, h - 2, FACE_LIGHT);
        }
    }

    /// Etched group box with a label sitting on the top border,
    /// the way old HMI / Win32 dialog group boxes look.
    fn group_box(&mut self, x: i32, y: i32, w: i32, h: i32, title: &str) {
        // Etched border: shadow line offset by a highlight line.
        self.fill(x, y, w, 1, SHADOW);
        self.fill(x, y + 1, w, 1, HILIGHT);
        self.fill(x, y + h - 2, w, 1, SHADOW);
        self.fill(x, y + h - 1, w, 1, HILIGHT);
        self.fill(x, y, 1, h, SHADOW);
        self.fill(x + 1, y, 1, h, HILIGHT);
        self.fill(x + w - 2, y, 1, h, SHADOW);
        self.fill(x + w - 1, y, 1, h, HILIGHT);
        if !title.is_empty() {
            let label = format!(" {title} ");
            let tw = text_width(&label, 1);
            self.fill(x + 10, y - 2, tw, 5, FACE);
            self.text(x + 10, y - 10, &label, TEXT, 1);
        }
    }

    /// Sunken readout field (white inset with inverse bevel).
    fn field(&mut self, x: i32, y: i32, w: i32, h: i32, bg: u32) {
        self.fill(x, y, w, h, bg);
        self.bevel_sunken(x, y, w, h, true);
    }

    /// Panel LED lamp: dark bezel ring, coloured lens, specular dot.
    fn led(&mut self, cx: i32, cy: i32, r: i32, color: u32, hi: u32) {
        for dy in -r - 2..=r + 2 {
            for dx in -r - 2..=r + 2 {
                let d2 = dx * dx + dy * dy;
                if d2 <= (r + 2) * (r + 2) {
                    self.set(cx + dx, cy + dy, DKSHADOW);
                }
            }
        }
        for dy in -r..=r {
            for dx in -r..=r {
                if dx * dx + dy * dy <= r * r {
                    self.set(cx + dx, cy + dy, color);
                }
            }
        }
        // Specular highlight, upper-left.
        let hr = (r / 3).max(1);
        for dy in -hr..=hr {
            for dx in -hr..=hr {
                if dx * dx + dy * dy <= hr * hr {
                    self.set(cx - r / 3 + dx, cy - r / 3 + dy, hi);
                }
            }
        }
    }

    /// Bold text the old way: draw twice, 1px apart.
    fn text_bold(&mut self, x: i32, y: i32, s: &str, color: u32, scale: i32) -> i32 {
        self.text(x, y, s, color, scale);
        self.text(x + 1, y, s, color, scale)
    }

    /// Draw UTF-8 text (ASCII 10x20 Share Tech Mono + 16x16 Japanese).
    /// Returns the drawn width in pixels.
    fn text(&mut self, x: i32, y: i32, s: &str, color: u32, scale: i32) -> i32 {
        let bytes = s.as_bytes();
        let mut cx = x;
        let mut i = 0;
        while i < bytes.len() {
            let (cp, consumed) = jpfont::decode_utf8(&bytes[i..]);
            i += consumed.max(1);
            if cp < 0x80 {
                let idx = if (0x20..=0x7e).contains(&cp) { (cp - 0x20) as usize } else { 0 };
                if scale == 2 {
                    // Dedicated bold 20x40 glyphs: smooth big text,
                    // not pixel-doubled small text.
                    let glyph = &font::FONT_L[idx];
                    for (row, bits) in glyph.iter().enumerate() {
                        for col in 0..20 {
                            if bits & (1 << (19 - col)) != 0 {
                                self.set(cx + col, y + row as i32, color);
                            }
                        }
                    }
                } else {
                    let glyph = &font::FONT[idx];
                    for (row, bits) in glyph.iter().enumerate() {
                        for col in 0..10 {
                            if bits & (1 << (9 - col)) != 0 {
                                self.fill(
                                    cx + col * scale,
                                    y + row as i32 * scale,
                                    scale,
                                    scale,
                                    color,
                                );
                            }
                        }
                    }
                }
                cx += 10 * scale;
            } else if let Some(glyph) = jpfont::glyph(cp) {
                for row in 0..16 {
                    let bits = u16::from_be_bytes([glyph[row * 2], glyph[row * 2 + 1]]);
                    for col in 0..16 {
                        if bits & (1 << (15 - col)) != 0 {
                            self.fill(
                                cx + col * scale,
                                y + (2 + row as i32) * scale,
                                scale,
                                scale,
                                color,
                            );
                        }
                    }
                }
                cx += 16 * scale;
            } else {
                self.border(cx + 1, y + 2 * scale, 14 * scale, 16 * scale, color);
                cx += 16 * scale;
            }
        }
        cx - x
    }

    fn text_right(&mut self, right: i32, y: i32, s: &str, color: u32, scale: i32) {
        let w = text_width(s, scale);
        self.text(right - w, y, s, color, scale);
    }

    /// Segmented LED bar meter: discrete blocks, green -> yellow ->
    /// red by segment position, unlit segments in dull gray.
    fn bar(&mut self, x: i32, y: i32, w: i32, frac: f32, _color: u32) {
        let h = 14;
        self.field(x, y, w, h, 0x30_30_30);
        let inner_x = x + 3;
        let inner_w = w - 6;
        let seg_w = 9;
        let gap = 3;
        let n = (inner_w / (seg_w + gap)).max(1);
        let lit = (n as f32 * frac.clamp(0.0, 1.0)).round() as i32;
        for i in 0..n {
            let sx = inner_x + i * (seg_w + gap);
            let color = if i < lit {
                let t = i as f32 / n.max(1) as f32;
                if t < 0.65 {
                    SEG_GREEN
                } else if t < 0.85 {
                    SEG_YELLOW
                } else {
                    SEG_RED
                }
            } else {
                0x4a_4a_4a
            };
            self.fill(sx, y + 3, seg_w, h - 6, color);
        }
    }
}

fn text_width(s: &str, scale: i32) -> i32 {
    jpfont::text_width(s.as_bytes()) as i32 * scale
}

fn truncate_to(s: &str, max_px: i32, scale: i32) -> String {
    if text_width(s, scale) <= max_px {
        return s.to_string();
    }
    let mut out = String::new();
    for ch in s.chars() {
        let cand = format!("{out}{ch}");
        if text_width(&cand, scale) > max_px - 30 * scale {
            break;
        }
        out = cand;
    }
    out.push_str("...");
    out
}

// ---------------------------------------------------------------- stats ----

#[derive(Default, Clone)]
#[allow(dead_code)] // www usage is collected for the dashboard
struct Stats {
    cpu_pct: f32,
    mem_used: u64,
    mem_total: u64,
    rx: u64,
    tx: u64,
    data_used: u64,
    data_total: u64,
    www_used: u64,
    www_total: u64,
    counter: Option<u64>,
}

fn read_cpu_times() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().next()?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse().ok())
        .collect();
    if fields.len() < 5 {
        return None;
    }
    let idle = fields[3] + fields[4];
    let total: u64 = fields.iter().sum();
    Some((idle, total))
}

fn read_mem() -> (u64, u64) {
    let mut total = 0u64;
    let mut avail = 0u64;
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("MemTotal:") {
                total = v.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0) * 1024;
            } else if let Some(v) = line.strip_prefix("MemAvailable:") {
                avail = v.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0) * 1024;
            }
        }
    }
    (total.saturating_sub(avail), total)
}

fn read_net(iface: Option<&str>) -> (u64, u64) {
    if let Ok(text) = std::fs::read_to_string("/proc/net/dev") {
        for line in text.lines().skip(2) {
            let Some((name, rest)) = line.split_once(':') else { continue };
            let name = name.trim();
            if name == "lo" {
                continue;
            }
            if let Some(want) = iface {
                if name != want {
                    continue;
                }
            }
            let f: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
            if f.len() >= 9 {
                return (f[0], f[8]);
            }
        }
    }
    (0, 0)
}

fn fs_usage(path: &str) -> (u64, u64) {
    let c = match CString::new(path) {
        Ok(c) => c,
        Err(_) => return (0, 0),
    };
    let mut buf = [0u64; 16];
    let rc = unsafe { statvfs(c.as_ptr() as *const u8, buf.as_mut_ptr() as *mut c_void) };
    if rc != 0 {
        return (0, 0);
    }
    // struct statvfs: f_bsize, f_frsize, f_blocks, f_bfree, f_bavail, ...
    let frsize = buf[1];
    let total = buf[2] * frsize;
    let free = buf[4] * frsize;
    (total.saturating_sub(free), total)
}

fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn fmt_uptime(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86400, (secs % 86400) / 3600, (secs % 3600) / 60, secs % 60);
    if d > 0 {
        format!("{d}d {h:02}:{m:02}:{s:02}")
    } else {
        format!("{h:02}:{m:02}:{s:02}")
    }
}

// ---------------------------------------------------------------- input ----

#[derive(Debug, Clone, Copy)]
enum Input {
    Key(u16),
    KeyUp(u16),
    MouseRel(i32, i32),
    MouseAbs(i32, i32, i32, i32), // x, y, max_x, max_y
    MouseButton(bool),            // left button down/up
}

const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const BTN_LEFT: u16 = 0x110;
const KEY_ESC: u16 = 1;
const KEY_ENTER: u16 = 28;
const KEY_R: u16 = 19;
const KEY_Y: u16 = 21;
const KEY_S: u16 = 31;
const KEY_N: u16 = 49;
const KEY_A: u16 = 30;
const KEY_C: u16 = 46;
const KEY_D: u16 = 32;
const KEY_F: u16 = 33;
const KEY_H: u16 = 35;
const KEY_K: u16 = 37;
const KEY_L: u16 = 38;
const KEY_M: u16 = 50;
const KEY_T: u16 = 20;
const KEY_P: u16 = 25;
const KEY_E: u16 = 18;
const KEY_V: u16 = 47;
const KEY_B: u16 = 48;
const KEY_G: u16 = 34;
const KEY_W: u16 = 17;
const KEY_I: u16 = 23;
const KEY_U: u16 = 22;
const KEY_SPACE: u16 = 57;
const KEY_F6: u16 = 64;
const KEY_F10: u16 = 68;
const KEY_UP: u16 = 103;
const KEY_LEFT: u16 = 105;
const KEY_RIGHT: u16 = 106;
const KEY_DOWN: u16 = 108;
const KEY_LEFTALT: u16 = 56;
const KEY_RIGHTALT: u16 = 100;

fn spawn_input(tx: Sender<Input>) {
    std::thread::spawn(move || {
        let mut seen = std::collections::HashSet::new();
        loop {
            if let Ok(entries) = std::fs::read_dir("/dev/input") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !name.starts_with("event") || seen.contains(&name) {
                        continue;
                    }
                    seen.insert(name.clone());
                    let path = entry.path();
                    let tx = tx.clone();
                    std::thread::spawn(move || input_reader(path, tx));
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

fn input_reader(path: std::path::PathBuf, tx: Sender<Input>) {
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => return,
    };
    // Absolute axis ranges (USB tablet); (0,0) means relative-only.
    let abs_range = |axis: u16| -> (i32, i32) {
        let mut info = [0i32; 6]; // value, min, max, fuzz, flat, resolution
        let rc = unsafe {
            ioctl(
                file.as_raw_fd(),
                EVIOCGABS + axis as u64,
                info.as_mut_ptr(),
            )
        };
        if rc < 0 {
            (0, 0)
        } else {
            (info[1], info[2])
        }
    };
    let (min_x, max_x) = abs_range(ABS_X);
    let (min_y, max_y) = abs_range(ABS_Y);
    let has_abs = max_x > min_x && max_y > min_y;
    println!(
        "[gui] input device {} ({})",
        path.display(),
        if has_abs { "absolute pointer" } else { "keyboard/relative" }
    );

    // struct input_event: timeval(16) + type u16 + code u16 + value i32.
    let mut buf = [0u8; 24];
    let (mut abs_x, mut abs_y) = (0i32, 0i32);
    let (mut rel_x, mut rel_y) = (0i32, 0i32);
    let mut abs_dirty = false;
    loop {
        let mut filled = 0;
        while filled < buf.len() {
            match file.read(&mut buf[filled..]) {
                Ok(0) => return,
                Ok(n) => filled += n,
                Err(_) => return,
            }
        }
        let ty = u16::from_ne_bytes(buf[16..18].try_into().unwrap());
        let code = u16::from_ne_bytes(buf[18..20].try_into().unwrap());
        let value = i32::from_ne_bytes(buf[20..24].try_into().unwrap());
        // Coalesce pointer axes until EV_SYN: X and Y arrive as
        // separate events, and emitting each one would move the
        // cursor in an L shape (crossing neighbouring menu titles
        // and switching menus by accident).
        let event = match (ty, code) {
            (EV_KEY, BTN_LEFT) => Some(Input::MouseButton(value != 0)),
            (EV_KEY, _) if value == 1 => Some(Input::Key(code)),
            (EV_KEY, _) if value == 0 => Some(Input::KeyUp(code)),
            (EV_REL, REL_X) => {
                rel_x += value;
                None
            }
            (EV_REL, REL_Y) => {
                rel_y += value;
                None
            }
            (EV_ABS, ABS_X) if has_abs => {
                abs_x = value;
                abs_dirty = true;
                None
            }
            (EV_ABS, ABS_Y) if has_abs => {
                abs_y = value;
                abs_dirty = true;
                None
            }
            (0, 0) => {
                // EV_SYN / SYN_REPORT: flush coalesced pointer motion.
                if abs_dirty {
                    abs_dirty = false;
                    Some(Input::MouseAbs(
                        abs_x - min_x,
                        abs_y - min_y,
                        max_x - min_x,
                        max_y - min_y,
                    ))
                } else if rel_x != 0 || rel_y != 0 {
                    let e = Input::MouseRel(rel_x, rel_y);
                    rel_x = 0;
                    rel_y = 0;
                    Some(e)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(event) = event {
            if tx.send(event).is_err() {
                return;
            }
        }
    }
}

// --------------------------------------------------------------- layout ----

type Rect = (i32, i32, i32, i32);

#[derive(Debug, Clone, Copy, PartialEq)]
enum Action {
    Reboot,
    Shutdown,
    Rollback,
}

struct Layout {
    m: i32,
    title_h: i32,
    status_h: i32,
}

fn layout(w: i32, h: i32) -> Layout {
    let m = (w / 80).clamp(8, 16);
    let _ = h;
    Layout { m, title_h: 36, status_h: 28 }
}

fn inside(mx: i32, my: i32, r: Rect) -> bool {
    mx >= r.0 && mx < r.0 + r.2 && my >= r.1 && my < r.1 + r.3
}

/// Taskbar height when windowed/minimized (classic desktop mode).
const TASKBAR_H: i32 = 40;

/// The console window rect on screen: full screen when maximized,
/// inset with teal desktop + taskbar visible when windowed.
fn window_rect(w: i32, h: i32, maximized: bool, pos: Option<(i32, i32)>) -> Rect {
    if maximized {
        (0, 0, w, h - TASKBAR_H)
    } else {
        let mx = (w / 16).clamp(40, 80);
        let top = 36;
        let ww = w - mx * 2;
        let wh = h - TASKBAR_H - 16 - top;
        let (x, y) = pos.unwrap_or((mx, top));
        (
            x.clamp(0, (w - 200).max(0)),
            y.clamp(0, (h - TASKBAR_H - 60).max(0)),
            ww,
            wh,
        )
    }
}

fn start_button_rect(h: i32) -> Rect {
    (4, h - TASKBAR_H + 4, 118, TASKBAR_H - 8)
}

fn task_button_rect(_w: i32, h: i32) -> Rect {
    (128, h - TASKBAR_H + 4, 300, TASKBAR_H - 8)
}

/// Management-window pages (tree pane nodes).
#[derive(Debug, Clone, Copy, PartialEq)]
enum Page {
    Overview,
    Web,
    Sites,
    Log,
    Network,
    Storage,
    System,
    Settings,
    Installer,
    Stats,
    Update,
}

impl Page {
    fn next(self) -> Page {
        match self {
            Page::Overview => Page::Web,
            Page::Web => Page::Sites,
            Page::Sites => Page::Log,
            Page::Log => Page::Network,
            Page::Network => Page::Storage,
            Page::Storage => Page::System,
            Page::System => Page::Settings,
            Page::Settings => Page::Installer,
            Page::Installer => Page::Stats,
            Page::Stats => Page::Update,
            Page::Update => Page::Overview,
        }
    }
}

/// Title-bar window buttons (minimize, maximize/restore, close),
/// window-local coordinates.
fn title_btn_rects(win_w: i32) -> [Rect; 3] {
    let bw = 24;
    let bh = 24;
    let mut out = [(0, 0, 0, 0); 3];
    for i in 0..3 {
        out[i] = (4 + (win_w - 8) - 4 - (3 - i as i32) * (bw + 2), 8, bw, bh);
    }
    out
}

/// The "php" icon tile at the left of the title bar (system menu).
fn title_icon_rect() -> Rect {
    (9, 9, 34, 22)
}

// ---------------------------------------------------------------- menus ----

const MENU_TITLES: [&str; 4] = ["ファイル(F)", "表示(V)", "ツール(T)", "ヘルプ(H)"];
/// Menu index 4 is the title-bar icon system menu.
const MENU_SYSTEM: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq)]
enum MenuAction {
    Reboot,
    Shutdown,
    ClearLog,
    ResetStats,
    DimScreen,
    ToggleMax,
    Minimize,
    DhcpRenew,
    NetInfo,
    StorageInfo,
    AdminInfo,
    PinReissue,
    ToggleAdmin,
    PresetProduction,
    PresetDevelopment,
    OpenSettings,
    OpenSites,
    OpenInstaller,
    OpenStats,
    OpenUpdate,
    About,
    Keys,
    Separator,
}

struct MenuItem {
    label: String,
    action: MenuAction,
    mnemonic: u16,
    checked: bool,
}

fn item(label: &str, action: MenuAction, mnemonic: u16) -> MenuItem {
    MenuItem { label: label.to_string(), action, mnemonic, checked: false }
}

fn menu_items(menu: usize, maximized: bool) -> Vec<MenuItem> {
    match menu {
        0 => vec![
            item("再起動(R)", MenuAction::Reboot, KEY_R),
            item("シャットダウン(S)", MenuAction::Shutdown, KEY_S),
        ],
        1 => vec![
            item("アクセスログをクリア(L)", MenuAction::ClearLog, KEY_L),
            item("統計をリセット(R)", MenuAction::ResetStats, KEY_R),
            item("", MenuAction::Separator, 0),
            item("画面を減光(D)", MenuAction::DimScreen, KEY_D),
            item("", MenuAction::Separator, 0),
            MenuItem {
                label: "最大化(M)".to_string(),
                action: MenuAction::ToggleMax,
                mnemonic: KEY_M,
                checked: maximized,
            },
        ],
        2 => vec![
            item("DHCP再取得(D)", MenuAction::DhcpRenew, KEY_D),
            item("", MenuAction::Separator, 0),
            item("ネットワーク情報(N)", MenuAction::NetInfo, KEY_N),
            item("ストレージ情報(S)", MenuAction::StorageInfo, KEY_S),
            item("", MenuAction::Separator, 0),
            item("管理画面情報(M)", MenuAction::AdminInfo, KEY_M),
            item("PIN再発行(P)", MenuAction::PinReissue, KEY_P),
            MenuItem {
                label: "管理画面を有効にする(E)".to_string(),
                action: MenuAction::ToggleAdmin,
                mnemonic: KEY_E,
                checked: crate::admin::admin().map(|a| a.enabled()).unwrap_or(false),
            },
            item("", MenuAction::Separator, 0),
            MenuItem {
                label: "本番モード(B)".to_string(),
                action: MenuAction::PresetProduction,
                mnemonic: KEY_B,
                checked: crate::settings::get().mode == "production",
            },
            MenuItem {
                label: "開発モード(K)".to_string(),
                action: MenuAction::PresetDevelopment,
                mnemonic: KEY_K,
                checked: crate::settings::get().mode == "development",
            },
            item("設定ページ(G)", MenuAction::OpenSettings, KEY_G),
            item("", MenuAction::Separator, 0),
            item("サイト一覧(W)", MenuAction::OpenSites, KEY_W),
            item("統計(T)", MenuAction::OpenStats, KEY_T),
            item("アップデート(U)", MenuAction::OpenUpdate, KEY_U),
            item("インストーラー(I)", MenuAction::OpenInstaller, KEY_I),
        ],
        3 => vec![
            item("バージョン情報(A)", MenuAction::About, KEY_A),
            item("キーボード操作(K)", MenuAction::Keys, KEY_K),
        ],
        _ => vec![
            item(
                if maximized { "元に戻す(R)" } else { "最大化(M)" },
                MenuAction::ToggleMax,
                if maximized { KEY_R } else { KEY_M },
            ),
            item("最小化(N)", MenuAction::Minimize, KEY_N),
            item("", MenuAction::Separator, 0),
            item("閉じる(C)", MenuAction::Shutdown, KEY_C),
        ],
    }
}

/// Menu-bar title rects, window-local.
fn menu_title_rects(win_w: i32) -> [Rect; 4] {
    let m = (win_w / 80).clamp(8, 16);
    let mut out = [(0, 0, 0, 0); 4];
    let mut x = m;
    for (i, title) in MENU_TITLES.iter().enumerate() {
        let w = text_width(title, 1) + 18;
        out[i] = (x, 40, w, 22);
        x += w + 2;
    }
    out
}

const MENU_ITEM_H: i32 = 27;
const MENU_SEP_H: i32 = 9;

/// Dropdown popup rect + per-item rects, window-local.
fn dropdown_rects(menu: usize, maximized: bool, win_w: i32) -> (Rect, Vec<Rect>) {
    let items = menu_items(menu, maximized);
    let text_w = items
        .iter()
        .map(|it| text_width(&it.label, 1))
        .max()
        .unwrap_or(0);
    let w = (text_w + 58).max(280);
    let h: i32 = items
        .iter()
        .map(|it| if it.action == MenuAction::Separator { MENU_SEP_H } else { MENU_ITEM_H })
        .sum::<i32>()
        + 6;
    let (mut x, y) = if menu == MENU_SYSTEM {
        (4, 36)
    } else {
        let titles = menu_title_rects(win_w);
        (titles[menu].0, 62)
    };
    if x + w > win_w - 4 {
        x = (win_w - 4 - w).max(4);
    }
    let mut rects = Vec::new();
    let mut iy = y + 3;
    for it in &items {
        let ih = if it.action == MenuAction::Separator { MENU_SEP_H } else { MENU_ITEM_H };
        rects.push((x + 3, iy, w - 6, ih));
        iy += ih;
    }
    ((x, y, w, h), rects)
}

/// First selectable (non-separator) item index.
fn first_selectable(menu: usize, maximized: bool) -> usize {
    menu_items(menu, maximized)
        .iter()
        .position(|it| it.action != MenuAction::Separator)
        .unwrap_or(0)
}

/// Move menu selection by `delta`, skipping separators, wrapping.
fn move_selection(menu: usize, maximized: bool, sel: usize, delta: i32) -> usize {
    let items = menu_items(menu, maximized);
    let n = items.len() as i32;
    let mut i = sel as i32;
    for _ in 0..n {
        i = (i + delta).rem_euclid(n);
        if items[i as usize].action != MenuAction::Separator {
            return i as usize;
        }
    }
    sel
}

// --------------------------------------------------------------- dialogs ---

enum Dialog {
    Confirm(Action),
    Info { title: String, lines: Vec<String> },
}

/// Dialog window rect + button rects (OK/Yes, No, close-X), screen coords.
fn dialog_layout(dialog: &Dialog, w: i32, h: i32) -> (Rect, Rect, Option<Rect>, Rect) {
    match dialog {
        Dialog::Confirm(_) => {
            let bw = 500.min(w - 40);
            let bh = 196;
            let bx = (w - bw) / 2;
            let by = (h - bh) / 2;
            let yes = (bx + bw / 2 - 150, by + bh - 58, 140, 36);
            let no = (bx + bw / 2 + 10, by + bh - 58, 140, 36);
            let close = (bx + bw - 32, by + 8, 24, 24);
            ((bx, by, bw, bh), yes, Some(no), close)
        }
        Dialog::Info { lines, .. } => {
            let text_w = lines.iter().map(|l| text_width(l, 1)).max().unwrap_or(0);
            let bw = (text_w + 56).clamp(460, (w - 40).max(320));
            let bh = 44 + lines.len() as i32 * 25 + 66;
            let bx = (w - bw) / 2;
            let by = ((h - bh) / 2).max(8);
            let ok = (bx + bw / 2 - 70, by + bh - 54, 140, 36);
            let close = (bx + bw - 32, by + 8, 24, 24);
            ((bx, by, bw, bh), ok, None, close)
        }
    }
}

struct GuiState {
    mouse: (i32, i32),
    mouse_seen: bool,
    mouse_down: bool,
    /// Once an absolute pointer (USB tablet) reports, ignore relative
    /// mouse events: QEMU can deliver both for one host movement, and
    /// applying both would double-move the cursor.
    abs_pointer: bool,
    dialog: Option<Dialog>,
    maximized: bool,
    minimized: bool,
    page: Page,
    tree_expanded: [bool; 3], // 役割 / 診断 / 構成
    start_open: bool,
    start_sel: usize,
    icon_selected: Option<usize>,
    icon_last_click: Option<(usize, Instant)>,
    win_pos: Option<(i32, i32)>,
    dragging: Option<(i32, i32)>, // mouse offset from window origin
    menu_open: Option<usize>,
    menu_sel: usize,
    alt_down: bool,
    /// Manual screensaver dim (表示 > 画面を減光); next input wakes.
    dimmed: bool,
    status_msg: Option<(String, Instant)>,
    /// Selected row on the sites page.
    site_sel: usize,
    /// Installer wizard state.
    inst: InstallerUi,
    screen_w: i32,
    screen_h: i32,
    last_input: Instant,
}

/// Installer wizard state (GUI side; the work runs in
/// crate::installer on its own thread).
struct InstallerUi {
    /// 0 select disk, 1 options, 2 confirm, 3 progress, 4 done, 5 failed
    step: u8,
    disks: Vec<crate::installer::DiskInfo>,
    sel: Option<usize>,
    copy_current: bool,
    understood: bool,
    hold_since: Option<Instant>,
}

impl Default for InstallerUi {
    fn default() -> Self {
        InstallerUi {
            step: 0,
            disks: Vec::new(),
            sel: None,
            copy_current: true,
            understood: false,
            hold_since: None,
        }
    }
}

impl GuiState {
    fn set_status(&mut self, msg: String) {
        println!("[gui] {msg}");
        self.status_msg = Some((msg, Instant::now()));
    }
}

// --------------------------------------------------------------- render ----

/// Navy title bar with white bold caption and classic window buttons.
/// `buttons` = Some((maximized, mouse_local, mouse_seen, mouse_down))
/// draws working minimize / maximize-restore / close buttons with
/// hover/pressed bevels; None draws a plain dialog title bar (the
/// dialog close button is drawn by the dialog renderer).
fn title_bar(
    c: &mut Canvas,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    caption: &str,
    buttons: Option<(bool, (i32, i32), bool, bool)>,
) {
    for i in 0..w {
        let t = i as f32 / w.max(1) as f32;
        c.fill(x + i, y, 1, h, lerp_color(NAVY, NAVY_END, t));
    }
    // Small application icon: sunken white tile with the SabaOS
    // mackerel mascot. (In the main window this is the system menu.)
    c.fill(x + 5, y + 5, 34, h - 10, FIELD_BG);
    c.bevel_sunken(x + 5, y + 5, 34, h - 10, false);
    draw_mackerel(c, x + 7, y + (h - 12) / 2, 30);
    c.text_bold(x + 46, y + (h - 20) / 2, caption, TITLE_TEXT, 1);
    if let Some((maximized, mouse, seen, down)) = buttons {
        // Rects must match title_btn_rects() when x=4, y=4, h=32
        // (the main window); dialogs pass None.
        for (i, r) in title_btn_rects(w + 8).iter().enumerate() {
            draw_title_button(c, *r, i, maximized, mouse, seen, down);
        }
    }
}

/// One title-bar button: 0=minimize, 1=maximize/restore, 2=close.
fn draw_title_button(
    c: &mut Canvas,
    r: Rect,
    kind: usize,
    maximized: bool,
    mouse: (i32, i32),
    seen: bool,
    down: bool,
) {
    let hover = seen && inside(mouse.0, mouse.1, r);
    let pressed = hover && down;
    c.fill(r.0, r.1, r.2, r.3, FACE);
    if pressed {
        c.bevel_sunken(r.0, r.1, r.2, r.3, false);
    } else {
        c.bevel_raised(r.0, r.1, r.2, r.3, false);
    }
    let (bx, by, bh) = (r.0, r.1, r.3);
    let off = if pressed { 1 } else { 0 };
    match kind {
        0 => c.fill(bx + 6 + off, by + bh - 7 + off, 10, 3, TEXT),
        1 => {
            if maximized {
                // Restore glyph: two overlapping windows.
                c.border(bx + 9 + off, by + 4 + off, 10, 9, TEXT);
                c.fill(bx + 9 + off, by + 4 + off, 10, 3, TEXT);
                c.fill(bx + 5 + off, by + 8 + off, 10, 10, FACE);
                c.border(bx + 5 + off, by + 8 + off, 10, 10, TEXT);
                c.fill(bx + 5 + off, by + 8 + off, 10, 3, TEXT);
            } else {
                c.border(bx + 6 + off, by + 5 + off, 12, bh - 10, TEXT);
                c.fill(bx + 6 + off, by + 5 + off, 12, 3, TEXT);
            }
        }
        _ => {
            for k in 0..10 {
                c.fill(bx + 7 + k + off, by + 6 + k + off, 2, 2, TEXT);
                c.fill(bx + 16 - k + off, by + 6 + k + off, 2, 2, TEXT);
            }
        }
    }
}

/// Label + sunken readout field row; returns the field rect.
fn readout(c: &mut Canvas, x: i32, y: i32, label_w: i32, w: i32, label: &str, value: &str) {
    c.text(x, y + 3, label, TEXT, 1);
    let fx = x + label_w;
    c.field(fx, y, w - label_w, 26, FIELD_BG);
    c.text(fx + 6, y + 3, &truncate_to(value, w - label_w - 12, 1), TEXT, 1);
}

// ------------------------------------------------------------ icons ------

#[derive(Debug, Clone, Copy, PartialEq)]
enum Icon {
    Server,
    Network,
    Log,
    Info,
    Refresh,
    Clear,
    Power,
    Restart,
    Folder,
    Gear,
    Chart,
    Globe,
    Disk,
}

/// SabaOS mascot: an original pixel-art mackerel (鯖 — the server /
/// mackerel pun the OS is named for), steel-blue back with dark
/// stripes, silver belly, forked tail. Drawn `w` px wide (height is
/// about 0.4*w) with its top-left at (x, y).
fn draw_mackerel(c: &mut Canvas, x: i32, y: i32, w: i32) {
    const MAP: [&str; 12] = [
        ".........BBBBBBBBBBB..........",
        ".......BBDDDDDDDDDDDBB........",
        ".....BBDDKDDKDDKDDDDDDBB..BB..",
        "...BBDDDKDDKDDKDDDDDDDDBBBBB..",
        "..BDDDEDDDDDDDDDDDDDDDDBBBBBB.",
        ".BDDDDDDDDDDDDDDDDDDDDDDBBBBB.",
        "BDDDDDDDDDDDDDDDDDDDDDDDBBB...",
        "BWWWWWWWWWWWWWWWWWWWWWWBB.....",
        ".BWWWWWWWWWWWWWWWWWWBBBB......",
        "..BSSSSSSSSSSSSSSBBBB.........",
        "....BBSSSSSSSSBBBB............",
        "......BBBBBBBBB...............",
    ];
    let block = (w / 30).max(1);
    for (row, line) in MAP.iter().enumerate() {
        for (col, ch) in line.chars().enumerate() {
            let color = match ch {
                'B' => 0x14_32_4f, // outline / fins, dark navy
                'D' => 0x3a_6e_a5, // steel-blue back
                'K' => 0x1d_3f_5f, // back stripes
                'W' => 0xe8_ee_f2, // silver belly
                'S' => 0xb8_c4_cc, // belly shadow
                'E' => 0x00_00_00, // eye
                _ => continue,
            };
            c.fill(
                x + col as i32 * block,
                y + row as i32 * block,
                block,
                block,
                color,
            );
        }
    }
}

/// Small hand-drawn pixel icons (original artwork), drawn in a
/// `size` x `size` box at (x, y).
fn draw_icon(c: &mut Canvas, x: i32, y: i32, size: i32, kind: Icon) {
    let s = size;
    match kind {
        Icon::Server => {
            for i in 0..3 {
                let yy = y + i * s / 3;
                c.fill(x + 2, yy + 1, s - 4, s / 3 - 2, 0xe8_e8_e8);
                c.border(x + 2, yy + 1, s - 4, s / 3 - 2, DKSHADOW);
                c.fill(x + 5, yy + s / 6 - 1, 4, 4, LED_GREEN);
                c.fill(x + s - 12, yy + s / 6 - 1, 6, 3, SHADOW);
            }
        }
        Icon::Network => {
            // Two monitors joined by a cable.
            for (mx, my) in [(x + 1, y + s / 3), (x + s / 2 + 1, y + 2)] {
                let mw = s / 2 - 3;
                let mh = s / 3;
                c.fill(mx, my, mw, mh, 0x20_40_80);
                c.border(mx, my, mw, mh, DKSHADOW);
                c.fill(mx + mw / 2 - 1, my + mh, 2, 3, DKSHADOW);
                c.fill(mx + 2, my + mh + 3, mw - 4, 2, DKSHADOW);
            }
            c.fill(x + s / 4, y + s / 3 - 3, s / 2, 2, TEXT);
            c.fill(x + 3 * s / 4 - 1, y + s / 3 - 3, 2, 5, TEXT);
        }
        Icon::Log => {
            c.fill(x + 4, y + 1, s - 9, s - 2, FIELD_BG);
            c.border(x + 4, y + 1, s - 9, s - 2, DKSHADOW);
            for i in 0..4 {
                let yy = y + 5 + i * (s - 8) / 4;
                c.fill(x + 7, yy, s - 16, 2, NAVY);
            }
        }
        Icon::Info => {
            let r = s / 2 - 1;
            let (cx, cy) = (x + s / 2, y + s / 2);
            for dy in -r..=r {
                for dx in -r..=r {
                    if dx * dx + dy * dy <= r * r {
                        c.set(cx + dx, cy + dy, 0x20_50_b0);
                    }
                }
            }
            c.text_bold(cx - 3, cy - s / 3, "i", TITLE_TEXT, 1);
        }
        Icon::Refresh | Icon::Restart => {
            // Circular arrow: arc of dots + arrow head.
            let r = s / 2 - 3;
            let (cx, cy) = (x + s / 2, y + s / 2);
            for a in 0..28 {
                let t = a as f32 / 28.0 * std::f32::consts::TAU * 0.8;
                let px = cx + (r as f32 * t.cos()) as i32;
                let py = cy + (r as f32 * t.sin()) as i32;
                c.fill(px - 1, py - 1, 3, 3, 0x00_70_00);
            }
            c.fill(cx + r - 2, cy - r - 2, 7, 4, 0x00_70_00);
            c.fill(cx + r + 2, cy - r - 2, 3, 8, 0x00_70_00);
        }
        Icon::Clear => {
            // Eraser over a page.
            c.fill(x + 3, y + 2, s - 10, s - 6, FIELD_BG);
            c.border(x + 3, y + 2, s - 10, s - 6, DKSHADOW);
            for i in 0..3 {
                c.fill(x + 6, y + 6 + i * 6, s - 18, 2, SHADOW);
            }
            c.fill(x + s / 2, y + s / 2, s / 2 - 2, s / 3, 0xf0_a0_b0);
            c.border(x + s / 2, y + s / 2, s / 2 - 2, s / 3, DKSHADOW);
        }
        Icon::Power => {
            let r = s / 2 - 3;
            let (cx, cy) = (x + s / 2, y + s / 2 + 1);
            for a in 0..32 {
                let t = a as f32 / 32.0 * std::f32::consts::TAU;
                if t > 4.2 && t < 5.2 {
                    continue; // gap at top
                }
                let px = cx + (r as f32 * t.cos()) as i32;
                let py = cy + (r as f32 * t.sin()) as i32;
                c.fill(px - 1, py - 1, 3, 3, ERR_TEXT);
            }
            c.fill(cx - 1, y + 1, 3, s / 2, ERR_TEXT);
        }
        Icon::Folder => {
            c.fill(x + 2, y + s / 4, s / 2, 4, 0xe8_c8_60);
            c.fill(x + 2, y + s / 4 + 3, s - 4, s / 2, 0xf8_e0_80);
            c.border(x + 2, y + s / 4 + 3, s - 4, s / 2, DKSHADOW);
        }
        Icon::Gear => {
            let r = s / 3;
            let (cx, cy) = (x + s / 2, y + s / 2);
            for a in 0..8 {
                let t = a as f32 / 8.0 * std::f32::consts::TAU;
                let px = cx + ((r + 3) as f32 * t.cos()) as i32;
                let py = cy + ((r + 3) as f32 * t.sin()) as i32;
                c.fill(px - 2, py - 2, 5, 5, SHADOW);
            }
            for dy in -r..=r {
                for dx in -r..=r {
                    let d2 = dx * dx + dy * dy;
                    if d2 <= r * r && d2 > (r / 2) * (r / 2) {
                        c.set(cx + dx, cy + dy, 0x60_60_60);
                    }
                }
            }
        }
        Icon::Chart => {
            c.fill(x + 3, y + 2, s - 6, s - 6, FIELD_BG);
            c.border(x + 3, y + 2, s - 6, s - 6, DKSHADOW);
            for (i, bh) in [s / 4, s / 2, s / 3, 2 * s / 3].iter().enumerate() {
                let bx = x + 6 + i as i32 * (s - 12) / 4;
                c.fill(bx, y + s - 5 - bh, (s - 12) / 4 - 2, *bh, LED_GREEN);
            }
        }
        Icon::Globe => {
            let r = s / 2 - 2;
            let (cx, cy) = (x + s / 2, y + s / 2);
            for dy in -r..=r {
                for dx in -r..=r {
                    let d2 = dx * dx + dy * dy;
                    if d2 <= r * r {
                        let land = (dx * dx + (dy + r / 3) * (dy + r / 3)) < (r / 2) * (r / 2)
                            || ((dx - r / 2) * (dx - r / 2) + (dy - r / 3) * (dy - r / 3))
                                < (r / 3) * (r / 3);
                        c.set(cx + dx, cy + dy, if land { 0x30_a0_40 } else { 0x30_70_c0 });
                    }
                }
            }
        }
        Icon::Disk => {
            // Hard disk: platter box with a spindle and LED.
            c.fill(x + 2, y + s / 4, s - 4, s / 2, 0xc8_c8_c8);
            c.border(x + 2, y + s / 4, s - 4, s / 2, DKSHADOW);
            let (cx, cy) = (x + s / 2, y + s / 2);
            let r = s / 5;
            for dy in -r..=r {
                for dx in -r..=r {
                    if dx * dx + dy * dy <= r * r {
                        c.set(cx + dx, cy + dy, 0x90_98_a8);
                    }
                }
            }
            c.fill(cx - 2, cy - 2, 4, 4, DKSHADOW);
            c.fill(x + s - 9, y + s / 4 + 4, 4, 4, LED_GREEN);
        }
    }
}

// ------------------------------------------------------------- desktop -----

struct DesktopIcon {
    label: [&'static str; 2],
    icon: Icon,
    page: Option<Page>, // None = version dialog
}

const DESKTOP_ICONS: [DesktopIcon; 7] = [
    DesktopIcon { label: ["サーバー", "マネージャー"], icon: Icon::Server, page: Some(Page::Overview) },
    DesktopIcon { label: ["ネットワーク", ""], icon: Icon::Network, page: Some(Page::Network) },
    DesktopIcon { label: ["アクセス", "ログ"], icon: Icon::Log, page: Some(Page::Log) },
    DesktopIcon { label: ["バージョン", "情報"], icon: Icon::Info, page: None },
    DesktopIcon { label: ["設定", ""], icon: Icon::Gear, page: Some(Page::Settings) },
    DesktopIcon { label: ["サイト", "一覧"], icon: Icon::Globe, page: Some(Page::Sites) },
    DesktopIcon { label: ["インストーラー", ""], icon: Icon::Disk, page: Some(Page::Installer) },
];

fn desktop_icon_rect(i: usize) -> Rect {
    (8, 12 + i as i32 * 96, 96, 90)
}

fn draw_desktop(c: &mut Canvas, gs: &GuiState) {
    let (w, h) = (c.w as i32, c.h as i32);
    c.fill(0, 0, w, h - TASKBAR_H, DESKTOP);
    for (i, icon) in DESKTOP_ICONS.iter().enumerate() {
        let r = desktop_icon_rect(i);
        let selected = gs.icon_selected == Some(i);
        draw_icon(c, r.0 + 28, r.1 + 2, 40, icon.icon);
        if selected {
            // Classic icon selection: navy label background.
            c.fill(r.0 + 4, r.1 + 46, r.2 - 8, 42, NAVY);
            c.border(r.0 + 4, r.1 + 46, r.2 - 8, 42, TITLE_TEXT);
        }
        for (j, line) in icon.label.iter().enumerate() {
            if line.is_empty() {
                continue;
            }
            let tw = text_width(line, 1);
            let tx = r.0 + (r.2 - tw) / 2;
            let ty = r.1 + 48 + j as i32 * 21;
            if !selected {
                c.text(tx + 1, ty + 1, line, DKSHADOW, 1); // label shadow
            }
            c.text(tx, ty, line, TITLE_TEXT, 1);
        }
    }
}

// ------------------------------------------------------------- taskbar -----

fn draw_taskbar(c: &mut Canvas, shared: &Shared, gs: &GuiState) {
    let (w, h) = (c.w as i32, c.h as i32);
    let ty = h - TASKBAR_H;
    c.fill(0, ty, w, TASKBAR_H, FACE);
    c.fill(0, ty, w, 1, HILIGHT);
    c.fill(0, ty + 1, w, 1, FACE_LIGHT);
    // Start button with the SabaOS mackerel mascot (original art).
    let sr = start_button_rect(h);
    let hover = gs.mouse_seen && inside(gs.mouse.0, gs.mouse.1, sr);
    let pressed = gs.start_open || (hover && gs.mouse_down);
    c.fill(sr.0, sr.1, sr.2, sr.3, FACE);
    if pressed {
        c.bevel_sunken(sr.0, sr.1, sr.2, sr.3, true);
    } else {
        c.bevel_raised(sr.0, sr.1, sr.2, sr.3, true);
    }
    let off = if pressed { 1 } else { 0 };
    draw_mackerel(c, sr.0 + 6 + off, sr.1 + (sr.3 - 12) / 2 + off, 30);
    c.text_bold(sr.0 + 38 + off, sr.1 + (sr.3 - 20) / 2 + off, "スタート", TEXT, 1);
    // Task button: sunken while the window is up, raised when minimized.
    let r = task_button_rect(w, h);
    let hover = gs.mouse_seen && inside(gs.mouse.0, gs.mouse.1, r);
    let pressed = hover && gs.mouse_down;
    c.fill(r.0, r.1, r.2, r.3, FACE);
    if gs.minimized && !pressed {
        c.bevel_raised(r.0, r.1, r.2, r.3, true);
    } else {
        c.bevel_sunken(r.0, r.1, r.2, r.3, true);
    }
    let off = if pressed { 1 } else { 0 };
    draw_icon(c, r.0 + 7 + off, r.1 + 5 + off, 22, Icon::Server);
    c.text_bold(
        r.0 + 36 + off,
        r.1 + (r.3 - 20) / 2 + off,
        "サーバーマネージャー",
        TEXT,
        1,
    );
    // Tray: network LED + clock in a sunken field.
    let (_y, _mo, _d, hh, mi, _ss) = state::jst_now();
    let clock = format!("{hh:02}:{mi:02}");
    let cw = text_width(&clock, 1) + 52;
    let cr = (w - cw - 6, ty + 5, cw, TASKBAR_H - 10);
    c.field(cr.0, cr.1, cr.2, cr.3, FACE);
    let online = shared.ip.lock().unwrap().is_some();
    c.led(
        cr.0 + 16,
        cr.1 + cr.3 / 2,
        5,
        if online { LED_GREEN } else { LED_AMBER },
        if online { LED_GREEN_HI } else { 0xff_e0_80 },
    );
    c.text(cr.0 + 30, cr.1 + (cr.3 - 20) / 2, &clock, TEXT, 1);
}

// ------------------------------------------------------------ start menu ---

#[derive(Debug, Clone, Copy, PartialEq)]
enum StartAction {
    OpenPage(Page),
    NetInfo,
    ClearLog,
    About,
    Reboot,
    Shutdown,
    Separator,
}

struct StartItem {
    label: &'static str,
    icon: Icon,
    action: StartAction,
}

const START_ITEMS: [StartItem; 11] = [
    StartItem { label: "サーバーマネージャー", icon: Icon::Server, action: StartAction::OpenPage(Page::Overview) },
    StartItem { label: "ネットワーク情報", icon: Icon::Network, action: StartAction::NetInfo },
    StartItem { label: "アクセスログをクリア", icon: Icon::Clear, action: StartAction::ClearLog },
    StartItem { label: "バージョン情報", icon: Icon::Info, action: StartAction::About },
    StartItem { label: "サイト一覧", icon: Icon::Globe, action: StartAction::OpenPage(Page::Sites) },
    StartItem { label: "インストーラー", icon: Icon::Disk, action: StartAction::OpenPage(Page::Installer) },
    StartItem { label: "統計", icon: Icon::Chart, action: StartAction::OpenPage(Page::Stats) },
    StartItem { label: "アップデート", icon: Icon::Gear, action: StartAction::OpenPage(Page::Update) },
    StartItem { label: "", icon: Icon::Info, action: StartAction::Separator },
    StartItem { label: "再起動", icon: Icon::Restart, action: StartAction::Reboot },
    StartItem { label: "シャットダウン", icon: Icon::Power, action: StartAction::Shutdown },
];

const START_ITEM_H: i32 = 44;
const START_SEP_H: i32 = 13;
const START_W: i32 = 348;
const START_BANNER_W: i32 = 38;

fn start_menu_rect(h: i32) -> Rect {
    let mh: i32 = START_ITEMS
        .iter()
        .map(|it| if it.action == StartAction::Separator { START_SEP_H } else { START_ITEM_H })
        .sum::<i32>()
        + 8;
    (2, h - TASKBAR_H - mh, START_W, mh)
}

fn start_item_rects(h: i32) -> Vec<Rect> {
    let menu = start_menu_rect(h);
    let mut rects = Vec::new();
    let mut iy = menu.1 + 4;
    for it in &START_ITEMS {
        let ih = if it.action == StartAction::Separator { START_SEP_H } else { START_ITEM_H };
        rects.push((menu.0 + START_BANNER_W, iy, menu.2 - START_BANNER_W - 4, ih));
        iy += ih;
    }
    rects
}

fn draw_start_menu(c: &mut Canvas, gs: &GuiState) {
    if !gs.start_open {
        return;
    }
    let h = c.h as i32;
    let menu = start_menu_rect(h);
    c.fill(menu.0 + 4, menu.1 + 4, menu.2, menu.3, DKSHADOW);
    c.fill(menu.0, menu.1, menu.2, menu.3, FACE);
    c.bevel_raised(menu.0, menu.1, menu.2, menu.3, true);
    // Left vertical banner strip, classic Start-menu style.
    for i in 0..START_BANNER_W - 4 {
        let t = i as f32 / START_BANNER_W as f32;
        c.fill(menu.0 + 3 + i, menu.1 + 3, 1, menu.3 - 6, lerp_color(NAVY, NAVY_END, t));
    }
    // Vertical banner text (letters stacked bottom-to-top).
    let banner = "SabaOS";
    for (i, ch) in banner.chars().enumerate() {
        let ty = menu.1 + menu.3 - 30 - i as i32 * 22;
        if ty < menu.1 + 6 {
            break;
        }
        c.text_bold(menu.0 + 12, ty, &ch.to_string(), TITLE_TEXT, 1);
    }
    let rects = start_item_rects(h);
    for (i, (it, r)) in START_ITEMS.iter().zip(rects.iter()).enumerate() {
        if it.action == StartAction::Separator {
            c.fill(r.0 + 6, r.1 + START_SEP_H / 2, r.2 - 12, 1, SHADOW);
            c.fill(r.0 + 6, r.1 + START_SEP_H / 2 + 1, r.2 - 12, 1, HILIGHT);
            continue;
        }
        let selected = i == gs.start_sel;
        if selected {
            c.fill(r.0, r.1, r.2, r.3, NAVY);
        }
        draw_icon(c, r.0 + 8, r.1 + 6, 32, it.icon);
        let color = if selected { TITLE_TEXT } else { TEXT };
        c.text(r.0 + 52, r.1 + (r.3 - 20) / 2, it.label, color, 1);
    }
}

// ------------------------------------------------------ management window --

const TOOLBAR_Y: i32 = 64;
const TOOLBAR_H: i32 = 46;
const CONTENT_Y: i32 = 116;
const TREE_W: i32 = 248;

#[derive(Debug, Clone, Copy, PartialEq)]
enum ToolbarAction {
    Refresh,
    ClearLog,
    DhcpRenew,
    Reboot,
    Shutdown,
}

const TOOLBAR: [(&str, Icon, ToolbarAction); 5] = [
    ("更新", Icon::Refresh, ToolbarAction::Refresh),
    ("ログクリア", Icon::Clear, ToolbarAction::ClearLog),
    ("DHCP再取得", Icon::Network, ToolbarAction::DhcpRenew),
    ("再起動", Icon::Restart, ToolbarAction::Reboot),
    ("シャットダウン", Icon::Power, ToolbarAction::Shutdown),
];

fn toolbar_rects() -> Vec<Rect> {
    TOOLBAR
        .iter()
        .enumerate()
        .map(|(_i, (label, _, _))| {
            let w = (text_width(label, 1) + 52).max(96);
            (0, 0, w, 0) // x filled below
        })
        .scan(16, |x, r| {
            let rect = (*x, TOOLBAR_Y + 3, r.2, TOOLBAR_H - 6);
            *x += r.2 + 6;
            Some(rect)
        })
        .collect()
}

fn content_rect(w: i32, h: i32) -> Rect {
    let m = (w / 80).clamp(8, 16);
    (m, CONTENT_Y, w - m * 2, h - 28 - 8 - CONTENT_Y)
}

fn tree_rect(w: i32, h: i32) -> Rect {
    let c = content_rect(w, h);
    (c.0, c.1, TREE_W, c.3)
}

fn page_rect(w: i32, h: i32) -> Rect {
    let c = content_rect(w, h);
    (c.0 + TREE_W + 10, c.1, c.2 - TREE_W - 10, c.3)
}

struct TreeNode {
    label: &'static str,
    icon: Icon,
    depth: i32,
    page: Option<Page>,
    /// Index into gs.tree_expanded for parent nodes.
    parent: Option<usize>,
}

fn tree_nodes(gs: &GuiState) -> Vec<TreeNode> {
    let mut nodes = vec![
        TreeNode { label: "概要", icon: Icon::Chart, depth: 0, page: Some(Page::Overview), parent: None },
        TreeNode { label: "役割", icon: Icon::Folder, depth: 0, page: None, parent: Some(0) },
    ];
    if gs.tree_expanded[0] {
        nodes.push(TreeNode { label: "Webサーバー (PHP)", icon: Icon::Globe, depth: 1, page: Some(Page::Web), parent: None });
        nodes.push(TreeNode { label: "サイト一覧", icon: Icon::Globe, depth: 1, page: Some(Page::Sites), parent: None });
    }
    nodes.push(TreeNode { label: "診断", icon: Icon::Folder, depth: 0, page: None, parent: Some(1) });
    if gs.tree_expanded[1] {
        nodes.push(TreeNode { label: "アクセスログ", icon: Icon::Log, depth: 1, page: Some(Page::Log), parent: None });
        nodes.push(TreeNode { label: "統計", icon: Icon::Chart, depth: 1, page: Some(Page::Stats), parent: None });
    }
    nodes.push(TreeNode { label: "構成", icon: Icon::Folder, depth: 0, page: None, parent: Some(2) });
    if gs.tree_expanded[2] {
        nodes.push(TreeNode { label: "ネットワーク", icon: Icon::Network, depth: 1, page: Some(Page::Network), parent: None });
        nodes.push(TreeNode { label: "ストレージ", icon: Icon::Folder, depth: 1, page: Some(Page::Storage), parent: None });
        nodes.push(TreeNode { label: "システム", icon: Icon::Gear, depth: 1, page: Some(Page::System), parent: None });
        nodes.push(TreeNode { label: "設定", icon: Icon::Gear, depth: 1, page: Some(Page::Settings), parent: None });
        nodes.push(TreeNode { label: "インストーラー", icon: Icon::Disk, depth: 1, page: Some(Page::Installer), parent: None });
        nodes.push(TreeNode { label: "アップデート", icon: Icon::Gear, depth: 1, page: Some(Page::Update), parent: None });
    }
    nodes
}

const TREE_ROW_H: i32 = 27;

fn tree_node_rects(gs: &GuiState, w: i32, h: i32) -> Vec<Rect> {
    let tr = tree_rect(w, h);
    tree_nodes(gs)
        .iter()
        .enumerate()
        .map(|(i, _)| (tr.0 + 4, tr.1 + 6 + i as i32 * TREE_ROW_H, tr.2 - 8, TREE_ROW_H))
        .collect()
}

fn draw_tree(c: &mut Canvas, gs: &GuiState, w: i32, h: i32) {
    let tr = tree_rect(w, h);
    c.field(tr.0, tr.1, tr.2, tr.3, FIELD_BG);
    let nodes = tree_nodes(gs);
    let rects = tree_node_rects(gs, w, h);
    // Dotted connector lines.
    for (i, node) in nodes.iter().enumerate() {
        let r = rects[i];
        let cy = r.1 + TREE_ROW_H / 2;
        if node.depth > 0 {
            let mut x = tr.0 + 22;
            while x < tr.0 + 40 {
                c.set(x, cy, SHADOW);
                x += 2;
            }
            let mut y = r.1 - TREE_ROW_H / 2;
            while y < cy {
                c.set(tr.0 + 22, y, SHADOW);
                y += 2;
            }
        }
    }
    for (i, node) in nodes.iter().enumerate() {
        let r = rects[i];
        let selected = node.page == Some(gs.page);
        let indent = tr.0 + 12 + node.depth * 24;
        if selected {
            c.fill(r.0, r.1, r.2, r.3, NAVY);
        }
        if let Some(p) = node.parent {
            // Expand/collapse +/- box.
            let (bx, by) = (indent, r.1 + (TREE_ROW_H - 11) / 2);
            c.fill(bx, by, 11, 11, FIELD_BG);
            c.border(bx, by, 11, 11, SHADOW);
            c.fill(bx + 2, by + 5, 7, 1, TEXT);
            if !gs.tree_expanded[p] {
                c.fill(bx + 5, by + 2, 1, 7, TEXT);
            }
        }
        draw_icon(c, indent + 16, r.1 + 3, 21, node.icon);
        let color = if selected { TITLE_TEXT } else { TEXT };
        c.text(
            indent + 42,
            r.1 + 3,
            &truncate_to(node.label, tr.0 + tr.2 - indent - 50, 1),
            color,
            1,
        );
    }
}

/// Buttons on pages: (rect, action) in window-local coords.
#[derive(Debug, Clone, Copy, PartialEq)]
enum PageButton {
    ClearLog,
    ResetStats,
    DhcpRenew,
    Reboot,
    Shutdown,
    PresetProduction,
    PresetDevelopment,
    ToggleHttps,
    ToggleRedirect,
    BackupNow,
    Rollback,
    UpdateRefresh,
}

fn page_buttons(page: Page, w: i32, h: i32) -> Vec<(Rect, PageButton, &'static str)> {
    let pr = page_rect(w, h);
    let by = pr.1 + pr.3 - 46;
    let specs: Vec<(&'static str, PageButton)> = match page {
        Page::Overview => vec![
            ("シャットダウン (S)", PageButton::Shutdown),
            ("再起動 (R)", PageButton::Reboot),
        ],
        Page::Web => vec![
            ("シャットダウン", PageButton::Shutdown),
            ("再起動", PageButton::Reboot),
            ("統計リセット", PageButton::ResetStats),
            ("ログクリア", PageButton::ClearLog),
        ],
        Page::Log => vec![("ログクリア", PageButton::ClearLog)],
        Page::Network => vec![("DHCP再取得", PageButton::DhcpRenew)],
        Page::Storage | Page::System | Page::Sites | Page::Installer => vec![],
        Page::Stats => vec![("今すぐバックアップ", PageButton::BackupNow)],
        Page::Update => vec![
            ("再起動", PageButton::Reboot),
            ("ロールバック", PageButton::Rollback),
            ("再読込", PageButton::UpdateRefresh),
            ("今すぐバックアップ", PageButton::BackupNow),
        ],
        Page::Settings => vec![
            ("リダイレクト切替", PageButton::ToggleRedirect),
            ("HTTPS切替", PageButton::ToggleHttps),
            ("開発モード", PageButton::PresetDevelopment),
            ("本番モード", PageButton::PresetProduction),
        ],
    };
    // Lay out right-to-left with cumulative widths (labels differ).
    let mut right = pr.0 + pr.2 - 8;
    let mut out = Vec::new();
    for (label, action) in specs {
        let bw = (text_width(label, 1) + 36).max(150);
        right -= bw;
        out.push(((right, by, bw, 38), action, label));
        right -= 10;
    }
    out
}

fn server_url(shared: &Shared) -> String {
    let ip = shared.ip.lock().unwrap().clone();
    let port = shared.port.load(Ordering::Relaxed);
    match ip {
        Some(ip) if port == 80 => format!("http://{ip}/"),
        Some(ip) => format!("http://{ip}:{port}/"),
        None => "http://---.---.---.---/".to_string(),
    }
}

fn draw_log_list(c: &mut Canvas, shared: &Shared, lx: i32, ly0: i32, lw: i32, lh: i32) {
    c.field(lx, ly0, lw, lh, FIELD_BG);
    let head_h = 24;
    c.fill(lx + 2, ly0 + 2, lw - 4, head_h, FACE);
    c.fill(lx + 2, ly0 + 2 + head_h, lw - 4, 1, SHADOW);
    let col_time = lx + 8;
    let col_method = col_time + 96;
    let col_status = col_method + 72;
    let col_path = col_status + 66;
    for (cx, label) in [
        (col_time, "Time"),
        (col_method, "Method"),
        (col_status, "Status"),
        (col_path, "Path"),
    ] {
        c.text_bold(cx, ly0 + 4, label, TEXT, 1);
    }
    c.text_bold(lx + lw - 52, ly0 + 4, "ms", TEXT, 1);
    for cx in [col_method - 6, col_status - 6, col_path - 6, lx + lw - 58] {
        c.fill(cx, ly0 + 3, 1, head_h - 2, SHADOW);
        c.fill(cx + 1, ly0 + 3, 1, head_h - 2, HILIGHT);
    }
    let max_lines = ((lh - head_h - 10) / 22).max(1) as usize;
    let entries = shared.log_tail(max_lines);
    if entries.is_empty() {
        c.text(lx + 8, ly0 + head_h + 8, "まだアクセスがありません", DISABLED, 1);
    }
    let last = entries.len().saturating_sub(1);
    let mut ly = ly0 + head_h + 6;
    for (i, (time, method, path, status, ms, _peer)) in entries.iter().enumerate() {
        let selected = i == last;
        if selected {
            c.fill(lx + 3, ly - 1, lw - 6, 22, NAVY);
        }
        let base = if selected { TITLE_TEXT } else { TEXT };
        let status_color = if selected {
            TITLE_TEXT
        } else if *status >= 500 {
            ERR_TEXT
        } else if *status >= 400 {
            WARN_TEXT
        } else {
            OK_TEXT
        };
        c.text(col_time, ly, time, base, 1);
        c.text(col_method, ly, method.as_str(), base, 1);
        c.text(col_status, ly, &status.to_string(), status_color, 1);
        c.text_right(lx + lw - 10, ly, &format!("{ms}"), base, 1);
        let path_max = lx + lw - 66 - col_path;
        c.text(col_path, ly, &truncate_to(path, path_max, 1), base, 1);
        ly += 22;
    }
}

fn meter_row(c: &mut Canvas, x: i32, y: i32, w: i32, label: &str, frac: f32, value: String) {
    c.text(x, y, label, TEXT, 1);
    let vw = 250.min(w / 2);
    c.field(x + w - vw, y - 2, vw, 24, FIELD_BG);
    c.text_right(x + w - 6, y, &truncate_to(&value, vw - 10, 1), TEXT, 1);
    c.bar(x, y + 22, w, frac, SEG_GREEN);
}


// ------------------------------------------------- sites / installer -----

#[derive(Debug, Clone, Copy, PartialEq)]
enum SitesAction {
    AcmeObtain,
    ToggleEnabled,
    EditInfo,
    Reload,
}

fn sites_row_rects(w: i32, h: i32, count: usize) -> Vec<Rect> {
    let pr = page_rect(w, h);
    let (px, py, pw, ph) = pr;
    let max_rows = ((ph - 120) / 48).max(1) as usize;
    (0..count.min(max_rows))
        .map(|i| (px + 16, py + 40 + i as i32 * 48, pw - 32, 46))
        .collect()
}

fn sites_buttons(w: i32, h: i32) -> Vec<(Rect, SitesAction, &'static str)> {
    let pr = page_rect(w, h);
    let by = pr.1 + pr.3 - 46;
    let specs: Vec<(&'static str, SitesAction)> = vec![
        ("再読込", SitesAction::Reload),
        ("管理画面で編集", SitesAction::EditInfo),
        ("有効/無効切替", SitesAction::ToggleEnabled),
        ("ACME取得/更新", SitesAction::AcmeObtain),
    ];
    let mut right = pr.0 + pr.2 - 8;
    let mut out = Vec::new();
    for (label, action) in specs {
        let bw = (text_width(label, 1) + 36).max(150);
        right -= bw;
        out.push(((right, by, bw, 38), action, label));
        right -= 10;
    }
    out
}

fn draw_sites_page(c: &mut Canvas, gs: &GuiState, w: i32, h: i32, mouse_local: (i32, i32)) {
    let pr = page_rect(w, h);
    let (px, py, pw, ph) = pr;
    let ix = px + 16;
    let iw = pw - 32;
    c.group_box(px, py, pw, ph, "サイト一覧（バーチャルホスト）");
    let sites = crate::sites::list();
    c.text(
        ix,
        py + 14,
        &format!("{}件（既定サイト＋名前付き）。追加・編集は管理画面「サイト管理」から。", sites.len()),
        MUTED,
        1,
    );
    let rects = sites_row_rects(w, h, sites.len());
    c.field(ix - 2, py + 38, iw + 4, (ph - 118).max(50), FIELD_BG);
    for (i, (site, r)) in sites.iter().zip(rects.iter()).enumerate() {
        let selected = i == gs.site_sel;
        if selected {
            c.fill(r.0, r.1, r.2, r.3, NAVY);
        }
        let base = if selected { TITLE_TEXT } else { TEXT };
        let sub = if selected { TITLE_TEXT } else { MUTED };
        c.led(
            r.0 + 14,
            r.1 + 14,
            5,
            if site.enabled { LED_GREEN } else { LED_OFF },
            if site.enabled { LED_GREEN_HI } else { 0x90_90_90 },
        );
        c.text_bold(
            r.0 + 28,
            r.1 + 3,
            &truncate_to(&site.label(), r.2 - 40, 1),
            base,
            1,
        );
        let cert = match crate::tls::cert_info_for(&site.id) {
            Some(cert) if site.https_mode != "off" => format!(
                "{} 期限 {} (残り{}日)",
                cert.source_label(),
                state::fmt_unix_local(cert.not_after),
                cert.days_left()
            ),
            _ => "証明書なし".to_string(),
        };
        let acme = if site.https_mode == "acme" {
            let st = crate::acme::status(&site.id);
            format!(" / ACME: {}", st.state)
        } else {
            String::new()
        };
        let line2 = format!(
            "{} / PHP {} / {} / {}{}",
            if site.enabled { "有効" } else { "無効" },
            if site.php_enabled { "有効" } else { "無効" },
            site.https_mode_label(),
            cert,
            acme
        );
        c.text(r.0 + 28, r.1 + 25, &truncate_to(&line2, r.2 - 40, 1), sub, 1);
    }
    if sites.len() > rects.len() {
        c.text(
            ix,
            py + ph - 74,
            &format!("他 {}件（管理画面で全件表示）", sites.len() - rects.len()),
            MUTED,
            1,
        );
    }
    for (r, _action, label) in sites_buttons(w, h) {
        draw_button(c, r, label, mouse_local, gs.mouse_seen, gs.mouse_down, false);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum InstAction {
    Refresh,
    Next,
    Back,
    HoldInstall,
    Reboot,
    ToOverview,
    ToSelect,
}

fn installer_buttons(gs: &GuiState, w: i32, h: i32) -> Vec<(Rect, InstAction, &'static str, bool)> {
    let pr = page_rect(w, h);
    let by = pr.1 + pr.3 - 46;
    let right = pr.0 + pr.2 - 8;
    let left = pr.0 + 16;
    let has_sel = gs
        .inst
        .sel
        .and_then(|i| gs.inst.disks.get(i))
        .map(|d| d.eligible())
        .unwrap_or(false);
    match gs.inst.step {
        0 => vec![
            ((left, by, 170, 38), InstAction::Refresh, "ディスク再読込", true),
            ((right - 170, by, 170, 38), InstAction::Next, "次へ >", has_sel),
        ],
        1 => vec![
            ((left, by, 150, 38), InstAction::Back, "< 戻る", true),
            ((right - 170, by, 170, 38), InstAction::Next, "次へ >", true),
        ],
        2 => vec![
            ((left, by, 150, 38), InstAction::Back, "< 戻る", true),
            (
                (right - 380, by - 6, 380, 44),
                InstAction::HoldInstall,
                "長押しでインストール開始（3秒）",
                gs.inst.understood,
            ),
        ],
        4 => vec![
            ((left, by, 170, 38), InstAction::ToOverview, "概要へ", true),
            ((right - 190, by, 190, 38), InstAction::Reboot, "再起動する", true),
        ],
        5 => vec![((left, by, 230, 38), InstAction::ToSelect, "ディスク選択へ戻る", true)],
        _ => vec![],
    }
}

fn installer_disk_rects(gs: &GuiState, w: i32, h: i32) -> Vec<Rect> {
    let pr = page_rect(w, h);
    let max_rows = ((pr.3 - 190) / 54).max(1) as usize;
    (0..gs.inst.disks.len().min(max_rows))
        .map(|i| (pr.0 + 16, pr.1 + 84 + i as i32 * 54, pr.2 - 32, 50))
        .collect()
}

fn installer_radio_rects(w: i32, h: i32) -> [Rect; 2] {
    let pr = page_rect(w, h);
    [
        (pr.0 + 16, pr.1 + 120, pr.2 - 32, 54),
        (pr.0 + 16, pr.1 + 186, pr.2 - 32, 54),
    ]
}

fn installer_checkbox_rect(w: i32, h: i32) -> Rect {
    let pr = page_rect(w, h);
    (pr.0 + 16, pr.1 + 250, pr.2 - 32, 34)
}

fn draw_installer_page(c: &mut Canvas, gs: &GuiState, w: i32, h: i32, mouse_local: (i32, i32)) {
    let pr = page_rect(w, h);
    let (px, py, pw, ph) = pr;
    let ix = px + 16;
    let iw = pw - 32;
    c.group_box(px, py, pw, ph, "インストーラー（内蔵ディスクへインストール）");
    let step_labels = ["1. ディスク選択", "2. オプション", "3. 確認", "4. インストール", "完了"];
    let mut sx = ix;
    for (i, label) in step_labels.iter().enumerate() {
        let active = (gs.inst.step as usize).min(4) == i;
        if active {
            c.fill(sx - 4, py + 12, text_width(label, 1) + 8, 24, NAVY);
            c.text_bold(sx, py + 14, label, TITLE_TEXT, 1);
        } else {
            c.text(sx, py + 14, label, MUTED, 1);
        }
        sx += text_width(label, 1) + 28;
    }
    match gs.inst.step {
        0 => {
            c.text(ix, py + 48, "インストール先ディスクを選んでください。起動ディスクは表示されても選択できません。", TEXT, 1);
            let rects = installer_disk_rects(gs, w, h);
            c.field(ix - 2, py + 82, iw + 4, (ph - 188).max(60), FIELD_BG);
            if gs.inst.disks.is_empty() {
                c.text(ix + 8, py + 96, "ディスクが見つかりません。「ディスク再読込」を押してください。", MUTED, 1);
            }
            for (i, (disk, r)) in gs.inst.disks.iter().zip(rects.iter()).enumerate() {
                let selected = gs.inst.sel == Some(i);
                if selected {
                    c.fill(r.0, r.1, r.2, r.3, NAVY);
                }
                let base = if selected {
                    TITLE_TEXT
                } else if disk.eligible() {
                    TEXT
                } else {
                    DISABLED
                };
                let sub = if selected { TITLE_TEXT } else { MUTED };
                draw_icon(c, r.0 + 8, r.1 + 9, 32, Icon::Disk);
                let title = format!(
                    "/dev/{}  {}  {}",
                    disk.name,
                    disk.size_label(),
                    if disk.removable { "(リムーバブル)" } else { "" }
                );
                c.text_bold(r.0 + 50, r.1 + 4, &truncate_to(&title, r.2 - 60, 1), base, 1);
                let line2 = match &disk.blocked {
                    Some(reason) => format!("{} / {}", disk.model, reason),
                    None => format!(
                        "{} / インストール可: {}",
                        disk.model,
                        crate::installer::layout_summary(disk.size_bytes)
                    ),
                };
                c.text(r.0 + 50, r.1 + 27, &truncate_to(&line2, r.2 - 60, 1), sub, 1);
            }
            c.text(ix, py + ph - 78, "※ インストール先の全データが消去されます。事前にバックアップを取ってください。", ERR_TEXT, 1);
        }
        1 => {
            let disk = gs.inst.sel.and_then(|i| gs.inst.disks.get(i));
            c.text_bold(ix, py + 52, "インストール方法を選んでください。", TEXT, 1);
            if let Some(disk) = disk {
                c.text(
                    ix,
                    py + 80,
                    &format!(
                        "先: /dev/{} {} {} / {}",
                        disk.name,
                        disk.model,
                        disk.size_label(),
                        crate::installer::layout_summary(disk.size_bytes)
                    ),
                    MUTED,
                    1,
                );
            }
            let radios = installer_radio_rects(w, h);
            let options = [
                ("現在のサイト・設定・証明書・データをコピーする（おすすめ）",
                 "今のSabaOSの状態そのままで内蔵ディスクへ移行します。"),
                ("まっさらな状態でインストールする",
                 "サンプルサイトと初期設定から始まります（PIN・証明書も新規）。"),
            ];
            for (i, (r, (title, note))) in radios.iter().zip(options.iter()).enumerate() {
                let chosen = gs.inst.copy_current == (i == 0);
                c.fill(r.0, r.1, r.2, r.3, if chosen { FACE_LIGHT } else { FACE });
                if chosen {
                    c.bevel_sunken(r.0, r.1, r.2, r.3, false);
                } else {
                    c.bevel_raised(r.0, r.1, r.2, r.3, false);
                }
                // Radio circle.
                let (cx, cy) = (r.0 + 22, r.1 + r.3 / 2);
                for dy in -8..=8 {
                    for dx in -8..=8 {
                        let d2 = dx * dx + dy * dy;
                        if d2 <= 64 && d2 >= 36 {
                            c.set(cx + dx, cy + dy, TEXT);
                        }
                    }
                }
                if chosen {
                    for dy in -4..=4 {
                        for dx in -4..=4 {
                            if dx * dx + dy * dy <= 16 {
                                c.set(cx + dx, cy + dy, NAVY);
                            }
                        }
                    }
                }
                c.text_bold(r.0 + 44, r.1 + 6, title, TEXT, 1);
                c.text(r.0 + 44, r.1 + 29, note, MUTED, 1);
            }
            c.text(ix, py + 262, "パーティション: ESP 256MiB / www FAT32 / data ext4（残り）。ラベルは今までと同じです。", MUTED, 1);
            c.text(ix, py + 290, "インストール後はUSBを抜いて、ブートメニューで内蔵ディスクを選んでください。", MUTED, 1);
        }
        2 => {
            let disk = gs.inst.sel.and_then(|i| gs.inst.disks.get(i));
            // Big red erase warning.
            c.fill(ix, py + 52, iw, 150, 0xff_e8_e8);
            c.border(ix, py + 52, iw, 150, ERR_TEXT);
            c.border(ix + 2, py + 54, iw - 4, 146, ERR_TEXT);
            c.text_bold(ix + 16, py + 66, "警告: インストール先ディスクの全データが消去されます", ERR_TEXT, 1);
            if let Some(disk) = disk {
                c.text_bold(
                    ix + 16,
                    py + 98,
                    &truncate_to(
                        &format!("/dev/{}  {}  {}", disk.name, disk.model, disk.size_label()),
                        iw - 32,
                        1,
                    ),
                    TEXT,
                    1,
                );
                c.text(
                    ix + 16,
                    py + 126,
                    &format!("構成: {}", crate::installer::layout_summary(disk.size_bytes)),
                    TEXT,
                    1,
                );
            }
            c.text(
                ix + 16,
                py + 154,
                if gs.inst.copy_current {
                    "方法: 現在のサイト・設定・証明書・データをコピー"
                } else {
                    "方法: まっさらな状態でインストール"
                },
                TEXT,
                1,
            );
            c.text(ix + 16, py + 180, "この操作は取り消せません。起動ディスクには書き込みません。", MUTED, 1);
            let cb = installer_checkbox_rect(w, h);
            c.fill(cb.0, cb.1, 22, 22, FIELD_BG);
            c.bevel_sunken(cb.0, cb.1, 22, 22, false);
            if gs.inst.understood {
                c.text_bold(cb.0 + 4, cb.1 - 1, "✓", NAVY, 1);
            }
            c.text(cb.0 + 32, cb.1 + 1, "全データが消去されることを理解しました", TEXT, 1);
            c.text(ix, py + 300, "チェックを入れて、右下のボタンを3秒間長押ししてください。", MUTED, 1);
        }
        3 => {
            let st = crate::installer::status();
            c.text_bold(ix, py + 56, "インストール中です。電源を切らないでください。", TEXT, 1);
            c.text(ix, py + 92, &st.stage, TEXT, 1);
            // Progress bar (segmented, classic style).
            let bw = iw;
            c.field(ix, py + 126, bw, 30, FIELD_BG);
            let filled = (bw - 6) * st.percent as i32 / 100;
            let mut x = ix + 3;
            while x < ix + 3 + filled {
                c.fill(x, py + 129, 10, 24, NAVY);
                x += 13;
            }
            c.text_bold(ix + iw - 70, py + 92, &format!("{}%", st.percent), NAVY, 1);
            let mut ly = py + 176;
            for line in st.log.iter().rev().take(10).collect::<Vec<_>>().iter().rev() {
                c.text(ix, ly, &truncate_to(line, iw, 1), MUTED, 1);
                ly += 24;
            }
        }
        4 => {
            let st = crate::installer::status();
            c.led(ix + 14, py + 70, 9, LED_GREEN, LED_GREEN_HI);
            c.text_bold(ix + 34, py + 58, "インストールが完了しました", OK_TEXT, 1);
            let mut ly = py + 104;
            for line in st.message.lines() {
                c.text(ix, ly, &truncate_to(line, iw, 1), TEXT, 1);
                ly += 28;
            }
            c.text(ix, ly + 12, "再起動後、ブートメニューで内蔵ディスクを選んでください（Secure Bootはオフ）。", MUTED, 1);
        }
        _ => {
            let st = crate::installer::status();
            c.led(ix + 14, py + 70, 9, LED_RED, 0xff_a0_a0);
            c.text_bold(ix + 34, py + 58, "インストールに失敗しました", ERR_TEXT, 1);
            let mut ly = py + 104;
            for line in st.message.lines() {
                // Wrap long lines crudely by character count.
                let mut rest = line;
                loop {
                    let chunk: String = rest.chars().take(52).collect();
                    let n = chunk.chars().count();
                    c.text(ix, ly, &chunk, TEXT, 1);
                    ly += 26;
                    if n >= rest.chars().count() {
                        break;
                    }
                    rest = &rest[rest.char_indices().nth(n).map(|(i, _)| i).unwrap_or(rest.len())..];
                    if ly > py + ph - 90 {
                        break;
                    }
                }
            }
        }
    }
    for (r, action, label, enabled) in installer_buttons(gs, w, h) {
        draw_button_ex(c, r, label, mouse_local, gs.mouse_seen, gs.mouse_down, false, enabled);
        if action == InstAction::HoldInstall {
            if let Some(since) = gs.inst.hold_since {
                let frac = (since.elapsed().as_millis() as f32 / 3000.0).min(1.0);
                let fw = ((r.2 - 6) as f32 * frac) as i32;
                c.fill(r.0 + 3, r.1 + r.3 - 9, fw, 5, ERR_TEXT);
            }
        }
    }
}

fn refresh_installer_disks(gs: &mut GuiState) {
    gs.inst.disks = crate::installer::list_disks();
    // Keep the selection if it is still eligible; otherwise pick
    // the first eligible disk.
    let keep = gs
        .inst
        .sel
        .and_then(|i| gs.inst.disks.get(i))
        .map(|d| d.eligible())
        .unwrap_or(false);
    if !keep {
        gs.inst.sel = gs.inst.disks.iter().position(|d| d.eligible());
    }
    println!(
        "[gui] installer disks: {}",
        gs.inst
            .disks
            .iter()
            .map(|d| format!(
                "{}{}",
                d.name,
                if d.eligible() { "" } else { "(blocked)" }
            ))
            .collect::<Vec<_>>()
            .join(", ")
    );
}

/// Switch pages, refreshing installer data on entry.
fn goto_page(gs: &mut GuiState, page: Page) {
    gs.page = page;
    gs.minimized = false;
    if page == Page::Installer && gs.inst.step == 0 {
        refresh_installer_disks(gs);
    }
    if page == Page::Update {
        crate::update::refresh_status();
    }
    println!("[gui] page -> {page:?}");
}

fn draw_stats_page(c: &mut Canvas, _gs: &GuiState, w: i32, h: i32) {
    let pr = page_rect(w, h);
    let (px, py, pw, ph) = pr;
    let ix = px + 16;
    let iw = pw - 32;
    c.group_box(px, py, pw, ph, "統計（永続化・再起動後も保持）");
    let st = crate::stats::snapshot();
    let total = &st.total;
    let mut ry = py + 18;
    let rows: Vec<(&str, String)> = vec![
        ("リクエスト総数:", format!("{} 件", total.requests)),
        ("転送量合計:", fmt_bytes(total.bytes)),
        (
            "ステータス:",
            format!(
                "2xx {} / 3xx {} / 4xx {} / 5xx {}",
                total.s2xx, total.s3xx, total.s4xx, total.s5xx
            ),
        ),
        ("PHPエラー:", format!("{} 件", total.php_errors)),
    ];
    for (label, value) in rows {
        readout(c, ix, ry, 190, iw, label, &value);
        ry += 30;
    }
    // Per-site summary.
    ry += 4;
    c.text_bold(ix, ry, "サイト別:", TEXT, 1);
    ry += 26;
    for site in crate::sites::list() {
        let agg = st.sites.get(&site.id).cloned().unwrap_or_default();
        c.text(
            ix + 16,
            ry,
            &truncate_to(
                &format!(
                    "{} : {} 件 / {} / 5xx {}",
                    site.label(),
                    agg.requests,
                    fmt_bytes(agg.bytes),
                    agg.s5xx
                ),
                iw - 16,
                1,
            ),
            TEXT,
            1,
        );
        ry += 24;
        if ry > py + ph - 240 {
            break;
        }
    }
    // Hourly bar graph (last 24h).
    ry += 8;
    c.text_bold(ix, ry, "リクエスト数（過去24時間）:", TEXT, 1);
    ry += 26;
    let series = crate::stats::hourly_series(&st, "*", 24);
    let gh = 110;
    let gw = iw;
    c.field(ix, ry, gw, gh, PLOT_BG);
    let max_v = series.iter().map(|(_, r, _)| *r).max().unwrap_or(0).max(1);
    let bar_w = (gw - 16) as f32 / 24.0;
    for (i, (_, req, _)) in series.iter().enumerate() {
        if *req == 0 {
            continue;
        }
        let bh = (((gh - 16) as f32) * (*req as f32) / (max_v as f32)).max(3.0) as i32;
        let bx = ix + 8 + (i as f32 * bar_w) as i32;
        c.fill(bx, ry + gh - 8 - bh, (bar_w as i32 - 3).max(2), bh, 0x3a_9c_4f);
    }
    ry += gh + 10;
    // Backup status.
    let backup = crate::backup::status();
    let last = match (backup.last_name.as_deref(), backup.last_time) {
        (Some(name), Some(t)) => {
            format!("{} ({})", name, state::fmt_unix_local(t))
        }
        _ => "まだありません".to_string(),
    };
    readout(c, ix, ry, 190, iw, "最終バックアップ:", &truncate_to(&last, iw - 200, 1));
    ry += 30;
    readout(c, ix, ry, 190, iw, "次回自動:", &backup.next_scheduled);
    if backup.running {
        c.text_bold(ix, ry + 32, "バックアップ実行中…", NAVY, 1);
    }
}

fn draw_update_page(c: &mut Canvas, _gs: &GuiState, w: i32, h: i32) {
    let pr = page_rect(w, h);
    let (px, py, pw, ph) = pr;
    let ix = px + 16;
    let iw = pw - 32;
    c.group_box(px, py, pw, ph, "アップデート（A/Bスロット）");
    let st = crate::update::status_cached();
    let slot_text = |version: &str| -> String {
        if version.is_empty() {
            "（空）".to_string()
        } else {
            format!("v{version}")
        }
    };
    let pending = if st.pending_slot.is_empty() {
        "なし".to_string()
    } else {
        format!(
            "スロット{}（次回起動で適用、試行{}回）",
            st.pending_slot.to_ascii_uppercase(),
            st.tries
        )
    };
    let backup = crate::backup::status();
    let last_backup = match (backup.last_name.as_deref(), backup.last_time) {
        (Some(name), Some(t)) => format!("{} ({})", name, state::fmt_unix_local(t)),
        _ => "まだありません".to_string(),
    };
    let rows: Vec<(&str, String)> = vec![
        (
            "実行中:",
            format!(
                "SabaOS v{}（スロット{}）",
                st.running_version,
                st.booted_slot.to_ascii_uppercase()
            ),
        ),
        ("スロットA:", slot_text(&st.version_a)),
        ("スロットB:", slot_text(&st.version_b)),
        ("適用待ち:", pending),
        ("前回結果:", st.last_result.clone()),
        (
            "レイアウト:",
            if st.legacy_layout {
                "旧レイアウト（初回更新でA/Bへ移行）".to_string()
            } else {
                "A/Bスロット".to_string()
            },
        ),
        ("最終バックアップ:", truncate_to(&last_backup, iw - 200, 1)),
        ("次回自動バックアップ:", backup.next_scheduled.clone()),
    ];
    let mut ry = py + 18;
    for (label, value) in rows {
        readout(c, ix, ry, 230, iw, label, &truncate_to(&value, iw - 240, 1));
        ry += 30;
    }
    ry += 6;
    c.text_bold(ix, ry, "アップデート履歴（直近）:", TEXT, 1);
    ry += 26;
    let lh = (py + ph - 84 - ry).max(50);
    c.field(ix, ry, iw, lh, FIELD_BG);
    let max_lines = ((lh - 12) / 22).max(1) as usize;
    let lines: Vec<&String> = st.history.iter().rev().take(max_lines).collect();
    if lines.is_empty() {
        c.text(ix + 8, ry + 6, "まだ履歴がありません", DISABLED, 1);
    }
    let mut ly = ry + 6;
    for line in lines.iter().rev() {
        c.text(ix + 8, ly, &truncate_to(line, iw - 16, 1), TEXT, 1);
        ly += 22;
    }
    c.text(
        ix,
        py + ph - 74,
        "パッケージのアップロードは管理画面「アップデート」から行います。",
        MUTED,
        1,
    );
}

fn draw_page(c: &mut Canvas, shared: &Shared, stats: &Stats, gs: &GuiState, w: i32, h: i32, mouse_local: (i32, i32)) {
    let pr = page_rect(w, h);
    let (px, py, pw, ph) = pr;
    let ix = px + 16;
    let iw = pw - 32;
    let ip = shared.ip.lock().unwrap().clone();
    let listening = shared.listening.load(Ordering::Relaxed);
    let errors = shared.errors_total.load(Ordering::Relaxed);
    let running = listening && ip.is_some();
    match gs.page {
        Page::Overview => {
            c.group_box(px, py, pw, ph, "概要 サーバー状態");
            c.text(ix, py + 16, "URL (このURLを開いてください):", TEXT, 1);
            {
                let st = crate::settings::get();
                let mode_text = format!(
                    "{} / HTTPS{} / {}",
                    st.mode_label(),
                    if st.https_enabled { "有効" } else { "無効" },
                    crate::fastcgi::status().effective
                );
                c.text_bold(ix + iw - text_width(&mode_text, 1), py + 16, &mode_text, NAVY, 1);
            }
            c.field(ix, py + 38, iw, 46, FIELD_BG);
            let url = server_url(shared);
            let scale = if text_width(&url, 2) < iw - 20 { 2 } else { 1 };
            c.text_bold(ix + 12, py + 38 + (46 - 20 * scale) / 2, &url, NAVY, scale);
            // Admin URL + PIN (v0.4.0): visible at a glance so the
            // page can be changed from another PC/phone right away.
            match crate::admin::admin() {
                Some(admin) if admin.enabled() => {
                    c.text_bold(ix + 2, py + 90,
                                &format!("管理画面: {}", admin.url(ip.as_deref())), TEXT, 1);
                    c.text_bold(ix + iw - 170, py + 90,
                                &format!("PIN: {}", admin.pin()), NAVY, 1);
                }
                Some(_) => {
                    c.text(ix + 2, py + 90,
                           "管理画面: 無効 (ツールメニューで有効化)", MUTED, 1);
                }
                None => {}
            }
            let lamp_y = py + 118;
            let lamps: [(&str, u32, u32, &str); 3] = [
                ("RUN", if running { LED_GREEN } else { LED_OFF },
                 if running { LED_GREEN_HI } else { 0x90_90_90 },
                 if running { "稼働中 ONLINE" } else if listening { "IP取得中 WAITING" } else { "停止 OFFLINE" }),
                ("ERR", if errors > 0 { LED_RED } else { LED_OFF },
                 if errors > 0 { 0xff_a0_a0 } else { 0x90_90_90 },
                 if errors > 0 { "エラーあり" } else { "正常" }),
                ("NET", if ip.is_some() { LED_GREEN } else { LED_AMBER },
                 if ip.is_some() { LED_GREEN_HI } else { 0xff_e0_80 },
                 if ip.is_some() { "接続済み" } else { "未接続" }),
            ];
            let lamp_w = iw / 3;
            for (i, (name, color, hi, label)) in lamps.iter().enumerate() {
                let lx = ix + i as i32 * lamp_w;
                c.led(lx + 12, lamp_y + 10, 8, *color, *hi);
                c.text_bold(lx + 28, lamp_y, name, TEXT, 1);
                c.text(lx + 28, lamp_y + 22, &truncate_to(label, lamp_w - 32, 1), MUTED, 1);
            }
            let mut my = py + 170;
            meter_row(c, ix, my, iw, "CPU:", stats.cpu_pct / 100.0, format!("{:.0}%", stats.cpu_pct));
            my += 48;
            let mem_frac = if stats.mem_total > 0 { stats.mem_used as f32 / stats.mem_total as f32 } else { 0.0 };
            meter_row(c, ix, my, iw, "Memory:", mem_frac,
                      format!("{} / {}", fmt_bytes(stats.mem_used), fmt_bytes(stats.mem_total)));
            my += 48;
            let data_frac = if stats.data_total > 0 { stats.data_used as f32 / stats.data_total as f32 } else { 0.0 };
            meter_row(c, ix, my, iw, "Data /data:", data_frac,
                      format!("{} / {}", fmt_bytes(stats.data_used), fmt_bytes(stats.data_total)));
            my += 52;
            // Request graph (left) + recent log (right).
            let total = shared.requests_total.load(Ordering::Relaxed);
            let hist = shared.req_history(60);
            let now_rate = hist.last().copied().unwrap_or(0);
            c.text(ix, my, &format!("リクエスト総数: {total}    現在: {now_rate}/s    エラー: {errors}"), TEXT, 1);
            let gy = my + 26;
            let gh = (py + ph - 58 - gy).max(60);
            let gw = iw * 42 / 100;
            c.field(ix, gy, gw, gh, PLOT_BG);
            for i in 1..4 {
                let yy = gy + gh * i / 4;
                let mut x = ix + 4;
                while x < ix + gw - 4 {
                    c.fill(x, yy, 4, 1, PLOT_GRID);
                    x += 8;
                }
            }
            let max_v = hist.iter().max().copied().unwrap_or(0).max(4) as f32;
            let bar_w = (gw - 12) as f32 / 60.0;
            for (i, &v) in hist.iter().enumerate() {
                if v == 0 { continue; }
                let bh = ((gh - 14) as f32 * v as f32 / max_v).max(4.0) as i32;
                let bx = ix + 6 + (i as f32 * bar_w) as i32;
                let bw = (bar_w as i32 - 2).max(2);
                let mut yy = gy + gh - 6;
                while yy > gy + gh - 6 - bh {
                    let seg_h = 6.min(yy - (gy + gh - 6 - bh));
                    c.fill(bx, yy - seg_h, bw, seg_h, LED_GREEN);
                    yy -= seg_h + 2;
                }
            }
            c.text(ix + 8, gy + 5, &format!("req/s  last 60s  max {}", max_v as u32), LED_GREEN_HI, 1);
            draw_log_list(c, shared, ix + gw + 12, gy, iw - gw - 12, gh);
        }
        Page::Web => {
            c.group_box(px, py, pw, ph, "Webサーバー (PHP)");
            let iface = shared.iface.lock().unwrap().clone().unwrap_or_else(|| "-".into());
            let php = shared.php_version.lock().unwrap().clone();
            let total = shared.requests_total.load(Ordering::Relaxed);
            let bytes = shared.bytes_total.load(Ordering::Relaxed);
            let counter = stats.counter.map(|n| n.to_string()).unwrap_or_else(|| "-".into());
            let rows = [
                ("URL:", server_url(shared)),
                ("状態:", if running { "稼働中 ONLINE".into() } else { "停止/待機中".into() }),
                ("PHP:", php),
                ("Interface:", iface),
                ("リクエスト総数:", total.to_string()),
                ("エラー数:", errors.to_string()),
                ("送信バイト:", fmt_bytes(bytes)),
                ("アクセスカウンタ:", counter),
                ("管理URL:", crate::admin::admin()
                    .map(|a| a.url(ip.as_deref())).unwrap_or_else(|| "-".into())),
                ("管理PIN:", crate::admin::admin()
                    .map(|a| a.pin()).unwrap_or_else(|| "-".into())),
                ("管理画面:", match crate::admin::admin() {
                    Some(a) if a.enabled() => "有効 (LAN内専用)".into(),
                    Some(_) => "無効".into(),
                    None => "-".into(),
                }),
                ("PHP実行方式:", {
                    let pool = crate::fastcgi::status();
                    format!("{} (ワーカー {}/{} 稼働)", pool.effective, pool.workers_alive, pool.workers_total)
                }),
                ("HTTPS:", {
                    let st = crate::settings::get();
                    if st.https_enabled {
                        format!("有効 (ポート {}){}", st.https_port,
                            if st.redirect_https { " / HTTPリダイレクト" } else { "" })
                    } else { "無効".into() }
                }),
                ("モード:", crate::settings::get().mode_label().to_string()),
                ("サイト数:", format!("{}件 (既定＋名前付き)", crate::sites::list().len())),
            ];
            let mut ry = py + 24;
            for (label, value) in rows {
                readout(c, ix, ry, 190, iw, label, &value);
                ry += 32;
            }
            c.text(ix, ry + 8, "公開ページの変更は管理画面 (上記URL+PIN) から行えます。", MUTED, 1);
        }
        Page::Log => {
            c.group_box(px, py, pw, ph, "アクセスログ");
            draw_log_list(c, shared, ix, py + 18, iw, ph - 76);
        }
        Page::Network => {
            c.group_box(px, py, pw, ph, "ネットワーク");
            let mut ry = py + 24;
            for line in net_info_lines(shared, stats) {
                let (label, value) = line.split_once(':').unwrap_or((line.as_str(), ""));
                readout(c, ix, ry, 230, iw, &format!("{}:", label.trim()), value.trim());
                ry += 38;
            }
        }
        Page::Storage => {
            c.group_box(px, py, pw, ph, "ストレージ");
            let (www_disk, data_disk) = *shared.persistence.lock().unwrap();
            let mut my = py + 28;
            c.text_bold(ix, my, &format!("www (/www): {}", if www_disk { "ディスク FAT32 (読み書き可)" } else { "RAM" }), TEXT, 1);
            my += 30;
            let wf = if stats.www_total > 0 { stats.www_used as f32 / stats.www_total as f32 } else { 0.0 };
            meter_row(c, ix, my, iw, "使用量:", wf,
                      format!("{} / {} 空き {}", fmt_bytes(stats.www_used), fmt_bytes(stats.www_total),
                              fmt_bytes(stats.www_total.saturating_sub(stats.www_used))));
            my += 66;
            c.text_bold(ix, my, &format!("data (/data): {}", if data_disk { "ディスク ext4 (sync)" } else { "RAM" }), TEXT, 1);
            my += 30;
            let df = if stats.data_total > 0 { stats.data_used as f32 / stats.data_total as f32 } else { 0.0 };
            meter_row(c, ix, my, iw, "使用量:", df,
                      format!("{} / {} 空き {}", fmt_bytes(stats.data_used), fmt_bytes(stats.data_total),
                              fmt_bytes(stats.data_total.saturating_sub(stats.data_used))));
            my += 66;
            c.text(ix, my, "公開ページは管理画面から変更できます (即時反映)。", MUTED, 1);
            c.text(ix, my + 26, "OS停止中は Windows から www を開いても編集できます。", MUTED, 1);
            c.text(ix, my + 52, "PHP から書き込めるのは /data だけです。", MUTED, 1);
        }
        Page::System => {
            c.group_box(px, py, pw, ph, "システム");
            let mut my = py + 24;
            meter_row(c, ix, my, iw, "CPU:", stats.cpu_pct / 100.0, format!("{:.0}%", stats.cpu_pct));
            my += 54;
            let mem_frac = if stats.mem_total > 0 { stats.mem_used as f32 / stats.mem_total as f32 } else { 0.0 };
            meter_row(c, ix, my, iw, "Memory:", mem_frac,
                      format!("{} / {}", fmt_bytes(stats.mem_used), fmt_bytes(stats.mem_total)));
            my += 62;
            let (yy, mo, dd, hh, mi, ss) = state::jst_now();
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|s| s.trim().to_string()).unwrap_or_else(|_| "-".into());
            let php = shared.php_version.lock().unwrap().clone();
            let iface = shared.iface.lock().unwrap().clone().unwrap_or_else(|| "-".into());
            let rows = [
                ("OS:", format!("SabaOS v{}", crate::http::VERSION)),
                ("PHP:", php),
                ("カーネル:", format!("Linux {kernel}")),
                ("稼働時間:", fmt_uptime(shared.started.elapsed().as_secs())),
                ("現在時刻:", format!("{yy}-{mo:02}-{dd:02} {hh:02}:{mi:02}:{ss:02} {}", state::tz_label())),
                ("Interface:", iface),
                ("IPアドレス:", ip.clone().unwrap_or_else(|| "-".into())),
                ("モード:", crate::settings::get().mode_label().to_string()),
                ("証明書:", match crate::tls::cert_info() {
                    Some(c) => format!("{} 有効期限 {}", if c.self_signed { "自己署名" } else { "インポート" },
                        state::fmt_unix_local(c.not_after)),
                    None => "-".into(),
                }),
                ("NTP:", {
                    let n = crate::ntp::status();
                    match n.last_sync_unix {
                        Some(t) => format!("同期済み {} (ずれ {} ms)", state::fmt_unix_local(t), n.last_offset_ms.unwrap_or(0)),
                        None => "未同期".into(),
                    }
                }),
            ];
            for (label, value) in rows {
                readout(c, ix, my, 170, iw, label, &value);
                my += 34;
            }
        }
        Page::Settings => {
            c.group_box(px, py, pw, ph, "設定");
            let st = crate::settings::get();
            let pool = crate::fastcgi::status();
            let cert = crate::tls::cert_info();
            let ntp = crate::ntp::status();
            let on_off = |v: bool| if v { "有効" } else { "無効" };
            let rows: Vec<(&str, String)> = vec![
                ("モード:", st.mode_label().to_string()),
                ("ホスト名:", st.hostname.clone()),
                ("ネットワーク:", if st.network_mode == "static" {
                    format!("固定IP {}/{} (再起動で反映)", st.static_ip, st.static_prefix)
                } else { "DHCP (自動)".into() }),
                ("ポート:", format!("HTTP {} / HTTPS {} / 管理 {}", st.http_port, st.https_port, st.admin_port)),
                ("HTTPS:", format!("{} / リダイレクト {} / HSTS {}",
                    on_off(st.https_enabled), on_off(st.redirect_https), on_off(st.hsts))),
                ("証明書:", match &cert {
                    Some(c) => format!("{} {} 有効期限 {}",
                        if c.self_signed { "自己署名" } else { "インポート" },
                        c.subject, state::fmt_unix_local(c.not_after)),
                    None => "-".into(),
                }),
                ("指紋 SHA-256:", cert.as_ref().map(|c| c.fingerprint.clone()).unwrap_or_else(|| "-".into())),
                ("PHP実行方式:", format!("設定 {} / 実際 {} (ワーカー {}/{} 稼働, 再起動間隔 {})",
                    st.php_engine, pool.effective, pool.workers_alive, pool.workers_total, st.php_recycle)),
                ("エラー表示:", format!("{} / OPcache {}", on_off(st.error_display), on_off(st.opcache))),
                ("管理画面:", format!("{} / HTTPS {} (セッション {} 分)", on_off(st.admin_enabled), on_off(st.admin_https), st.admin_session_minutes)),
                ("管理証明書指紋:", crate::tls::admin_cert_info().map(|c| c.fingerprint).unwrap_or_else(|| "-".into())),
                ("ACME:", format!("{} / 自動更新 {} / メール {}", st.acme_directory, on_off(st.acme_auto_renew),
                    if st.acme_email.is_empty() { "未設定".to_string() } else { st.acme_email.clone() })),
                ("サイト数:", format!("{}件 (既定＋名前付き)", crate::sites::list().len())),
                ("タイムゾーン:", st.timezone.clone()),
                ("NTP:", match ntp.last_sync_unix {
                    Some(t) => format!("{} 同期済み {} (ずれ {} ms)", st.ntp_server, state::fmt_unix_local(t), ntp.last_offset_ms.unwrap_or(0)),
                    None => format!("{} 未同期", st.ntp_server),
                }),
                ("画面減光:", if st.gui_dim_minutes == 0 { "しない".into() } else { format!("{} 分", st.gui_dim_minutes) }),
            ];
            let mut ry = py + 20;
            for (label, value) in rows {
                readout(c, ix, ry, 190, iw, label, &value);
                ry += 30;
            }
            if let Some(w) = &pool.warning {
                c.text(ix, ry + 4, &truncate_to(w, iw, 1), ERR_TEXT, 1);
                ry += 26;
            }
            c.text(ix, ry + 8, "細かい設定は管理画面の「設定」ページから変更できます。", MUTED, 1);
        }
        Page::Sites => draw_sites_page(c, gs, w, h, mouse_local),
        Page::Installer => draw_installer_page(c, gs, w, h, mouse_local),
        Page::Stats => draw_stats_page(c, gs, w, h),
        Page::Update => draw_update_page(c, gs, w, h),
    }
    for (r, _action, label) in page_buttons(gs.page, w, h) {
        draw_button(c, r, label, mouse_local, gs.mouse_seen, gs.mouse_down, false);
    }
}

/// The Server Manager-style management window, window-local coords.
fn render_window(c: &mut Canvas, shared: &Shared, stats: &Stats, gs: &GuiState, w: i32, h: i32, mouse_local: (i32, i32)) {
    let lay = layout(w, h);
    let m = lay.m;
    c.fill(0, 0, w, h, FACE);
    c.bevel_raised(0, 0, w, h, true);
    let caption = format!("サーバーマネージャー - SabaOS v{}", crate::http::VERSION);
    title_bar(c, 4, 4, w - 8, lay.title_h - 4, &caption,
              Some((gs.maximized, mouse_local, gs.mouse_seen, gs.mouse_down)));
    // Menu bar.
    for (i, r) in menu_title_rects(w).iter().enumerate() {
        let open = gs.menu_open == Some(i);
        let hover = gs.mouse_seen && inside(mouse_local.0, mouse_local.1, *r);
        if open {
            c.fill(r.0, r.1, r.2, r.3, FACE);
            c.bevel_sunken(r.0, r.1, r.2, r.3, false);
        } else if hover && gs.dialog.is_none() && !gs.start_open {
            c.fill(r.0, r.1, r.2, r.3, FACE);
            c.bevel_raised(r.0, r.1, r.2, r.3, false);
        }
        let off = if open { 1 } else { 0 };
        c.text(r.0 + 9 + off, r.1 + 1 + off, MENU_TITLES[i], TEXT, 1);
    }
    let (yy, mo, dd, hh, mi, ss) = state::jst_now();
    c.text_right(w - m - 2, 42, &format!("{yy}-{mo:02}-{dd:02}"), MUTED, 1);
    c.fill(4, 62, w - 8, 1, SHADOW);
    c.fill(4, 63, w - 8, 1, HILIGHT);
    // Toolbar: beveled icon buttons, all wired.
    for (r, (label, icon, _action)) in toolbar_rects().iter().zip(TOOLBAR.iter()) {
        let hover = gs.mouse_seen && inside(mouse_local.0, mouse_local.1, *r);
        let pressed = hover && gs.mouse_down;
        c.fill(r.0, r.1, r.2, r.3, FACE);
        if pressed {
            c.bevel_sunken(r.0, r.1, r.2, r.3, false);
        } else if hover && gs.dialog.is_none() && !gs.start_open && gs.menu_open.is_none() {
            c.bevel_raised(r.0, r.1, r.2, r.3, false);
        }
        let off = if pressed { 1 } else { 0 };
        draw_icon(c, r.0 + 7 + off, r.1 + 6 + off, 28, *icon);
        c.text(r.0 + 40 + off, r.1 + (r.3 - 20) / 2 + off, label, TEXT, 1);
    }
    c.fill(4, TOOLBAR_Y + TOOLBAR_H - 2, w - 8, 1, SHADOW);
    c.fill(4, TOOLBAR_Y + TOOLBAR_H - 1, w - 8, 1, HILIGHT);
    // Tree + page.
    draw_tree(c, gs, w, h);
    draw_page(c, shared, stats, gs, w, h, mouse_local);
    // Status bar.
    let sb_y = h - lay.status_h + 3;
    let sb_h = lay.status_h - 6;
    let ip = shared.ip.lock().unwrap().clone();
    let running = shared.listening.load(Ordering::Relaxed) && ip.is_some();
    let ready = if running { "READY" } else if shared.listening.load(Ordering::Relaxed) { "WAIT IP..." } else { "STOPPED" };
    let fields: Vec<(i32, String)> = vec![
        (130, ready.to_string()),
        (220, format!("IP: {}", ip.clone().unwrap_or_else(|| "-".into()))),
        (230, format!("Uptime: {}", fmt_uptime(shared.started.elapsed().as_secs()))),
        (190, format!("{hh:02}:{mi:02}:{ss:02} {}", state::tz_label())),
    ];
    let mut fx = m;
    for (fw, text) in &fields {
        let fw = (*fw).min(w - m - fx);
        if fw < 60 { break; }
        c.field(fx, sb_y, fw, sb_h, FACE);
        if fx == m {
            let (color, hi) = if running { (LED_GREEN, LED_GREEN_HI) } else { (LED_AMBER, 0xff_e0_80) };
            c.led(fx + 14, sb_y + sb_h / 2, 5, color, hi);
            c.text_bold(fx + 28, sb_y + 1, text, TEXT, 1);
        } else {
            c.text(fx + 8, sb_y + 1, &truncate_to(text, fw - 14, 1), TEXT, 1);
        }
        fx += fw + 4;
    }
    if w - m - fx > 120 {
        c.field(fx, sb_y, w - m - fx, sb_h, FACE);
        let (text, color) = match &gs.status_msg {
            Some((msg, at)) if at.elapsed() < Duration::from_secs(12) => (msg.as_str(), TEXT),
            _ => ("SabaOS / Server Console", MUTED),
        };
        c.text(fx + 8, sb_y + 1, &truncate_to(text, w - m - fx - 14, 1), color, 1);
    }
}

/// Open dropdown menu popup (screen coords; win = window position).
fn draw_dropdown(c: &mut Canvas, gs: &GuiState, win: Rect) {
    let Some(menu) = gs.menu_open else { return };
    let (pop, rects) = dropdown_rects(menu, gs.maximized, win.2);
    let (px, py) = (win.0 + pop.0, win.1 + pop.1);
    c.fill(px + 4, py + 4, pop.2, pop.3, DKSHADOW);
    c.fill(px, py, pop.2, pop.3, FACE);
    c.bevel_raised(px, py, pop.2, pop.3, true);
    let items = menu_items(menu, gs.maximized);
    for (i, (it, r)) in items.iter().zip(rects.iter()).enumerate() {
        let (rx, ry) = (win.0 + r.0, win.1 + r.1);
        if it.action == MenuAction::Separator {
            c.fill(rx + 4, ry + MENU_SEP_H / 2, r.2 - 8, 1, SHADOW);
            c.fill(rx + 4, ry + MENU_SEP_H / 2 + 1, r.2 - 8, 1, HILIGHT);
            continue;
        }
        let selected = i == gs.menu_sel;
        if selected {
            c.fill(rx, ry, r.2, r.3, NAVY);
        }
        let color = if selected { TITLE_TEXT } else { TEXT };
        if it.checked {
            c.text(rx + 7, ry + 3, "✓", color, 1);
        }
        c.text(rx + 30, ry + 3, &it.label, color, 1);
    }
}

/// Modal dialog (confirm or info), classic beveled window with a
/// working close button. Screen coords.
fn draw_dialog(c: &mut Canvas, gs: &GuiState) {
    let Some(dialog) = &gs.dialog else { return };
    let (w, h) = (c.w as i32, c.h as i32);
    c.dither(SHADOW);
    let (box_r, primary, secondary, close) = dialog_layout(dialog, w, h);
    c.fill(box_r.0 + 6, box_r.1 + 6, box_r.2, box_r.3, DKSHADOW);
    c.fill(box_r.0, box_r.1, box_r.2, box_r.3, FACE);
    c.bevel_raised(box_r.0, box_r.1, box_r.2, box_r.3, true);
    let title = match dialog {
        Dialog::Confirm(Action::Reboot) => "再起動の確認 - SabaOS".to_string(),
        Dialog::Confirm(Action::Shutdown) => "シャットダウンの確認 - SabaOS".to_string(),
        Dialog::Confirm(Action::Rollback) => "ロールバックの確認 - SabaOS".to_string(),
        Dialog::Info { title, .. } => title.clone(),
    };
    title_bar(c, box_r.0 + 4, box_r.1 + 4, box_r.2 - 8, 28, &title, None);
    draw_title_button(c, close, 2, false, gs.mouse, gs.mouse_seen, gs.mouse_down);
    match dialog {
        Dialog::Confirm(action) => {
            let jp = match action {
                Action::Reboot => "本当に再起動しますか？",
                Action::Shutdown => "本当にシャットダウンしますか？",
                Action::Rollback => "前のバージョンへ戻すよう設定しますか？",
            };
            let (tx, ty) = (box_r.0 + 36, box_r.1 + 62);
            for row in 0..44 {
                let half = row * 26 / 44;
                c.fill(tx - half, ty + row, half * 2 + 1, 1, LED_AMBER);
                c.set(tx - half, ty + row, TEXT);
                c.set(tx + half, ty + row, TEXT);
            }
            c.fill(tx - 26, ty + 44, 53, 2, TEXT);
            c.text_bold(tx - 5, ty + 16, "!", TEXT, 1);
            c.text(box_r.0 + 84, box_r.1 + 66, jp, TEXT, 1);
            c.text(box_r.0 + 84, box_r.1 + 92, match action {
                Action::Rollback => "次回起動から前のスロットで起動します。データは変わりません。",
                _ => "Webサーバーは停止します。",
            }, MUTED, 1);
            draw_button(c, primary, "はい (Y)", gs.mouse, gs.mouse_seen, gs.mouse_down, true);
            if let Some(no) = secondary {
                draw_button(c, no, "いいえ (N)", gs.mouse, gs.mouse_seen, gs.mouse_down, false);
            }
        }
        Dialog::Info { title, lines } => {
            if title.contains("バージョン情報") {
                draw_mackerel(c, box_r.0 + box_r.2 - 104, box_r.1 + box_r.3 - 104, 90);
            }
            let mut ly = box_r.1 + 48;
            for line in lines {
                c.text(box_r.0 + 24, ly, line, TEXT, 1);
                ly += 25;
            }
            draw_button(c, primary, "OK", gs.mouse, gs.mouse_seen, gs.mouse_down, true);
        }
    }
}

/// Whole screen scene WITHOUT the mouse cursor: desktop+icons,
/// management window, taskbar, start menu, dropdown, dialog. The
/// cursor is composited separately (Fb::update_cursor) so that pure
/// mouse motion never triggers this render.
fn render_screen(c: &mut Canvas, shared: &Shared, stats: &Stats, gs: &GuiState) {
    let (w, h) = (c.w as i32, c.h as i32);
    c.tx = 0;
    c.ty = 0;
    draw_desktop(c, gs);
    let win = window_rect(w, h, gs.maximized, gs.win_pos);
    if !gs.minimized {
        if !gs.maximized {
            c.fill(win.0 + 5, win.1 + 5, win.2, win.3, DKSHADOW);
        }
        let mouse_local = (gs.mouse.0 - win.0, gs.mouse.1 - win.1);
        c.tx = win.0;
        c.ty = win.1;
        render_window(c, shared, stats, gs, win.2, win.3, mouse_local);
        c.tx = 0;
        c.ty = 0;
    }
    draw_taskbar(c, shared, gs);
    if !gs.minimized && gs.dialog.is_none() && !gs.start_open {
        draw_dropdown(c, gs, win);
    }
    draw_start_menu(c, gs);
    draw_dialog(c, gs);
}

// --------------------------------------------------------- menu actions ----

fn net_info_lines(shared: &Shared, stats: &Stats) -> Vec<String> {
    let iface = shared.iface.lock().unwrap().clone().unwrap_or_else(|| "-".into());
    let mac = crate::sys::iface_mac(&iface)
        .map(|m| format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]))
        .unwrap_or_else(|_| "-".into());
    let lease = shared.lease.lock().unwrap().clone();
    let (addr, mask, gw, dns, lease_text) = match &lease {
        Some(l) => {
            let remaining = if l.lease_secs == 0 {
                "固定 (フォールバック)".to_string()
            } else {
                let left = l.obtained_unix + l.lease_secs as i64 - state::unix_now();
                format!("{} 秒 (残り約 {} 秒)", l.lease_secs, left.max(0))
            };
            (
                l.addr.clone(),
                l.mask.clone(),
                l.gateway.clone().unwrap_or_else(|| "-".into()),
                if l.dns.is_empty() { "-".into() } else { l.dns.join(", ") },
                remaining,
            )
        }
        None => ("-".into(), "-".into(), "-".into(), "-".into(), "-".into()),
    };
    vec![
        format!("インターフェース : {iface}"),
        format!("MACアドレス      : {mac}"),
        format!("IPアドレス       : {addr}"),
        format!("ネットマスク     : {mask}"),
        format!("ゲートウェイ     : {gw}"),
        format!("DNSサーバー      : {dns}"),
        format!("DHCPリース       : {lease_text}"),
        format!("受信 RX          : {}", fmt_bytes(stats.rx)),
        format!("送信 TX          : {}", fmt_bytes(stats.tx)),
        format!("HTTPポート       : {}", shared.port.load(Ordering::Relaxed)),
        {
            let st = crate::settings::get();
            format!("HTTPSポート      : {}", st.https_port)
        },
        {
            let st = crate::settings::get();
            format!("モード           : {}", st.mode_label())
        },
        {
            let st = crate::settings::get();
            format!(
                "ネットワーク設定 : {}",
                if st.network_mode == "static" {
                    format!("固定IP {}/{}", st.static_ip, st.static_prefix)
                } else {
                    "DHCP".to_string()
                }
            )
        },
        {
            let n = crate::ntp::status();
            format!(
                "NTP              : {}",
                match n.last_sync_unix {
                    Some(t) => format!("同期済み {}", state::fmt_unix_local(t)),
                    None => "未同期".to_string(),
                }
            )
        },
    ]
}

fn storage_info_lines(shared: &Shared, stats: &Stats) -> Vec<String> {
    let (www_disk, data_disk) = *shared.persistence.lock().unwrap();
    let free = |used: u64, total: u64| fmt_bytes(total.saturating_sub(used));
    vec![
        format!(
            "www  (/www)  : {}",
            if www_disk { "ディスク (FAT32, 読み書き可)" } else { "RAM (永続化なし)" }
        ),
        format!(
            "  使用 {} / {}  (空き {})",
            fmt_bytes(stats.www_used),
            fmt_bytes(stats.www_total),
            free(stats.www_used, stats.www_total)
        ),
        format!(
            "data (/data) : {}",
            if data_disk { "ディスク (ext4, sync)" } else { "RAM (永続化なし)" }
        ),
        format!(
            "  使用 {} / {}  (空き {})",
            fmt_bytes(stats.data_used),
            fmt_bytes(stats.data_total),
            free(stats.data_used, stats.data_total)
        ),
        "".to_string(),
        "公開ページは管理画面から変更できます (即時反映)。".to_string(),
        "OS停止中は Windows から www を開いても編集できます。".to_string(),
        "PHP から書き込めるのは /data だけです。".to_string(),
    ]
}

fn about_lines(shared: &Shared) -> Vec<String> {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "-".into());
    let php = shared.php_version.lock().unwrap().clone();
    vec![
        format!("SabaOS v{} - Web Server Console", crate::http::VERSION),
        "".to_string(),
        "Webサーバー完全特化の自作OS".to_string(),
        "自作 Rust init (PID 1) + HTTPサーバー + 本物の php-cgi".to_string(),
        "シェルなし / systemdなし / データベースなし".to_string(),
        "".to_string(),
        format!("PHP    : {php} ({})", crate::fastcgi::status().effective),
        format!("カーネル : Linux {kernel} (Alpine linux-lts)"),
        format!("稼働時間 : {}", fmt_uptime(shared.started.elapsed().as_secs())),
    ]
}

fn keys_lines() -> Vec<String> {
    vec![
        "Alt+F / Alt+V / Alt+T / Alt+H : メニューを開く".to_string(),
        "← → ↑ ↓                     : メニュー選択".to_string(),
        "Enter                         : 実行 / OK".to_string(),
        "Esc                           : メニュー・ダイアログを閉じる".to_string(),
        "R                             : 再起動 (確認あり)".to_string(),
        "S                             : シャットダウン (確認あり)".to_string(),
        "Y / N                         : 確認ダイアログ はい/いいえ".to_string(),
        "Enter (最小化中)              : ウィンドウを戻す".to_string(),
        "F6                            : ページ切替 (ツリー)".to_string(),
        "↑ ↓ / Space / Enter           : サイト一覧・インストーラー操作".to_string(),
        "スタートボタン                : スタートメニュー".to_string(),
        "".to_string(),
        "マウスでも全てのボタン・メニューを操作できます。".to_string(),
    ]
}

/// Start a manual DHCP renew on a worker thread (the GUI and HTTP
/// server keep running; the server binds 0.0.0.0 so an address change
/// needs no restart). Result arrives on `tx`.
fn start_dhcp_renew(shared: &'static std::sync::Arc<Shared>, tx: Sender<Result<String, String>>) {
    std::thread::spawn(move || {
        let result = (|| -> Result<String, String> {
            let iface = shared
                .iface
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| "ネットワークインターフェースがありません".to_string())?;
            if shared.dhcp_busy.swap(true, Ordering::SeqCst) {
                return Err("DHCP取得が既に実行中です".to_string());
            }
            let acquired = crate::sys::dhcp_acquire(&iface, Duration::from_secs(5));
            shared.dhcp_busy.store(false, Ordering::SeqCst);
            let lease = acquired.map_err(|e| format!("DHCP再取得に失敗: {e}"))?;
            crate::sys::apply_lease(&iface, &lease)
                .map_err(|e| format!("アドレス設定に失敗: {e}"))?;
            let addr = crate::sys::fmt_ip(lease.addr);
            *shared.ip.lock().unwrap() = Some(addr.clone());
            *shared.lease.lock().unwrap() = Some(state::LeaseInfo {
                addr: addr.clone(),
                mask: crate::sys::fmt_ip(lease.mask),
                gateway: lease.gateway.map(crate::sys::fmt_ip),
                dns: lease.dns.iter().map(|d| crate::sys::fmt_ip(*d)).collect(),
                lease_secs: lease.lease_secs,
                obtained_unix: state::unix_now(),
            });
            Ok(format!("DHCP再取得完了: {addr}"))
        })();
        let _ = tx.send(result);
    });
}

/// Execute a menu action. Returns a power action if one was confirmed
/// (menu actions themselves only open the confirm dialog).
fn apply_preset_from_gui(preset: &str, gs: &mut GuiState) {
    let mut st = crate::settings::get();
    st.apply_preset(preset);
    match crate::settings::save_and_apply(st) {
        Ok(_) => {
            let label = if preset == "production" { "本番モード" } else { "開発モード" };
            println!("[gui] preset applied: {preset}");
            gs.set_status(format!("{label}に切り替えました"));
        }
        Err(errors) => gs.set_status(format!("設定エラー: {}", errors.join(" / "))),
    }
}

fn execute_menu_action(
    action: MenuAction,
    gs: &mut GuiState,
    shared: &'static std::sync::Arc<Shared>,
    stats: &Stats,
    dhcp_tx: &Sender<Result<String, String>>,
) {
    gs.menu_open = None;
    match action {
        MenuAction::Reboot => gs.dialog = Some(Dialog::Confirm(Action::Reboot)),
        MenuAction::Shutdown => gs.dialog = Some(Dialog::Confirm(Action::Shutdown)),
        MenuAction::ClearLog => {
            shared.clear_log();
            gs.set_status("アクセスログをクリアしました".to_string());
        }
        MenuAction::ResetStats => {
            shared.reset_stats();
            gs.set_status("統計をリセットしました".to_string());
        }
        MenuAction::DimScreen => {
            gs.dimmed = true;
            println!("[gui] screen dimmed from menu (input wakes)");
        }
        MenuAction::ToggleMax => {
            gs.maximized = !gs.maximized;
            gs.minimized = false;
            gs.set_status(
                if gs.maximized { "最大化しました" } else { "ウィンドウ表示にしました" }
                    .to_string(),
            );
        }
        MenuAction::Minimize => {
            gs.minimized = true;
            println!("[gui] minimized to desktop");
        }
        MenuAction::DhcpRenew => {
            gs.set_status("DHCP再取得中...".to_string());
            start_dhcp_renew(shared, dhcp_tx.clone());
        }
        MenuAction::NetInfo => {
            gs.dialog = Some(Dialog::Info {
                title: "ネットワーク情報 - SabaOS".to_string(),
                lines: net_info_lines(shared, stats),
            });
        }
        MenuAction::StorageInfo => {
            gs.dialog = Some(Dialog::Info {
                title: "ストレージ情報 - SabaOS".to_string(),
                lines: storage_info_lines(shared, stats),
            });
        }
        MenuAction::AdminInfo => {
            let ip = shared.ip.lock().unwrap().clone();
            match crate::admin::admin() {
                Some(admin) => {
                    gs.dialog = Some(Dialog::Info {
                        title: "管理画面情報 - SabaOS".to_string(),
                        lines: vec![
                            "公開ページはブラウザの管理画面から変更できます。".to_string(),
                            "".to_string(),
                            format!("管理URL : {}", admin.url(ip.as_deref())),
                            format!("PIN     : {}", admin.pin()),
                            format!("状態    : {}", if admin.enabled() { "有効" } else { "無効 (ツールメニューで有効化)" }),
                            format!("証明書指紋: {}", crate::tls::admin_cert_info()
                                .map(|c| c.fingerprint).unwrap_or_else(|| "-".into())),
                            "".to_string(),
                            "別のPCやスマホのブラウザで開き、PINを入力してください。".to_string(),
                            "自己署名証明書のため警告が出ます。指紋が一致するか確認してください。".to_string(),
                            "LAN内専用です。ポート転送で公開しないでください。".to_string(),
                            "複数サイト・ACMEは管理画面「サイト管理」、内蔵ディスクへの".to_string(),
                            "インストールはツール > インストーラーから行えます。".to_string(),
                        ],
                    });
                }
                None => gs.set_status("管理画面は起動していません".to_string()),
            }
        }
        MenuAction::PinReissue => match crate::admin::admin() {
            Some(admin) => {
                let pin = admin.reissue_pin();
                gs.set_status(format!("PINを再発行しました: {pin}"));
                gs.dialog = Some(Dialog::Info {
                    title: "PIN再発行 - SabaOS".to_string(),
                    lines: vec![
                        "新しいPINを発行しました。".to_string(),
                        "古いPINとログイン中のセッションは無効です。".to_string(),
                        "".to_string(),
                        format!("新しいPIN : {pin}"),
                    ],
                });
            }
            None => gs.set_status("管理画面は起動していません".to_string()),
        },
        MenuAction::ToggleAdmin => match crate::admin::admin() {
            Some(admin) => {
                let next = !admin.enabled();
                admin.set_enabled(next);
                gs.set_status(if next {
                    "管理画面を有効にしました".to_string()
                } else {
                    "管理画面を無効にしました".to_string()
                });
            }
            None => gs.set_status("管理画面は起動していません".to_string()),
        },
        MenuAction::About => {
            gs.dialog = Some(Dialog::Info {
                title: "バージョン情報 - SabaOS".to_string(),
                lines: about_lines(shared),
            });
        }
        MenuAction::Keys => {
            gs.dialog = Some(Dialog::Info {
                title: "キーボード操作 - SabaOS".to_string(),
                lines: keys_lines(),
            });
        }
        MenuAction::PresetProduction => apply_preset_from_gui("production", gs),
        MenuAction::PresetDevelopment => apply_preset_from_gui("development", gs),
        MenuAction::OpenSettings => {
            goto_page(gs, Page::Settings);
            println!("[gui] menu -> settings page");
        }
        MenuAction::OpenSites => {
            goto_page(gs, Page::Sites);
            println!("[gui] menu -> sites page");
        }
        MenuAction::OpenInstaller => {
            goto_page(gs, Page::Installer);
            println!("[gui] menu -> installer page");
        }
        MenuAction::OpenStats => {
            goto_page(gs, Page::Stats);
            println!("[gui] menu -> stats page");
        }
        MenuAction::OpenUpdate => {
            crate::update::refresh_status();
            goto_page(gs, Page::Update);
            println!("[gui] menu -> update page");
        }
        MenuAction::Separator => {}
    }
}

/// Classic beveled push button: raised normally, sunken while pressed,
/// dotted focus rectangle on hover, thick frame for the default button.
fn draw_button(c: &mut Canvas, r: Rect, label: &str, mouse: (i32, i32), seen: bool, down: bool, default: bool) {
    draw_button_ex(c, r, label, mouse, seen, down, default, true)
}

fn draw_button_ex(c: &mut Canvas, r: Rect, label: &str, mouse: (i32, i32), seen: bool, down: bool, default: bool, enabled: bool) {
    let hover = enabled && seen && inside(mouse.0, mouse.1, r);
    let pressed = hover && down;
    if default {
        c.border(r.0 - 1, r.1 - 1, r.2 + 2, r.3 + 2, TEXT);
    }
    c.fill(r.0, r.1, r.2, r.3, FACE);
    if pressed {
        c.bevel_sunken(r.0, r.1, r.2, r.3, true);
    } else {
        c.bevel_raised(r.0, r.1, r.2, r.3, true);
    }
    let off = if pressed { 1 } else { 0 };
    let tw = text_width(label, 1);
    c.text_bold(
        r.0 + (r.2 - tw) / 2 + off,
        r.1 + (r.3 - 20) / 2 + off,
        label,
        if enabled { TEXT } else { DISABLED },
        1,
    );
    if hover && !pressed {
        // Dotted focus rectangle just inside the bevel.
        let (fx, fy, fw, fh) = (r.0 + 4, r.1 + 4, r.2 - 8, r.3 - 8);
        let mut x = fx;
        while x < fx + fw {
            c.set(x, fy, TEXT);
            c.set(x, fy + fh - 1, TEXT);
            x += 2;
        }
        let mut y = fy;
        while y < fy + fh {
            c.set(fx, y, TEXT);
            c.set(fx + fw - 1, y, TEXT);
            y += 2;
        }
    }
}



/// Signature of everything in the scene that depends on the mouse
/// position: hover highlights on buttons/menus and menu/start
/// selection. Pure cursor motion that does not change this signature
/// must not re-render the scene (cursor layer handles it); a change
/// means a hover visual appeared/disappeared/switched.
fn hover_signature(gs: &GuiState, win: Rect) -> u64 {
    if !gs.mouse_seen {
        return 0;
    }
    let mut sig: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |v: u64| {
        sig ^= v.wrapping_add(0x9e37_79b9_7f4a_7c15);
        sig = sig.wrapping_mul(0x0000_0100_0000_01b3);
    };
    let (mx, my) = gs.mouse;
    mix(gs.menu_open.map(|m| m as u64 + 1).unwrap_or(0));
    mix(gs.menu_sel as u64);
    mix(gs.start_open as u64);
    mix(gs.start_sel as u64);
    mix(inside(mx, my, start_button_rect(gs.screen_h)) as u64);
    mix(inside(mx, my, task_button_rect(gs.screen_w, gs.screen_h)) as u64);
    if let Some(dialog) = &gs.dialog {
        let (_box, primary, secondary, close) =
            dialog_layout(dialog, gs.screen_w, gs.screen_h);
        mix(inside(mx, my, primary) as u64);
        mix(secondary.map(|r| inside(mx, my, r) as u64).unwrap_or(2));
        mix(inside(mx, my, close) as u64);
    }
    if !gs.minimized {
        let local = (mx - win.0, my - win.1);
        for r in title_btn_rects(win.2) {
            mix(inside(local.0, local.1, r) as u64);
        }
        for r in menu_title_rects(win.2) {
            mix(inside(local.0, local.1, r) as u64);
        }
        for r in toolbar_rects() {
            mix(inside(local.0, local.1, r) as u64);
        }
        for (r, _, _) in page_buttons(gs.page, win.2, win.3) {
            mix(inside(local.0, local.1, r) as u64);
        }
        if gs.page == Page::Sites {
            for (r, _, _) in sites_buttons(win.2, win.3) {
                mix(inside(local.0, local.1, r) as u64);
            }
        }
        if gs.page == Page::Installer {
            for (r, _, _, _) in installer_buttons(gs, win.2, win.3) {
                mix(inside(local.0, local.1, r) as u64);
            }
        }
    }
    sig
}

// ------------------------------------------------------------------ run ----

/// GUI entry point (own thread). Returns Err for the caller to log; the
/// text console remains usable in that case.
pub fn run() -> io::Result<()> {
    let shared = state::shared();
    let mut fb = Fb::open()?;
    let vt = VtGraphics::acquire();
    let (tx, rx): (Sender<Input>, Receiver<Input>) = channel();
    spawn_input(tx);
    let (dhcp_tx, dhcp_rx): (
        Sender<Result<String, String>>,
        Receiver<Result<String, String>>,
    ) = channel();

    let (sw, sh) = (fb.w as i32, fb.h as i32);
    let mut canvas = Canvas::new(fb.w, fb.h);
    let mut gs = GuiState {
        mouse: (sw / 2, sh / 2),
        mouse_seen: false,
        mouse_down: false,
        abs_pointer: false,
        dialog: None,
        maximized: true,
        minimized: false,
        page: Page::Overview,
        tree_expanded: [true, true, true],
        start_open: false,
        start_sel: 0,
        icon_selected: None,
        icon_last_click: None,
        win_pos: None,
        dragging: None,
        menu_open: None,
        menu_sel: 0,
        alt_down: false,
        dimmed: false,
        status_msg: None,
        site_sel: 0,
        inst: InstallerUi::default(),
        screen_w: sw,
        screen_h: sh,
        last_input: Instant::now(),
    };
    let mut admin_event_seen: u64 = 0;
    let mut stats = Stats::default();
    let mut prev_cpu = read_cpu_times();
    let mut last_stats = Instant::now() - Duration::from_secs(1);
    let mut last_render = Instant::now() - Duration::from_secs(1);
    // Scene (back buffer) invalidation. Pure cursor motion does NOT
    // set this: the cursor is composited as its own layer on the
    // framebuffer (Fb::update_cursor), so mouse movement stays smooth
    // even when a full scene render is expensive (QEMU TCG).
    let mut dirty = true;
    // Cursor position currently drawn on the framebuffer, in screen
    // coords including the pixel-orbit offset. None = not drawn.
    let mut cursor_drawn: Option<(i32, i32)> = None;
    let mut cur_dim: f32 = 1.0;
    let mut cur_orbit: (i32, i32) = (0, 0);
    // Perf counters, logged to serial every 30 s when there was
    // activity: average full scene render+blit vs cursor-layer update.
    let mut perf_scene_us: u64 = 0;
    let mut perf_scene_n: u64 = 0;
    let mut perf_cursor_us: u64 = 0;
    let mut perf_cursor_n: u64 = 0;
    let mut last_perf_log = Instant::now();
    println!("[gui] dashboard running ({sw}x{sh}); Alt+F=menu R=reboot S=shutdown");

    loop {
        // Admin login/deploy events -> status bar.
        if let Some(admin) = crate::admin::admin() {
            if let Some((seq, msg)) = admin.event_since(admin_event_seen) {
                admin_event_seen = seq;
                gs.status_msg = Some((msg, Instant::now()));
                dirty = true;
            }
        }

        // DHCP renew results from the worker thread.
        while let Ok(result) = dhcp_rx.try_recv() {
            match result {
                Ok(msg) => gs.set_status(msg),
                Err(msg) => gs.set_status(msg),
            }
            dirty = true;
        }

        // Wait briefly for input so cursor updates can run at well
        // over 60 Hz, then drain everything queued (coalescing the
        // batch into at most one cursor update + one scene render).
        let mut events: Vec<Input> = Vec::new();
        match rx.recv_timeout(Duration::from_millis(5)) {
            Ok(event) => events.push(event),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }

        let mut acted: Option<Action> = None;
        for event in events {
            // Screensaver wake: first real input undims and is swallowed
            // (button release / key release do not wake).
            if gs.dimmed {
                match event {
                    Input::Key(_) | Input::MouseButton(true)
                    | Input::MouseRel(_, _) | Input::MouseAbs(_, _, _, _) => {
                        gs.dimmed = false;
                        gs.last_input = Instant::now();
                        dirty = true;
                        println!("[gui] screen woken by input");
                        continue;
                    }
                    _ => continue,
                }
            }
            gs.last_input = Instant::now();
            let win = window_rect(sw, sh, gs.maximized, gs.win_pos);
            match event {
                Input::MouseRel(dx, dy) => {
                    if gs.abs_pointer {
                        continue;
                    }
                    let sig_before = hover_signature(&gs, win);
                    gs.mouse_seen = true;
                    gs.mouse.0 = (gs.mouse.0 + dx).clamp(0, sw - 1);
                    gs.mouse.1 = (gs.mouse.1 + dy).clamp(0, sh - 1);
                    if let Some((ox, oy)) = gs.dragging {
                        gs.win_pos = Some((gs.mouse.0 - ox, gs.mouse.1 - oy));
                        dirty = true; // window follows the drag
                    }
                    menu_hover(&mut gs, win);
                    if hover_signature(&gs, win) != sig_before {
                        dirty = true; // hover visual changed
                    }
                }
                Input::MouseAbs(x, y, max_x, max_y) => {
                    let sig_before = hover_signature(&gs, win);
                    gs.abs_pointer = true;
                    gs.mouse_seen = true;
                    if max_x > 0 && max_y > 0 {
                        gs.mouse.0 = (x as i64 * sw as i64 / max_x as i64) as i32;
                        gs.mouse.1 = (y as i64 * sh as i64 / max_y as i64) as i32;
                        gs.mouse.0 = gs.mouse.0.clamp(0, sw - 1);
                        gs.mouse.1 = gs.mouse.1.clamp(0, sh - 1);
                    }
                    if let Some((ox, oy)) = gs.dragging {
                        gs.win_pos = Some((gs.mouse.0 - ox, gs.mouse.1 - oy));
                        dirty = true;
                    }
                    menu_hover(&mut gs, win);
                    if hover_signature(&gs, win) != sig_before {
                        dirty = true;
                    }
                }
                Input::MouseButton(down) => {
                    gs.mouse_seen = true;
                    gs.mouse_down = down;
                    dirty = true; // pressed bevels / click actions
                    if !down {
                        gs.dragging = None;
                        if gs.inst.hold_since.take().is_some() {
                            println!("[gui] installer hold cancelled (released)");
                        }
                    }
                    if down {
                        println!("[gui] click at {},{}", gs.mouse.0, gs.mouse.1);
                        handle_click(&mut gs, shared, &stats, &dhcp_tx, win, &mut acted);
                    }
                }
                Input::KeyUp(code) => {
                    if code == KEY_LEFTALT || code == KEY_RIGHTALT {
                        gs.alt_down = false;
                    }
                }
                Input::Key(code) => {
                    dirty = true;
                    if code == KEY_LEFTALT || code == KEY_RIGHTALT {
                        gs.alt_down = true;
                    } else {
                        handle_key(code, &mut gs, shared, &stats, &dhcp_tx, &mut acted);
                    }
                }
            }
        }
        if let Some(action) = acted {
            if action == Action::Rollback {
                match crate::update::rollback() {
                    Ok(msg) => gs.set_status(msg),
                    Err(e) => gs.set_status(format!("ロールバック失敗: {e}")),
                }
                dirty = true;
            } else {
                // Restore the text console, sync disks, then reboot/power off.
                vt.restore();
                println!("[gui] {:?} requested from GUI console", action);
                crate::sys::sync_disks();
                let rc = match action {
                    Action::Reboot => crate::sys::reboot(),
                    Action::Shutdown => crate::sys::poweroff(),
                    Action::Rollback => unreachable!(),
                };
                eprintln!("[gui] power action failed: {rc}; GUI continues");
                dirty = true;
            }
        }

        // Installer press-and-hold confirmation (3 seconds).
        if let Some(since) = gs.inst.hold_since {
            let win = window_rect(sw, sh, gs.maximized, gs.win_pos);
            let local = (gs.mouse.0 - win.0, gs.mouse.1 - win.1);
            let hold_rect = installer_buttons(&gs, win.2, win.3)
                .into_iter()
                .find(|(_, a, _, _)| *a == InstAction::HoldInstall)
                .map(|(r, _, _, _)| r);
            let still_on = hold_rect.map(|r| inside(local.0, local.1, r)).unwrap_or(false);
            if !still_on || !gs.mouse_down || !gs.inst.understood || gs.inst.step != 2 {
                gs.inst.hold_since = None;
                println!("[gui] installer hold cancelled");
                dirty = true;
            } else if since.elapsed() >= Duration::from_secs(3) {
                gs.inst.hold_since = None;
                let target = gs
                    .inst
                    .sel
                    .and_then(|i| gs.inst.disks.get(i))
                    .map(|d| d.name.clone());
                match target {
                    Some(name) => match crate::installer::start(&name, gs.inst.copy_current) {
                        Ok(()) => {
                            println!("[gui] installer started on /dev/{name}");
                            gs.inst.step = 3;
                            gs.set_status(format!("インストール開始: /dev/{name}"));
                        }
                        Err(e) => {
                            gs.set_status(format!("インストール開始失敗: {e}"));
                            gs.dialog = Some(Dialog::Info {
                                title: "インストーラー - SabaOS".to_string(),
                                lines: vec![e],
                            });
                        }
                    },
                    None => gs.set_status("インストール先が選ばれていません".to_string()),
                }
                dirty = true;
            } else {
                dirty = true; // hold progress bar
            }
        }
        // Installer progress -> done/failed step.
        if gs.page == Page::Installer && gs.inst.step == 3 {
            match crate::installer::status().phase.as_str() {
                "done" => {
                    gs.inst.step = 4;
                    gs.set_status("インストール完了".to_string());
                    dirty = true;
                }
                "failed" => {
                    gs.inst.step = 5;
                    gs.set_status("インストール失敗".to_string());
                    dirty = true;
                }
                _ => dirty = true, // progress bar / log refresh
            }
        }

        if last_stats.elapsed() >= Duration::from_millis(500) {
            last_stats = Instant::now();
            if let (Some((idle0, total0)), Some((idle1, total1))) = (prev_cpu, read_cpu_times()) {
                let dt = total1.saturating_sub(total0);
                let di = idle1.saturating_sub(idle0);
                if dt > 0 {
                    stats.cpu_pct = 100.0 * (1.0 - di as f32 / dt as f32);
                }
                prev_cpu = Some((idle1, total1));
            }
            let (used, total) = read_mem();
            stats.mem_used = used;
            stats.mem_total = total;
            let iface = shared.iface.lock().unwrap().clone();
            let (rx_b, tx_b) = read_net(iface.as_deref());
            stats.rx = rx_b;
            stats.tx = tx_b;
            let (du, dt2) = fs_usage("/data");
            stats.data_used = du;
            stats.data_total = dt2;
            let (wu, wt) = fs_usage("/www");
            stats.www_used = wu;
            stats.www_total = wt;
            stats.counter = std::fs::read_to_string("/data/counter.txt")
                .ok()
                .and_then(|t| t.trim().parse().ok());
            dirty = true; // clock/graph refresh at 2 fps
        }

        // Burn-in care: slow pixel orbit + dim after 3 min idle
        // (wakes on input or an HTTP request), or manual dim from
        // the 表示 menu. Transitions invalidate the scene.
        const ORBIT: [(i32, i32); 8] = [
            (0, 0), (2, 0), (2, 2), (0, 2), (-2, 2), (-2, 0), (-2, -2), (0, -2),
        ];
        let orbit = ORBIT[(shared.started.elapsed().as_secs() / 60 % 8) as usize];
        if orbit != cur_orbit {
            dirty = true; // applied at the next scene render
        }
        let idle_input = gs.last_input.elapsed();
        let last_req_ms = shared.last_request_ms.load(Ordering::Relaxed);
        let idle_req = shared
            .started
            .elapsed()
            .saturating_sub(Duration::from_millis(last_req_ms));
        let dim_minutes = crate::settings::get().gui_dim_minutes;
        let auto_dim = dim_minutes > 0
            && idle_input > Duration::from_secs(dim_minutes as u64 * 60)
            && idle_req > Duration::from_secs(dim_minutes as u64 * 60)
            && gs.dialog.is_none()
            && gs.menu_open.is_none();
        let dim = if gs.dimmed || auto_dim { 0.35 } else { 1.0 };
        if (dim - cur_dim).abs() > 0.001 {
            dirty = true; // applied at the next scene render
        }

        // Scene render: only when invalidated, capped at ~30 fps.
        // (Stats/clock tick at 2 fps; clicks/menus/hover changes
        // render on the next loop pass, at most 33 ms later.)
        if dirty && last_render.elapsed() >= Duration::from_millis(33) {
            last_render = Instant::now();
            dirty = false;
            cur_orbit = orbit;
            cur_dim = dim;
            canvas.ox = cur_orbit.0;
            canvas.oy = cur_orbit.1;
            let t0 = Instant::now();
            render_screen(&mut canvas, shared, &stats, &gs);
            fb.blit(&canvas, cur_dim);
            perf_scene_us += t0.elapsed().as_micros() as u64;
            perf_scene_n += 1;
            cursor_drawn = None; // blit overwrote any drawn cursor
        }

        // Cursor layer: composite at the current mouse position if it
        // moved (or the scene was just blitted over it). This is the
        // only work pure mouse motion does.
        let cursor_want = if gs.mouse_seen {
            Some((gs.mouse.0 + cur_orbit.0, gs.mouse.1 + cur_orbit.1))
        } else {
            None
        };
        if cursor_want != cursor_drawn {
            let t0 = Instant::now();
            fb.update_cursor(&canvas, cursor_drawn, cursor_want, cur_dim);
            perf_cursor_us += t0.elapsed().as_micros() as u64;
            perf_cursor_n += 1;
            cursor_drawn = cursor_want;
        }

        if last_perf_log.elapsed() >= Duration::from_secs(30)
            && (perf_scene_n > 0 || perf_cursor_n > 0)
        {
            last_perf_log = Instant::now();
            println!(
                "[gui] perf: scene render+blit avg {} us ({} frames), cursor update avg {} us ({} updates)",
                perf_scene_us.checked_div(perf_scene_n).unwrap_or(0),
                perf_scene_n,
                perf_cursor_us.checked_div(perf_cursor_n).unwrap_or(0),
                perf_cursor_n,
            );
            perf_scene_us = 0;
            perf_scene_n = 0;
            perf_cursor_us = 0;
            perf_cursor_n = 0;
        }
    }
}

/// While a menu is open, hovering another menu title switches to it,
/// and hovering an item moves the selection highlight.
fn menu_hover(gs: &mut GuiState, win: Rect) {
    if gs.start_open {
        for (i, r) in start_item_rects(gs.screen_h).iter().enumerate() {
            if START_ITEMS[i].action != StartAction::Separator
                && inside(gs.mouse.0, gs.mouse.1, *r)
            {
                gs.start_sel = i;
            }
        }
        return;
    }
    let Some(menu) = gs.menu_open else { return };
    if gs.minimized || gs.dialog.is_some() {
        return;
    }
    let local = (gs.mouse.0 - win.0, gs.mouse.1 - win.1);
    for (i, r) in menu_title_rects(win.2).iter().enumerate() {
        if inside(local.0, local.1, *r) && i != menu {
            gs.menu_open = Some(i);
            gs.menu_sel = first_selectable(i, gs.maximized);
            return;
        }
    }
    let (_pop, rects) = dropdown_rects(menu, gs.maximized, win.2);
    let items = menu_items(menu, gs.maximized);
    for (i, r) in rects.iter().enumerate() {
        if items[i].action != MenuAction::Separator && inside(local.0, local.1, *r) {
            gs.menu_sel = i;
        }
    }
}

fn open_menu(gs: &mut GuiState, menu: usize) {
    gs.menu_open = Some(menu);
    gs.menu_sel = first_selectable(menu, gs.maximized);
    println!("[gui] menu {menu} opened");
}

fn execute_start_action(
    action: StartAction,
    gs: &mut GuiState,
    shared: &'static std::sync::Arc<Shared>,
    stats: &Stats,
    dhcp_tx: &Sender<Result<String, String>>,
) {
    gs.start_open = false;
    match action {
        StartAction::OpenPage(page) => {
            goto_page(gs, page);
            println!("[gui] start menu -> page {page:?}");
        }
        StartAction::NetInfo => {
            gs.minimized = false;
            gs.dialog = Some(Dialog::Info {
                title: "ネットワーク情報 - SabaOS".to_string(),
                lines: net_info_lines(shared, stats),
            });
        }
        StartAction::ClearLog => execute_menu_action(MenuAction::ClearLog, gs, shared, stats, dhcp_tx),
        StartAction::About => {
            gs.minimized = false;
            gs.dialog = Some(Dialog::Info {
                title: "バージョン情報 - SabaOS".to_string(),
                lines: about_lines(shared),
            });
        }
        StartAction::Reboot => {
            gs.minimized = false;
            gs.dialog = Some(Dialog::Confirm(Action::Reboot));
        }
        StartAction::Shutdown => {
            gs.minimized = false;
            gs.dialog = Some(Dialog::Confirm(Action::Shutdown));
        }
        StartAction::Separator => {}
    }
}

fn execute_toolbar_action(
    action: ToolbarAction,
    gs: &mut GuiState,
    shared: &'static std::sync::Arc<Shared>,
    stats: &Stats,
    dhcp_tx: &Sender<Result<String, String>>,
) {
    match action {
        ToolbarAction::Refresh => gs.set_status("表示を更新しました".to_string()),
        ToolbarAction::ClearLog => {
            execute_menu_action(MenuAction::ClearLog, gs, shared, stats, dhcp_tx)
        }
        ToolbarAction::DhcpRenew => {
            execute_menu_action(MenuAction::DhcpRenew, gs, shared, stats, dhcp_tx)
        }
        ToolbarAction::Reboot => gs.dialog = Some(Dialog::Confirm(Action::Reboot)),
        ToolbarAction::Shutdown => gs.dialog = Some(Dialog::Confirm(Action::Shutdown)),
    }
}

fn execute_page_button(
    action: PageButton,
    gs: &mut GuiState,
    shared: &'static std::sync::Arc<Shared>,
    stats: &Stats,
    dhcp_tx: &Sender<Result<String, String>>,
) {
    match action {
        PageButton::ClearLog => {
            execute_menu_action(MenuAction::ClearLog, gs, shared, stats, dhcp_tx)
        }
        PageButton::ResetStats => {
            execute_menu_action(MenuAction::ResetStats, gs, shared, stats, dhcp_tx)
        }
        PageButton::DhcpRenew => {
            execute_menu_action(MenuAction::DhcpRenew, gs, shared, stats, dhcp_tx)
        }
        PageButton::Reboot => gs.dialog = Some(Dialog::Confirm(Action::Reboot)),
        PageButton::Shutdown => gs.dialog = Some(Dialog::Confirm(Action::Shutdown)),
        PageButton::PresetProduction => apply_preset_from_gui("production", gs),
        PageButton::PresetDevelopment => apply_preset_from_gui("development", gs),
        PageButton::ToggleHttps => {
            let mut st = crate::settings::get();
            st.https_enabled = !st.https_enabled;
            st.mode = "custom".to_string();
            match crate::settings::save_and_apply(st.clone()) {
                Ok(_) => gs.set_status(format!(
                    "HTTPSを{}にしました",
                    if st.https_enabled { "有効" } else { "無効" }
                )),
                Err(errors) => gs.set_status(format!("設定エラー: {}", errors.join(" / "))),
            }
        }
        PageButton::BackupNow => {
            crate::backup::start_manual();
            gs.set_status("フルバックアップを開始しました（管理画面で確認できます）".to_string());
        }
        PageButton::Rollback => gs.dialog = Some(Dialog::Confirm(Action::Rollback)),
        PageButton::UpdateRefresh => {
            crate::update::refresh_status();
            gs.set_status("アップデート状態を再読込しました".to_string());
        }
        PageButton::ToggleRedirect => {
            let mut st = crate::settings::get();
            st.redirect_https = !st.redirect_https;
            if st.redirect_https {
                st.https_enabled = true;
            }
            st.mode = "custom".to_string();
            match crate::settings::save_and_apply(st.clone()) {
                Ok(_) => gs.set_status(format!(
                    "HTTPSリダイレクトを{}にしました",
                    if st.redirect_https { "有効" } else { "無効" }
                )),
                Err(errors) => gs.set_status(format!("設定エラー: {}", errors.join(" / "))),
            }
        }
    }
}

fn execute_sites_action(
    action: SitesAction,
    gs: &mut GuiState,
    shared: &'static std::sync::Arc<Shared>,
) {
    let sites = crate::sites::list();
    let Some(site) = sites.get(gs.site_sel).cloned() else {
        gs.set_status("サイトが選ばれていません".to_string());
        return;
    };
    match action {
        SitesAction::Reload => {
            gs.set_status(format!("サイト一覧を再読込しました（{}件）", sites.len()));
        }
        SitesAction::AcmeObtain => match crate::acme::obtain_async(&site.id) {
            Ok(()) => gs.set_status(format!("ACME取得を開始しました [{}]", site.id)),
            Err(e) => {
                gs.dialog = Some(Dialog::Info {
                    title: "ACME - SabaOS".to_string(),
                    lines: vec![e],
                });
            }
        },
        SitesAction::ToggleEnabled => {
            if site.is_default() {
                gs.set_status("既定サイトは無効にできません".to_string());
                return;
            }
            let mut list = sites.clone();
            if let Some(s) = list.iter_mut().find(|s| s.id == site.id) {
                s.enabled = !s.enabled;
            }
            match crate::sites::save_and_apply(list) {
                Ok(()) => gs.set_status(format!(
                    "サイト「{}」を{}にしました",
                    site.label(),
                    if site.enabled { "無効" } else { "有効" }
                )),
                Err(errors) => gs.set_status(format!("保存失敗: {}", errors.join(" / "))),
            }
        }
        SitesAction::EditInfo => {
            let ip = shared.ip.lock().unwrap().clone();
            let (url, pin) = match crate::admin::admin() {
                Some(a) => (a.url(ip.as_deref()), a.pin()),
                None => ("-".to_string(), "-".to_string()),
            };
            gs.dialog = Some(Dialog::Info {
                title: "サイト編集 - SabaOS".to_string(),
                lines: vec![
                    format!("サイト: {}", site.label()),
                    "".to_string(),
                    "追加・編集・ファイル管理は管理画面「サイト管理」から行えます。".to_string(),
                    format!("管理URL : {url}"),
                    format!("PIN     : {pin}"),
                    "".to_string(),
                    "管理画面を開いて「サイト管理」タブを選んでください。".to_string(),
                ],
            });
        }
    }
}

fn execute_installer_action(action: InstAction, gs: &mut GuiState) {
    match action {
        InstAction::Refresh => {
            refresh_installer_disks(gs);
            gs.set_status("ディスク一覧を再読込しました".to_string());
        }
        InstAction::Next => {
            if gs.inst.step == 0 {
                let ok = gs
                    .inst
                    .sel
                    .and_then(|i| gs.inst.disks.get(i))
                    .map(|d| d.eligible())
                    .unwrap_or(false);
                if !ok {
                    gs.set_status("インストール先ディスクを選んでください".to_string());
                    return;
                }
            }
            gs.inst.step = (gs.inst.step + 1).min(2);
            if gs.inst.step == 2 {
                gs.inst.understood = false;
                gs.inst.hold_since = None;
            }
            println!("[gui] installer step -> {}", gs.inst.step);
        }
        InstAction::Back => {
            gs.inst.step = gs.inst.step.saturating_sub(1);
            gs.inst.hold_since = None;
            println!("[gui] installer step -> {}", gs.inst.step);
        }
        InstAction::HoldInstall => {
            if gs.inst.understood && gs.inst.step == 2 {
                gs.inst.hold_since = Some(Instant::now());
                println!("[gui] installer hold started");
            }
        }
        InstAction::Reboot => {
            gs.dialog = Some(Dialog::Confirm(Action::Reboot));
        }
        InstAction::ToOverview => {
            gs.inst.step = 0;
            goto_page(gs, Page::Overview);
        }
        InstAction::ToSelect => {
            gs.inst.step = 0;
            gs.inst.understood = false;
            refresh_installer_disks(gs);
        }
    }
}

/// Mouse-button-down handling for every clickable element.
fn handle_click(
    gs: &mut GuiState,
    shared: &'static std::sync::Arc<Shared>,
    stats: &Stats,
    dhcp_tx: &Sender<Result<String, String>>,
    win: Rect,
    acted: &mut Option<Action>,
) {
    // Modal dialog first.
    if let Some(dialog) = &gs.dialog {
        let (_box_r, primary, secondary, close) =
            dialog_layout(dialog, gs.screen_w, gs.screen_h);
        if inside(gs.mouse.0, gs.mouse.1, close) {
            gs.dialog = None;
            println!("[gui] dialog closed (X)");
            return;
        }
        match dialog {
            Dialog::Confirm(action) => {
                let action = *action;
                if inside(gs.mouse.0, gs.mouse.1, primary) {
                    *acted = Some(action);
                    gs.dialog = None;
                } else if let Some(no) = secondary {
                    if inside(gs.mouse.0, gs.mouse.1, no) {
                        gs.dialog = None;
                    }
                }
            }
            Dialog::Info { .. } => {
                if inside(gs.mouse.0, gs.mouse.1, primary) {
                    gs.dialog = None;
                    println!("[gui] info dialog closed (OK)");
                }
            }
        }
        return;
    }

    // Start button toggles the Start menu (from any state).
    if inside(gs.mouse.0, gs.mouse.1, start_button_rect(gs.screen_h)) {
        gs.start_open = !gs.start_open;
        gs.menu_open = None;
        if gs.start_open {
            gs.start_sel = 0;
            println!("[gui] start menu opened");
        }
        return;
    }
    // Start menu items / click elsewhere closes.
    if gs.start_open {
        for (i, r) in start_item_rects(gs.screen_h).iter().enumerate() {
            if START_ITEMS[i].action != StartAction::Separator
                && inside(gs.mouse.0, gs.mouse.1, *r)
            {
                let action = START_ITEMS[i].action;
                println!("[gui] start item {i} clicked");
                execute_start_action(action, gs, shared, stats, dhcp_tx);
                return;
            }
        }
        gs.start_open = false;
        return;
    }

    // Task button toggles minimize/restore.
    if inside(gs.mouse.0, gs.mouse.1, task_button_rect(gs.screen_w, gs.screen_h)) {
        gs.minimized = !gs.minimized;
        gs.menu_open = None;
        println!(
            "[gui] {} (taskbar)",
            if gs.minimized { "minimized" } else { "restored from taskbar" }
        );
        return;
    }

    // Desktop icons (visible when minimized or windowed): single click
    // selects, double click opens. Checked before the window only when
    // the click is outside the window rect.
    let in_window = !gs.minimized && inside(gs.mouse.0, gs.mouse.1, win);
    if !in_window {
        for i in 0..DESKTOP_ICONS.len() {
            if inside(gs.mouse.0, gs.mouse.1, desktop_icon_rect(i)) {
                let now = Instant::now();
                let double = matches!(gs.icon_last_click, Some((j, at)) if j == i && now.duration_since(at) < Duration::from_millis(500));
                gs.icon_selected = Some(i);
                gs.icon_last_click = Some((i, now));
                if double {
                    gs.icon_last_click = None;
                    gs.minimized = false;
                    match DESKTOP_ICONS[i].page {
                        Some(page) => {
                            goto_page(gs, page);
                            println!("[gui] desktop icon {i} double-click -> page {page:?}");
                        }
                        None => {
                            gs.dialog = Some(Dialog::Info {
                                title: "バージョン情報 - SabaOS".to_string(),
                                lines: about_lines(shared),
                            });
                            println!("[gui] desktop icon {i} double-click -> about");
                        }
                    }
                } else {
                    println!("[gui] desktop icon {i} selected");
                }
                return;
            }
        }
        gs.icon_selected = None;
        gs.menu_open = None;
        return;
    }

    let local = (gs.mouse.0 - win.0, gs.mouse.1 - win.1);

    // Open menu: item click executes, title click toggles/switches,
    // click elsewhere just closes.
    if let Some(menu) = gs.menu_open {
        let (_pop, rects) = dropdown_rects(menu, gs.maximized, win.2);
        let items = menu_items(menu, gs.maximized);
        for (i, r) in rects.iter().enumerate() {
            if items[i].action != MenuAction::Separator && inside(local.0, local.1, *r) {
                let action = items[i].action;
                println!("[gui] menu {menu} item {i} clicked");
                execute_menu_action(action, gs, shared, stats, dhcp_tx);
                return;
            }
        }
        for (i, r) in menu_title_rects(win.2).iter().enumerate() {
            if inside(local.0, local.1, *r) {
                if i == menu {
                    gs.menu_open = None;
                } else {
                    open_menu(gs, i);
                }
                return;
            }
        }
        if inside(local.0, local.1, title_icon_rect()) {
            if menu == MENU_SYSTEM {
                gs.menu_open = None;
            } else {
                open_menu(gs, MENU_SYSTEM);
            }
            return;
        }
        gs.menu_open = None;
        return;
    }

    // Title-bar buttons and system-menu icon.
    let btns = title_btn_rects(win.2);
    if inside(local.0, local.1, btns[0]) {
        gs.minimized = true;
        println!("[gui] minimized (title button)");
        return;
    }
    if inside(local.0, local.1, btns[1]) {
        execute_menu_action(MenuAction::ToggleMax, gs, shared, stats, dhcp_tx);
        return;
    }
    if inside(local.0, local.1, btns[2]) {
        gs.dialog = Some(Dialog::Confirm(Action::Shutdown));
        println!("[gui] close button -> shutdown confirm");
        return;
    }
    if inside(local.0, local.1, title_icon_rect()) {
        open_menu(gs, MENU_SYSTEM);
        return;
    }
    // Drag the window by its title bar (windowed mode).
    if !gs.maximized && local.1 >= 4 && local.1 < 36 {
        gs.dragging = Some((gs.mouse.0 - win.0, gs.mouse.1 - win.1));
        return;
    }
    // Menu bar titles.
    for (i, r) in menu_title_rects(win.2).iter().enumerate() {
        if inside(local.0, local.1, *r) {
            open_menu(gs, i);
            return;
        }
    }
    // Toolbar buttons.
    for (r, (_label, _icon, action)) in toolbar_rects().iter().zip(TOOLBAR.iter()) {
        if inside(local.0, local.1, *r) {
            println!("[gui] toolbar {action:?} clicked");
            execute_toolbar_action(*action, gs, shared, stats, dhcp_tx);
            return;
        }
    }
    // Tree pane nodes.
    let nodes = tree_nodes(gs);
    for (node, r) in nodes.iter().zip(tree_node_rects(gs, win.2, win.3).iter()) {
        if inside(local.0, local.1, *r) {
            if let Some(parent) = node.parent {
                gs.tree_expanded[parent] = !gs.tree_expanded[parent];
                println!("[gui] tree node {} toggled", node.label);
            } else if let Some(page) = node.page {
                goto_page(gs, page);
                println!("[gui] tree -> page {page:?}");
            }
            return;
        }
    }
    // Sites page rows + buttons.
    if gs.page == Page::Sites {
        let sites = crate::sites::list();
        for (i, r) in sites_row_rects(win.2, win.3, sites.len()).iter().enumerate() {
            if inside(local.0, local.1, *r) {
                gs.site_sel = i;
                println!("[gui] site row {i} selected ({})", sites[i].id);
                return;
            }
        }
        for (r, action, _label) in sites_buttons(win.2, win.3) {
            if inside(local.0, local.1, r) {
                println!("[gui] sites button {action:?} clicked");
                execute_sites_action(action, gs, shared);
                return;
            }
        }
    }
    // Installer wizard.
    if gs.page == Page::Installer {
        if gs.inst.step == 0 {
            for (i, r) in installer_disk_rects(gs, win.2, win.3).iter().enumerate() {
                if inside(local.0, local.1, *r) {
                    if gs.inst.disks.get(i).map(|d| d.eligible()).unwrap_or(false) {
                        gs.inst.sel = Some(i);
                        println!("[gui] installer disk {i} selected ({})", gs.inst.disks[i].name);
                    } else {
                        println!("[gui] installer disk {i} is blocked");
                        if let Some(d) = gs.inst.disks.get(i) {
                            if let Some(reason) = &d.blocked {
                                gs.set_status(format!("/dev/{}: {reason}", d.name));
                            }
                        }
                    }
                    return;
                }
            }
        }
        if gs.inst.step == 1 {
            for (i, r) in installer_radio_rects(win.2, win.3).iter().enumerate() {
                if inside(local.0, local.1, *r) {
                    gs.inst.copy_current = i == 0;
                    println!("[gui] installer copy_current={}", gs.inst.copy_current);
                    return;
                }
            }
        }
        if gs.inst.step == 2 && inside(local.0, local.1, installer_checkbox_rect(win.2, win.3)) {
            gs.inst.understood = !gs.inst.understood;
            println!("[gui] installer understood={}", gs.inst.understood);
            return;
        }
        for (r, action, _label, enabled) in installer_buttons(gs, win.2, win.3) {
            if inside(local.0, local.1, r) {
                if !enabled {
                    println!("[gui] installer button {action:?} disabled");
                    return;
                }
                println!("[gui] installer button {action:?} clicked");
                execute_installer_action(action, gs);
                return;
            }
        }
    }
    // Page buttons.
    for (r, action, _label) in page_buttons(gs.page, win.2, win.3) {
        if inside(local.0, local.1, r) {
            println!("[gui] page button {action:?} clicked");
            execute_page_button(action, gs, shared, stats, dhcp_tx);
            return;
        }
    }
}

/// Keyboard handling: dialogs, menus (mnemonics/arrows/Enter), global
/// shortcuts.
fn handle_key(
    code: u16,
    gs: &mut GuiState,
    shared: &'static std::sync::Arc<Shared>,
    stats: &Stats,
    dhcp_tx: &Sender<Result<String, String>>,
    acted: &mut Option<Action>,
) {
    // Modal dialog.
    if let Some(dialog) = &gs.dialog {
        match dialog {
            Dialog::Confirm(action) => {
                let action = *action;
                match code {
                    KEY_Y | KEY_ENTER => {
                        *acted = Some(action);
                        gs.dialog = None;
                    }
                    KEY_N | KEY_ESC => gs.dialog = None,
                    _ => {}
                }
            }
            Dialog::Info { .. } => {
                if matches!(code, KEY_ENTER | KEY_ESC | KEY_SPACE) {
                    gs.dialog = None;
                    println!("[gui] info dialog closed (key)");
                }
            }
        }
        return;
    }

    // Start menu keyboard navigation.
    if gs.start_open {
        match code {
            KEY_ESC => gs.start_open = false,
            KEY_UP | KEY_DOWN => {
                let delta = if code == KEY_DOWN { 1 } else { -1 };
                let n = START_ITEMS.len() as i32;
                let mut i = gs.start_sel as i32;
                for _ in 0..n {
                    i = (i + delta).rem_euclid(n);
                    if START_ITEMS[i as usize].action != StartAction::Separator {
                        break;
                    }
                }
                gs.start_sel = i as usize;
            }
            KEY_ENTER => {
                let action = START_ITEMS[gs.start_sel].action;
                println!("[gui] start item {} via Enter", gs.start_sel);
                execute_start_action(action, gs, shared, stats, dhcp_tx);
            }
            _ => {}
        }
        return;
    }

    if gs.minimized {
        if matches!(code, KEY_ENTER | KEY_SPACE) {
            gs.minimized = false;
            println!("[gui] restored (key)");
        }
        return;
    }

    // Open menu navigation.
    if let Some(menu) = gs.menu_open {
        match code {
            KEY_ESC => {
                gs.menu_open = None;
                return;
            }
            KEY_LEFT | KEY_RIGHT => {
                // Cycle order: system, file, view, tools, help.
                let order = [MENU_SYSTEM, 0, 1, 2, 3];
                let pos = order.iter().position(|&m| m == menu).unwrap_or(1);
                let next = if code == KEY_RIGHT {
                    order[(pos + 1) % order.len()]
                } else {
                    order[(pos + order.len() - 1) % order.len()]
                };
                open_menu(gs, next);
                return;
            }
            KEY_UP => {
                gs.menu_sel = move_selection(menu, gs.maximized, gs.menu_sel, -1);
                return;
            }
            KEY_DOWN => {
                gs.menu_sel = move_selection(menu, gs.maximized, gs.menu_sel, 1);
                return;
            }
            KEY_ENTER => {
                let items = menu_items(menu, gs.maximized);
                if let Some(it) = items.get(gs.menu_sel) {
                    let action = it.action;
                    println!("[gui] menu {menu} item {} via Enter", gs.menu_sel);
                    execute_menu_action(action, gs, shared, stats, dhcp_tx);
                }
                return;
            }
            _ => {}
        }
        // Menu-title mnemonics switch menus; item mnemonics execute.
        let title_keys = [KEY_F, KEY_V, KEY_T, KEY_H];
        if let Some(i) = title_keys.iter().position(|&k| k == code) {
            if i != menu {
                open_menu(gs, i);
                return;
            }
        }
        let items = menu_items(menu, gs.maximized);
        for it in &items {
            if it.mnemonic == code && it.action != MenuAction::Separator {
                let action = it.action;
                println!("[gui] menu {menu} item via mnemonic");
                execute_menu_action(action, gs, shared, stats, dhcp_tx);
                return;
            }
        }
        return;
    }

    // Sites / installer keyboard operation.
    if gs.page == Page::Sites && matches!(code, KEY_UP | KEY_DOWN) {
        let n = crate::sites::list().len();
        if n > 0 {
            gs.site_sel = if code == KEY_DOWN {
                (gs.site_sel + 1).min(n - 1)
            } else {
                gs.site_sel.saturating_sub(1)
            };
            println!("[gui] site row {} selected (key)", gs.site_sel);
        }
        return;
    }
    if gs.page == Page::Installer {
        match (gs.inst.step, code) {
            (0, KEY_UP) | (0, KEY_DOWN) => {
                let eligible: Vec<usize> = gs
                    .inst
                    .disks
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| d.eligible())
                    .map(|(i, _)| i)
                    .collect();
                if !eligible.is_empty() {
                    let cur = gs
                        .inst
                        .sel
                        .and_then(|sel| eligible.iter().position(|&i| i == sel))
                        .unwrap_or(0);
                    let next = if code == KEY_DOWN {
                        (cur + 1).min(eligible.len() - 1)
                    } else {
                        cur.saturating_sub(1)
                    };
                    gs.inst.sel = Some(eligible[next]);
                    println!("[gui] installer disk selected (key)");
                }
                return;
            }
            (0, KEY_ENTER) | (1, KEY_ENTER) => {
                execute_installer_action(InstAction::Next, gs);
                return;
            }
            (1, KEY_SPACE) => {
                gs.inst.copy_current = !gs.inst.copy_current;
                println!("[gui] installer copy_current={} (key)", gs.inst.copy_current);
                return;
            }
            (2, KEY_SPACE) => {
                gs.inst.understood = !gs.inst.understood;
                println!("[gui] installer understood={} (key)", gs.inst.understood);
                return;
            }
            _ => {}
        }
    }

    // Global shortcuts.
    if gs.alt_down {
        let title_keys = [KEY_F, KEY_V, KEY_T, KEY_H];
        if let Some(i) = title_keys.iter().position(|&k| k == code) {
            open_menu(gs, i);
            return;
        }
    }
    match code {
        KEY_F6 => {
            let next = gs.page.next();
            goto_page(gs, next);
            println!("[gui] page -> {:?} (F6)", gs.page);
        }
        KEY_F10 => open_menu(gs, 0),
        KEY_R => gs.dialog = Some(Dialog::Confirm(Action::Reboot)),
        KEY_S => gs.dialog = Some(Dialog::Confirm(Action::Shutdown)),
        _ => {}
    }
}
