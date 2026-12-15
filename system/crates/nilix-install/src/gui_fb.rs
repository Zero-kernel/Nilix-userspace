//! Direct Linux `/dev/fb0` Framebuffer + `/dev/input/event*` GUI backend for
//! `nilix-install` (zero external dependencies; runs directly on the 41 MiB
//! Netinst Live ISO and Offline ISO without needing a compositor).

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::ptr;
use std::thread;
use std::time::Duration;

use crate::gui::{evdev_key_to_event, Canvas, FrameAction, GuiExit, InputEvent, InstallerGui};
use crate::{discover_disks, read_live_version_id, InstallOptions};

const FBIOGET_VSCREENINFO: u64 = 0x4600;
const FBIOGET_FSCREENINFO: u64 = 0x4602;
const KDSETMODE: u64 = 0x4B3A;
const KDSKBMODE: u64 = 0x4B45;
const KD_TEXT: usize = 0;
const KD_GRAPHICS: usize = 1;
const K_XLATE: usize = 1;
const K_OFF: usize = 4;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_SHARED: i32 = 1;
const O_NONBLOCK: i32 = 0x800;

const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;
const EV_ABS: u16 = 3;
const REL_X: u16 = 0;
const REL_Y: u16 = 1;
const ABS_X: u16 = 0;
const ABS_Y: u16 = 1;
const BTN_LEFT: u16 = 0x110;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_RIGHTSHIFT: u16 = 54;

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}

struct VtGraphicsGuard {
    tty: Option<File>,
}

impl VtGraphicsGuard {
    fn enter() -> Self {
        let tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty1")
            .or_else(|_| OpenOptions::new().read(true).write(true).open("/dev/tty0"))
            .ok();
        if let Some(ref f) = tty {
            unsafe {
                let _ = ioctl(f.as_raw_fd(), KDSETMODE, KD_GRAPHICS);
                let _ = ioctl(f.as_raw_fd(), KDSKBMODE, K_OFF);
            }
        }
        Self { tty }
    }
}

impl Drop for VtGraphicsGuard {
    fn drop(&mut self) {
        if let Some(ref f) = self.tty {
            unsafe {
                let _ = ioctl(f.as_raw_fd(), KDSKBMODE, K_XLATE);
                let _ = ioctl(f.as_raw_fd(), KDSETMODE, KD_TEXT);
            }
        }
    }
}

struct Framebuffer {
    file: File,
    width: usize,
    height: usize,
    stride_bytes: usize,
    size: usize,
    rgb_swap: bool,
    mapped: *mut u8,
}

impl Framebuffer {
    fn open() -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fb0")
            .map_err(|e| format!("failed to open /dev/fb0: {}", e))?;
        let mut var = [0u8; 160];
        let mut fix = [0u8; 80];
        if unsafe { ioctl(file.as_raw_fd(), FBIOGET_VSCREENINFO, var.as_mut_ptr()) } != 0 {
            return Err(format!(
                "FBIOGET_VSCREENINFO failed: {}",
                io::Error::last_os_error()
            ));
        }
        let width = u32::from_le_bytes(var[0..4].try_into().unwrap()) as usize;
        let height = u32::from_le_bytes(var[4..8].try_into().unwrap()) as usize;
        let bpp = u32::from_le_bytes(var[24..28].try_into().unwrap());
        let red_off = u32::from_le_bytes(var[32..36].try_into().unwrap());
        if width < 640 || height < 480 || bpp != 32 {
            return Err(format!(
                "unsupported /dev/fb0 mode {}x{}x{}",
                width, height, bpp
            ));
        }

        let mut stride_bytes = width * 4;
        let mut smem_len = stride_bytes * height;
        if unsafe { ioctl(file.as_raw_fd(), FBIOGET_FSCREENINFO, fix.as_mut_ptr()) } == 0 {
            let line_len = u32::from_le_bytes(fix[48..52].try_into().unwrap()) as usize;
            let s_len = u32::from_le_bytes(fix[24..28].try_into().unwrap()) as usize;
            if line_len >= width * 4 {
                stride_bytes = line_len;
            }
            if s_len >= stride_bytes * height {
                smem_len = s_len;
            }
        }

        let mapped = unsafe {
            let p = mmap(
                ptr::null_mut(),
                smem_len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            );
            if p == usize::MAX as *mut u8 {
                ptr::null_mut()
            } else {
                p
            }
        };

        Ok(Self {
            file,
            width,
            height,
            stride_bytes,
            size: smem_len,
            rgb_swap: red_off == 0,
            mapped,
        })
    }

    fn blit(&self, canvas: &Canvas) {
        let rows = canvas.height.min(self.height);
        let cols = canvas.width.min(self.width);
        if !self.mapped.is_null() {
            for y in 0..rows {
                let src = &canvas.pixels[y * canvas.width..y * canvas.width + cols];
                let dst_ptr = unsafe { self.mapped.add(y * self.stride_bytes) as *mut u32 };
                if !self.rgb_swap {
                    unsafe {
                        ptr::copy_nonoverlapping(src.as_ptr(), dst_ptr, cols);
                    }
                } else {
                    for (x, &px) in src.iter().enumerate() {
                        let r = (px >> 16) & 0xFF;
                        let g = (px >> 8) & 0xFF;
                        let b = px & 0xFF;
                        unsafe {
                            *dst_ptr.add(x) = (b << 16) | (g << 8) | r;
                        }
                    }
                }
            }
        } else {
            let mut row_buf = vec![0u8; cols * 4];
            for y in 0..rows {
                let src = &canvas.pixels[y * canvas.width..y * canvas.width + cols];
                for (x, &px) in src.iter().enumerate() {
                    let v = if self.rgb_swap {
                        ((px & 0xFF) << 16) | (px & 0xFF00) | ((px >> 16) & 0xFF)
                    } else {
                        px
                    };
                    row_buf[x * 4..x * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
                let _ = self
                    .file
                    .write_all_at(&row_buf, (y * self.stride_bytes) as u64);
            }
        }
    }
}

impl Drop for Framebuffer {
    fn drop(&mut self) {
        if !self.mapped.is_null() {
            unsafe {
                let _ = munmap(self.mapped, self.size);
            }
            self.mapped = ptr::null_mut();
        }
    }
}

fn open_evdev_nonblock(path: &str) -> Option<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
        .ok()
}

fn drain_evdev(file: &mut File, out: &mut Vec<(u16, u16, i32)>) {
    let mut raw = [0u8; 24 * 32];
    loop {
        match file.read(&mut raw) {
            Ok(0) => break,
            Ok(n) => {
                let count = n / 24;
                for i in 0..count {
                    let base = i * 24;
                    let ev_type = u16::from_le_bytes([raw[base + 16], raw[base + 17]]);
                    let code = u16::from_le_bytes([raw[base + 18], raw[base + 19]]);
                    let value = i32::from_le_bytes([
                        raw[base + 20],
                        raw[base + 21],
                        raw[base + 22],
                        raw[base + 23],
                    ]);
                    out.push((ev_type, code, value));
                }
                if n < raw.len() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// Launch the direct `/dev/fb0` Framebuffer Graphical Installer.
pub fn run_fb_gui(opts: &InstallOptions) -> Result<GuiExit, String> {
    let fb = Framebuffer::open()?;
    let _vt_guard = VtGraphicsGuard::enter();

    let disks = discover_disks();
    let version = read_live_version_id("/etc/os-release");
    let mut gui = InstallerGui::new(fb.width, fb.height, false, opts, disks, version);
    let mut canvas = Canvas::new(fb.width, fb.height);

    let mut kbd_dev = open_evdev_nonblock("/dev/input/event0");
    let mut ptr_dev = open_evdev_nonblock("/dev/input/event1");

    // Clear any stale evdev events left over from UEFI menu keypresses.
    let mut ev_buf: Vec<(u16, u16, i32)> = Vec::with_capacity(64);
    if let Some(ref mut f) = kbd_dev {
        drain_evdev(f, &mut ev_buf);
    }
    if let Some(ref mut f) = ptr_dev {
        drain_evdev(f, &mut ev_buf);
    }
    ev_buf.clear();

    let mut shift_held = false;
    let mut cur_x = gui.mouse_x;
    let mut cur_y = gui.mouse_y;

    gui.render(&mut canvas, true);
    fb.blit(&canvas);
    gui.dirty = false;

    loop {
        let mut action = FrameAction::Continue;

        if let Some(ref mut f) = ptr_dev {
            ev_buf.clear();
            drain_evdev(f, &mut ev_buf);
            let mut moved = false;
            for &(ev_type, code, value) in &ev_buf {
                match ev_type {
                    EV_ABS => {
                        if code == ABS_X {
                            let scaled =
                                ((value.clamp(0, 32767) as i64) * (fb.width as i64 - 1)) / 32767;
                            cur_x = scaled as i32;
                            moved = true;
                        } else if code == ABS_Y {
                            let scaled =
                                ((value.clamp(0, 32767) as i64) * (fb.height as i64 - 1)) / 32767;
                            cur_y = scaled as i32;
                            moved = true;
                        }
                    }
                    EV_REL => {
                        if code == REL_X {
                            cur_x = (cur_x + value).clamp(0, fb.width as i32 - 1);
                            moved = true;
                        } else if code == REL_Y {
                            cur_y = (cur_y + value).clamp(0, fb.height as i32 - 1);
                            moved = true;
                        }
                    }
                    EV_KEY if code == BTN_LEFT => {
                        let ev = if value != 0 {
                            InputEvent::PointerDown {
                                x: cur_x,
                                y: cur_y,
                                button: BTN_LEFT as u32,
                            }
                        } else {
                            InputEvent::PointerUp {
                                x: cur_x,
                                y: cur_y,
                                button: BTN_LEFT as u32,
                            }
                        };
                        action = gui.handle_event(ev);
                        if matches!(action, FrameAction::Exit(_)) {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if moved && !matches!(action, FrameAction::Exit(_)) {
                action = gui.handle_event(InputEvent::PointerMove { x: cur_x, y: cur_y });
            }
        }

        if !matches!(action, FrameAction::Exit(_)) {
            if let Some(ref mut f) = kbd_dev {
                ev_buf.clear();
                drain_evdev(f, &mut ev_buf);
                for &(ev_type, code, value) in &ev_buf {
                    if ev_type != EV_KEY {
                        continue;
                    }
                    if code == KEY_LEFTSHIFT || code == KEY_RIGHTSHIFT {
                        shift_held = value != 0;
                        continue;
                    }
                    if value == 1 || value == 2 {
                        if let Some(ev) = evdev_key_to_event(code as u32, shift_held) {
                            action = gui.handle_event(ev);
                            if matches!(action, FrameAction::Exit(_)) {
                                break;
                            }
                        }
                    }
                }
            }
        }

        if let FrameAction::Exit(exit) = action {
            return Ok(exit);
        }

        gui.poll_worker();
        if gui.dirty {
            gui.render(&mut canvas, true);
            fb.blit(&canvas);
            gui.dirty = false;
        }
        thread::sleep(Duration::from_millis(16));
    }
}

/// Return true if `/dev/fb0` is present and exposes a usable 32bpp GOP framebuffer.
pub fn framebuffer_available() -> bool {
    let Ok(file) = OpenOptions::new().read(true).write(true).open("/dev/fb0") else {
        return false;
    };
    let mut var = [0u8; 160];
    if unsafe { ioctl(file.as_raw_fd(), FBIOGET_VSCREENINFO, var.as_mut_ptr()) } != 0 {
        return false;
    }
    let width = u32::from_le_bytes(var[0..4].try_into().unwrap());
    let height = u32::from_le_bytes(var[4..8].try_into().unwrap());
    let bpp = u32::from_le_bytes(var[24..28].try_into().unwrap());
    width >= 640 && height >= 480 && bpp == 32
}

#[allow(dead_code)]
fn _raw_fd_check(_fd: RawFd) {}
