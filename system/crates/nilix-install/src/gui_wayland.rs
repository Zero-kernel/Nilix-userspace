//! Pure-Rust native Wayland (`wl_shm` + `xdg-shell`) GUI backend for
//! `nilix-install` (zero external crate dependencies; opens a real draggable,
//! clickable desktop window directly inside Weston on the Live Desktop ISO).

use std::env;
use std::fs::OpenOptions;
use std::io;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr;
use std::thread;
use std::time::Duration;

use crate::gui::{evdev_key_to_event, Canvas, FrameAction, GuiExit, InputEvent, InstallerGui};
use crate::{discover_disks, read_live_version_id, InstallOptions};

const WIN_W: usize = 960;
const WIN_H: usize = 640;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_SHARED: i32 = 1;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_DONTWAIT: i32 = 0x40;
const MSG_NOSIGNAL: i32 = 0x4000;

const WL_DISPLAY_ID: u32 = 1;
const WL_REGISTRY_ID: u32 = 2;
const WL_SYNC_CB_ID: u32 = 3;

fn alloc_id(next: &mut u32) -> u32 {
    let id = *next;
    *next += 1;
    id
}

#[repr(C)]
struct IoVec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MsgHdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
    _pad1: i32,
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

extern "C" {
    fn sendmsg(fd: i32, msg: *const MsgHdr, flags: i32) -> isize;
    fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn close(fd: i32) -> i32;
    fn ftruncate(fd: i32, length: i64) -> i32;
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}

fn cmsg_align(len: usize) -> usize {
    (len + std::mem::size_of::<usize>() - 1) & !(std::mem::size_of::<usize>() - 1)
}

fn send_wl_msg(fd: RawFd, payload: &[u8], pass_fd: Option<RawFd>) -> io::Result<()> {
    let mut cbuf = [0u8; 64];
    let (ctrl_ptr, ctrl_len) = if let Some(send_fd) = pass_fd {
        let hdr_len = cmsg_align(std::mem::size_of::<CMsgHdr>());
        let cmsg_len = hdr_len + std::mem::size_of::<i32>();
        let space = hdr_len + cmsg_align(std::mem::size_of::<i32>());
        unsafe {
            let hdr = cbuf.as_mut_ptr() as *mut CMsgHdr;
            (*hdr).cmsg_len = cmsg_len;
            (*hdr).cmsg_level = SOL_SOCKET;
            (*hdr).cmsg_type = SCM_RIGHTS;
            ptr::copy_nonoverlapping(
                &send_fd as *const i32 as *const u8,
                cbuf.as_mut_ptr().add(hdr_len),
                std::mem::size_of::<i32>(),
            );
        }
        (cbuf.as_mut_ptr(), space)
    } else {
        (ptr::null_mut(), 0)
    };
    let mut sent = 0usize;
    while sent < payload.len() {
        let mut iov = IoVec {
            iov_base: unsafe { payload.as_ptr().add(sent) as *mut u8 },
            iov_len: payload.len() - sent,
        };
        let msg = MsgHdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: if sent == 0 { ctrl_ptr } else { ptr::null_mut() },
            msg_controllen: if sent == 0 { ctrl_len } else { 0 },
            msg_flags: 0,
            _pad1: 0,
        };
        let n = unsafe { sendmsg(fd, &msg, MSG_NOSIGNAL) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "wayland socket closed during send",
            ));
        }
        sent += n as usize;
    }
    Ok(())
}

fn recv_wl_nonblock(fd: RawFd, out: &mut Vec<u8>) -> io::Result<bool> {
    let mut tmp = [0u8; 8192];
    let mut cbuf = [0u8; 256];
    let mut got_any = false;
    loop {
        let mut iov = IoVec {
            iov_base: tmp.as_mut_ptr(),
            iov_len: tmp.len(),
        };
        let mut hdr = MsgHdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: cbuf.as_mut_ptr(),
            msg_controllen: cbuf.len(),
            msg_flags: 0,
            _pad1: 0,
        };
        let n = unsafe { recvmsg(fd, &mut hdr, MSG_DONTWAIT) };
        // Close any ancillary fds (such as wl_keyboard::keymap) so we never leak fds.
        if hdr.msg_controllen >= std::mem::size_of::<CMsgHdr>() {
            let mut off = 0usize;
            while off + std::mem::size_of::<CMsgHdr>() <= hdr.msg_controllen {
                let cmsg = unsafe { &*(cbuf.as_ptr().add(off) as *const CMsgHdr) };
                if cmsg.cmsg_len < std::mem::size_of::<CMsgHdr>() {
                    break;
                }
                if cmsg.cmsg_level == SOL_SOCKET && cmsg.cmsg_type == SCM_RIGHTS {
                    let data_off = off + cmsg_align(std::mem::size_of::<CMsgHdr>());
                    let end = (off + cmsg.cmsg_len).min(hdr.msg_controllen);
                    let mut p = data_off;
                    while p + 4 <= end {
                        let rfd =
                            i32::from_ne_bytes([cbuf[p], cbuf[p + 1], cbuf[p + 2], cbuf[p + 3]]);
                        if rfd >= 0 {
                            unsafe {
                                let _ = close(rfd);
                            }
                        }
                        p += 4;
                    }
                }
                off += cmsg_align(cmsg.cmsg_len);
            }
        }
        if n > 0 {
            out.extend_from_slice(&tmp[..n as usize]);
            got_any = true;
            if (n as usize) < tmp.len() {
                break;
            }
        } else if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "wayland compositor disconnected",
            ));
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
    Ok(got_any)
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_wl_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len_with_nul = (bytes.len() + 1) as u32;
    push_u32(buf, len_with_nul);
    buf.extend_from_slice(bytes);
    buf.push(0);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn finish_wl_msg(obj: u32, opcode: u16, body: &[u8]) -> Vec<u8> {
    let size = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    push_u32(&mut out, obj);
    push_u32(&mut out, (size << 16) | (opcode as u32));
    out.extend_from_slice(body);
    out
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = b.get(off..end)?;
    Some(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_i32(b: &[u8], off: usize) -> Option<i32> {
    read_u32(b, off).map(|v| v as i32)
}

fn read_wl_str(b: &[u8], off: usize) -> Option<(&str, usize)> {
    let len = read_u32(b, off)? as usize;
    let start = off + 4;
    let padded = (len + 3) & !3;
    let slice = b.get(start..start + len)?;
    let trimmed = slice.strip_suffix(&[0]).unwrap_or(slice);
    let s = std::str::from_utf8(trimmed).ok()?;
    Some((s, start + padded))
}

struct ShmBuffers {
    fd: RawFd,
    ptr: *mut u8,
    total_bytes: usize,
    frame_bytes: usize,
}

impl ShmBuffers {
    fn create(width: usize, height: usize) -> Result<Self, String> {
        let frame_bytes = width * height * 4;
        let total_bytes = frame_bytes * 2;
        let path = PathBuf::from(format!(
            "/dev/shm/nilix-install-wl-{}.shm",
            std::process::id()
        ));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .map_err(|e| format!("failed creating {}: {}", path.display(), e))?;
        let _ = std::fs::remove_file(&path);
        let fd = file.as_raw_fd();
        if unsafe { ftruncate(fd, total_bytes as i64) } != 0 {
            return Err(format!(
                "ftruncate shm failed: {}",
                io::Error::last_os_error()
            ));
        }
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                total_bytes,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == usize::MAX as *mut u8 {
            return Err(format!("mmap shm failed: {}", io::Error::last_os_error()));
        }
        // Transfer fd ownership into ShmBuffers.
        std::mem::forget(file);
        Ok(Self {
            fd,
            ptr,
            total_bytes,
            frame_bytes,
        })
    }

    fn write_frame(&self, slot: usize, canvas: &Canvas) {
        let dst = unsafe { self.ptr.add(slot * self.frame_bytes) as *mut u32 };
        let count = canvas.pixels.len().min(self.frame_bytes / 4);
        unsafe {
            ptr::copy_nonoverlapping(canvas.pixels.as_ptr(), dst, count);
        }
    }
}

impl Drop for ShmBuffers {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let _ = munmap(self.ptr, self.total_bytes);
            }
            self.ptr = ptr::null_mut();
        }
        if self.fd >= 0 {
            unsafe {
                let _ = close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Return true if a live Wayland compositor socket is reachable via env vars.
pub fn wayland_available() -> bool {
    wayland_socket_path().is_some_and(|p| p.exists())
}

fn wayland_socket_path() -> Option<PathBuf> {
    let display = env::var("WAYLAND_DISPLAY").ok()?;
    if display.is_empty() {
        return None;
    }
    let path = PathBuf::from(&display);
    if path.is_absolute() {
        return Some(path);
    }
    let runtime = env::var("XDG_RUNTIME_DIR").ok()?;
    if runtime.is_empty() {
        return None;
    }
    Some(PathBuf::from(runtime).join(display))
}

/// Launch the native Wayland (`wl_shm` + `xdg-shell`) Graphical Installer window.
pub fn run_wayland_gui(opts: &InstallOptions) -> Result<GuiExit, String> {
    let sock_path = wayland_socket_path()
        .ok_or_else(|| "WAYLAND_DISPLAY / XDG_RUNTIME_DIR not set".to_string())?;
    let stream = UnixStream::connect(&sock_path).map_err(|e| {
        format!(
            "failed connecting to Wayland socket {}: {}",
            sock_path.display(),
            e
        )
    })?;
    let fd = stream.as_raw_fd();

    // 1. wl_display.get_registry(2) + wl_display.sync(3)
    let mut b = Vec::new();
    push_u32(&mut b, WL_REGISTRY_ID);
    send_wl_msg(fd, &finish_wl_msg(WL_DISPLAY_ID, 1, &b), None)
        .map_err(|e| format!("wl get_registry failed: {}", e))?;
    b.clear();
    push_u32(&mut b, WL_SYNC_CB_ID);
    send_wl_msg(fd, &finish_wl_msg(WL_DISPLAY_ID, 0, &b), None)
        .map_err(|e| format!("wl sync failed: {}", e))?;

    let mut next_id = 4u32;
    let mut rx_buf: Vec<u8> = Vec::with_capacity(16_384);
    let mut sync_done = false;
    let mut compositor_id: Option<u32> = None;
    let mut shm_id: Option<u32> = None;
    let mut xdg_wm_base_id: Option<u32> = None;
    let mut seat_id: Option<u32> = None;

    for _ in 0..200 {
        let _ = recv_wl_nonblock(fd, &mut rx_buf)
            .map_err(|e| format!("wayland handshake recv failed: {}", e))?;
        let mut off = 0usize;
        while off + 8 <= rx_buf.len() {
            let obj = read_u32(&rx_buf, off).unwrap();
            let word = read_u32(&rx_buf, off + 4).unwrap();
            let size = (word >> 16) as usize;
            let op = (word & 0xFFFF) as u16;
            if size < 8 || off + size > rx_buf.len() {
                break;
            }
            let body = &rx_buf[off + 8..off + size];
            if obj == WL_REGISTRY_ID && op == 0 {
                if let Some(name) = read_u32(body, 0) {
                    if let Some((iface, next_off)) = read_wl_str(body, 4) {
                        let ver = read_u32(body, next_off).unwrap_or(1);
                        let bind_target = match iface {
                            "wl_compositor" if compositor_id.is_none() => {
                                let id = alloc_id(&mut next_id);
                                compositor_id = Some(id);
                                Some((id, ver.min(4)))
                            }
                            "wl_shm" if shm_id.is_none() => {
                                let id = alloc_id(&mut next_id);
                                shm_id = Some(id);
                                Some((id, 1))
                            }
                            "xdg_wm_base" if xdg_wm_base_id.is_none() => {
                                let id = alloc_id(&mut next_id);
                                xdg_wm_base_id = Some(id);
                                Some((id, ver.min(2)))
                            }
                            "wl_seat" if seat_id.is_none() => {
                                let id = alloc_id(&mut next_id);
                                seat_id = Some(id);
                                Some((id, ver.min(5)))
                            }
                            _ => None,
                        };
                        if let Some((new_id, bind_ver)) = bind_target {
                            let mut bind_body = Vec::new();
                            push_u32(&mut bind_body, name);
                            push_wl_str(&mut bind_body, iface);
                            push_u32(&mut bind_body, bind_ver);
                            push_u32(&mut bind_body, new_id);
                            send_wl_msg(fd, &finish_wl_msg(WL_REGISTRY_ID, 0, &bind_body), None)
                                .map_err(|e| format!("wl_registry.bind {} failed: {}", iface, e))?;
                        }
                    }
                }
            } else if obj == WL_SYNC_CB_ID && op == 0 {
                sync_done = true;
            }
            off += size;
        }
        if off > 0 {
            rx_buf.drain(0..off);
        }
        if sync_done {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let (Some(wl_compositor_id), Some(wl_shm_id), Some(xdg_wm_base_id)) =
        (compositor_id, shm_id, xdg_wm_base_id)
    else {
        return Err(format!(
            "missing required Wayland globals (compositor={} shm={} xdg_wm_base={})",
            compositor_id.is_some(),
            shm_id.is_some(),
            xdg_wm_base_id.is_some()
        ));
    };

    // 2. Create surface, xdg_surface, xdg_toplevel, and double-buffered wl_shm pool
    let wl_surface_id = alloc_id(&mut next_id);
    b.clear();
    push_u32(&mut b, wl_surface_id);
    send_wl_msg(fd, &finish_wl_msg(wl_compositor_id, 0, &b), None)
        .map_err(|e| format!("create_surface failed: {}", e))?;

    let xdg_surface_id = alloc_id(&mut next_id);
    b.clear();
    push_u32(&mut b, xdg_surface_id);
    push_u32(&mut b, wl_surface_id);
    send_wl_msg(fd, &finish_wl_msg(xdg_wm_base_id, 2, &b), None)
        .map_err(|e| format!("get_xdg_surface failed: {}", e))?;

    let xdg_toplevel_id = alloc_id(&mut next_id);
    b.clear();
    push_u32(&mut b, xdg_toplevel_id);
    send_wl_msg(fd, &finish_wl_msg(xdg_surface_id, 1, &b), None)
        .map_err(|e| format!("get_toplevel failed: {}", e))?;

    b.clear();
    push_wl_str(&mut b, "Nilix OS Installer");
    send_wl_msg(fd, &finish_wl_msg(xdg_toplevel_id, 2, &b), None)
        .map_err(|e| format!("set_title failed: {}", e))?;

    b.clear();
    push_wl_str(&mut b, "nilix-install");
    send_wl_msg(fd, &finish_wl_msg(xdg_toplevel_id, 3, &b), None)
        .map_err(|e| format!("set_app_id failed: {}", e))?;

    // Fix min/max window size so layout stays crisp at 960x640
    b.clear();
    push_u32(&mut b, WIN_W as u32);
    push_u32(&mut b, WIN_H as u32);
    let _ = send_wl_msg(fd, &finish_wl_msg(xdg_toplevel_id, 7, &b), None);
    let _ = send_wl_msg(fd, &finish_wl_msg(xdg_toplevel_id, 8, &b), None);

    let shm = ShmBuffers::create(WIN_W, WIN_H)?;
    let wl_shm_pool_id = alloc_id(&mut next_id);
    b.clear();
    push_u32(&mut b, wl_shm_pool_id);
    push_u32(&mut b, shm.total_bytes as u32);
    send_wl_msg(fd, &finish_wl_msg(wl_shm_id, 0, &b), Some(shm.fd))
        .map_err(|e| format!("wl_shm.create_pool failed: {}", e))?;

    let wl_buffer_0_id = alloc_id(&mut next_id);
    let wl_buffer_1_id = alloc_id(&mut next_id);
    for (slot, buf_id) in [(0usize, wl_buffer_0_id), (1usize, wl_buffer_1_id)] {
        b.clear();
        push_u32(&mut b, buf_id);
        push_u32(&mut b, (slot * shm.frame_bytes) as u32);
        push_u32(&mut b, WIN_W as u32);
        push_u32(&mut b, WIN_H as u32);
        push_u32(&mut b, (WIN_W * 4) as u32);
        push_u32(&mut b, 1); // WL_SHM_FORMAT_XRGB8888
        send_wl_msg(fd, &finish_wl_msg(wl_shm_pool_id, 0, &b), None)
            .map_err(|e| format!("wl_shm_pool.create_buffer failed: {}", e))?;
    }

    // Initial commit (before first buffer attach, required by xdg-shell protocol)
    send_wl_msg(fd, &finish_wl_msg(wl_surface_id, 6, &[]), None)
        .map_err(|e| format!("initial wl_surface.commit failed: {}", e))?;

    let disks = discover_disks();
    let version = read_live_version_id("/etc/os-release");
    let mut gui = InstallerGui::new(WIN_W, WIN_H, true, opts, disks, version);
    let mut canvas = Canvas::new(WIN_W, WIN_H);

    let mut configured = false;
    let mut active_slot = 0usize;
    let mut pointer_id: Option<u32> = None;
    let mut keyboard_id: Option<u32> = None;
    let mut shift_held = false;
    let mut ptr_x = 0i32;
    let mut ptr_y = 0i32;

    loop {
        if let Err(e) = recv_wl_nonblock(fd, &mut rx_buf) {
            return Err(format!("Wayland connection closed: {}", e));
        }

        let mut off = 0usize;
        let mut exit_action: Option<GuiExit> = None;
        while off + 8 <= rx_buf.len() {
            let obj = read_u32(&rx_buf, off).unwrap();
            let word = read_u32(&rx_buf, off + 4).unwrap();
            let size = (word >> 16) as usize;
            let op = (word & 0xFFFF) as u16;
            if size < 8 || off + size > rx_buf.len() {
                break;
            }
            let body = &rx_buf[off + 8..off + size];
            if obj == WL_DISPLAY_ID && op == 0 {
                let err_code = read_u32(body, 4).unwrap_or(0);
                let msg = read_wl_str(body, 8)
                    .map(|(s, _)| s.to_string())
                    .unwrap_or_default();
                return Err(format!("Wayland protocol error {}: {}", err_code, msg));
            } else if obj == xdg_wm_base_id && op == 0 {
                // xdg_wm_base.ping(serial) -> reply pong(serial)
                if let Some(serial) = read_u32(body, 0) {
                    let mut pb = Vec::new();
                    push_u32(&mut pb, serial);
                    let _ = send_wl_msg(fd, &finish_wl_msg(xdg_wm_base_id, 3, &pb), None);
                }
            } else if obj == xdg_surface_id && op == 0 {
                // xdg_surface.configure(serial) -> ack_configure(serial) + set_window_geometry
                if let Some(serial) = read_u32(body, 0) {
                    let mut ab = Vec::new();
                    push_u32(&mut ab, serial);
                    let _ = send_wl_msg(fd, &finish_wl_msg(xdg_surface_id, 4, &ab), None);
                    if !configured {
                        let mut gb = Vec::new();
                        push_u32(&mut gb, 0); // x
                        push_u32(&mut gb, 0); // y
                        push_u32(&mut gb, WIN_W as u32);
                        push_u32(&mut gb, WIN_H as u32);
                        let _ = send_wl_msg(fd, &finish_wl_msg(xdg_surface_id, 3, &gb), None);
                    }
                    configured = true;
                    gui.dirty = true;
                }
            } else if obj == xdg_toplevel_id && op == 1 {
                // xdg_toplevel.close
                exit_action = Some(GuiExit::ExitToShell);
            } else if Some(obj) == seat_id && op == 0 {
                // wl_seat.capabilities(caps): bit 0 = pointer, bit 1 = keyboard
                let caps = read_u32(body, 0).unwrap_or(0);
                let sid = seat_id.unwrap();
                if (caps & 1) != 0 && pointer_id.is_none() {
                    let pid = alloc_id(&mut next_id);
                    pointer_id = Some(pid);
                    let mut pb = Vec::new();
                    push_u32(&mut pb, pid);
                    let _ = send_wl_msg(fd, &finish_wl_msg(sid, 0, &pb), None);
                }
                if (caps & 2) != 0 && keyboard_id.is_none() {
                    let kid = alloc_id(&mut next_id);
                    keyboard_id = Some(kid);
                    let mut kb = Vec::new();
                    push_u32(&mut kb, kid);
                    let _ = send_wl_msg(fd, &finish_wl_msg(sid, 1, &kb), None);
                }
            } else if Some(obj) == pointer_id && op == 0 {
                // wl_pointer.enter(serial, surface, sx_fixed, sy_fixed)
                ptr_x = read_i32(body, 8).unwrap_or(0) >> 8;
                ptr_y = read_i32(body, 12).unwrap_or(0) >> 8;
                let _ = gui.handle_event(InputEvent::PointerMove { x: ptr_x, y: ptr_y });
            } else if Some(obj) == pointer_id && op == 2 {
                // wl_pointer.motion(time, sx_fixed, sy_fixed)
                ptr_x = read_i32(body, 4).unwrap_or(0) >> 8;
                ptr_y = read_i32(body, 8).unwrap_or(0) >> 8;
                let _ = gui.handle_event(InputEvent::PointerMove { x: ptr_x, y: ptr_y });
            } else if Some(obj) == pointer_id && op == 3 {
                // wl_pointer.button(serial, time, button, state)
                let serial = read_u32(body, 0).unwrap_or(0);
                let button = read_u32(body, 8).unwrap_or(0);
                let state = read_u32(body, 12).unwrap_or(0);
                let ev = if state != 0 {
                    InputEvent::PointerDown {
                        x: ptr_x,
                        y: ptr_y,
                        button,
                    }
                } else {
                    InputEvent::PointerUp {
                        x: ptr_x,
                        y: ptr_y,
                        button,
                    }
                };
                match gui.handle_event(ev) {
                    FrameAction::StartWindowMove => {
                        if let Some(sid) = seat_id {
                            let mut mb = Vec::new();
                            push_u32(&mut mb, sid);
                            push_u32(&mut mb, serial);
                            let _ = send_wl_msg(fd, &finish_wl_msg(xdg_toplevel_id, 5, &mb), None);
                        }
                    }
                    FrameAction::Exit(ex) => exit_action = Some(ex),
                    _ => {}
                }
            } else if Some(obj) == keyboard_id && op == 3 {
                // wl_keyboard.key(serial, time, key, state)
                let key = read_u32(body, 8).unwrap_or(0);
                let state = read_u32(body, 12).unwrap_or(0);
                if key == 42 || key == 54 {
                    shift_held = state != 0;
                } else if state == 1 {
                    if let Some(ev) = evdev_key_to_event(key, shift_held) {
                        if let FrameAction::Exit(ex) = gui.handle_event(ev) {
                            exit_action = Some(ex);
                        }
                    }
                }
            } else if Some(obj) == keyboard_id && op == 4 {
                // wl_keyboard.modifiers(serial, depressed, latched, locked, group)
                let depressed = read_u32(body, 4).unwrap_or(0);
                shift_held = (depressed & 1) != 0;
            }
            off += size;
        }
        if off > 0 {
            rx_buf.drain(0..off);
        }

        if let Some(ex) = exit_action {
            return Ok(ex);
        }

        gui.poll_worker();
        if configured && gui.dirty {
            gui.render(&mut canvas, false);
            shm.write_frame(active_slot, &canvas);
            let buf_id = if active_slot == 0 {
                wl_buffer_0_id
            } else {
                wl_buffer_1_id
            };
            active_slot ^= 1;

            let mut ab = Vec::new();
            push_u32(&mut ab, buf_id);
            push_u32(&mut ab, 0);
            push_u32(&mut ab, 0);
            send_wl_msg(fd, &finish_wl_msg(wl_surface_id, 1, &ab), None)
                .map_err(|e| format!("wl_surface.attach failed: {}", e))?;

            let mut db = Vec::new();
            push_u32(&mut db, 0);
            push_u32(&mut db, 0);
            push_u32(&mut db, WIN_W as u32);
            push_u32(&mut db, WIN_H as u32);
            let _ = send_wl_msg(fd, &finish_wl_msg(wl_surface_id, 2, &db), None);

            send_wl_msg(fd, &finish_wl_msg(wl_surface_id, 6, &[]), None)
                .map_err(|e| format!("wl_surface.commit failed: {}", e))?;
            gui.dirty = false;
        }

        thread::sleep(Duration::from_millis(16));
    }
}
