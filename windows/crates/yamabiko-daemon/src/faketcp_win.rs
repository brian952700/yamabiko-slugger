// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Dynamic Windows WinDivert 2.2+ FFI backend for Fake-TCP (`raw_windows.go` parity).
//!
//! Security & Licensing invariants:
//! - NEVER statically links or bundles LGPLv3/GPLv2 WinDivert binaries in the repo.
//! - Loads optional user-installed `WinDivert.dll` ONLY from `current_exe().parent()`
//!   (Admin-only `%ProgramFiles%\Yamabiko\Service\` in service mode), verifying both
//!   `WinDivert.dll` and `WinDivert64.sys` exist alongside as regular non-symlink files
//!   with optional SHA-256 verification and ZERO `PATH` search fallback.
//! - Cleanly reports unavailability so callers fall back to UDP / TCP-TLS with an
//!   informative status message when non-elevated or WinDivert is not installed.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const WINDIVERT_DLL_NAME: &str = "WinDivert.dll";
pub const WINDIVERT_SYS_NAME: &str = "WinDivert64.sys";
#[allow(dead_code)]
pub const WINDIVERT_BATCH_MAX: usize = 255;

/// Builds the exact `WINDIVERT_LAYER_NETWORK` filter string matching Go `raw_windows.go` (IPv4 + IPv6).
#[allow(dead_code)]
pub fn windivert_filter(local_port: u16, peer: Option<(IpAddr, u16)>) -> String {
    match peer {
        Some((IpAddr::V4(ip), port)) => format!(
            "inbound and ip and tcp.DstPort == {local_port} and ip.SrcAddr == {ip} and tcp.SrcPort == {port}"
        ),
        Some((IpAddr::V6(ip), port)) => format!(
            "inbound and ipv6 and tcp.DstPort == {local_port} and ipv6.SrcAddr == {ip} and tcp.SrcPort == {port}"
        ),
        None => format!("inbound and (ip or ipv6) and tcp.DstPort == {local_port}"),
    }
}

/// Splits concatenated IPv4/IPv6 packets returned by a single `WinDivertRecvEx` batch call
/// (`raw_windows.go:167-177`).
#[allow(dead_code)]
pub fn split_windivert_batch(mut buf: &[u8]) -> Vec<&[u8]> {
    const IPV4_HDR: usize = 20;
    const IPV6_HDR: usize = 40;
    let mut out = Vec::new();
    while buf.len() >= IPV4_HDR {
        let ver = buf[0] >> 4;
        let pkt_len = if ver == 6 {
            if buf.len() < IPV6_HDR {
                break;
            }
            IPV6_HDR + u16::from_be_bytes([buf[4], buf[5]]) as usize
        } else if ver == 4 {
            u16::from_be_bytes([buf[2], buf[3]]) as usize
        } else {
            break;
        };
        if pkt_len < IPV4_HDR || pkt_len > buf.len() {
            break;
        }
        out.push(&buf[..pkt_len]);
        buf = &buf[pkt_len..];
    }
    out
}

fn ensure_regular_non_symlink(path: &Path, label: &str) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("未找到 {label} ({}): {e}", path.display()))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(format!(
            "安全检查失败：{label} 必须是常规文件（拒绝符号链接或目录）: {}",
            path.display()
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "安全检查失败：{label} 不允许为重解析点: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Verifies that `WinDivert.dll` and `WinDivert64.sys` both reside directly inside `dir`
/// as regular non-symlink files, optionally pinning the SHA-256 of `WinDivert.dll`.
pub fn verify_windivert_files(
    dir: &Path,
    expected_dll_sha256: Option<&str>,
) -> Result<(PathBuf, PathBuf), String> {
    let dll_path = dir.join(WINDIVERT_DLL_NAME);
    let sys_path = dir.join(WINDIVERT_SYS_NAME);
    ensure_regular_non_symlink(&dll_path, WINDIVERT_DLL_NAME)?;
    ensure_regular_non_symlink(&sys_path, WINDIVERT_SYS_NAME)?;

    if let Some(expected) = expected_dll_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = std::fs::read(&dll_path)
            .map_err(|e| format!("读取 {WINDIVERT_DLL_NAME} 失败 ({}): {e}", dll_path.display()))?;
        let actual = tsubasa_core::sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(format!(
                "{WINDIVERT_DLL_NAME} SHA-256 校验失败（预期 {expected}，实际 {actual}）"
            ));
        }
    }
    Ok((dll_path, sys_path))
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum FakeTcpAvailability {
    Available {
        dll_path: PathBuf,
        sys_path: PathBuf,
    },
    Unavailable {
        reason: String,
    },
}

impl FakeTcpAvailability {
    pub fn status_message(&self) -> String {
        match self {
            Self::Available { dll_path, sys_path } => format!(
                "WinDivert 已就绪 ({} + {})",
                dll_path.display(),
                sys_path.display()
            ),
            Self::Unavailable { reason } => reason.clone(),
        }
    }
}

/// Checks whether Fake-TCP can run in the current daemon process without loading any DLL.
#[allow(dead_code)]
pub fn probe_windivert_availability(
    is_service: bool,
    expected_dll_sha256: Option<&str>,
) -> FakeTcpAvailability {
    #[cfg(not(windows))]
    {
        let _ = (is_service, expected_dll_sha256);
        FakeTcpAvailability::Unavailable {
            reason: "Fake-TCP WinDivert 驱动仅支持 Windows 系统服务（管理员权限）".into(),
        }
    }
    #[cfg(windows)]
    {
        if !cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
            return FakeTcpAvailability::Unavailable {
                reason: "WinDivert 驱动仅支持 Windows x64/x86 架构".into(),
            };
        }
        if !is_service {
            return FakeTcpAvailability::Unavailable {
                reason: "Fake-TCP 需要以管理员权限运行 YamabikoService 系统服务（当前为普通用户代理模式），将自动回落至 UDP/TCP-TLS".into(),
            };
        }
        let Ok(cur_exe) = std::env::current_exe() else {
            return FakeTcpAvailability::Unavailable {
                reason: "无法定位当前服务目录，Fake-TCP 将回落至 UDP/TCP-TLS".into(),
            };
        };
        let Some(dir) = cur_exe.parent() else {
            return FakeTcpAvailability::Unavailable {
                reason: "无法解析当前服务目录，Fake-TCP 将回落至 UDP/TCP-TLS".into(),
            };
        };
        match verify_windivert_files(dir, expected_dll_sha256) {
            Ok((dll_path, sys_path)) => FakeTcpAvailability::Available { dll_path, sys_path },
            Err(reason) => FakeTcpAvailability::Unavailable {
                reason: format!(
                    "未检测到已安装的 WinDivert 2.2+ ({reason})；如需启用 Fake-TCP，请将用户自行获取的 WinDivert.dll 与 WinDivert64.sys 放入 %ProgramFiles%\\Yamabiko\\Service\\。当前将自动回落至 UDP/TCP-TLS"
                ),
            },
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use core::ffi::{c_char, c_void};
    use parking_lot::RwLock;
    use std::ffi::CString;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    const WINDIVERT_LAYER_NETWORK: u32 = 0;
    const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;
    const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
    const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;
    const DIVERT_QUEUE_PACKETS: u64 = 16384;
    const DIVERT_QUEUE_BYTES: u64 = 16 << 20;
    const DIVERT_OUTBOUND: u32 = 1 << 17;
    const DIVERT_IPV6: u32 = 1 << 20;
    const DIVERT_IP_CHECKSUM: u32 = 1 << 21;
    const DIVERT_TCP_CHECKSUM: u32 = 1 << 22;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WinDivertAddress {
        timestamp: i64,
        bits: u32,
        reserved: u32,
        data: [u8; 64],
    }

    impl Default for WinDivertAddress {
        fn default() -> Self {
            Self {
                timestamp: 0,
                bits: 0,
                reserved: 0,
                data: [0u8; 64],
            }
        }
    }

    type FnOpen = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> isize;
    type FnRecv = unsafe extern "C" fn(
        isize,
        *mut c_void,
        u32,
        *mut u32,
        *mut WinDivertAddress,
    ) -> i32;
    type FnRecvEx = unsafe extern "C" fn(
        isize,
        *mut c_void,
        u32,
        *mut u32,
        u64,
        *mut WinDivertAddress,
        *mut u32,
        *mut c_void,
    ) -> i32;
    type FnSetParam = unsafe extern "C" fn(isize, u32, u64) -> i32;
    type FnSend = unsafe extern "C" fn(
        isize,
        *const c_void,
        u32,
        *mut u32,
        *const WinDivertAddress,
    ) -> i32;
    type FnShutdown = unsafe extern "C" fn(isize, u32) -> i32;
    type FnClose = unsafe extern "C" fn(isize) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    unsafe fn resolve_symbol<T>(module: *mut c_void, name: &[u8]) -> Result<T, String> {
        let ptr = GetProcAddress(module, name.as_ptr());
        if ptr.is_null() {
            return Err(format!(
                "WinDivert.dll 缺少导出函数 {}",
                String::from_utf8_lossy(name).trim_end_matches('\0')
            ));
        }
        Ok(core::mem::transmute_copy(&ptr))
    }

    unsafe fn resolve_optional_symbol<T>(module: *mut c_void, name: &[u8]) -> Option<T> {
        let ptr = GetProcAddress(module, name.as_ptr());
        if ptr.is_null() {
            None
        } else {
            Some(core::mem::transmute_copy(&ptr))
        }
    }

    #[allow(dead_code)]
    pub struct WinDivertSocket {
        module: *mut c_void,
        handle: isize,
        fn_recv: FnRecv,
        fn_recv_ex: Option<FnRecvEx>,
        fn_send: FnSend,
        fn_shutdown: FnShutdown,
        fn_close: FnClose,
        closed: AtomicBool,
        close_lock: RwLock<()>,
    }

    // SAFETY: WinDivert handles are thread-safe for concurrent recv/send and shutdown/close is
    // serialized by `close_lock`.
    unsafe impl Send for WinDivertSocket {}
    unsafe impl Sync for WinDivertSocket {}

    impl WinDivertSocket {
        #[allow(dead_code)]
        pub fn open(
            local_port: u16,
            peer: Option<(IpAddr, u16)>,
            expected_dll_sha256: Option<&str>,
        ) -> Result<Self, String> {
            if !cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
                return Err("WinDivert 仅支持 Windows x64/x86 架构".into());
            }
            let cur_exe = std::env::current_exe()
                .map_err(|e| format!("无法获取当前程序路径: {e}"))?;
            let dir = cur_exe
                .parent()
                .ok_or_else(|| "无法解析当前程序目录".to_string())?;
            let (dll_path, _sys_path) = verify_windivert_files(dir, expected_dll_sha256)?;

            let mut wide: Vec<u16> = dll_path.as_os_str().encode_wide().collect();
            wide.push(0);
            let module = unsafe {
                LoadLibraryExW(
                    wide.as_ptr(),
                    core::ptr::null_mut(),
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                )
            };
            if module.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "加载 {} 失败 (Win32 error {err})",
                    dll_path.display()
                ));
            }

            let load_procs = || -> Result<
                (
                    FnOpen,
                    FnRecv,
                    Option<FnRecvEx>,
                    Option<FnSetParam>,
                    FnSend,
                    FnShutdown,
                    FnClose,
                ),
                String,
            > {
                unsafe {
                    Ok((
                        resolve_symbol(module, b"WinDivertOpen\0")?,
                        resolve_symbol(module, b"WinDivertRecv\0")?,
                        resolve_optional_symbol(module, b"WinDivertRecvEx\0"),
                        resolve_optional_symbol(module, b"WinDivertSetParam\0"),
                        resolve_symbol(module, b"WinDivertSend\0")?,
                        resolve_symbol(module, b"WinDivertShutdown\0")?,
                        resolve_symbol(module, b"WinDivertClose\0")?,
                    ))
                }
            };
            let (fn_open, fn_recv, fn_recv_ex, fn_set_param, fn_send, fn_shutdown, fn_close) =
                match load_procs() {
                    Ok(procs) => procs,
                    Err(e) => {
                        unsafe { FreeLibrary(module) };
                        return Err(e);
                    }
                };

            let filter_str = windivert_filter(local_port, peer);
            let filter_c = CString::new(filter_str)
                .map_err(|_| "WinDivert 过滤表达式包含非法空字节".to_string())?;
            let handle =
                unsafe { fn_open(filter_c.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, 0) };
            if handle == INVALID_HANDLE_VALUE || handle == 0 {
                let err = unsafe { GetLastError() };
                unsafe { FreeLibrary(module) };
                return Err(match err {
                    ERROR_ACCESS_DENIED => {
                        "Fake-TCP 需要管理员权限以加载 WinDivert 驱动 (ERROR_ACCESS_DENIED)".into()
                    }
                    ERROR_FILE_NOT_FOUND => {
                        "WinDivert64.sys 未位于 WinDivert.dll 同级目录 (ERROR_FILE_NOT_FOUND)".into()
                    }
                    _ => format!("WinDivertOpen 失败 (Win32 error {err})"),
                });
            }

            // Tune driver queue to prevent bursts from dropping past the 4096-pkt / 4MB default.
            if let Some(set_param) = fn_set_param {
                unsafe {
                    let _ = set_param(handle, WINDIVERT_PARAM_QUEUE_LENGTH, DIVERT_QUEUE_PACKETS);
                    let _ = set_param(handle, WINDIVERT_PARAM_QUEUE_SIZE, DIVERT_QUEUE_BYTES);
                }
            }

            Ok(Self {
                module,
                handle,
                fn_recv,
                fn_recv_ex,
                fn_send,
                fn_shutdown,
                fn_close,
                closed: AtomicBool::new(false),
                close_lock: RwLock::new(()),
            })
        }

        #[allow(dead_code)]
        pub fn send(&self, pkt: &[u8]) -> Result<(), String> {
            let _guard = self.close_lock.read();
            if self.closed.load(Ordering::Acquire) {
                return Err("WinDivert 句柄已关闭".into());
            }
            let is_v6 = pkt.first().is_some_and(|&b| (b >> 4) == 6);
            let mut bits = DIVERT_OUTBOUND | DIVERT_IP_CHECKSUM | DIVERT_TCP_CHECKSUM;
            if is_v6 {
                bits |= DIVERT_IPV6;
            }
            let addr = WinDivertAddress {
                bits,
                ..Default::default()
            };
            let ok = unsafe {
                (self.fn_send)(
                    self.handle,
                    pkt.as_ptr() as *const c_void,
                    pkt.len() as u32,
                    core::ptr::null_mut(),
                    &addr,
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!("WinDivertSend 失败 (Win32 error {err})"));
            }
            Ok(())
        }

        /// Batched receive using `WinDivertRecvEx` (up to 255 packets per syscall on x86_64),
        /// transparently falling back to single-packet `WinDivertRecv` if the DLL lacks `WinDivertRecvEx`.
        #[allow(dead_code)]
        pub fn recv_batch(&self, buf: &mut [u8]) -> Result<Vec<Vec<u8>>, String> {
            if let Some(recv_ex) = self.fn_recv_ex {
                let mut addrs = [WinDivertAddress::default(); WINDIVERT_BATCH_MAX];
                loop {
                    let mut n: u32 = 0;
                    let mut addr_len =
                        (addrs.len() * core::mem::size_of::<WinDivertAddress>()) as u32;
                    let ok = unsafe {
                        recv_ex(
                            self.handle,
                            buf.as_mut_ptr() as *mut c_void,
                            buf.len() as u32,
                            &mut n,
                            0,
                            addrs.as_mut_ptr(),
                            &mut addr_len,
                            core::ptr::null_mut(),
                        )
                    };
                    if self.closed.load(Ordering::Acquire) {
                        return Err("WinDivert 句柄已关闭".into());
                    }
                    if ok != 0 {
                        let got = (n as usize).min(buf.len());
                        return Ok(split_windivert_batch(&buf[..got])
                            .into_iter()
                            .map(|p| p.to_vec())
                            .collect());
                    }
                    let err = unsafe { GetLastError() };
                    if err == ERROR_INSUFFICIENT_BUFFER {
                        continue;
                    }
                    return Err(format!("WinDivertRecvEx 失败 (Win32 error {err})"));
                }
            }
            let n = self.recv(buf)?;
            Ok(vec![buf[..n].to_vec()])
        }

        #[allow(dead_code)]
        pub fn recv(&self, buf: &mut [u8]) -> Result<usize, String> {
            let mut addr = WinDivertAddress::default();
            loop {
                let mut n: u32 = 0;
                let ok = unsafe {
                    (self.fn_recv)(
                        self.handle,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len() as u32,
                        &mut n,
                        &mut addr,
                    )
                };
                if self.closed.load(Ordering::Acquire) {
                    return Err("WinDivert 句柄已关闭".into());
                }
                if ok != 0 {
                    return Ok(n as usize);
                }
                let err = unsafe { GetLastError() };
                if err == ERROR_INSUFFICIENT_BUFFER {
                    continue;
                }
                return Err(format!("WinDivertRecv 失败 (Win32 error {err})"));
            }
        }

        #[allow(dead_code)]
        pub fn close(&self) {
            if !self.closed.swap(true, Ordering::AcqRel) {
                unsafe {
                    let _ = (self.fn_shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
                }
                let _guard = self.close_lock.write();
                unsafe {
                    let _ = (self.fn_close)(self.handle);
                }
            }
        }
    }

    impl Drop for WinDivertSocket {
        fn drop(&mut self) {
            self.close();
            if !self.module.is_null() {
                unsafe {
                    let _ = FreeLibrary(self.module);
                }
                self.module = core::ptr::null_mut();
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    #[allow(dead_code)]
    pub struct WinDivertSocket;

    impl WinDivertSocket {
        #[allow(dead_code)]
        pub fn open(
            _local_port: u16,
            _peer: Option<(IpAddr, u16)>,
            _expected_dll_sha256: Option<&str>,
        ) -> Result<Self, String> {
            Err("Fake-TCP WinDivert 驱动仅支持 Windows 系统服务（管理员权限）".into())
        }

        #[allow(dead_code)]
        pub fn send(&self, _pkt: &[u8]) -> Result<(), String> {
            Err("Fake-TCP WinDivert 仅支持 Windows".into())
        }

        #[allow(dead_code)]
        pub fn recv(&self, _buf: &mut [u8]) -> Result<usize, String> {
            Err("Fake-TCP WinDivert 仅支持 Windows".into())
        }

        #[allow(dead_code)]
        pub fn recv_batch(&self, _buf: &mut [u8]) -> Result<Vec<Vec<u8>>, String> {
            Err("Fake-TCP WinDivert 仅支持 Windows".into())
        }

        #[allow(dead_code)]
        pub fn close(&self) {}
    }
}

#[allow(unused_imports)]
pub use imp::WinDivertSocket;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windivert_filter_ipv4_ipv6_batch_split_and_file_verification() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        assert_eq!(
            windivert_filter(
                54321,
                Some((IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 15301))
            ),
            "inbound and ip and tcp.DstPort == 54321 and ip.SrcAddr == 198.51.100.10 and tcp.SrcPort == 15301"
        );
        assert_eq!(
            windivert_filter(
                54321,
                Some((IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()), 15301))
            ),
            "inbound and ipv6 and tcp.DstPort == 54321 and ipv6.SrcAddr == 2001:db8::1 and tcp.SrcPort == 15301"
        );
        assert_eq!(
            windivert_filter(15301, None),
            "inbound and (ip or ipv6) and tcp.DstPort == 15301"
        );

        // Batch packet splitting across concatenated IPv4 + IPv6 packets.
        let mut p4 = vec![0u8; 40];
        p4[0] = 0x45;
        p4[2..4].copy_from_slice(&40u16.to_be_bytes());
        let mut p6 = vec![0u8; 60];
        p6[0] = 0x60;
        p6[4..6].copy_from_slice(&20u16.to_be_bytes());
        let mut concat = Vec::new();
        concat.extend_from_slice(&p4);
        concat.extend_from_slice(&p6);
        let pkts = split_windivert_batch(&concat);
        assert_eq!(pkts.len(), 2);
        assert_eq!(pkts[0], p4.as_slice());
        assert_eq!(pkts[1], p6.as_slice());

        let tmp = std::env::temp_dir().join(format!(
            "yamabiko-windivert-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // Missing files fail cleanly
        assert!(verify_windivert_files(&tmp, None).is_err());

        // Create regular WinDivert.dll + WinDivert64.sys
        let dll = tmp.join(WINDIVERT_DLL_NAME);
        let sys = tmp.join(WINDIVERT_SYS_NAME);
        std::fs::write(&dll, b"fake-dll-bytes").unwrap();
        std::fs::write(&sys, b"fake-sys-bytes").unwrap();

        let good_sha = tsubasa_core::sha256_hex(b"fake-dll-bytes");
        assert!(verify_windivert_files(&tmp, None).is_ok());
        assert!(verify_windivert_files(&tmp, Some(&good_sha)).is_ok());
        assert!(verify_windivert_files(&tmp, Some("0000000000000000")).is_err());

        // Symlink must be rejected on Unix/macOS
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&dll);
            std::os::unix::fs::symlink(&sys, &dll).unwrap();
            assert!(verify_windivert_files(&tmp, None).is_err());
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
