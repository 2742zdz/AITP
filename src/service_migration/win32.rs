//! Windows process and socket queries without WMI (rev 6.2 §10: WMI
//! `ExecutablePath` keeps reporting the installed path after the program
//! was renamed aside, and is refused under a restricted token).
//!
//! - processes: Toolhelp snapshot, filtered by image name; the current
//!   image path from `QueryFullProcessImageNameW` (reports the
//!   `.<binary>.replace.*.bak` path after a rename); the command line from
//!   `NtQueryInformationProcess(ProcessCommandLineInformation)`. Both need
//!   only `PROCESS_QUERY_LIMITED_INFORMATION`.
//! - listeners: `GetExtendedTcpTable` (what `netstat -ano` uses).

use super::ProcessRow;
use anyhow::{Result, bail};
use std::ffi::c_void;
use std::net::SocketAddr;

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = -1_isize as Handle;
const TH32CS_SNAPPROCESS: u32 = 0x2;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const NO_ERROR: u32 = 0;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;

#[repr(C)]
struct ProcessEntry32W {
    size: u32,
    usage: u32,
    pid: u32,
    default_heap_id: usize,
    module_id: u32,
    threads: u32,
    parent_pid: u32,
    priority: i32,
    flags: u32,
    exe_file: [u16; 260],
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn QueryFullProcessImageNameW(
        process: Handle,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: Handle,
        class: u32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: u32,
        reserved: u32,
    ) -> u32;
}

struct Owned(Handle);

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn wide_to_string(wide: &[u16]) -> String {
    let end = wide
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

/// Every process whose image name is `<binary>.exe` or a renamed-aside
/// `.<binary>.replace.*.bak`: pid, current image path and command line
/// (`None` where Windows refuses them).
pub(super) fn program_processes(binary: &str) -> Result<Vec<ProcessRow>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        bail!("cannot list processes: {}", std::io::Error::last_os_error());
    }
    let snapshot = Owned(snapshot);
    let exe = format!("{binary}.exe").to_lowercase();
    let aside = format!(".{binary}.replace.").to_lowercase();
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ProcessEntry32W>() as u32;
    let mut rows = Vec::new();
    if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
        bail!("cannot list processes: {}", std::io::Error::last_os_error());
    }
    loop {
        let name = wide_to_string(&entry.exe_file).to_lowercase();
        if name == exe || (name.starts_with(&aside) && name.ends_with(".bak")) {
            let (executable, command_line) = inspect(entry.pid);
            rows.push(ProcessRow {
                pid: entry.pid,
                executable,
                command_line,
            });
        }
        if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
            break;
        }
    }
    Ok(rows)
}

fn inspect(pid: u32) -> (Option<String>, Option<String>) {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return (None, None);
    }
    let handle = Owned(handle);
    (image_path(handle.0), command_line(handle.0))
}

/// The file name of `pid`'s current image, when Windows tells.
pub(super) fn image_name(pid: u32) -> Option<String> {
    let (path, _) = inspect(pid);
    let path = path?;
    Some(path.rsplit('\\').next().unwrap_or(&path).to_string())
}

fn image_path(handle: Handle) -> Option<String> {
    let mut buffer = vec![0_u16; 32_768];
    let mut size = buffer.len() as u32;
    if unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) } == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..size as usize]))
}

fn command_line(handle: Handle) -> Option<String> {
    let mut length = 0_u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut length,
        )
    };
    if !matches!(
        status,
        STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_OVERFLOW | STATUS_BUFFER_TOO_SMALL
    ) || length == 0
    {
        return None;
    }
    // u64 storage keeps the UNICODE_STRING header aligned.
    let mut buffer = vec![0_u64; (length as usize).div_ceil(8)];
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &mut length,
        )
    };
    if status < 0 {
        return None;
    }
    let header = unsafe { &*(buffer.as_ptr() as *const UnicodeString) };
    if header.buffer.is_null() {
        return Some(String::new());
    }
    // The text lives inside `buffer`, right after the header.
    let start = buffer.as_ptr() as usize;
    let end = start + buffer.len() * 8;
    let text = header.buffer as usize;
    let units = usize::from(header.length) / 2;
    if text < start || text + units * 2 > end {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(header.buffer, units) };
    Some(String::from_utf16_lossy(slice))
}

/// Pids listening on `address` (or on the unspecified address of its
/// family, same port).
pub(super) fn listen_holders(address: SocketAddr) -> Result<Vec<u32>> {
    let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut size = 0_u32;
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..4 {
        let status = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match status {
            NO_ERROR => return Ok(parse_table(&buffer, address)),
            ERROR_INSUFFICIENT_BUFFER => buffer = vec![0_u64; (size as usize).div_ceil(8) + 1],
            other => bail!("GetExtendedTcpTable failed with {other}"),
        }
    }
    bail!("GetExtendedTcpTable kept growing")
}

fn parse_table(buffer: &[u64], address: SocketAddr) -> Vec<u32> {
    let bytes =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), buffer.len() * 8) };
    let u32_at = |offset: usize| -> Option<u32> {
        Some(u32::from_ne_bytes(
            bytes.get(offset..offset + 4)?.try_into().ok()?,
        ))
    };
    let Some(count) = u32_at(0) else {
        return Vec::new();
    };
    let port = address.port();
    let mut pids = Vec::new();
    match address {
        SocketAddr::V4(v4) => {
            // MIB_TCPROW_OWNER_PID: state, local addr, local port, remote
            // addr, remote port, pid (6 x u32).
            for index in 0..count as usize {
                let base = 4 + index * 24;
                let (Some(local), Some(local_port), Some(pid)) =
                    (u32_at(base + 4), u32_at(base + 8), u32_at(base + 20))
                else {
                    break;
                };
                let ip = std::net::Ipv4Addr::from(local.to_ne_bytes());
                let row_port = u16::from_be_bytes([
                    (local_port & 0xff) as u8,
                    ((local_port >> 8) & 0xff) as u8,
                ]);
                if row_port == port && (ip == *v4.ip() || ip.is_unspecified()) {
                    pids.push(pid);
                }
            }
        }
        SocketAddr::V6(v6) => {
            // MIB_TCP6ROW_OWNER_PID: local addr[16], scope, local port,
            // remote addr[16], scope, remote port, state, pid (56 bytes).
            for index in 0..count as usize {
                let base = 4 + index * 56;
                let (Some(local), Some(local_port), Some(pid)) = (
                    bytes.get(base..base + 16),
                    u32_at(base + 20),
                    u32_at(base + 52),
                ) else {
                    break;
                };
                let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(local).unwrap_or_default());
                let row_port = u16::from_be_bytes([
                    (local_port & 0xff) as u8,
                    ((local_port >> 8) & 0xff) as u8,
                ]);
                if row_port == port && (ip == *v6.ip() || ip.is_unspecified()) {
                    pids.push(pid);
                }
            }
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}
