//! [`Host`] on the machine. Each method has one body per platform; on the
//! others it returns an error.

use super::{
    Host, LinuxProcess, LinuxSignal, Platform, ProcessRow, Signalled, SystemdAvailability,
    WindowsProcess,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use anyhow::Context;
use anyhow::{Result, bail};
use std::path::PathBuf;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct RealHost {
    /// `false`: behave as if no systemd user manager answered (tests and
    /// the plain harness mode never talk to a real one).
    pub(crate) service_manager: bool,
}

#[allow(dead_code)]
fn unsupported<T>(what: &str) -> Result<T> {
    bail!("{what} is not available on this platform")
}

impl RealHost {
    #[cfg(target_os = "linux")]
    fn manager_on(&self) -> Result<()> {
        if !self.service_manager {
            bail!("the service manager is switched off for this run");
        }
        Ok(())
    }
}

impl Host for RealHost {
    fn platform(&self) -> Platform {
        if cfg!(target_os = "linux") {
            Platform::Linux
        } else if cfg!(target_os = "macos") {
            Platform::MacOs
        } else if cfg!(windows) {
            Platform::Windows
        } else {
            Platform::Other
        }
    }

    #[cfg(target_os = "linux")]
    fn systemd_unit_dir(&self) -> Result<PathBuf> {
        crate::user_systemd_dir()
    }
    #[cfg(not(target_os = "linux"))]
    fn systemd_unit_dir(&self) -> Result<PathBuf> {
        unsupported("systemd")
    }

    /// Not booted with systemd (`/run/systemd/system` absent, sd_booted)
    /// or switched off: unavailable. systemd running but the user manager
    /// not answering: a failed query, never "no systemd" (S1).
    #[cfg(target_os = "linux")]
    fn systemd_availability(&self) -> SystemdAvailability {
        if !self.service_manager {
            return SystemdAvailability::UnavailableByPlatform;
        }
        match std::fs::symlink_metadata("/run/systemd/system") {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return SystemdAvailability::UnavailableByPlatform,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return SystemdAvailability::UnavailableByPlatform;
            }
            Err(error) => {
                return SystemdAvailability::QueryFailed(format!(
                    "cannot inspect /run/systemd/system: {error}"
                ));
            }
        }
        match crate::systemctl_user_command()
            .args(["--user", "show-environment"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .output()
        {
            Ok(output) if output.status.success() => SystemdAvailability::Available,
            Ok(output) => SystemdAvailability::QueryFailed(format!(
                "systemctl --user show-environment failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(error) => {
                SystemdAvailability::QueryFailed(format!("cannot run systemctl: {error}"))
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    fn systemd_availability(&self) -> SystemdAvailability {
        SystemdAvailability::UnavailableByPlatform
    }

    #[cfg(target_os = "linux")]
    fn systemd_show(&self, unit: &str) -> Result<String> {
        self.manager_on()?;
        let output = crate::systemctl_user_command()
            .args([
                "--user",
                "show",
                unit,
                "--property",
                super::systemd::SHOW_PROPERTIES,
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .context("failed to run systemctl --user show")?;
        if !output.status.success() {
            bail!(
                "systemctl --user show {unit} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        String::from_utf8(output.stdout).context("systemctl output is not UTF-8")
    }
    #[cfg(not(target_os = "linux"))]
    fn systemd_show(&self, _unit: &str) -> Result<String> {
        unsupported("systemd")
    }

    #[cfg(target_os = "linux")]
    fn systemd_disable_now(&self, unit: &str) -> Result<()> {
        self.manager_on()?;
        crate::run_systemctl(&["disable", "--now", unit])
    }
    #[cfg(not(target_os = "linux"))]
    fn systemd_disable_now(&self, _unit: &str) -> Result<()> {
        unsupported("systemd")
    }

    #[cfg(target_os = "linux")]
    fn systemd_daemon_reload(&self) -> Result<()> {
        self.manager_on()?;
        crate::run_systemctl(&["daemon-reload"])
    }
    #[cfg(not(target_os = "linux"))]
    fn systemd_daemon_reload(&self) -> Result<()> {
        unsupported("systemd")
    }

    #[cfg(target_os = "linux")]
    fn linux_process(&self, pid: u32) -> Result<Option<LinuxProcess>> {
        let Some(identity) = crate::linux_process_identity(pid)? else {
            return Ok(None);
        };
        Ok(Some(LinuxProcess {
            zombie: matches!(identity.state, 'Z' | 'X' | 'x'),
            threads: match std::fs::read_dir(format!("/proc/{pid}/task")) {
                Ok(entries) => entries.count(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
                Err(error) => {
                    return Err(error).with_context(|| format!("cannot list /proc/{pid}/task"));
                }
            },
            start_ticks: identity.start_time_ticks,
            worker_marker: crate::linux_process_has_background_marker(pid)?,
        }))
    }
    #[cfg(not(target_os = "linux"))]
    fn linux_process(&self, _pid: u32) -> Result<Option<LinuxProcess>> {
        unsupported("/proc")
    }

    /// Opens a pidfd for `pid`, then checks its start time: the pidfd now
    /// refers to the recorded process for good, and the signal goes through
    /// it. Kernels without pidfd (before 5.3, ENOSYS) fall back to kill(2)
    /// right after the same check, which is reported.
    #[cfg(target_os = "linux")]
    fn linux_signal(&self, pid: u32, start_ticks: u64, signal: LinuxSignal) -> Result<Signalled> {
        let pid_i32 = i32::try_from(pid)?;
        let signal = match signal {
            LinuxSignal::Term => libc::SIGTERM,
            LinuxSignal::Kill => libc::SIGKILL,
        };
        let started_at = |ticks| -> Result<bool> {
            Ok(crate::linux_process_identity(pid)?
                .is_some_and(|identity| identity.start_time_ticks == ticks))
        };
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid_i32, 0) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::ESRCH) => Ok(Signalled::Gone),
                Some(libc::ENOSYS) => {
                    if !started_at(start_ticks)? {
                        return Ok(Signalled::Gone);
                    }
                    if unsafe { libc::kill(pid_i32, signal) } == -1 {
                        let error = std::io::Error::last_os_error();
                        if error.raw_os_error() == Some(libc::ESRCH) {
                            return Ok(Signalled::Gone);
                        }
                        return Err(error.into());
                    }
                    Ok(Signalled::SentWithoutPidfd)
                }
                _ => Err(error).context("pidfd_open failed"),
            };
        }
        let fd = fd as i32;
        let result = (|| -> Result<Signalled> {
            if !started_at(start_ticks)? {
                return Ok(Signalled::Gone);
            }
            let sent = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if sent < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ESRCH) {
                    return Ok(Signalled::Gone);
                }
                return Err(error).context("pidfd_send_signal failed");
            }
            Ok(Signalled::Sent)
        })();
        unsafe { libc::close(fd) };
        result
    }
    #[cfg(not(target_os = "linux"))]
    fn linux_signal(
        &self,
        _pid: u32,
        _start_ticks: u64,
        _signal: LinuxSignal,
    ) -> Result<Signalled> {
        unsupported("signals")
    }

    #[cfg(target_os = "macos")]
    fn launchd_domain(&self) -> Result<String> {
        crate::launchctl_gui_domain()
    }
    #[cfg(not(target_os = "macos"))]
    fn launchd_domain(&self) -> Result<String> {
        unsupported("launchd")
    }

    #[cfg(target_os = "macos")]
    fn launch_agents_dir(&self) -> Result<PathBuf> {
        crate::launchd_agents_dir()
    }
    #[cfg(not(target_os = "macos"))]
    fn launch_agents_dir(&self) -> Result<PathBuf> {
        unsupported("launchd")
    }

    /// Only exit 113 means "not loaded" ([`super::launchd::print_exit`]).
    #[cfg(target_os = "macos")]
    fn launchctl_print(&self, target: &str) -> Result<Option<String>> {
        let output = std::process::Command::new(crate::macos_launchctl_command())
            .args(["print", target])
            .stdin(std::process::Stdio::null())
            .output()
            .context("failed to run launchctl print")?;
        if output.status.success() {
            return String::from_utf8(output.stdout)
                .map(Some)
                .context("launchctl output is not UTF-8");
        }
        match super::launchd::print_exit(output.status.success(), output.status.code()) {
            super::launchd::PrintExit::NotLoaded => Ok(None),
            super::launchd::PrintExit::Loaded => unreachable!("handled above"),
            super::launchd::PrintExit::Failed => bail!(
                "launchctl print {target} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        }
    }
    #[cfg(not(target_os = "macos"))]
    fn launchctl_print(&self, _target: &str) -> Result<Option<String>> {
        unsupported("launchd")
    }

    /// Its own result is not trusted (it also fails for an agent that
    /// unloaded meanwhile): the caller checks with `launchctl print`.
    #[cfg(target_os = "macos")]
    fn launchctl_bootout(&self, target: &str) -> Result<()> {
        std::process::Command::new(crate::macos_launchctl_command())
            .args(["bootout", target])
            .stdin(std::process::Stdio::null())
            .output()
            .context("failed to run launchctl bootout")?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    fn launchctl_bootout(&self, _target: &str) -> Result<()> {
        unsupported("launchd")
    }

    /// Strict (rev 6.1 S1): denied access and failed queries are errors.
    #[cfg(windows)]
    fn windows_process(&self, pid: u32) -> Result<WindowsProcess> {
        Ok(match super::win32::StrictProcess::open(pid, false)? {
            None => WindowsProcess::Gone,
            Some(process) => WindowsProcess::Present {
                created: process.created,
                running: process.running()?,
                restricted: process.restricted,
            },
        })
    }
    #[cfg(not(windows))]
    fn windows_process(&self, _pid: u32) -> Result<WindowsProcess> {
        unsupported("Windows processes")
    }

    #[cfg(windows)]
    fn windows_stop(&self, pid: u32, created: u64) -> Result<()> {
        let Some(process) = super::win32::StrictProcess::open(pid, true)? else {
            return Ok(());
        };
        if process.created != created || !process.running()? {
            return Ok(());
        }
        process.terminate()
    }
    #[cfg(not(windows))]
    fn windows_stop(&self, _pid: u32, _created: u64) -> Result<()> {
        unsupported("Windows processes")
    }

    #[cfg(windows)]
    fn windows_program_processes(&self) -> Result<Vec<ProcessRow>> {
        super::win32::program_processes(crate::BRAND.binary_name)
    }
    #[cfg(not(windows))]
    fn windows_program_processes(&self) -> Result<Vec<ProcessRow>> {
        unsupported("the Windows process scan")
    }

    fn sleep(&self, duration: std::time::Duration) {
        std::thread::sleep(duration);
    }

    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}
