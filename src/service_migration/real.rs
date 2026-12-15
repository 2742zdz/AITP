//! [`Host`] on the machine. Each method has one body per platform; on the
//! others it returns an error.

use super::{Host, LinuxProcess, LinuxSignal, Platform, ProcessRow, WindowsProcess};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use anyhow::Context;
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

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

    #[cfg(target_os = "linux")]
    fn systemd_reachable(&self) -> bool {
        self.service_manager && crate::ensure_systemd_user_available().is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    fn systemd_reachable(&self) -> bool {
        false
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

    #[cfg(target_os = "linux")]
    fn linux_signal(&self, pid: u32, signal: LinuxSignal) -> Result<()> {
        let pid = i32::try_from(pid)?;
        let signal = match signal {
            LinuxSignal::Term => libc::SIGTERM,
            LinuxSignal::Kill => libc::SIGKILL,
        };
        if unsafe { libc::kill(pid, signal) } == -1 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error.into());
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    fn linux_signal(&self, _pid: u32, _signal: LinuxSignal) -> Result<()> {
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

    /// `launchctl print` exits 113 ("Could not find service … in domain")
    /// for a label it does not know (measured on macOS 15); anything else
    /// is a failed query, not "not loaded".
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
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.code() == Some(113) || stderr.contains("Could not find service") {
            return Ok(None);
        }
        bail!(
            "launchctl print {target} failed ({}): {}",
            output.status,
            stderr.trim()
        )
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

    #[cfg(windows)]
    fn windows_process(&self, pid: u32) -> Result<WindowsProcess> {
        Ok(
            match crate::windows_background::Process::open(pid, false)? {
                None => WindowsProcess::Gone,
                Some(process) => WindowsProcess::Present {
                    created: process.created,
                    running: process.running(),
                    restricted: process.restricted(),
                },
            },
        )
    }
    #[cfg(not(windows))]
    fn windows_process(&self, _pid: u32) -> Result<WindowsProcess> {
        unsupported("Windows processes")
    }

    #[cfg(windows)]
    fn windows_stop(&self, pid: u32, created: u64) -> Result<()> {
        if let Some(process) = crate::windows_background::Process::open(pid, true)?
            && process.created == created
            && process.running()
        {
            process.stop()?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    fn windows_stop(&self, _pid: u32, _created: u64) -> Result<()> {
        unsupported("Windows processes")
    }

    #[cfg(windows)]
    fn windows_stop_log_followers(&self, dir: &Path) -> Result<()> {
        crate::stop_windows_log_followers_at(dir)
    }
    #[cfg(not(windows))]
    fn windows_stop_log_followers(&self, _dir: &Path) -> Result<()> {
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
