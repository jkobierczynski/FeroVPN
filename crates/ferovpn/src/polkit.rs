//! Asking for a password in the terminal when polkit wants one.

use std::process::Stdio;
use std::time::Duration;

use ferovpn_core::backend::{Action, Backend, Permission};
use rustix::process::{Pid, Signal, getpid, kill_process};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

/// `pkttyagent`, for as long as this value lives.
///
/// It asks here even if the desktop has an agent too. With `--fallback` that one would be
/// preferred, but then polkit ignores this one outside a login session, as in a container
/// or a tmux that has outlived its session.
pub struct TerminalAgent(Child);

impl TerminalAgent {
    pub async fn start() -> Option<Self> {
        let mut agent = Command::new("pkttyagent")
            .args(["--notify-fd", "1", "--process"])
            .arg(getpid().as_raw_nonzero().to_string())
            // It talks to the user through /dev/tty.
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        // It closes this descriptor when it is ready.
        let mut ready = agent.stdout.take()?;
        let mut nothing = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), ready.read_to_end(&mut nothing)).await;
        Some(Self(agent))
    }

    /// Starts an agent if this terminal may have to ask for a password.
    pub async fn if_needed(backend: &dyn Backend, actions: &[Action]) -> Option<Self> {
        if std::fs::File::open("/dev/tty").is_err() {
            return None;
        }
        for action in actions {
            if matches!(backend.permission(*action).await, Ok(Permission::Ask)) {
                return Self::start().await;
            }
        }
        None
    }
}

impl Drop for TerminalAgent {
    fn drop(&mut self) {
        // Not SIGKILL, so that it can turn the terminal's echo back on.
        if let Some(pid) = self.0.id().and_then(|pid| Pid::from_raw(pid as i32)) {
            let _ = kill_process(pid, Signal::TERM);
        }
    }
}
