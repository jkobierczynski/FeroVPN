use std::fs::Permissions;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{InputModes, LocalModes, OptionalActions, tcgetattr, tcsetattr};
use tempfile::TempDir;
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::net::UnixListener;
use tokio::process::{Child, ChildStderr, ChildStdout, Command};
use zeroize::Zeroizing;

use super::browser::SOCKET_VARIABLE;
use super::session::{BadSession, Session};

/// OpenConnect gives no sign that it is waiting for an answer, except that it has
/// stopped in the middle of a line.
const QUIET: Duration = Duration::from_millis(100);

/// OpenConnect reads at most 1024 bytes and would take the rest for its next answer.
const MAX_ANSWER: usize = 1000;
/// A gateway controls most of the text, so it must not be able to use up memory.
const MAX_TEXT: usize = 256 * 1024;

/// What OpenConnect asks when it cannot verify the gateway's certificate.
const CERTIFICATE_QUESTION: &str = "Enter 'yes' to accept, 'no' to abort";

/// Progress reports, which would otherwise look like messages from the gateway.
const PROGRESS: [&str; 10] = [
    "POST http",
    "GET http",
    "Attempting to connect to ",
    "Connected to ",
    "SSL negotiation with ",
    "XML POST enabled",
    "Got HTTP response: ",
    "Got CONNECT response: ",
    "Error reading HTTP response: ",
    "Retrying failed ",
];

/// Where and how to log in.
#[derive(Debug, Clone, Default)]
pub struct Gateway {
    pub address: String,
    /// OpenConnect's name for it, such as `anyconnect` or `gp`.
    pub protocol: String,
    pub ca: Option<PathBuf>,
    /// Accept this certificate only, whoever signed it.
    pub fingerprint: Option<String>,
}

/// What the user has to do next.
#[derive(Debug)]
pub enum Step {
    Ask(Question),
    /// Log in at this address in a browser. The login continues by itself, or after
    /// [`finish_in_browser`](super::finish_in_browser) if the browser is elsewhere.
    OpenBrowser(String),
    Done(Session),
}

/// One field of a login form. All text comes from the gateway, without control characters.
#[derive(Debug, PartialEq, Eq)]
pub struct Question {
    /// What the gateway said since the previous question, such as an error.
    pub messages: Vec<String>,
    pub label: String,
    /// The possible answers, if the gateway limits them.
    pub choices: Vec<String>,
    /// Do not show what the user types.
    pub secret: bool,
}

#[derive(Debug, Error)]
pub enum LoginError {
    #[error("openconnect is not installed")]
    NotInstalled,
    #[error("could not run openconnect: {0}")]
    Io(#[from] io::Error),
    #[error(
        "the gateway's certificate cannot be verified ({reason}); its fingerprint is {fingerprint}"
    )]
    UntrustedCertificate { reason: String, fingerprint: String },
    #[error("the gateway's certificate changed; its fingerprint is now {fingerprint}")]
    CertificateChanged { fingerprint: String },
    #[error("the gateway wants to run a program on this computer to inspect it")]
    HostCheck,
    #[error("this gateway's single sign-on works only in the vendor's own client")]
    UnsupportedSingleSignOn,
    #[error("single sign-on is not possible, because port 29786 on [::1] is not available: {0}")]
    BrowserPort(String),
    #[error("this answer is too long or contains a line break")]
    BadAnswer,
    #[error("the login failed: {}", .0.join(" / "))]
    Failed(Vec<String>),
    #[error(transparent)]
    BadSession(#[from] BadSession),
}

/// A running `openconnect --authenticate`. Dropping it ends the login.
pub struct Login {
    child: Child,
    stdout: ChildStdout,
    stderr: ChildStderr,
    /// The other end of OpenConnect's terminal.
    terminal: OwnedFd,
    browser: UnixListener,
    _directory: TempDir,
    text: Text,
}

impl Login {
    /// Starts a login. `browser` is this program, or another one that calls
    /// [`run_as_browser`](super::run_as_browser).
    pub async fn start(gateway: &Gateway, browser: &Path) -> Result<Self, LoginError> {
        let directory = tempfile::Builder::new()
            .prefix("ferovpn-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir()?;
        let socket = directory.path().join("browser");
        let listener = UnixListener::bind(&socket)?;
        let (terminal, stdin) = terminal()?;

        let mut command = Command::new("openconnect");
        command.args(["--authenticate", "--protocol", &gateway.protocol]);
        // The daemon will not see this user's proxy settings, and a login that works
        // through a proxy is no use if the tunnel cannot follow.
        command.arg("--no-proxy");
        if has_external_browser().await? {
            command.arg("--external-browser").arg(browser).env(SOCKET_VARIABLE, &socket);
        }
        if let Some(ca) = &gateway.ca {
            command.arg("--cafile").arg(ca);
        }
        if let Some(fingerprint) = &gateway.fingerprint {
            command.args(["--servercert", fingerprint]);
        }
        let mut child = english(&mut command)
            .args(["--", &gateway.address])
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(start_error)?;
        Ok(Self {
            stdout: child.stdout.take().expect("stdout is piped"),
            stderr: child.stderr.take().expect("stderr is piped"),
            child,
            terminal,
            browser: listener,
            _directory: directory,
            text: Text::default(),
        })
    }

    /// Waits until the user has to do something or the login ends.
    ///
    /// Cancelling this loses nothing, so it can run next to waiting for the user.
    pub async fn next(&mut self) -> Result<Step, LoginError> {
        let mut buffer = [0; 4096];
        loop {
            let waiting = self.text.has_partial_line();
            tokio::select! {
                read = self.stderr.read(&mut buffer) => match read? {
                    0 => return self.finish().await,
                    n => self.text.push(&buffer[..n]),
                },
                connection = self.browser.accept() => {
                    let mut url = String::new();
                    connection?.0.take(16 * 1024).read_to_string(&mut url).await?;
                    if !is_web_address(&url) {
                        return Err(LoginError::UnsupportedSingleSignOn);
                    }
                    self.text.take();
                    return Ok(Step::OpenBrowser(url));
                }
                () = tokio::time::sleep(QUIET), if waiting => return self.question(),
            }
        }
    }

    /// Answers the question that [`next`](Self::next) returned.
    pub fn answer(&mut self, answer: &str) -> Result<(), LoginError> {
        if answer.len() > MAX_ANSWER || answer.contains(['\n', '\r', '\0']) {
            return Err(LoginError::BadAnswer);
        }
        // What was typed before comes back here. Unread, it would fill up the terminal.
        let mut echo = Zeroizing::new([0; 4096]);
        while rustix::io::read(&self.terminal, &mut echo[..]).is_ok_and(|n| n > 0) {}

        let line = Zeroizing::new(format!("{answer}\n"));
        let written =
            rustix::io::write(&self.terminal, line.as_bytes()).map_err(io::Error::from)?;
        if written != line.len() {
            return Err(LoginError::Io(io::ErrorKind::WriteZero.into()));
        }
        Ok(())
    }

    fn question(&mut self) -> Result<Step, LoginError> {
        if self.text.partial_line().starts_with(CERTIFICATE_QUESTION) {
            return Err(self.text.certificate_error());
        }
        // OpenConnect turns echo off only while it reads something secret.
        let modes = tcgetattr(&self.terminal).map_err(io::Error::from)?.local_modes;
        let (messages, line) = self.text.take();
        let (label, choices) = split_choices(&line);
        let secret = !modes.contains(LocalModes::ECHO) || names_a_secret(&label);
        Ok(Step::Ask(Question { messages, label, choices, secret }))
    }

    async fn finish(&mut self) -> Result<Step, LoginError> {
        let mut output = Zeroizing::new(String::new());
        (&mut self.stdout).take(64 * 1024).read_to_string(&mut output).await?;
        let status = self.child.wait().await?;
        if status.success() {
            Ok(Step::Done(Session::parse(&output)?))
        } else {
            Err(self.text.failure(status))
        }
    }
}

/// What OpenConnect has written, line by line.
#[derive(Default)]
struct Text {
    raw: Vec<u8>,
    /// How much of `raw` was part of an earlier question.
    seen: usize,
}

impl Text {
    fn push(&mut self, bytes: &[u8]) {
        let room = MAX_TEXT.saturating_sub(self.raw.len());
        self.raw.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    fn has_partial_line(&self) -> bool {
        self.raw.len() > self.seen && self.raw.last() != Some(&b'\n')
    }

    fn unseen(&self) -> String {
        String::from_utf8_lossy(&self.raw[self.seen..]).into_owned()
    }

    fn partial_line(&self) -> String {
        printable(self.unseen().rsplit('\n').next().unwrap_or_default())
    }

    /// The messages and the unfinished line since the last call.
    fn take(&mut self) -> (Vec<String>, String) {
        let line = self.partial_line();
        let text = self.unseen();
        let complete = text.rsplit_once('\n').map_or("", |(complete, _)| complete);
        let messages = messages(complete);
        self.seen = self.raw.len();
        (messages, line)
    }

    fn after(&self, marker: &str) -> Option<String> {
        let text = String::from_utf8_lossy(&self.raw);
        let value = text.lines().rev().find_map(|line| Some(line.split_once(marker)?.1))?;
        Some(printable(value))
    }

    fn certificate_error(&self) -> LoginError {
        let reason = self.after("Reason: ").unwrap_or_default();
        match self.after("--servercert ") {
            Some(fingerprint) => LoginError::UntrustedCertificate { reason, fingerprint },
            None => LoginError::Failed(vec![reason]),
        }
    }

    fn failure(&self, status: ExitStatus) -> LoginError {
        if let Some(fingerprint) = self.after("--servercert match server's certificate: ") {
            return LoginError::CertificateChanged { fingerprint };
        }
        if self.after("Error: Server asked us to ").is_some() {
            return LoginError::HostCheck;
        }
        if self.after("No SSO handler").is_some() {
            return LoginError::UnsupportedSingleSignOn;
        }
        if let Some(reason) = self.after("Failed to listen on local port 29786: ") {
            return LoginError::BrowserPort(reason);
        }
        let mut messages = messages(&self.unseen());
        if messages.is_empty() {
            messages.push(status.to_string());
        }
        LoginError::Failed(messages)
    }
}

fn messages(text: &str) -> Vec<String> {
    text.lines()
        .map(printable)
        .filter(|line| !line.is_empty() && !PROGRESS.iter().any(|p| line.starts_with(p)))
        .collect()
}

/// Splits `Group: [office|lab]:`. A choice that contains a `|` cannot be told apart
/// from two choices, which is why the answer is still free text.
fn split_choices(line: &str) -> (String, Vec<String>) {
    let choices = line.strip_suffix("]:").and_then(|line| line.split_once(" ["));
    let (label, choices) = match choices {
        Some((label, choices)) => (label, choices.split('|').map(str::to_owned).collect()),
        None => (line, Vec::new()),
    };
    (label.trim().trim_end_matches(':').to_owned(), choices)
}

/// In case the machine is so busy that OpenConnect has not turned echo off yet.
fn names_a_secret(label: &str) -> bool {
    let label = label.to_lowercase();
    ["passw", "passcode", "pin", "token", "otp"].iter().any(|word| label.contains(word))
}

/// Text from outside must not be able to control the terminal.
fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_owned()
}

fn is_web_address(url: &str) -> bool {
    ["https://", "http://"].iter().any(|scheme| url.starts_with(scheme))
        && url.bytes().all(|byte| byte.is_ascii_graphic())
}

/// A terminal for OpenConnect to read answers from. With a pipe there would be no way
/// to know which answers are secret.
fn terminal() -> io::Result<(OwnedFd, OwnedFd)> {
    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&ours)?;
    unlockpt(&ours)?;
    let name = ptsname(&ours, Vec::new())?;
    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
    let theirs = rustix::fs::open(name.as_c_str(), flags, Mode::empty())?;

    // Passwords can contain characters that a terminal would act on.
    let mut modes = tcgetattr(&theirs)?;
    modes.local_modes -= LocalModes::ICANON | LocalModes::ISIG | LocalModes::IEXTEN;
    modes.input_modes = InputModes::empty();
    tcsetattr(&theirs, OptionalActions::Now, &modes)?;

    rustix::fs::fcntl_setfl(&ours, OFlags::RDWR | OFlags::NONBLOCK)?;
    Ok((ours, theirs))
}

/// The output is parsed, so it must be English. It must also be UTF-8, or OpenConnect
/// mangles passwords.
fn english(command: &mut Command) -> &mut Command {
    command.env("LC_ALL", "C.UTF-8").env_remove("LANGUAGE")
}

/// OpenConnect before 9.0 does not know the option and would stop.
async fn has_external_browser() -> Result<bool, LoginError> {
    let output = english(Command::new("openconnect").arg("--version"))
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(start_error)?;
    let version = String::from_utf8_lossy(&output.stdout);
    let major = version
        .split_once("OpenConnect version v")
        .and_then(|(_, rest)| rest.split('.').next()?.parse::<u32>().ok());
    Ok(major.is_some_and(|major| major >= 9))
}

fn start_error(error: io::Error) -> LoginError {
    match error.kind() {
        io::ErrorKind::NotFound => LoginError::NotInstalled,
        _ => LoginError::Io(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_messages_from_the_question() {
        let mut text = Text::default();
        text.push(b"POST https://vpn.test/\nLogin failed.\n\x1b[2JEnter \x07your code\nCode:");
        assert!(text.has_partial_line());
        let expected = vec!["Login failed.".to_owned(), "[2JEnter your code".to_owned()];
        assert_eq!(text.take(), (expected, "Code:".to_owned()));
        assert!(!text.has_partial_line());
        text.push(b"\nPOST https://vpn.test/auth\nAgain:");
        assert_eq!(text.take(), (Vec::new(), "Again:".to_owned()));
    }

    #[test]
    fn splits_choices() {
        let (label, choices) = split_choices("Group: [office|lab [old]]:");
        assert_eq!((label.as_str(), choices), ("Group", vec!["office".into(), "lab [old]".into()]));
        let (label, choices) = split_choices("Group: [office|lab]:");
        assert_eq!((label.as_str(), choices), ("Group", vec!["office".into(), "lab".into()]));
        assert_eq!(split_choices("Password:"), ("Password".into(), Vec::new()));
    }
}
