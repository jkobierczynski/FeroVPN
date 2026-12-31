//! Asking for passwords and codes outside the full-screen view.

use std::io::{self, IsTerminal, Write};

use crossterm::cursor::MoveToColumn;
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::queue;
use crossterm::terminal::{Clear, ClearType, disable_raw_mode, enable_raw_mode};
use ferovpn_core::backend::Backend;
use ferovpn_core::profile::ProfileId;
use ferovpn_core::secrets::SecretRequest;
use ferovpn_core::t;
use ferovpn_core::text::clean;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::tui::input::Input;

/// The questions of one connection or of all.
pub async fn requests(
    backend: &dyn Backend,
    only: Option<&ProfileId>,
) -> BoxStream<'static, SecretRequest> {
    // Without them a connection that needs a password says so itself.
    backend.secret_requests(only).await.unwrap_or_else(|_| futures_util::stream::pending().boxed())
}

/// Does some work, and lets the user answer what comes up meanwhile.
pub async fn answering<T>(
    requests: &mut BoxStream<'static, SecretRequest>,
    work: impl Future<Output = T>,
) -> T {
    let answer_all = async {
        while let Some(request) = requests.next().await {
            answer(request).await;
        }
        std::future::pending::<T>().await
    };
    tokio::select! {
        result = work => result,
        never = answer_all => never,
    }
}

async fn answer(mut request: SecretRequest) {
    let is_terminal = io::stdin().is_terminal();
    if is_terminal {
        eprintln!("{}", t!("login-to", name = clean(&request.profile)));
        for text in [&request.message, &request.note].into_iter().flatten() {
            eprintln!("{}", clean(text));
        }
    }
    let fields = request.fields.clone();
    let ask_all = async {
        let mut answers = Vec::new();
        for field in &fields {
            answers.push(if is_terminal {
                ask(&field.label, field.echo).await?
            } else {
                read_line().await?
            });
        }
        Some(answers)
    };
    let answers = tokio::select! {
        answers = ask_all => answers,
        () = request.withdrawn() => None,
    };
    // Otherwise the question is dropped, which ends the attempt to connect.
    if let Some(answers) = answers {
        let _ = request.answer.send(answers);
    }
}

/// Turns the terminal back to normal, also if nobody waits for the answer any more.
struct RawMode;

impl RawMode {
    fn start() -> io::Result<Self> {
        enable_raw_mode().map(|()| Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        eprintln!();
    }
}

/// Reads a line from the terminal. `None` if the user does not want to answer.
pub async fn ask(label: &str, echo: bool) -> Option<Zeroizing<String>> {
    let _raw = RawMode::start().ok()?;
    let mut keys = EventStream::new();
    let mut input = Input::default();
    loop {
        let shown = if echo { input.exact() } else { "" };
        let mut terminal = io::stderr();
        queue!(terminal, MoveToColumn(0), Clear(ClearType::CurrentLine)).ok()?;
        write!(terminal, "{label}: {shown}").ok()?;
        terminal.flush().ok()?;
        match keys.next().await?.ok()? {
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Enter => return Some(Zeroizing::new(input.exact().to_owned())),
                KeyCode::Esc => return None,
                KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return None;
                }
                // The end of a pasted line.
                KeyCode::Char('j') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Some(Zeroizing::new(input.exact().to_owned()));
                }
                // The cursor is always at the end.
                KeyCode::Left | KeyCode::Home => {}
                _ => drop(input.key(key)),
            },
            _ => {}
        }
    }
}

/// Reads a line from a file or another program. `None` at its end.
async fn read_line() -> Option<Zeroizing<String>> {
    let (sender, receiver) = oneshot::channel();
    // Not a task, because the program could not end while one waits for input.
    std::thread::spawn(move || {
        let mut line = Zeroizing::new(String::with_capacity(1024));
        let length = io::stdin().read_line(&mut line).unwrap_or(0);
        let end = line.trim_end_matches(['\r', '\n']).len();
        line.truncate(end);
        let _ = sender.send((length > 0).then_some(line));
    });
    receiver.await.ok()?
}
