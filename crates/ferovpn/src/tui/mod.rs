//! The terminal interface.

mod app;
mod form;
pub mod input;
mod theme;
mod view;
mod work;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{
    DisableBracketedPaste, EnableBracketedPaste, Event as TerminalEvent, EventStream, KeyEventKind,
};
use crossterm::execute;
use ferovpn_core::backend::Backend;
use ferovpn_core::profile::ConnState;
use ferovpn_core::secrets::SecretRequest;
use ferovpn_core::t;
use futures_util::stream::BoxStream;
use futures_util::{FutureExt, StreamExt};
use ratatui::DefaultTerminal;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::time::{Instant, MissedTickBehavior};

use self::app::{App, Command, Event};
use self::theme::Theme;
use crate::polkit::TerminalAgent;
use crate::{prompt, ssh};

/// Signals come in bursts, and one refresh covers them all.
const SETTLE: Duration = Duration::from_millis(100);
/// How often to read the byte counters while something is up.
const COUNTERS: Duration = Duration::from_secs(2);

/// What the tasks in the background report.
enum Report {
    Done(Event),
    /// Needs the terminal, because the user may be asked for a password.
    Ask(Command),
}

pub async fn run(backend: Arc<dyn Backend>, ascii: bool) -> io::Result<()> {
    let mut app = App::new(Theme::from_environment(ascii), ssh::own_addresses());
    let mut terminal = open_terminal()?;
    let result = event_loop(&mut app, &mut terminal, backend).await;
    close_terminal();
    result
}

/// This also restores the terminal if the program panics.
fn open_terminal() -> io::Result<DefaultTerminal> {
    let terminal = ratatui::try_init()?;
    execute!(io::stdout(), EnableBracketedPaste)?;
    Ok(terminal)
}

fn close_terminal() {
    let _ = execute!(io::stdout(), DisableBracketedPaste);
    ratatui::restore();
}

async fn event_loop(
    app: &mut App,
    terminal: &mut DefaultTerminal,
    backend: Arc<dyn Backend>,
) -> io::Result<()> {
    let (reports, mut results) = unbounded_channel();
    let start = |command| start(&backend, &reports, command);
    // Subscribed before the first list, so that no change falls between them.
    let changes = match backend.changes().await {
        Ok(changes) => changes,
        Err(_) => futures_util::stream::pending().boxed(),
    };
    let mut changes = changes.fuse();
    let mut requests = prompt::requests(&*backend, None).await;
    start(Command::Refresh);

    let mut keys = EventStream::new();
    let mut hangup = signal(SignalKind::hangup())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut counters = tokio::time::interval(COUNTERS);
    counters.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut refresh_at = None;

    while !app.quit {
        terminal.draw(|frame| view::draw(app, frame))?;
        let settled = tokio::time::sleep_until(refresh_at.unwrap_or_else(Instant::now));
        let command = tokio::select! {
            event = keys.next() => match event {
                Some(Ok(TerminalEvent::Key(key))) if key.kind != KeyEventKind::Release => {
                    app.key(key)
                }
                Some(Ok(TerminalEvent::Paste(text))) => {
                    app.paste(&text);
                    None
                }
                Some(Ok(_)) => None,
                Some(Err(e)) => return Err(e),
                None => return Ok(()),
            },
            Some(report) = results.recv() => match report {
                Report::Done(event) => app.event(event),
                Report::Ask(command) => {
                    // Only one program can read the keyboard at a time.
                    drop(keys);
                    let event =
                        run_with_terminal(terminal, &*backend, &mut requests, command).await?;
                    keys = EventStream::new();
                    app.event(event)
                }
            },
            Some(request) = requests.next() => {
                app.ask(request);
                None
            }
            () = app.withdrawn() => {
                app.drop_withdrawn();
                None
            }
            Some(()) = changes.next() => {
                refresh_at.get_or_insert_with(|| Instant::now() + SETTLE);
                // Takes the rest of the burst without drawing in between.
                while changes.next().now_or_never().flatten().is_some() {}
                None
            }
            () = settled, if refresh_at.is_some() => {
                refresh_at = None;
                Some(Command::Refresh)
            }
            _ = counters.tick() => {
                let is_up = app.statuses.values().any(|status| status.state == ConnState::Up);
                is_up.then_some(Command::RefreshStatus)
            }
            _ = hangup.recv() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
        };
        if let Some(command) = command {
            start(command);
        }
    }
    Ok(())
}

fn start(backend: &Arc<dyn Backend>, reports: &UnboundedSender<Report>, command: Command) {
    let (backend, reports) = (backend.clone(), reports.clone());
    tokio::spawn(async move {
        let report = if work::may_ask(&*backend, &command).await {
            Report::Ask(command)
        } else {
            Report::Done(work::run(&*backend, command).await)
        };
        // Fails only if the interface has closed.
        let _ = reports.send(report);
    });
}

/// Leaves the full-screen view while polkit asks for a password. A connection may ask for
/// its own meanwhile.
async fn run_with_terminal(
    terminal: &mut DefaultTerminal,
    backend: &dyn Backend,
    requests: &mut BoxStream<'static, SecretRequest>,
    command: Command,
) -> io::Result<Event> {
    close_terminal();
    println!("{}", t!("waiting-for-permission"));
    let agent = TerminalAgent::start().await;
    let event = prompt::answering(requests, work::run(backend, command)).await;
    drop(agent);
    *terminal = open_terminal()?;
    terminal.clear()?;
    Ok(event)
}
