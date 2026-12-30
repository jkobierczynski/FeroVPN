//! The commands. Each returns the exit code from the specification.

use std::collections::HashMap;
use std::fmt::Display;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use ferovpn_core::backend::{Action, Backend, Permission};
use ferovpn_core::check::{Finding, Surroundings, has_errors};
use ferovpn_core::import::{self, FileType, Import};
use ferovpn_core::profile::{Config, Profile, ProfileChange, ProfileEntry, ProfileId, Status};
use ferovpn_core::text::clean;
use ferovpn_core::{Error, SaveError, conf, t};
use ferovpn_nm::NetworkManager;
use serde_json::Value;

use crate::polkit::TerminalAgent;
use crate::{files, output, prompt, ssh, tui};

/// VPN profile manager for the Linux terminal.
///
/// Without a command, this starts the terminal interface.
#[derive(Debug, Parser)]
#[command(version)]
pub struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    /// Start the terminal interface even as root
    #[arg(long)]
    allow_root: bool,
    /// Draw the terminal interface with ASCII characters only
    #[arg(long)]
    ascii: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List all VPN profiles
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show a profile, without its secrets
    Show {
        /// Name or UUID
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Connect
    ///
    /// Passwords and one-time codes are asked for in the terminal. If standard input is not
    /// a terminal, each is one line of it.
    Up {
        /// Name or UUID
        profile: String,
    },
    /// Disconnect
    Down {
        /// Name or UUID
        profile: String,
    },
    /// Show the state of one profile, or of all that are not down
    Status {
        /// Name or UUID
        profile: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Create a profile from a file
    Import {
        /// A wg-quick or OpenVPN file, or - for standard input
        file: PathBuf,
        /// Type of the file, if its content does not make that clear
        #[arg(long = "type", value_enum)]
        kind: Option<ImportType>,
        /// Name of the new profile, instead of the file's name
        #[arg(long)]
        name: Option<String>,
        /// User name for an OpenVPN server
        #[arg(long)]
        user: Option<String>,
    },
    /// Write a WireGuard profile as a wg-quick file
    Export {
        /// Name or UUID
        profile: String,
        /// File to create, instead of standard output
        #[arg(long)]
        output: Option<PathBuf>,
        /// Include the private key and preshared keys
        #[arg(long)]
        with_secrets: bool,
    },
    /// Look for mistakes in a profile or file without changing anything
    Check {
        /// Name or UUID of a profile, or path of a file
        target: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ImportType {
    Wireguard,
    Openvpn,
}

pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    const GENERAL: u8 = 1;
    const ARGUMENTS: u8 = 2;
    const NOT_FOUND: u8 = 3;
    const NOT_AUTHORISED: u8 = 4;
    const INVALID: u8 = 5;
    const NOT_CONNECTED: u8 = 6;
    const UNAVAILABLE: u8 = 7;

    fn new(code: u8, message: String) -> Self {
        Self { code, message }
    }

    fn file(path: &Path, e: impl Display) -> Self {
        Self::new(Self::GENERAL, t!("file-error", path = path.display(), reason = e))
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::Profile(SaveError::NotFound) => Self::NOT_FOUND,
            Error::Profile(SaveError::NotAuthorised(_)) => Self::NOT_AUTHORISED,
            Error::Profile(_) => Self::GENERAL,
            Error::ConnectFailed(_) => Self::NOT_CONNECTED,
            Error::Unavailable(_) => Self::UNAVAILABLE,
        };
        Self::new(code, e.to_string())
    }
}

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Self::new(Self::GENERAL, e.to_string())
    }
}

type Result<T = ()> = std::result::Result<T, Failure>;

pub async fn run(args: Args) -> Result {
    let command = match args.command {
        None if rustix::process::geteuid().is_root() && !args.allow_root => {
            return Err(Failure::new(Failure::GENERAL, t!("refuse-root")));
        }
        None if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() => {
            return Err(Failure::new(Failure::ARGUMENTS, t!("no-terminal")));
        }
        command => command,
    };
    let unavailable = |_| Failure::new(Failure::UNAVAILABLE, t!("no-system-bus"));
    let backend = Arc::new(NetworkManager::system().await.map_err(unavailable)?);
    let Some(command) = command else {
        return Ok(tui::run(backend, args.ascii).await?);
    };
    let backend: &dyn Backend = &*backend;
    match command {
        Command::List { json } => list(backend, json).await,
        Command::Show { profile, json } => show(backend, &profile, json).await,
        Command::Up { profile } => up(backend, &profile).await,
        Command::Down { profile } => down(backend, &profile).await,
        Command::Status { profile, json } => status(backend, profile.as_deref(), json).await,
        Command::Import { file, kind, name, user } => {
            let kind = kind.map(|kind| match kind {
                ImportType::Wireguard => FileType::WireGuard,
                ImportType::Openvpn => FileType::OpenVpn,
            });
            import(backend, &file, kind, name, user).await
        }
        Command::Export { profile, output, with_secrets } => {
            export(backend, &profile, output.as_deref(), with_secrets).await
        }
        Command::Check { target } => check_target(backend, &target).await,
    }
}

async fn list(backend: &dyn Backend, json: bool) -> Result {
    let (entries, statuses) = everything(backend).await?;
    let status = |entry: &ProfileEntry| statuses.get(&entry.id).cloned().unwrap_or_default();
    if json {
        return print_json(entries.iter().map(|e| output::json_entry(e, &status(e))).collect());
    }
    let names: Vec<_> = entries.iter().map(|entry| clean(&entry.name)).collect();
    let width = names.iter().map(|name| name.chars().count()).max().unwrap_or(0);
    for (entry, name) in entries.iter().zip(names) {
        let kind = clean(&entry.kind().to_string());
        let state = output::state(status(entry).state);
        println!("{name:width$}  {kind:11}  {state:13}  {}", entry.id);
    }
    Ok(())
}

async fn show(backend: &dyn Backend, profile: &str, json: bool) -> Result {
    let (entries, statuses) = everything(backend).await?;
    let mut entry = find(entries, profile)?;
    // This also gives the public key, but it is not worth a password prompt.
    if matches!(entry.profile, Profile::WireGuard(_))
        && matches!(backend.permission(Action::Modify).await, Ok(Permission::Granted))
        && let Ok(complete) = backend.read(&entry.id).await
    {
        entry.profile = complete.profile;
    }
    let status = statuses.get(&entry.id).cloned().unwrap_or_default();
    if json {
        return print_json(output::json_details(&entry, &status));
    }
    let mut rows =
        vec![(t!("field-name"), clean(&entry.name)), ("UUID".into(), entry.id.0.clone())];
    rows.extend(output::details(&entry, &status));
    output::print_rows(&rows);
    Ok(())
}

async fn up(backend: &dyn Backend, profile: &str) -> Result {
    let entry = find(backend.list().await?, profile)?;
    // Storing a new password takes permission to change the profile.
    let _agent = TerminalAgent::if_needed(backend, &[Action::Control, Action::Modify]).await;
    let mut requests = prompt::requests(backend, Some(&entry.id)).await;
    prompt::answering(&mut requests, backend.up(&entry.id)).await?;
    println!("{}", t!("connected", name = entry.name));
    Ok(())
}

async fn down(backend: &dyn Backend, profile: &str) -> Result {
    let (entries, statuses) = everything(backend).await?;
    let entry = find(entries, profile)?;
    let carries_ssh = statuses
        .get(&entry.id)
        .is_some_and(|status| ssh::is_carried_by(&ssh::own_addresses(), status));
    // A script has nobody to answer, and asked for this by name.
    if carries_ssh && std::io::stdin().is_terminal() && !confirm(&t!("ssh-question"))? {
        return Err(Failure::new(Failure::GENERAL, String::new()));
    }
    let _agent = TerminalAgent::if_needed(backend, &[Action::Control]).await;
    backend.down(&entry.id).await?;
    println!("{}", t!("disconnected", name = entry.name));
    Ok(())
}

async fn status(backend: &dyn Backend, profile: Option<&str>, json: bool) -> Result {
    let (entries, statuses) = everything(backend).await?;
    if let Some(profile) = profile {
        let entry = find(entries, profile)?;
        let status = statuses.get(&entry.id).cloned().unwrap_or_default();
        if json {
            return print_json(output::json_status(&entry, &status));
        }
        print_status(&entry, &status);
        return Ok(());
    }
    let active = entries.iter().filter_map(|entry| Some((entry, statuses.get(&entry.id)?)));
    if json {
        return print_json(active.map(|(e, status)| output::json_status(e, status)).collect());
    }
    let active: Vec<_> = active.collect();
    if active.is_empty() {
        println!("{}", t!("nothing-up"));
    }
    active.into_iter().for_each(|(entry, status)| print_status(entry, status));
    Ok(())
}

fn print_status(entry: &ProfileEntry, status: &Status) {
    println!("{}: {}", clean(&entry.name), output::state(status.state));
    for (name, value) in output::connection(status) {
        println!("  {name}: {value}");
    }
}

async fn import(
    backend: &dyn Backend,
    file: &Path,
    kind: Option<FileType>,
    name: Option<String>,
    user: Option<String>,
) -> Result {
    let mut import = if file == Path::new("-") {
        let Some(name) = &name else {
            return Err(Failure::new(Failure::ARGUMENTS, t!("stdin-needs-name")));
        };
        import::parse(&import::read_limited(std::io::stdin())?, name, None, kind)
    } else {
        import::read(file, kind).map_err(|e| Failure::file(file, e))?
    };
    if let Some(name) = name {
        import.draft.name = name;
    }
    set_user(&mut import, user).await?;
    let entries = backend.list().await?;
    import.avoid_used_interface(&entries);
    print_import(&import);
    check_and_print(backend, &entries, &import, None).await?;

    let _agent = TerminalAgent::if_needed(backend, &[Action::Modify]).await;
    let name = import.draft.name.clone();
    let saved = backend.save(&ProfileChange::Create(import.draft)).await?;
    if let Some(warning) = saved.verification.warning() {
        eprintln!("{warning}");
    }
    println!("{}", t!("created", name = name, id = saved.id));
    Ok(())
}

/// A file does not say who will use it.
async fn set_user(import: &mut Import, user: Option<String>) -> Result {
    let profile = match &mut import.draft.config {
        Config::OpenVpn(profile) if profile.auth.has_password() => profile,
        _ if user.is_some() => {
            return Err(Failure::new(Failure::ARGUMENTS, t!("user-not-needed")));
        }
        _ => return Ok(()),
    };
    if let Some(user) = user {
        profile.user = user;
    } else if profile.user.is_empty() && std::io::stdin().is_terminal() {
        let Some(user) = prompt::ask(&t!("label-user"), true).await else {
            return Err(Failure::new(Failure::GENERAL, String::new()));
        };
        profile.user = user.trim().to_owned();
    }
    Ok(())
}

async fn export(
    backend: &dyn Backend,
    profile: &str,
    output: Option<&Path>,
    with_secrets: bool,
) -> Result {
    let mut entry = find(backend.list().await?, profile)?;
    if with_secrets {
        let _agent = TerminalAgent::if_needed(backend, &[Action::Modify]).await;
        entry = backend.read(&entry.id).await?;
    }
    let Profile::WireGuard(profile) = &entry.profile else {
        let kind = entry.kind();
        return Err(Failure::new(Failure::GENERAL, t!("no-export", kind = kind)));
    };
    if with_secrets && profile.has_hidden_secrets() {
        eprintln!("{}", t!("export-incomplete"));
    }
    let text = conf::export(profile, with_secrets);
    match output {
        Some(path) => files::write_private(path, &text).map_err(|e| Failure::file(path, e))?,
        None => std::io::stdout().write_all(text.as_bytes())?,
    }
    Ok(())
}

async fn check_target(backend: &dyn Backend, target: &str) -> Result {
    let entries = backend.list().await?;
    let path = Path::new(target);
    let named = entries.iter().any(|entry| entry.name == target || entry.id.0 == target);
    if !named && path.exists() {
        let mut import = import::read(path, None).map_err(|e| Failure::file(path, e))?;
        import.avoid_used_interface(&entries);
        print_import(&import);
        check_and_print(backend, &entries, &import, None).await?;
    } else {
        let entry = find(entries.clone(), target)?;
        let Some(draft) = entry.draft() else {
            return Err(Failure::new(Failure::GENERAL, t!("no-check", kind = entry.kind())));
        };
        let import = Import { draft, findings: Vec::new(), dropped: Vec::new() };
        check_and_print(backend, &entries, &import, Some(&entry.id)).await?;
    }
    println!("{}", t!("no-errors"));
    Ok(())
}

fn print_import(import: &Import) {
    if !import.dropped.is_empty() {
        eprintln!("{}", t!("dropped-title"));
    }
    for dropped in &import.dropped {
        eprintln!("  {}: {}", t!("line-number", number = dropped.line), dropped.setting);
    }
}

async fn check_and_print(
    backend: &dyn Backend,
    entries: &[ProfileEntry],
    import: &Import,
    itself: Option<&ProfileId>,
) -> Result {
    let networks = backend.local_networks().await?;
    let around = Surroundings { networks: &networks, profiles: entries, itself };
    let findings: Vec<Finding> = import.all_findings(around);
    for finding in &findings {
        eprintln!("{}", output::finding(finding));
    }
    if has_errors(&findings) {
        return Err(Failure::new(Failure::INVALID, t!("has-errors")));
    }
    Ok(())
}

async fn everything(
    backend: &dyn Backend,
) -> Result<(Vec<ProfileEntry>, HashMap<ProfileId, Status>)> {
    Ok((backend.list().await?, backend.statuses().await?))
}

fn find(entries: Vec<ProfileEntry>, profile: &str) -> Result<ProfileEntry> {
    if let Some(entry) = entries.iter().find(|entry| entry.id.0 == profile) {
        return Ok(entry.clone());
    }
    let mut named = entries.into_iter().filter(|entry| entry.name == profile);
    let Some(entry) = named.next() else {
        return Err(Failure::new(Failure::NOT_FOUND, t!("no-such-profile", name = profile)));
    };
    let others: Vec<_> = named.map(|other| other.id.0).collect();
    if others.is_empty() {
        return Ok(entry);
    }
    let ids = format!("{}, {}", entry.id, others.join(", "));
    Err(Failure::new(Failure::ARGUMENTS, t!("ambiguous", name = profile, ids = ids)))
}

fn print_json(value: Value) -> Result {
    println!("{value:#}");
    Ok(())
}

fn confirm(question: &str) -> Result<bool> {
    eprint!("{question} ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case(&t!("answer-yes")))
}
