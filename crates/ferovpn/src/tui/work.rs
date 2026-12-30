//! Carries out commands, away from the drawing and the keys.

use std::path::Path;

use ferovpn_core::backend::{Action, Backend, Permission};
use ferovpn_core::openvpn::{Keeper, Password};
use ferovpn_core::profile::{Profile, ProfileId};
use ferovpn_core::{Error, conf, import, t};

use super::app::{Command, Completeness, Event, Overview};
use crate::files;

/// More than fits on the screen.
const MAX_FILES: usize = 50;

impl Command {
    fn action(&self) -> Option<Action> {
        match self {
            Command::Connect(_) | Command::Disconnect(_) | Command::Reconnect(_) => {
                Some(Action::Control)
            }
            Command::Delete(_) | Command::Open(_) | Command::Save(_) => Some(Action::Modify),
            Command::Export { with_secrets: true, .. } => Some(Action::Modify),
            _ => None,
        }
    }
}

/// Whether the user may be asked for a password, for which the terminal is needed.
pub async fn may_ask(backend: &dyn Backend, command: &Command) -> bool {
    let asks =
        |action| async move { matches!(backend.permission(action).await, Ok(Permission::Ask)) };
    let Some(action) = command.action() else { return false };
    if asks(action).await {
        return true;
    }
    match command {
        // NetworkManager may have to replace a password that it stores.
        Command::Connect(id) | Command::Reconnect(id) => {
            asks(Action::Modify).await && stores_password(backend, id).await
        }
        _ => false,
    }
}

async fn stores_password(backend: &dyn Backend, id: &ProfileId) -> bool {
    let entries = backend.list().await.unwrap_or_default();
    let is_stored = |password: &Password| *password == Password::Kept(Keeper::System);
    entries.iter().any(|entry| match &entry.profile {
        Profile::OpenVpn(profile) if entry.id == *id => {
            (profile.auth.has_password() && is_stored(&profile.password))
                || (profile.auth.has_certificate() && is_stored(&profile.key_password))
        }
        _ => false,
    })
}

pub async fn run(backend: &dyn Backend, command: Command) -> Event {
    match command {
        Command::Refresh => Event::Refreshed(overview(backend).await),
        Command::RefreshStatus => match backend.statuses().await {
            Ok(statuses) => Event::StatusRefreshed(statuses),
            Err(e) => Event::Refreshed(Err(e)),
        },
        Command::Connect(id) => {
            let result = backend.up(&id).await;
            Event::Switched(id, result)
        }
        Command::Disconnect(id) => {
            let result = backend.down(&id).await;
            Event::Switched(id, result)
        }
        Command::Reconnect(id) => {
            let result = reconnect(backend, &id).await;
            Event::Switched(id, result)
        }
        Command::Delete(id) => Event::Deleted(backend.delete(&id).await),
        Command::Open(id) => Event::Opened(backend.read(&id).await.map(Box::new)),
        Command::Save(change) => Event::Saved(backend.save(&change).await),
        Command::ReadFile(path) => {
            let read = path.clone();
            let result = tokio::task::spawn_blocking(move || import::read(&read, None)).await;
            let result = match result {
                Ok(result) => result.map(Box::new).map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            Event::FileRead(path, result)
        }
        Command::Complete(text) => {
            let start = text.clone();
            let files = tokio::task::spawn_blocking(move || matching_files(&start)).await;
            Event::Completed { text, files: files.unwrap_or_default() }
        }
        Command::Export { id, path, with_secrets } => {
            let result = export(backend, &id, &path, with_secrets).await;
            Event::Exported(path, result)
        }
    }
}

async fn overview(backend: &dyn Backend) -> Result<Overview, Error> {
    Ok(Overview {
        entries: backend.list().await?,
        statuses: backend.statuses().await?,
        // Only used for warnings.
        networks: backend.local_networks().await.unwrap_or_default(),
    })
}

async fn reconnect(backend: &dyn Backend, id: &ProfileId) -> Result<(), Error> {
    backend.down(id).await?;
    backend.up(id).await
}

async fn export(
    backend: &dyn Backend,
    id: &ProfileId,
    path: &Path,
    with_secrets: bool,
) -> Result<Completeness, String> {
    let entry = if with_secrets {
        backend.read(id).await.map_err(|e| e.to_string())?
    } else {
        let list = backend.list().await.map_err(|e| e.to_string())?;
        let entry = list.into_iter().find(|entry| entry.id == *id);
        entry.ok_or_else(|| t!("error-not-found"))?
    };
    let Profile::WireGuard(profile) = &entry.profile else {
        return Err(t!("no-export", kind = entry.kind()));
    };
    let text = conf::export(profile, with_secrets);
    files::write_private(path, &text).map_err(|e| e.to_string())?;
    let incomplete = with_secrets && profile.has_hidden_secrets();
    Ok(if incomplete { Completeness::KeysMissing } else { Completeness::Complete })
}

/// Folders, `.conf` and `.ovpn` files whose path starts with `text`.
fn matching_files(text: &str) -> Vec<String> {
    let (folder, start) = match text.rsplit_once('/') {
        Some((folder, start)) => (format!("{folder}/"), start),
        None => (String::new(), text),
    };
    let search = if folder.is_empty() { "./".into() } else { files::expand_home(&folder) };
    let mut found: Vec<_> = std::fs::read_dir(search)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|file| {
            let name = file.file_name().into_string().ok()?;
            if !name.starts_with(start) || (name.starts_with('.') && !start.starts_with('.')) {
                return None;
            }
            // Follows links, unlike the type in the directory entry.
            let is_folder = file.path().is_dir();
            (is_folder || name.ends_with(".conf") || name.ends_with(".ovpn"))
                .then(|| format!("{folder}{name}{}", if is_folder { "/" } else { "" }))
        })
        .collect();
    found.sort();
    found.truncate(MAX_FILES);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_to_import() {
        let folder = tempfile::tempdir().unwrap();
        for name in ["office.conf", "other.ovpn", "notes.txt", ".hidden.conf"] {
            std::fs::write(folder.path().join(name), "").unwrap();
        }
        std::fs::create_dir(folder.path().join("old")).unwrap();
        let base = format!("{}/", folder.path().display());
        let found = |start: &str| {
            let files = matching_files(&format!("{base}{start}"));
            files
                .iter()
                .map(|file| file.strip_prefix(&base).unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(found(""), ["office.conf", "old/", "other.ovpn"]);
        assert_eq!(found("of"), ["office.conf"]);
        assert_eq!(found("."), [".hidden.conf"]);
        assert!(matching_files("/does/not/exist/").is_empty());
    }
}
