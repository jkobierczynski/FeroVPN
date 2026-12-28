//! Writing files with keys in them.

use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ferovpn_core::t;

/// Creates a file that only its owner can read. An existing file is left alone.
pub fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path);
    let mut file = file.map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => io::Error::new(e.kind(), t!("file-exists")),
        _ => e,
    })?;
    file.write_all(text.as_bytes())
}

/// Replaces a leading `~/`, which is the shell's work when there is a shell.
pub fn expand_home(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => path.into(),
    }
}
