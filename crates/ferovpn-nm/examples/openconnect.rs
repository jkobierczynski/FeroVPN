//! Tries an OpenConnect login by hand, against a real gateway.
//!
//! ```text
//! cargo run -p ferovpn-nm --example openconnect -- vpn.example.com
//! cargo run -p ferovpn-nm --example openconnect -- vpn.example.com --profile UUID
//! ```
//!
//! Options: `--protocol NAME` (default anyconnect), `--ca FILE`,
//! `--fingerprint pin-sha256:...`, and `--profile UUID` to bring that NetworkManager
//! profile up with the result. Without a profile it only logs in, which changes
//! nothing on this machine. It never prints the session.

use std::error::Error;
use std::io::Write;
use std::process::{Command, Stdio};

use ferovpn_nm::NetworkManager;
use ferovpn_nm::openconnect::{self, Gateway, Login, Session, Step};
use tokio::io::{AsyncBufReadExt, BufReader, Lines, Stdin};

type Input = Lines<BufReader<Stdin>>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    if openconnect::run_as_browser() {
        return Ok(());
    }
    let mut gateway = Gateway { protocol: "anyconnect".into(), ..Gateway::default() };
    let mut profile = None;
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().ok_or(format!("{argument} needs a value"));
        match argument.as_str() {
            "--protocol" => gateway.protocol = value()?,
            "--ca" => gateway.ca = Some(value()?.into()),
            "--fingerprint" => gateway.fingerprint = Some(value()?),
            "--profile" => profile = Some(value()?),
            option if option.starts_with('-') => return Err(format!("unknown {option}").into()),
            _ => gateway.address = argument,
        }
    }
    if gateway.address.is_empty() {
        return Err("usage: openconnect GATEWAY [--profile UUID] [--protocol NAME]".into());
    }

    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let session = log_in(&gateway, &mut input).await?;
    println!("Logged in to {}", session.gateway());
    println!("Certificate {}", session.fingerprint());
    if let Some(uuid) = profile {
        NetworkManager::system().await?.connect(&uuid, session).await?;
        println!("Connected");
    }
    // Reading standard input blocks a thread that would keep the program from ending.
    std::process::exit(0);
}

async fn log_in(gateway: &Gateway, input: &mut Input) -> Result<Session, Box<dyn Error>> {
    let mut login = Login::start(gateway, &std::env::current_exe()?).await?;
    let mut in_browser = false;
    loop {
        let step = tokio::select! {
            step = login.next() => step?,
            line = input.next_line(), if in_browser => {
                let line = line?.ok_or("the input ended")?;
                if !line.trim().is_empty()
                    && let Err(e) = openconnect::finish_in_browser(&line).await
                {
                    println!("{e}");
                }
                continue;
            }
        };
        in_browser = false;
        match step {
            Step::Done(session) => return Ok(session),
            Step::OpenBrowser(url) => {
                in_browser = true;
                println!("Log in with a browser:\n\n{url}\n");
                if !open_browser(&url) {
                    println!(
                        "If the browser is on another computer, it ends at a page that does \
                         not load.\nCopy the address of that page and paste it here:"
                    );
                }
            }
            Step::Ask(question) => {
                question.messages.iter().for_each(|message| println!("{message}"));
                let choices = question.choices.join(", ");
                let hint = if choices.is_empty() { choices } else { format!(" ({choices})") };
                print!("{}{hint}: ", question.label);
                std::io::stdout().flush()?;
                echo(!question.secret);
                let answer = input.next_line().await;
                echo(true);
                if question.secret {
                    println!();
                }
                login.answer(&answer?.ok_or("the input ended")?)?;
            }
        }
    }
}

fn echo(on: bool) {
    let _ =
        Command::new("stty").arg(if on { "echo" } else { "-echo" }).stderr(Stdio::null()).status();
}

/// Opens the browser if there is one here.
fn open_browser(url: &str) -> bool {
    let set = |name| std::env::var_os(name).is_some();
    let desktop = (set("DISPLAY") || set("WAYLAND_DISPLAY")) && !set("SSH_CONNECTION");
    desktop
        && Command::new("xdg-open")
            .arg(url)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
}
