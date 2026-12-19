//! Browser handoff only. The CLI has no Pocket ID service credentials.
use anyhow::{Context, Result, ensure};
use std::{env, process::Command};

const HELP: &str = "Usage: elevate [--print-url] [--role NAME] 30m \"reason\"\n       elevate --version\nSet ELEVATOR_URL to the HTTPS origin of the elevator.";
fn draft(origin: &str, args: &[String]) -> Result<String> {
    ensure!(
        origin.starts_with("https://")
            && reqwest::Url::parse(origin)?.origin().ascii_serialization() == origin,
        "ELEVATOR_URL must be an HTTPS origin without a trailing slash"
    );
    let (role, duration, reason) = match args {
        [d, r] => ("pocket-id-admin", d, r),
        [flag, name, d, r] if flag == "--role" => (name.as_str(), d, r),
        _ => anyhow::bail!(HELP),
    };
    ensure!(
        !role.is_empty()
            && role.len() <= 128
            && role
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
        "invalid role"
    );
    let minutes = if let Some(h) = duration.strip_suffix('h') {
        h.parse::<u64>()?.checked_mul(60).context("invalid hours")?
    } else {
        duration
            .strip_suffix('m')
            .context("use minutes or hours")?
            .parse::<u64>()?
    };
    let reason = reason.trim();
    ensure!(
        minutes > 0
            && !reason.is_empty()
            && reason.len() <= 500
            && !reason.chars().any(char::is_control),
        "provide a positive duration and a single-line reason of 1–500 bytes"
    );
    let mut url = reqwest::Url::parse(origin)?;
    url.query_pairs_mut()
        .append_pair("role", role)
        .append_pair("minutes", &minutes.to_string())
        .append_pair("reason", reason);
    Ok(format!("{origin}/launch#{}", url.query().unwrap()))
}
fn main() -> Result<()> {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|s| s == "--help" || s == "-h") {
        println!("{HELP}");
        return Ok(());
    }
    if args.first().is_some_and(|s| s == "--version") {
        println!("elevate {}", env!("APP_VERSION"));
        return Ok(());
    }
    let print = args.first().is_some_and(|s| s == "--print-url");
    if print {
        args.remove(0);
    }
    let url = draft(&env::var("ELEVATOR_URL").context(HELP)?, &args)?;
    if print {
        println!("{url}");
        return Ok(());
    }
    let mut open = if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(windows) {
        let mut cmd = Command::new("rundll32.exe");
        cmd.arg("url.dll,FileProtocolHandler");
        cmd
    } else {
        Command::new("xdg-open")
    };
    ensure!(
        open.arg(url)
            .status()
            .context("Cannot open browser. Try --print-url")?
            .success(),
        "browser launch failed"
    );
    println!("Review the request and verify in your browser.");
    Ok(())
}
#[test]
fn encode_and_validate() {
    let origin = "https://access.example.org";
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        draft(origin, &args(&["--role", "library", "3h", "A & B #1"])).unwrap(),
        "https://access.example.org/launch#role=library&minutes=180&reason=A+%26+B+%231"
    );
    assert!(
        draft(origin, &args(&["30m", "test"]))
            .unwrap()
            .contains("role=pocket-id-admin")
    );
    for input in [
        args(&["0m", "test"]),
        args(&["30m", " "]),
        args(&["--role", "a&b", "1h", "x"]),
    ] {
        assert!(draft(origin, &input).is_err());
    }
}
