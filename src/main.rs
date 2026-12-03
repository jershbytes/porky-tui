mod api;
mod app;
mod config;
mod record;
mod ui;

use std::io::{Stdout, stdout};
use std::path::PathBuf;
use std::sync::Arc;

use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::cursor::Show;
use ratatui::crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};

use crate::api::Client;
use crate::app::App;
use crate::config::{Config, SAMPLE_CONFIG};

fn main() {
    if let Err(error) = run() {
        eprintln!("porkbun-tui: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    if args.help {
        print!("{}", help_text());
        return Ok(());
    }
    if args.version {
        println!("porkbun-tui {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let config = Config::load(args.config.as_deref())?;
    let client = Arc::new(Client::new(&config)?);
    let mut app = App::new(client, config);

    install_panic_hook();
    let mut terminal = init_terminal()?;
    let _guard = TerminalGuard;
    app.run(&mut terminal)
}

struct Args {
    config: Option<PathBuf>,
    help: bool,
    version: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = std::env::args().skip(1);
    let mut parsed = Args {
        config: None,
        help: false,
        version: false,
    };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => parsed.help = true,
            "-V" | "--version" => parsed.version = true,
            "-c" | "--config" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--config requires a path".to_string())?;
                parsed.config = Some(PathBuf::from(path));
            }
            value if value.starts_with("--config=") => {
                parsed.config = Some(PathBuf::from(&value["--config=".len()..]));
            }
            value => return Err(format!("Unknown argument: {value}\n\n{}", help_text())),
        }
    }

    Ok(parsed)
}

fn help_text() -> String {
    format!(
        "porkbun-tui {}\n\nA terminal UI for managing Porkbun DNS records.\n\nUSAGE:\n    porkbun-tui [--config <path>]\n\nOPTIONS:\n    -c, --config <path>   Config file (default: $XDG_CONFIG_HOME/porkbun-tui/config.toml)\n    -h, --help            Show this help\n    -V, --version         Show version\n\nCONFIG:\n{}\nEnvironment overrides: PORKBUN_API_KEY, PORKBUN_SECRET_KEY, PORKBUN_API_BASE, PORKBUN_TUI_CONFIG\n",
        env!("CARGO_PKG_VERSION"),
        SAMPLE_CONFIG
    )
}

fn init_terminal() -> Result<Terminal<CrosstermBackend<Stdout>>, String> {
    enable_raw_mode().map_err(|err| format!("Could not enable raw mode: {err}"))?;
    let mut output = stdout();
    if let Err(err) = execute!(output, EnterAlternateScreen, EnableBracketedPaste) {
        let _ = disable_raw_mode();
        return Err(format!("Could not enter alternate screen: {err}"));
    }
    let backend = CrosstermBackend::new(output);
    match Terminal::new(backend) {
        Ok(terminal) => Ok(terminal),
        Err(err) => {
            restore_terminal();
            Err(format!("Could not create terminal: {err}"))
        }
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let mut output = stdout();
    let _ = execute!(output, LeaveAlternateScreen, DisableBracketedPaste, Show);
}

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        default_hook(info);
    }));
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}
