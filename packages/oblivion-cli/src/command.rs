//! One top-level grammar for native frontends. Platform-owned copy commands
//! supply typed parsers; the common dispatcher never passes unparsed argv on.
use crate::controller::Result;
use crate::{
    backup, child_task, controller, family_password, file_copy, files, network, proxy, proxy_profiles, run,
    safe, settings, shell, storage,
};

pub const PRODUCT_VERSION: &str = match option_env!("OBLIVION_DESKTOP_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

/// OpenTUI writes raw input, native calls or its console to files, or leaves
/// the manager's screens in the terminal scrollback, when one of these is set.
/// Launchers remove them before they start the manager.
pub const OPENTUI_DIAGNOSTICS: [&str; 9] = [
    "OTUI_STDIN_LOG",
    "OTUI_DEBUG",
    "OTUI_DEBUG_FFI",
    "OTUI_TRACE_FFI",
    "OTUI_DUMP_CAPTURES",
    "OTUI_GHOSTTY_LOG_LEVEL",
    "OTUI_USE_ALTERNATE_SCREEN",
    "SHOW_CONSOLE",
    "DEBUG",
];

/// Other programs of the same user can read a command line while it runs. The
/// manager passes Safe titles, file names and paths here, as a JSON list.
pub const ARGUMENTS: &str = "OBLIVION_ARGUMENTS";

/// USB copies need the Live system's own USB access.
pub const USB_LIVE_ONLY: &str = "USB transfers are available only on Oblivion Live. Nothing was changed. Here, copy files with oblivion files import and oblivion files export.";

/// A USB command, known from its words alone: a platform without USB says so
/// before it asks for a missing device ID or any other option.
pub fn asks_for_usb(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        Some("files") => {
            args.get(1).is_some_and(|arg| arg == "usb-browse")
                || args[1..]
                    .iter()
                    .any(|arg| arg == "--usb" || arg.starts_with("--usb="))
        }
        Some("runtime") => args.get(1).is_some_and(|arg| arg == "live-media"),
        _ => false,
    }
}

/// What `oblivion runtime start`, `stop` and `recover` print when they succeed.
pub const RUNTIME_STARTED: &str = "Oblivion is running.";
pub const RUNTIME_STOPPED: &str = "Oblivion stopped.";
/// Recovery cannot see the archive's disk: the next start checks it.
pub const RUNTIME_RECOVERED: &str = "Recovery finished. Run oblivion to start again. If oblivion status then says the encrypted archive needs a repair, run oblivion repair-backing.";

/// The manager draws a full-screen interface and reads keys. With a pipe or a
/// file on either side it would draw into it and wait forever, so it refuses
/// before it starts the runtime.
pub const MANAGER_NEEDS_TERMINAL: &str = "The Oblivion manager needs an interactive terminal. In a script, use commands such as oblivion unlock, oblivion safes or oblivion run. See oblivion --help.";

pub fn manager_terminal(input: bool, output: bool) -> Result<()> {
    if input && output {
        Ok(())
    } else {
        Err(MANAGER_NEEDS_TERMINAL.into())
    }
}

/// The command line, or the `ARGUMENTS` list when the command line is empty.
/// Call it before the process starts a thread: it removes the variable, so
/// that no child inherits the list.
pub fn arguments() -> Result<Vec<String>> {
    let private = std::env::var_os(ARGUMENTS);
    unsafe { std::env::remove_var(ARGUMENTS) };
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| "Arguments must use valid UTF-8")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    match private {
        Some(value) if args.is_empty() => {
            let value = value.to_str().ok_or("Arguments must use valid UTF-8")?;
            Ok(serde_json::from_str(value).map_err(|_| "Invalid launcher arguments")?)
        }
        _ => Ok(args),
    }
}

// Run/proxy options may own credentials. Deliberately no Debug implementation.
pub enum Command<F, S> {
    Manager,
    Help,
    Version,
    Activity,
    Runtime(RuntimeCommand),
    Controller(controller::Command),
    Storage(storage::Command),
    Run(run::Options<proxy::Request>),
    Shell(shell::Options),
    Network(network::Command),
    Proxy(proxy_profiles::Command),
    Settings(settings::Command),
    Safe(safe::Command),
    FamilyPassword(family_password::Command),
    ChildTask(child_task::Command),
    Backup(backup::Command),
    Files(Files<F>),
    Share(S),
}

pub enum Files<F> {
    Inspect(files::Command),
    Copy(F),
    MediaBrowse(file_copy::MediaBrowse),
}

#[derive(Debug, Eq, PartialEq)]
pub enum RuntimeCommand {
    InstallBundle(String),
    Deploy(String),
    Install(String),
    Update(String),
    Start,
    Supervise(String),
    ChooseStorage,
    LiveMedia,
    Recover,
    Stop,
    Gc,
    Uninstall,
    Atomic,
    /// The size in GiB that the stopped runtime's disk, the one holding the
    /// encrypted archive, grows to.
    GrowStorage(u64),
}

/// The largest runtime disk: the controller accepts up to 1 TiB.
pub const STORAGE_GIB_LIMIT: u64 = 1024;

pub fn parse<F, S>(
    args: &[String],
    files_copy: impl FnOnce(&[String]) -> Result<F>,
    share: impl FnOnce(&[String]) -> Result<S>,
) -> Result<Command<F, S>> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(Command::Manager);
    };
    // Preserve the frontend's existing help/version spellings. Arguments after
    // an agent are handled only by run::parse and remain opaque to this grammar.
    if matches!(first, "--help" | "-h" | "help") {
        return Ok(Command::Help);
    }
    if first == "--version" {
        return Ok(Command::Version);
    }
    if let Some(command) = controller::Command::parse(args).map_err(|error| spaced(args, error))? {
        return Ok(Command::Controller(command));
    }
    if let Some(command) = storage::Command::parse(args).map_err(|error| spaced(args, error))? {
        return Ok(Command::Storage(command));
    }
    subcommand(first, args, files_copy, share).map_err(|error| spaced(args, error))
}

fn subcommand<F, S>(
    first: &str,
    args: &[String],
    files_copy: impl FnOnce(&[String]) -> Result<F>,
    share: impl FnOnce(&[String]) -> Result<S>,
) -> Result<Command<F, S>> {
    Ok(match first {
        "activity" if args.len() == 1 => Command::Activity,
        "runtime" => Command::Runtime(runtime(&args[1..])?),
        "run" => Command::Run(run::parse(&args[1..])?),
        "shell" => Command::Shell(shell::parse(&args[1..])?),
        "network" => Command::Network(network::parse(&args[1..])?),
        "proxy" => Command::Proxy(proxy_profiles::parse(&args[1..])?),
        "settings" => Command::Settings(settings::parse(&args[1..])?),
        "safe" if args.get(1).is_some_and(|value| value == "password") => {
            Command::FamilyPassword(family_password::parse(&args[2..])?)
        }
        "safe" if args.get(1).is_some_and(|value| value == "task") => {
            Command::ChildTask(child_task::parse(&args[2..])?)
        }
        "safe" => Command::Safe(safe::parse(&args[1..])?),
        "backup" => Command::Backup(backup::parse(&args[1..])?),
        "files" if args.get(1).is_some_and(|value| value == "usb-browse") => {
            Command::Files(Files::MediaBrowse(file_copy::MediaBrowse::parse(&args[2..])?))
        }
        "files" => Command::Files(match files::parse(&args[1..])? {
            Some(command) => Files::Inspect(command),
            None => Files::Copy(files_copy(&args[1..])?),
        }),
        "share" => Command::Share(share(&args[1..])?),
        _ => return Err("Unknown command. Run oblivion --help.".into()),
    })
}

/// Options that take no value.
const FLAGS: [&str; 20] = [
    "json",
    "tor",
    "password-stdin",
    "yes",
    "proxy-prompt",
    "version",
    "help",
    "rollback",
    "complete",
    "reset-incomplete",
    "confirmed-reset",
    "read-only",
    "ephemeral",
    "already-open",
    "events",
    "confirmed",
    "no-chats",
    "all",
    "include-settings",
    "apply-settings",
];

/// An option takes its value as the next argument. Someone who wrote
/// --proxy=URL learns how to write it, not only that the option is unknown
/// or the command's usage line. An agent's own arguments, after its name,
/// are not Oblivion's.
fn spaced(args: &[String], error: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    let text = error.to_string();
    if !(text.starts_with("Unknown") && text.contains("option")
        || text.starts_with("Expected an Oblivion option")
        || text.starts_with("Use "))
    {
        return error;
    }
    let written = args
        .iter()
        .take_while(|arg| !matches!(arg.as_str(), "codex" | "claude" | "opencode2" | "--"))
        .find_map(|arg| {
            let (option, _) = arg.split_once('=')?;
            let name = option
                .strip_prefix("--")
                .or_else(|| option.strip_prefix('-').filter(|name| name.len() == 1))?;
            (!name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-'))
            .then_some(option)
        });
    match written {
        Some(option) if FLAGS.contains(&option.trim_start_matches('-')) => {
            format!("{option} takes no value. Write {option} alone.").into()
        }
        Some(option) => format!(
            "Write an option and its value with a space between them: {option} VALUE, not {option}=VALUE."
        )
        .into(),
        None => error,
    }
}

impl<F, S> Command<F, S> {
    /// Commands that only read what an open Oblivion holds, its Safes and
    /// their settings, and never unlock it. A
    /// stopped desktop runtime holds nothing open, so the launcher says
    /// Oblivion is locked instead of starting it (L-107). Share commands are
    /// typed by the frontend, which asks them itself.
    pub fn only_reads(&self) -> bool {
        match self {
            Self::Controller(controller::Command::Safes) => true,
            Self::Safe(command) => command.only_reads(),
            Self::Network(command) => command.only_reads(),
            Self::Proxy(command) => command.only_reads(),
            Self::Settings(command) => command.only_reads(),
            Self::FamilyPassword(command) => command.only_reads(),
            Self::ChildTask(command) => command.only_reads(),
            Self::Backup(command) => command.only_reads(),
            Self::Files(Files::Inspect(command)) => command.only_reads(),
            _ => false,
        }
    }

    /// A storage choice is made only for commands which already specified it.
    /// Runtime setup and the actual encrypted-storage admission stay native.
    pub fn live_storage(&self) -> Option<bool> {
        match self {
            Self::Storage(storage::Command::Ephemeral) => Some(true),
            Self::Storage(storage::Command::Init { .. } | storage::Command::Unlock { .. }) => {
                Some(false)
            }
            Self::Run(options) if options.ephemeral => Some(true),
            Self::Run(options) if options.name.is_some() => Some(false),
            _ => None,
        }
    }
}

fn runtime(args: &[String]) -> Result<RuntimeCommand> {
    use RuntimeCommand::{
        Atomic, ChooseStorage, Deploy, Gc, GrowStorage, Install, InstallBundle, LiveMedia, Recover,
        Start, Stop, Supervise, Uninstall, Update,
    };
    Ok(match args.first().map(String::as_str) {
        Some("install-bundle") if args.len() == 2 => InstallBundle(args[1].clone()),
        Some("deploy") if args.len() == 2 => Deploy(args[1].clone()),
        Some("install") if args.len() == 2 => Install(args[1].clone()),
        Some("update") if args.len() == 2 => Update(args[1].clone()),
        // Only the launcher runs this, with the 32-character ID of the runtime it
        // starts. Other words are an unknown command, not a runtime error.
        Some("supervise")
            if args.len() == 2
                && args[1].len() == 32
                && args[1]
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
        {
            Supervise(args[1].clone())
        }
        Some("start") if args.len() == 1 => Start,
        Some("choose-storage") if args.len() == 1 => ChooseStorage,
        Some("live-media") if args.len() == 2 && args[1] == "--json" => LiveMedia,
        Some("live-media") => return Err("Use oblivion runtime live-media --json".into()),
        Some("recover") if args.len() == 1 => Recover,
        Some("stop") if args.len() == 1 => Stop,
        Some("gc") if args.len() == 1 => Gc,
        Some("uninstall") if args.len() == 1 => Uninstall,
        Some("atomic") if args.len() == 1 => Atomic,
        Some("atomic") => return Err("Use oblivion runtime atomic for an interactive review".into()),
        Some("grow-storage")
            if args.len() == 2
                && !args[1].is_empty()
                && args[1].bytes().all(|byte| byte.is_ascii_digit())
                && args[1]
                    .parse::<u64>()
                    .is_ok_and(|gib| (1..=STORAGE_GIB_LIMIT).contains(&gib)) =>
        {
            GrowStorage(args[1].parse()?)
        }
        Some("grow-storage") => {
            return Err(format!(
                "Use oblivion runtime grow-storage GIB, with the new size as a whole number of GiB up to {STORAGE_GIB_LIMIT}"
            )
            .into())
        }
        Some(name @ ("install-bundle" | "deploy" | "install" | "update")) => {
            return Err(format!(
                "Use oblivion runtime {name} FOLDER, with the folder where you extracted Oblivion"
            )
            .into());
        }
        Some(name @ ("start" | "stop" | "recover" | "gc" | "uninstall")) => {
            return Err(format!("Use oblivion runtime {name}, without other words").into());
        }
        _ => {
            return Err(
                "Unknown runtime command. Run oblivion --help for commands on this installation."
                    .into(),
            )
        }
    })
}

#[derive(Clone, Copy)]
pub enum HelpProfile {
    Desktop,
    PackagedLinux,
    Windows,
    Live,
}

pub fn help(profile: HelpProfile) -> String {
    let runtime = match profile {
        HelpProfile::Desktop => DESKTOP_HELP,
        HelpProfile::PackagedLinux => PACKAGED_HELP,
        HelpProfile::Windows => WINDOWS_HELP,
        HelpProfile::Live => LIVE_HELP,
    };
    format!("{OVERVIEW}{runtime}{COMMANDS}")
}

const OVERVIEW: &str = "Oblivion — encrypted Safes for coding agents, online through Tor

  oblivion                         Open the manager
  oblivion init                    Create encrypted storage
  oblivion init --reset-incomplete Review and reset unfinished app storage
  oblivion unlock                  Unlock and stay open until a lock
  oblivion unlock --read-only      Read the encrypted archive without saving
  oblivion ephemeral               Enter RAM-only mode
  oblivion safes                   List Safes
  oblivion status                  Say whether Oblivion is open
  oblivion status --json           Read the complete state
  oblivion run [OPTIONS] AGENT [AGENT_ARGUMENTS...]
  oblivion shell --safe SAFE       Open the Safe's tmux workspace
  oblivion shell --safe SAFE --policy open-internet|strict|offline
  oblivion close SAFE              Close and lock one Safe
  oblivion lock                    Lock Oblivion and all Safes

Safe management
  oblivion safe open SAFE          Open offline for files
  oblivion safe open SAFE --already-open  Keep an open Safe open without prompting
  oblivion safe rename SAFE NAME   Change its title
  oblivion safe grow SAFE MIB      Increase a Safe's capacity (open or closed)
  oblivion safe resources SAFE [--memory MIB] [--cpus N]
                                   Show or change a Safe's RAM and CPUs
  oblivion safe delete SAFE        Delete a closed Safe for good
  oblivion safe password SAFE [--confirmed-plan SHA]
  oblivion safe password preview SAFE --json
  oblivion safe password status [--json]
  oblivion safe password recover TRANSACTION --complete|--rollback
  oblivion safe task status SAFE [--json]
  oblivion safe task review SAFE [--json]
  oblivion safe task start|retry|cancel SAFE [--request ID] [--json]
";

const DESKTOP_HELP: &str = "
Desktop runtime
  oblivion repair-backing          Review and repair the runtime storage filesystem
  oblivion runtime install-bundle BUNDLE
  oblivion runtime install BUNDLE
  oblivion runtime update BUNDLE
  oblivion runtime deploy BUNDLE
  oblivion runtime start|stop|recover
  oblivion runtime gc              Remove stopped, verified old software
  oblivion runtime grow-storage GIB  Enlarge the disk of the encrypted archive
  oblivion runtime uninstall       Remove desktop software; keep encrypted data
  oblivion runtime atomic          Review and permanently remove this installation and its Safes
";

const PACKAGED_HELP: &str = "
Desktop runtime (APT)
  oblivion repair-backing          Review and repair the runtime storage filesystem
  oblivion runtime start|stop|recover
  oblivion runtime gc              Remove stopped, verified old software
  oblivion runtime grow-storage GIB  Enlarge the disk of the encrypted archive
  oblivion runtime uninstall       Remove your copy of the software; keep encrypted data
  Install, update and remove the package itself through APT.
";

const WINDOWS_HELP: &str = "
Desktop runtime
  oblivion repair-backing          Review and repair the runtime storage filesystem
  oblivion runtime install-bundle BUNDLE
  oblivion runtime update BUNDLE
  oblivion runtime start|stop|recover
  oblivion runtime gc              Remove stopped, verified old software
  oblivion runtime grow-storage GIB  Enlarge the disk of the encrypted archive
  oblivion runtime uninstall       Remove desktop software; keep encrypted data
  oblivion runtime atomic          Review and permanently remove this installation and its Safes
";

const LIVE_HELP: &str = "
Live runtime and USB transfers
  oblivion runtime start|stop|recover
  oblivion runtime choose-storage  Choose Live backing after stopping its VM
  oblivion runtime live-media --json  List available Live USB media
  Add --usb ID to files import and use source paths relative to the selected USB.
  Add --usb ID to files export to write a new operation folder after review.
  Use --usb ID with transfers, status, recover or discard to inspect or manage
  USB export records. Recover and discard require reviewed consent.
";

const COMMANDS: &str = "
Files
  oblivion files list --safe SAFE [workspace/PATH] --json
  oblivion files import --safe SAFE --source PATH [--source PATH...] [--name NAME]
  oblivion files export --safe SAFE --path workspace/PATH [--path imports/PATH...]
                       --destination DIR [--name NAME]
  Multiple selections require --name NAME and publish one collection.
  Copy commands review before copying; --yes approves an unattended copy.
  oblivion files transfers --safe SAFE [--destination DIR] [--cursor ID] --json
  Enumerate receiver records; select a directory explicitly for local exports.
  oblivion files status --safe SAFE --operation ID [--destination DIR] --json
  oblivion files recover --safe SAFE --operation ID [--destination DIR]
  oblivion files discard --safe SAFE --operation ID [--destination DIR]
  Copy commands accept --operation ID; exports reconcile only inside DIR.
  Discard removes private incomplete staging, never published files.

Personal backup (complete encrypted Safe, including saved logins)
  oblivion backup export --safe SAFE FILE
  oblivion backup import FILE
  oblivion backup finish TRANSACTION
  oblivion backup status [--json]
  oblivion backup discard TRANSACTION

Share (closed persistent Safes, no provider credentials)
  oblivion share export --safe SAFE FILE [--path workspace/PATH] [--no-chats]
  oblivion share export --branch SAFE FILE
  oblivion share export --all FILE [--include-settings]
  oblivion share import FILE [--apply-settings]
  oblivion share imports [--json]   Inspect incomplete and committed imports
  oblivion share discard TRANSACTION
  --chat UUID                      With --safe, share only the conversations named
  --exclude PATH / --exclude-chat UUID omit reviewed content
  --include-sensitive PATH / --include-sensitive-chat UUID
                                   Keep content the review flagged as a possible secret

Network, scoped to an open Safe
  oblivion network status --safe SAFE --json
  oblivion network set --safe SAFE --policy open-internet|strict|offline
  oblivion network set --safe SAFE --tor
  oblivion network set --safe SAFE -x socks5h://[USER@]HOST:PORT [--password-stdin]
  oblivion network set --safe SAFE --proxy-prompt
  oblivion network set --safe SAFE --proxy-profile NAME
  oblivion network rule list --safe SAFE [--json]
  oblivion network rule allow --safe SAFE DESTINATION[:PORT]
  oblivion network rule block --safe SAFE DESTINATION[:PORT]
  oblivion network rule remove --safe SAFE DESTINATION[:PORT]
  DESTINATION is a public hostname, *.domain for its subdomains, or a public
  IP address; PORT defaults to 443. Strict reaches only allowed destinations.
  Block rules also apply in open-internet. rule list also shows what the Safe
  recently blocked for want of a rule, kept in memory until the Safe closes.

Automatic lock
  oblivion settings idle [--json]
  oblivion settings idle --safe-minutes 15 --host-minutes 30
  Set a timer to 0 explicitly to disable it. Idle locks stop active agents.

Saved SOCKS5 profiles
  oblivion proxy list [--json]      Show profile names and public metadata
  oblivion proxy add NAME [-x ENDPOINT [--password-stdin]]
                                   Save a proxy; without -x, enter it at a private prompt
  oblivion proxy remove NAME       Remove a profile without changing active Safes

Run options (before the agent)
  --safe NAME                      Open or reuse an existing Safe
  --name NAME                      Create a new named Safe
  --memory MIB, --cpus N           Give a new Safe (--name) its own RAM and CPUs
  --ephemeral                      Create a RAM-only Safe
  --tor                            Route through Tor
  -x, --proxy socks5h://[USER@]HOST:PORT
  --password-stdin                 Read the proxy password from standard input
  --proxy-profile NAME             Select saved proxy inside the controller
  --policy open-internet|strict|offline

Agents: codex, claude, opencode2
All arguments after the agent are passed unchanged inside the Safe.
File copies review their prepared content before confirmation; --yes explicitly
approves an unattended copy. The manager uses a private event/approval channel.
A proxy password never goes in the command, where other programs can read it.
Give USER@ and type the password when asked, or pipe it with --password-stdin.
Use --proxy-prompt or proxy add NAME to enter HOST:PORT:USER:PASS privately.
In an interactive agent: F7 opens Files, F9 opens Network. The agent keeps running.
Esc returns from the trusted overlay. Function keys in pasted text are passed through.
";
