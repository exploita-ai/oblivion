use crate::proxy;

// A launch may hold a secret-bearing transport or an unresolved password.
// Deliberately no Debug implementation.
pub struct Options<T> {
    pub safe: Option<String>,
    pub name: Option<String>,
    pub ephemeral: bool,
    pub transport: Option<T>,
    pub proxy_profile: Option<String>,
    pub policy: Option<&'static str>,
    /// A new Safe's own RAM in MiB and processors; the default when unset.
    pub memory_mib: Option<u32>,
    pub cpus: Option<u8>,
    pub agent: String,
    pub argv: Vec<String>,
}
pub fn parse(args: &[String]) -> Result<Options<proxy::Request>, &'static str> {
    let mut result = Options {
        safe: None,
        name: None,
        ephemeral: false,
        transport: None,
        proxy_profile: None,
        policy: None,
        memory_mib: None,
        cpus: None,
        agent: String::new(),
        argv: vec![],
    };
    let mut stdin = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--safe" => {
                if result.safe.is_some() {
                    return Err("Duplicate --safe");
                }
                result.safe = Some(args.next().ok_or("Missing Safe name")?.clone());
            }
            "--name" => {
                if result.name.is_some() {
                    return Err("Duplicate --name");
                }
                result.name = Some(args.next().ok_or("Missing Safe name")?.clone());
            }
            "--ephemeral" => result.ephemeral = true,
            "--tor" => {
                if result.transport.is_some() || result.proxy_profile.is_some() {
                    return Err("Choose one transport");
                }
                result.transport =
                    Some(proxy::Request::Ready(oblivion_transport::Transport::Tor {}));
            }
            "--proxy" | "-x" => {
                if result.transport.is_some() || result.proxy_profile.is_some() {
                    return Err("Choose one transport");
                }
                result.transport = Some(proxy::argument(args.next().ok_or("Missing proxy URL")?)?);
            }
            "--password-stdin" => {
                if stdin {
                    return Err("Duplicate --password-stdin");
                }
                stdin = true;
            }
            "--proxy-profile" => {
                if result.transport.is_some() || result.proxy_profile.is_some() {
                    return Err("Choose one transport");
                }
                let name = args.next().ok_or("Missing proxy profile name")?;
                result.proxy_profile = Some(name.clone());
            }
            "--policy" => {
                if result.policy.is_some() {
                    return Err("Duplicate --policy");
                }
                result.policy = Some(match args.next().map(String::as_str) {
                    Some("open-internet") => "open",
                    Some("strict") => "strict",
                    Some("offline") => "offline",
                    _ => return Err("Policy must be open-internet, strict or offline"),
                });
            }
            "--memory" => {
                if result.memory_mib.is_some() {
                    return Err("Duplicate --memory");
                }
                result.memory_mib = Some(
                    args.next()
                        .and_then(|value| value.parse().ok())
                        .ok_or("--memory takes the Safe's RAM in MiB, such as 4096")?,
                );
            }
            "--cpus" => {
                if result.cpus.is_some() {
                    return Err("Duplicate --cpus");
                }
                result.cpus = Some(
                    args.next()
                        .and_then(|value| value.parse().ok())
                        .ok_or("--cpus takes the Safe's number of CPUs, such as 4")?,
                );
            }
            "codex" | "claude" | "opencode2" => {
                result.agent = arg.clone();
                result.argv = args.cloned().collect();
                break;
            }
            // A word where the agent goes is a misspelled agent; OpenCode's
            // agent name carries its major version.
            _ if !arg.starts_with('-') => {
                return Err("Unknown agent. Choose codex, claude or opencode2 (OpenCode).");
            }
            _ => {
                return Err("Expected an Oblivion option or an agent. Run oblivion --help.");
            }
        }
    }
    if result.agent.is_empty() {
        return Err(
            "Use oblivion run [OPTIONS] AGENT, with AGENT codex, claude or opencode2 (OpenCode)",
        );
    }
    if stdin {
        result.transport = Some(proxy::from_stdin(result.transport.take())?);
    }
    if result.safe.is_some() && result.name.is_some() {
        return Err("Choose --safe NAME to open an existing Safe or --name NAME to create one, not both");
    }
    if result.ephemeral && (result.safe.is_some() || result.name.is_some()) {
        return Err("A named Safe and --ephemeral cannot be combined");
    }
    if (result.memory_mib.is_some() || result.cpus.is_some()) && result.name.is_none() {
        return Err("--memory and --cpus choose the RAM and CPUs of a new Safe with --name. Use oblivion safe resources SAFE to change an existing one.");
    }
    if result.memory_mib.is_some_and(|mib| {
        !(oblivion_wire::safe_resources::MIN_MEMORY_MIB..=oblivion_wire::safe_resources::MAX_MEMORY_MIB).contains(&mib)
    }) {
        return Err("Choose the Safe's RAM in MiB, from 1024 to 32768");
    }
    if result.cpus.is_some_and(|cpus| !(1..=oblivion_wire::safe_resources::MAX_CPUS).contains(&cpus)) {
        return Err("Choose from 1 to 16 CPUs for the Safe");
    }
    for name in result.safe.iter().chain(result.name.iter()) { oblivion_wire::session_title::validate(name)?; }
    if let Some(name) = &result.proxy_profile { oblivion_transport::proxy_profiles::valid_name(name)?; }
    Ok(result)
}

impl<T> Options<T> {
    /// Keep one option model while the platform frontend resolves the sole
    /// effectful input: an explicitly requested private proxy password.
    pub fn resolve_transport<U, E>(
        self,
        resolve: impl FnOnce(T) -> Result<U, E>,
    ) -> Result<Options<U>, E> {
        Ok(Options {
            safe: self.safe,
            name: self.name,
            ephemeral: self.ephemeral,
            transport: self.transport.map(resolve).transpose()?,
            proxy_profile: self.proxy_profile,
            policy: self.policy,
            memory_mib: self.memory_mib,
            cpus: self.cpus,
            agent: self.agent,
            argv: self.argv,
        })
    }
}

/// A launch or change that names a saved proxy checks the name before it
/// asks for a Safe password or announces anything, so a mistyped name costs
/// nothing. Oblivion must be unlocked: the profiles live in its archive.
pub fn require_proxy_profile<R: Runtime>(
    runtime: &mut R,
    name: &str,
) -> crate::controller::Result<()> {
    if crate::proxy_profiles::listed(runtime)?
        .entries
        .iter()
        .any(|entry| entry.name == name)
    {
        return Ok(());
    }
    Err(format!(
        "There is no saved proxy named {}. Nothing was changed. oblivion proxy list shows the saved ones. (proxy_profile_not_found)",
        crate::file_review::shown(name)
    )
    .into())
}

#[path = "run_runtime.rs"]
mod runtime;
pub use runtime::{Context, NEW_PASSWORD_GUIDANCE, Notice, OpenMode, PASSWORD_MINIMUM, Runtime, cleanup, execute, free_slot, open_existing, start_agent};
