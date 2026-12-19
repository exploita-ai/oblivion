use crate::cell::CellEnv;
use oblivion_transport::Transport;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

fn template(env: &CellEnv) -> String {
    let u = env.uids;
    include_str!("../guest/firewall.nft")
        .replace("meta skuid { 1200, 1201, 1301, 1302 }", &format!("meta skuid {{ {}, {}, {}, {} }}", u.tor, u.egress, u.tools, u.web))
        .replace("meta skuid { 1301, 1302 }", &format!("meta skuid {{ {}, {} }}", u.tools, u.web))
        .replace("meta skuid { 1201, 1301, 1302 }", &format!("meta skuid {{ {}, {}, {} }}", u.egress, u.tools, u.web))
        .replace("meta skuid != { 1200, 1201 }", &format!("meta skuid != {{ {}, {} }}", u.tor, u.egress))
        .replace("meta skuid != 1200", &format!("meta skuid != {}", u.tor))
        .replace("meta skuid 1201", &format!("meta skuid {}", u.egress))
}

fn transport_rules(env: &CellEnv, transport: &Transport) -> String {
    match transport {
        Transport::Tor {} => format!(
            "add element inet oblivion tor_owners {{ {} }}\nadd element inet oblivion tor_connectors {{ {} }}\n",
            env.uids.tor, env.uids.egress
        ),
        Transport::Socks5 { endpoint, .. } => format!(
            "add element inet oblivion proxy4 {{ {} . {} }}\n",
            endpoint.ip(), endpoint.port()
        ),
    }
}

fn netns_fd(env: &CellEnv) -> io::Result<Option<OwnedFd>> {
    match &env.netns {
        Some(path) => {
            let file = File::open(path)?;
            let duplicated = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
            if duplicated < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(unsafe { OwnedFd::from_raw_fd(duplicated) }))
        }
        None => Ok(None),
    }
}

fn command(env: &CellEnv, program: &str, args: &[&str]) -> io::Result<Command> {
    let mut command = Command::new(program);
    command.args(args).env_clear().stdin(Stdio::null());
    if let Some(fd) = netns_fd(env)? {
        unsafe {
            command.pre_exec(move || {
                if libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    Ok(command)
}

// The immutable ruleset starts with empty selectors. Only this trusted process
// may select an egress route; every update is one atomic nftables transaction.
pub fn configure(env: &CellEnv, transport: &Transport) -> io::Result<()> {
    transport.validate().map_err(io::Error::other)?;
    let mut policy = template(env);
    policy.push_str(&transport_rules(env, transport));
    apply(env, &policy)
}

pub fn offline(env: &CellEnv) -> io::Result<()> {
    // Drop established traffic as well, before the established/related rules.
    let policy = template(env)
        .replace("type filter hook input priority filter; policy drop;", "type filter hook input priority filter; policy drop;\n        iifname \"outside0\" drop")
        .replace("type filter hook output priority filter; policy drop;", "type filter hook output priority filter; policy drop;\n        oifname \"outside0\" drop");
    apply(env, &policy)
}

/// Replace only the base policy while the independent transition barrier is
/// installed. A whole-ruleset flush would briefly discard that barrier.
pub fn change_transport(env: &CellEnv, transport: &Transport, offline: bool) -> io::Result<()> {
    transport.validate().map_err(io::Error::other)?;
    let mut policy = template(env).replacen("flush ruleset", "delete table inet oblivion", 1);
    if offline {
        policy = policy
            .replace("type filter hook input priority filter; policy drop;", "type filter hook input priority filter; policy drop;\n        iifname \"outside0\" drop")
            .replace("type filter hook output priority filter; policy drop;", "type filter hook output priority filter; policy drop;\n        oifname \"outside0\" drop");
    }
    policy.push_str(&transport_rules(env, transport));
    apply(env, &policy)
}

/// No session data listener exists during the probe. Only infrastructure Tor
/// and the private connector identity can negotiate the replacement route.
pub fn transport_probe(env: &CellEnv) -> io::Result<()> {
    let u = env.uids;
    apply(env, &format!("flush chain inet oblivion_rotation input\n\
        add rule inet oblivion_rotation input iifname \"inside0\" tcp dport 8114 return\n\
        add rule inet oblivion_rotation input iifname \"inside0\" counter drop\n\
        flush chain inet oblivion_rotation output\n\
        add rule inet oblivion_rotation output meta skuid {{ {}, {} }} counter drop\n\
        add rule inet oblivion_rotation output oifname \"outside0\" meta skuid != {{ {}, {} }} counter drop\n", u.tools, u.web, u.tor, u.egress))
}

/// The verified baseline after removing the transition's separate table.
/// Obtain it before release so no fallible verification follows reopening.
pub fn transport_baseline(env: &CellEnv) -> io::Result<Vec<u8>> {
    let mut cmd = command(env, "/usr/sbin/nft", &["--stateless", "--numeric", "list", "table", "inet", "oblivion"])?;
    let output = cmd.stderr(Stdio::null()).output()?;
    if !output.status.success() || output.stdout.is_empty() || output.stdout.len() > 65536 {
        return Err(io::Error::other("firewall_verification_failed"));
    }
    Ok(output.stdout)
}

// This barrier precedes conntrack accepts. The supervisor refuses transport
// policy changes while it is installed; only verified rotation can release it.
pub fn rotation_block(env: &CellEnv) -> io::Result<()> {
    let u = env.uids;
    apply(env, &format!("add table inet oblivion_rotation\nflush table inet oblivion_rotation\n\
        add chain inet oblivion_rotation input {{ type filter hook input priority -20; policy accept; }}\n\
        add rule inet oblivion_rotation input iifname \"inside0\" tcp dport 8114 return\n\
        add rule inet oblivion_rotation input iifname \"inside0\" counter drop\n\
        add rule inet oblivion_rotation input iifname \"outside0\" counter drop\n\
        add chain inet oblivion_rotation output {{ type filter hook output priority -20; policy accept; }}\n\
        add rule inet oblivion_rotation output meta skuid {{ {}, {}, {} }} counter drop\n\
        add rule inet oblivion_rotation output oifname \"outside0\" counter drop\n", u.egress, u.tools, u.web))
}

pub fn rotation_tor_only(env: &CellEnv) -> io::Result<()> {
    // Called only after the data plane is joined and Tor has closed its old
    // circuits. Keep the same table throughout; allow only Tor infrastructure.
    let u = env.uids;
    apply(env, &format!("flush chain inet oblivion_rotation input\n\
        add rule inet oblivion_rotation input iifname \"inside0\" tcp dport 8114 return\n\
        add rule inet oblivion_rotation input iifname \"inside0\" counter drop\n\
        flush chain inet oblivion_rotation output\n\
        add rule inet oblivion_rotation output meta skuid {{ {}, {}, {} }} counter drop\n\
        add rule inet oblivion_rotation output oifname \"outside0\" meta skuid != {} counter drop\n", u.egress, u.tools, u.web, u.tor))
}

pub fn rotation_release(env: &CellEnv) -> io::Result<()> {
    apply(env, "delete table inet oblivion_rotation\n")
}

pub fn apply(env: &CellEnv, policy: &str) -> io::Result<()> {
    let mut child = command(env, "/usr/sbin/nft", &["-f", "-"])?
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing_policy_input"))?
        .write_all(policy.as_bytes());
    let status = child.wait()?;
    written?;
    if !status.success() {
        return Err(io::Error::other("network_policy_failed"));
    }
    Ok(())
}

pub fn snapshot(env: &CellEnv) -> io::Result<Vec<u8>> {
    let mut cmd = command(env, "/usr/sbin/nft", &["--stateless", "--numeric", "list", "ruleset"])?;
    let output = cmd.stderr(Stdio::null()).output()?;
    if !output.status.success() || output.stdout.is_empty() || output.stdout.len() > 65536 {
        return Err(io::Error::other("firewall_verification_failed"));
    }
    Ok(output.stdout)
}

fn sysctl_pair(env: &CellEnv) -> io::Result<(String, String)> {
    let mut cmd = command(env, "/bin/cat", &["/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/disable_ipv6"])?;
    let output = cmd.stderr(Stdio::null()).output()?;
    if !output.status.success() {
        return Err(io::Error::other("firewall_verification_failed"));
    }
    let text = String::from_utf8(output.stdout).map_err(|_| io::Error::other("firewall_verification_failed"))?;
    let mut lines = text.lines().map(str::trim);
    let forward = lines.next().unwrap_or("").to_owned();
    let ipv6 = lines.next().unwrap_or("").to_owned();
    Ok((forward, ipv6))
}

pub fn isolated(env: &CellEnv, expected: &[u8]) -> io::Result<bool> {
    let (forward, ipv6) = sysctl_pair(env)?;
    Ok(snapshot(env)? == expected && forward == "0" && ipv6 == "1")
}

pub fn write_sysctls(env: &CellEnv) -> io::Result<()> {
    let mut cmd = command(env, "/usr/bin/busybox", &[
        "sysctl", "-q", "-w",
        "net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0",
        "net.ipv4.conf.all.accept_redirects=0", "net.ipv4.conf.default.accept_redirects=0",
        "net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.default.send_redirects=0",
        "net.ipv4.conf.all.accept_source_route=0", "net.ipv4.conf.default.accept_source_route=0",
        "net.ipv4.conf.all.route_localnet=0", "net.ipv4.conf.default.route_localnet=0",
        "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1",
    ])?;
    let status = cmd.status()?;
    if !status.success() { return Err(io::Error::other("network_policy_failed")); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell::CellEnv;

    #[test]
    fn firewall_substitutes_every_identity_for_pool_cells() {
        for cell in 0..4u8 {
            let env = CellEnv::placeholder(cell);
            let u = env.uids;
            let policy = template(&env);
            assert!(policy.contains(&format!("meta skuid {{ {}, {}, {}, {} }}", u.tor, u.egress, u.tools, u.web)), "cell {cell}");
            assert!(policy.contains(&format!("meta skuid {{ {}, {} }}", u.tools, u.web)), "cell {cell}");
            assert!(policy.contains(&format!("meta skuid {{ {}, {}, {} }}", u.egress, u.tools, u.web)), "cell {cell}");
            assert!(policy.contains(&format!("meta skuid != {{ {}, {} }}", u.tor, u.egress)), "cell {cell}");
            assert!(policy.contains(&format!("meta skuid != {}", u.tor)), "cell {cell}");
            assert!(policy.contains(&format!("meta skuid {} ip daddr . tcp dport @proxy4", u.egress)), "cell {cell}");
        }
        let outside = template(&CellEnv::placeholder(1));
        assert!(!outside.contains("1200"));
        assert!(!outside.contains("1301"));
    }
}
