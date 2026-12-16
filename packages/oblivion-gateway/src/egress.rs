use oblivion_transport::Transport;
pub use oblivion_transport::policy::Tools;
use oblivion_transport::policy::{Action, Destination};
use oblivion_transport::rules::{Refusals, Refused, onion};
use serde::Deserialize;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const TOOLS_USER: &[u8] = b"oblivion-tools";
const WEB_USER: &[u8] = b"oblivion-web";
const HANDSHAKE: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub transport: Transport,
    pub session_token: Zeroizing<String>,
    #[serde(default)]
    pub tools: Option<Tools>,
}

// One connector per grant. Every destination requires the Safe policy; native
// agents carry their own provider authentication through the opaque tunnel.
// This loopback listener is never exposed to the Safe guest.
pub struct Egress {
    credentials: Credentials,
    cancelled: CancellationToken,
    // Destinations refused for want of a rule, in memory until the supervisor
    // collects them. Never logged or written.
    refused: Mutex<Refusals>,
    // A connection did not get through the proxy's authentication since the
    // supervisor last asked. It then checks the proxy sooner.
    proxy_failed: AtomicBool,
}

impl Egress {
    pub fn new(credentials: Credentials) -> Result<Self, &'static str> {
        credentials.transport.validate()?;
        if credentials.session_token.len() != 64
            || !credentials
                .session_token
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("invalid_session_token");
        }
        Ok(Self {
            credentials,
            cancelled: CancellationToken::new(),
            refused: Mutex::default(),
            proxy_failed: AtomicBool::new(false),
        })
    }

    pub fn revoke(&self) {
        self.cancelled.cancel();
    }

    /// Whether a connection failed to reach the proxy since the previous call.
    pub fn take_proxy_failed(&self) -> bool {
        self.proxy_failed.swap(false, Ordering::Relaxed)
    }

    /// Hands over the refusals recorded since the previous call.
    pub fn take_refused(&self) -> Vec<Refused> {
        self.refused
            .lock()
            .map_or_else(|_| Vec::new(), |mut refused| refused.take(Instant::now()))
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        if !listener.local_addr()?.ip().is_loopback() {
            return Err(io::Error::other("loopback_required"));
        }
        let mut tasks = JoinSet::new();
        let result = loop {
            tokio::select! {
                biased;
                _ = self.cancelled.cancelled() => break Ok(()),
                _ = tasks.join_next(), if !tasks.is_empty() => {},
                incoming = listener.accept() => {
                    let (mut client, _) = match incoming {
                        Ok(value) => value,
                        Err(error) => break Err(error),
                    };
                    if tasks.len() >= 64 { continue; }
                    let egress = self.clone();
                    tasks.spawn(async move {
                        // One absolute budget covers fragmented local input,
                        // proxy connect and authentication, with no retry.
                        let Ok(Ok(mut upstream)) = timeout(
                            HANDSHAKE,
                            egress.handshake(&mut client),
                        ).await else { return; };
                        let _ = copy_bidirectional(&mut client, &mut upstream).await;
                    });
                },
            }
        };
        drop(listener);
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        result
    }

    async fn handshake(&self, client: &mut TcpStream) -> io::Result<TcpStream> {
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await?;
        if greeting[0] != 5 || greeting[1] == 0 {
            return Err(io::Error::other("invalid_socks_greeting"));
        }
        let mut methods = vec![0; greeting[1] as usize];
        client.read_exact(&mut methods).await?;
        if !methods.contains(&2) {
            client.write_all(&[5, 255]).await?;
            return Err(io::Error::other("authentication_required"));
        }
        client.write_all(&[5, 2]).await?;
        let mut auth = [0; 2];
        client.read_exact(&mut auth).await?;
        if auth[0] != 1 || auth[1] == 0 {
            return Err(io::Error::other("invalid_socks_authentication"));
        }
        let mut username = Zeroizing::new(vec![0; auth[1] as usize]);
        client.read_exact(&mut username).await?;
        let size = client.read_u8().await? as usize;
        let mut password = Zeroizing::new(vec![0; size]);
        client.read_exact(&mut password).await?;
        let tools = username.as_slice() == TOOLS_USER && self.credentials.tools.is_some();
        let web = username.as_slice() == WEB_USER && self.credentials.tools.is_some();
        if (!tools && !web)
            || !bool::from(
                password
                    .as_slice()
                    .ct_eq(self.credentials.session_token.as_bytes()),
            )
        {
            client.write_all(&[1, 1]).await?;
            return Err(io::Error::other("authentication_failed"));
        }
        drop(username);
        drop(password);
        client.write_all(&[1, 0]).await?;
        let mut request = [0; 4];
        client.read_exact(&mut request).await?;
        if request[..3] != [5, 1, 0]
            || !matches!(request[3], 1 | 3 | 4)
            || (!tools && request[3] != 3)
        {
            client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(io::Error::other("request_denied"));
        }
        let host = match request[3] {
            1 => {
                let mut bytes = [0; 4];
                client.read_exact(&mut bytes).await?;
                Ipv4Addr::from(bytes).to_string()
            }
            4 => {
                let mut bytes = [0; 16];
                client.read_exact(&mut bytes).await?;
                Ipv6Addr::from(bytes).to_string()
            }
            _ => {
                let mut bytes = vec![0; client.read_u8().await? as usize];
                client.read_exact(&mut bytes).await?;
                String::from_utf8(bytes).map_err(|_| io::Error::other("invalid_destination"))?
            }
        };
        let port = client.read_u16().await?;
        // The web role reaches only HTTPS hostnames, whatever the rules say.
        let destination = Destination::new(&host, port).ok().filter(|destination| {
            tools || (destination.port() == 443 && destination.host().parse::<IpAddr>().is_err())
        });
        let decision = destination
            .as_ref()
            .zip(self.credentials.tools.as_ref())
            .map(|(destination, tools)| tools.decision(destination));
        // Only Tor reaches onion services. Another proxy would learn the
        // address and still fail, so no rule sends one there.
        let needs_tor = decision.is_some_and(|decision| decision != Action::Deny)
            && !matches!(self.credentials.transport, Transport::Tor {})
            && destination.as_ref().is_some_and(onion);
        // Ask stays closed until the user adds an allow rule in the host manager.
        // No DNS or upstream TCP connection precedes this decision.
        if let Some(destination) = destination
            .as_ref()
            .filter(|_| needs_tor || decision == Some(Action::Ask))
        {
            if let Ok(mut refused) = self.refused.lock() {
                refused.record(destination, needs_tor, Instant::now());
            }
        }
        if needs_tor || decision != Some(Action::Allow) {
            client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(io::Error::other("destination_denied"));
        }
        let destination = destination.ok_or_else(|| io::Error::other("invalid_destination"))?;
        // Until the proxy accepts the credentials, an error, or the deadline
        // dropping this handshake, counts as a failed proxy.
        let unreached = Unreached(&self.proxy_failed);
        // All local admission precedes even connecting to the upstream proxy.
        let mut upstream = TcpStream::connect(self.credentials.transport.endpoint()).await?;
        let authentication = match &self.credentials.transport {
            Transport::Tor {} => Some((
                if tools { TOOLS_USER } else { WEB_USER },
                self.credentials.session_token.as_bytes(),
            )),
            Transport::Socks5 { authentication, .. } => authentication
                .as_ref()
                .map(|auth| (auth.username.as_bytes(), auth.password.as_bytes())),
        };
        authenticate(&mut upstream, authentication).await?;
        std::mem::forget(unreached);
        let mut request = vec![5, 1, 0];
        match destination.host().parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                request.extend_from_slice(&[3, destination.host().len() as u8]);
                request.extend_from_slice(destination.host().as_bytes());
            }
        }
        request.extend_from_slice(&destination.port().to_be_bytes());
        upstream.write_all(&request).await?;
        let mut reply = [0; 4];
        upstream.read_exact(&mut reply).await?;
        if reply[..3] != [5, 0, 0] {
            return Err(io::Error::other("proxy_connect_failed"));
        }
        // BND.ADDR is the proxy's bound endpoint, not evidence of the resolved
        // destination. Never resolve the requested domain locally or retry it.
        let size = match reply[3] {
            1 => 4,
            3 => {
                let size = upstream.read_u8().await? as usize;
                if size == 0 {
                    return Err(io::Error::other("invalid_proxy_reply"));
                }
                size
            }
            4 => 16,
            _ => return Err(io::Error::other("invalid_proxy_reply")),
        };
        let mut bound = vec![0; size + 2];
        upstream.read_exact(&mut bound).await?;
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        Ok(upstream)
    }
}

struct Unreached<'a>(&'a AtomicBool);

impl Drop for Unreached<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// When the supervisor checks an external SOCKS5 proxy. Each check is a
/// connection the proxy can log, with the credentials readable on the local
/// link, so a working proxy is checked rarely: at start, after a connection
/// through it failed, when the person changes the Safe's network or starts an
/// agent, and otherwise every KEEPALIVE. A failed check is repeated after 4 s,
/// then twice as long each time, up to a minute. Nothing ever falls back to a
/// direct connection: connections keep going to the proxy or fail.
pub struct ProbeSchedule {
    ready: bool,
    refused: bool,
    // Checks in a row in which the proxy took the connection and sent nothing.
    silent: u8,
    next: Option<Instant>,
    retry: Duration,
}

impl Default for ProbeSchedule {
    fn default() -> Self {
        Self {
            ready: false,
            refused: false,
            silent: 0,
            next: None,
            retry: ProbeSchedule::FIRST_RETRY,
        }
    }
}

impl ProbeSchedule {
    /// Connections that fail through the proxy bring the next check forward,
    /// so this only refreshes the status of an idle Safe.
    pub const KEEPALIVE: Duration = Duration::from_secs(600);
    const FIRST_RETRY: Duration = Duration::from_secs(4);
    const LAST_RETRY: Duration = Duration::from_secs(60);
    /// A start waits this many silent checks, about 15 seconds, before it
    /// says the proxy does not answer: one slow answer is not yet a fault.
    const SILENT_CHECKS: u8 = 3;

    pub fn ready(&self) -> bool {
        self.ready
    }

    /// The last check reached the proxy, which refused its login.
    pub fn refused(&self) -> bool {
        self.refused
    }

    /// The proxy took the connection and never answered, check after check.
    pub fn silent(&self) -> bool {
        self.silent >= Self::SILENT_CHECKS
    }

    pub fn due(&self, now: Instant) -> bool {
        self.next.is_none_or(|next| now >= next)
    }

    /// Check at the next observation, as after a change by the person.
    pub fn recheck(&mut self) {
        *self = Self::default();
    }

    /// A connection through the proxy failed. A proxy already known to fail
    /// keeps its backoff, however many connections retry.
    pub fn failed(&mut self) {
        if self.ready {
            self.next = None;
        }
    }

    pub fn record(&mut self, ready: bool, now: Instant) {
        self.ready = ready;
        self.refused = false;
        self.silent = 0;
        if ready {
            self.retry = Self::FIRST_RETRY;
            self.next = Some(now + Self::KEEPALIVE);
        } else {
            self.next = Some(now + self.retry);
            self.retry = (self.retry * 2).min(Self::LAST_RETRY);
        }
    }

    /// A failed check in which the proxy answered and refused the login. It
    /// is retried like any failure, in case the proxy's accounts change.
    pub fn record_refused(&mut self, now: Instant) {
        self.record(false, now);
        self.refused = true;
    }

    /// A failed check in which the proxy accepted the connection but sent no
    /// answer. A transport change checks once and fails on that check, so
    /// `decisive` counts it as the whole answer.
    pub fn record_silent(&mut self, now: Instant, decisive: bool) {
        let silent = self.silent;
        self.record(false, now);
        self.silent = if decisive {
            Self::SILENT_CHECKS
        } else {
            silent.saturating_add(1)
        };
    }
}

/// The probe's reply when the proxy refused the configured user name and
/// password, or wanted a login that none was configured for. It has the
/// length of the ready reply, which the supervisor reads whole.
pub const LOGIN_REFUSED: &[u8; 15] = b"{\"auth\":false}\n";

/// The probe's reply when the proxy accepted the connection but did not
/// answer its greeting in time. Also the length of the ready reply.
pub const SILENT: &[u8; 15] = b"{\"quiet\":true}\n";

/// Whether a probe failed because the proxy refused its login.
pub fn refused_login(error: &io::Error) -> bool {
    matches!(
        error.to_string().as_str(),
        "proxy_authentication_failed" | "proxy_authentication_method_rejected"
    )
}

#[cfg(test)]
mod tests;

/// Check only the configured proxy greeting/authentication. No CONNECT command,
/// provider call, DNS lookup or external IP-check service is involved.
pub async fn probe(transport: &Transport) -> io::Result<()> {
    transport.validate().map_err(io::Error::other)?;
    let authentication = match transport {
        Transport::Socks5 { authentication, .. } => authentication
            .as_ref()
            .map(|value| (value.username.as_bytes(), value.password.as_bytes())),
        Transport::Tor {} => None,
    };
    // The supervisor answers an observation only after the check, and the
    // host waits four seconds for that answer.
    check(transport.endpoint(), authentication, Duration::from_secs(2)).await
}

async fn check(
    endpoint: SocketAddrV4,
    authentication: Option<(&[u8], &[u8])>,
    within: Duration,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + within;
    let mut stream = timeout_at(deadline, TcpStream::connect(endpoint))
        .await
        .map_err(|_| io::Error::other("proxy_probe_timeout"))??;
    // Connected, so a proxy that lets the deadline pass took the connection
    // and did not answer: a person can tell that from a proxy that is down.
    timeout_at(deadline, authenticate(&mut stream, authentication))
        .await
        .map_err(|_| io::Error::other("proxy_silent"))?
}

async fn authenticate(
    upstream: &mut TcpStream,
    authentication: Option<(&[u8], &[u8])>,
) -> io::Result<()> {
    let method = if authentication.is_some() { 2 } else { 0 };
    upstream.write_all(&[5, 1, method]).await?;
    let mut selected = [0; 2];
    upstream.read_exact(&mut selected).await?;
    if selected != [5, method] {
        return Err(io::Error::other("proxy_authentication_method_rejected"));
    }
    if let Some((username, password)) = authentication {
        let mut bytes = Zeroizing::new(Vec::with_capacity(3 + username.len() + password.len()));
        bytes.extend_from_slice(&[1, username.len() as u8]);
        bytes.extend_from_slice(username);
        bytes.push(password.len() as u8);
        bytes.extend_from_slice(password);
        upstream.write_all(&bytes).await?;
        drop(bytes);
        let mut reply = [0; 2];
        upstream.read_exact(&mut reply).await?;
        if reply != [1, 0] {
            return Err(io::Error::other("proxy_authentication_failed"));
        }
    }
    Ok(())
}
