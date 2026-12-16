//! Proxy input shared by run, network changes and saved profiles.
use oblivion_transport::policy::Destination;
use oblivion_transport::{Authentication, Transport};
use std::io::Read;
use std::net::{SocketAddr, SocketAddrV4, ToSocketAddrs};
use zeroize::Zeroizing;

const PIPED_LIMIT: usize = 1024;

// These contain credentials: deliberately no Debug implementation.
pub enum Request {
    Ready(Transport),
    NeedsPassword(PasswordRequest),
    NeedsResolution(HostnameRequest),
}

pub struct PasswordRequest {
    endpoint: Endpoint,
    username: Zeroizing<String>,
    // --password-stdin: read the password from standard input, not a prompt.
    piped: bool,
}

pub struct HostnameRequest {
    endpoint: Destination,
    authentication: Option<Authentication>,
}

enum Endpoint {
    Ip(SocketAddrV4),
    Hostname(Destination),
}

impl PasswordRequest {
    /// A proxy name is looked up before its password is asked: a name that
    /// leads to no usable address costs no password entry.
    fn resolved(self) -> Result<Self, &'static str> {
        self.resolved_with(|host, port| (host, port).to_socket_addrs())
    }

    fn resolved_with<I: Iterator<Item = SocketAddr>>(
        self,
        lookup: impl FnOnce(&str, u16) -> std::io::Result<I>,
    ) -> Result<Self, &'static str> {
        let endpoint = match self.endpoint {
            Endpoint::Hostname(endpoint) => Endpoint::Ip(pin(&endpoint, lookup)?),
            endpoint => endpoint,
        };
        Ok(Self {
            endpoint,
            username: self.username,
            piped: self.piped,
        })
    }

    /// The OS frontend obtains a password privately, then completes the request.
    /// Prompting and terminal handling do not belong to the portable parser.
    pub fn complete(self, password: Zeroizing<String>) -> Result<Transport, &'static str> {
        let authentication = Authentication {
            username: self.username,
            password,
        };
        authentication.validate()?;
        let authentication = Some(authentication);
        match self.endpoint {
            Endpoint::Ip(endpoint) => Ok(Transport::Socks5 {
                endpoint,
                authentication,
            }),
            Endpoint::Hostname(endpoint) => HostnameRequest {
                endpoint,
                authentication,
            }
            .resolve(),
        }
    }
}

impl HostnameRequest {
    fn resolve(self) -> Result<Transport, &'static str> {
        self.resolve_with(|host, port| (host, port).to_socket_addrs())
    }

    fn resolve_with<I: Iterator<Item = SocketAddr>>(
        self,
        lookup: impl FnOnce(&str, u16) -> std::io::Result<I>,
    ) -> Result<Transport, &'static str> {
        Ok(Transport::Socks5 {
            endpoint: pin(&self.endpoint, lookup)?,
            authentication: self.authentication,
        })
    }
}

/// A proxy name has no IPv4 address: Oblivion reaches proxies over IPv4.
pub const NO_IPV4: &str = "This proxy name has no IPv4 address, and Oblivion reaches SOCKS5 proxies over IPv4. Nothing was changed. Give a proxy name or address that has an IPv4 address.";
/// A proxy name leads only to addresses a name may not use.
pub const NO_PUBLIC_IPV4: &str = "This proxy name leads only to a private, local or reserved address, and a proxy name must lead to a public one. Nothing was changed. For a proxy on your local network, give its address as a number, as in socks5h://192.168.1.20:1080.";
/// The lookup of a proxy name failed. A computer without IPv6 may answer
/// so for a name that has only IPv6 addresses, too (W-206).
pub const NOT_FOUND: &str = "Could not find an IPv4 address for this proxy name. Nothing was changed. Check the name and this computer's connection: a name with only IPv6 addresses cannot be used. Or give the proxy's IPv4 address as a number.";
/// A proxy name under a suffix kept for local or test use (W-206).
pub const RESERVED_NAME: &str = "This proxy name ends in a name kept for local networks or tests, such as .local, .lan, .invalid or .example, so it cannot lead to a proxy on the internet. Nothing was changed. For a proxy on your local network, give its address as a number, as in socks5h://192.168.1.20:1080.";

/// The public IPv4 address a proxy name leads to. Which addresses a name may
/// use is Destination's rule; this only says why none was found.
fn pin<I: Iterator<Item = SocketAddr>>(
    endpoint: &Destination,
    lookup: impl FnOnce(&str, u16) -> std::io::Result<I>,
) -> Result<SocketAddrV4, &'static str> {
    let port = endpoint.port();
    // An absolute lookup keeps the host resolver from appending search domains.
    let name = format!("{}.", endpoint.host());
    let answers = lookup(&name, port).map_err(|error| {
        // Windows answers WSANO_DATA for a name without an address of the
        // family it asked for, as for an IPv6-only name on an IPv4 network.
        if cfg!(windows) && error.raw_os_error() == Some(11004) {
            NO_IPV4
        } else {
            NOT_FOUND
        }
    })?;
    let mut ipv4 = false;
    for address in answers {
        if let SocketAddr::V4(address) = address {
            ipv4 = true;
            if Destination::new(&address.ip().to_string(), port).is_ok() {
                return Ok(SocketAddrV4::new(*address.ip(), port));
            }
        }
    }
    Err(if ipv4 { NO_PUBLIC_IPV4 } else { NO_IPV4 })
}

impl Endpoint {
    const INVALID: &str = "Proxy endpoint must be an IPv4 address or hostname and port";

    fn authority(value: &str) -> Result<Self, &'static str> {
        let (host, port) = value.split_once(':').ok_or(Self::INVALID)?;
        Self::parse(host, port)
    }

    fn parse(host: &str, port: &str) -> Result<Self, &'static str> {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Self::INVALID);
        }
        let port = port.parse::<u16>().map_err(|_| Self::INVALID)?;
        if let Ok(ip) = host.parse() {
            let endpoint = SocketAddrV4::new(ip, port);
            Transport::Socks5 {
                endpoint,
                authentication: None,
            }
            .validate()?;
            return Ok(Self::Ip(endpoint));
        }
        Ok(Self::Hostname(Destination::new(host, port).map_err(|error| {
            if error == "reserved_destination" {
                RESERVED_NAME
            } else {
                Self::INVALID
            }
        })?))
    }

    fn request(self, authentication: Option<Authentication>) -> Result<Request, &'static str> {
        if let Some(authentication) = &authentication {
            authentication.validate()?;
        }
        Ok(match self {
            Self::Ip(endpoint) => Request::Ready(Transport::Socks5 {
                endpoint,
                authentication,
            }),
            Self::Hostname(endpoint) => Request::NeedsResolution(HostnameRequest {
                endpoint,
                authentication,
            }),
        })
    }
}

pub fn complete(
    request: Request,
    runtime: &mut impl crate::run::Runtime,
) -> crate::controller::Result<Transport> {
    match request {
        Request::Ready(transport) => Ok(transport),
        Request::NeedsResolution(request) => Ok(request.resolve()?),
        Request::NeedsPassword(request) => {
            let request = request.resolved()?;
            let password = if request.piped {
                runtime.piped_password()?
            } else {
                runtime.password("Proxy password")?
            };
            let password =
                std::str::from_utf8(&password).map_err(|_| "invalid_proxy_authentication")?;
            Ok(request.complete(Zeroizing::new(password.to_owned()))?)
        }
    }
}

/// Text that is not a proxy address in any form Oblivion reads.
pub const INVALID_ENDPOINT: &str = "This is not a proxy address. Nothing was changed. Type it as socks5h://HOST:PORT, socks5h://USER@HOST:PORT for a proxy with a password, or HOST:PORT:USER:PASS.";
/// Nothing typed at the hidden proxy prompt.
pub const EMPTY_ENDPOINT: &str = "No proxy address was entered. Nothing was changed. Type it as socks5h://HOST:PORT, or socks5h://USER@HOST:PORT for a proxy with a password.";

pub fn read_hidden(runtime: &mut impl crate::run::Runtime) -> crate::controller::Result<Transport> {
    let entered = match runtime.password("SOCKS5 endpoint (hidden)") {
        // The prompt is a password prompt, but what was missing is an address.
        Err(error) if error.to_string() == "Password is empty" => {
            return Err(EMPTY_ENDPOINT.into());
        }
        entered => entered?,
    };
    let request = parse(std::str::from_utf8(&entered).map_err(|_| "invalid_proxy_url")?)?;
    drop(entered);
    complete(request, runtime)
}

/// A proxy given in a command's arguments. Other programs on the computer can
/// read those arguments, so a password there is refused.
pub fn argument(url: &str) -> Result<Request, &'static str> {
    match parse(url)? {
        Request::Ready(Transport::Socks5 {
            authentication: Some(_),
            ..
        })
        | Request::NeedsResolution(HostnameRequest {
            authentication: Some(_),
            ..
        }) => Err(
            "A proxy password in the command can be read by other programs on this computer. Give only the username, as in socks5h://USER@HOST:PORT, and type the password when asked or pipe it with --password-stdin.",
        ),
        request => Ok(request),
    }
}

/// --password-stdin: only a proxy username without its password asks for one.
pub fn from_stdin(request: Option<Request>) -> Result<Request, &'static str> {
    match request {
        Some(Request::NeedsPassword(request)) => Ok(Request::NeedsPassword(PasswordRequest {
            piped: true,
            ..request
        })),
        _ => Err(
            "Use --password-stdin with a proxy username and no password, as in -x socks5h://USER@HOST:PORT",
        ),
    }
}

/// The password piped with --password-stdin: all of standard input without one
/// final line break, as echo or a file adds.
pub(crate) fn read_piped(input: impl Read) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut password = Zeroizing::new(Vec::with_capacity(PIPED_LIMIT + 1));
    input
        .take(PIPED_LIMIT as u64 + 1)
        .read_to_end(&mut password)
        .map_err(|_| "Could not read the proxy password from standard input")?;
    if password.len() > PIPED_LIMIT {
        return Err("The proxy password on standard input is too long");
    }
    if password.last() == Some(&b'\n') {
        password.pop();
        if password.last() == Some(&b'\r') {
            password.pop();
        }
    }
    if password.is_empty() {
        return Err("No proxy password on standard input");
    }
    Ok(password)
}

pub fn parse(url: &str) -> Result<Request, &'static str> {
    let Some(value) = url
        .strip_prefix("socks5h://")
        .or_else(|| url.strip_prefix("socks5://"))
    else {
        if url.contains("://") {
            return Err(
                "Oblivion uses SOCKS5 proxies only. Write it as socks5h://[USER@]HOST:PORT",
            );
        }
        let mut parts = url.splitn(4, ':');
        let host = parts.next().ok_or(INVALID_ENDPOINT)?;
        let port = parts.next().ok_or(INVALID_ENDPOINT)?;
        // Provider strings carry literal credentials. Only URI userinfo is decoded.
        let authentication = match (parts.next(), parts.next()) {
            (None, None) => None,
            (Some(username), Some(password)) => Some(Authentication {
                username: Zeroizing::new(username.to_owned()),
                password: Zeroizing::new(password.to_owned()),
            }),
            _ => return Err(INVALID_ENDPOINT),
        };
        return Endpoint::parse(host, port)?.request(authentication);
    };
    let Some((credentials, address)) = value.rsplit_once('@') else {
        return Endpoint::authority(value)?.request(None);
    };
    let endpoint = Endpoint::authority(address)?;
    let Some((user, pass)) = credentials.split_once(':') else {
        return Ok(Request::NeedsPassword(PasswordRequest {
            endpoint,
            username: decode(credentials)?,
            piped: false,
        }));
    };
    endpoint.request(Some(Authentication {
        username: decode(user)?,
        password: decode(pass)?,
    }))
}

fn decode(value: &str) -> Result<Zeroizing<String>, &'static str> {
    let mut bytes = Zeroizing::new(Vec::new());
    let mut input = value.bytes();
    while let Some(byte) = input.next() {
        if byte != b'%' {
            bytes.push(byte);
            continue;
        }
        let digit = |byte: u8| {
            (byte as char)
                .to_digit(16)
                .map(|n| n as u8)
                .ok_or("Invalid proxy URL encoding")
        };
        bytes.push(
            digit(input.next().ok_or("Invalid proxy URL encoding")?)? * 16
                + digit(input.next().ok_or("Invalid proxy URL encoding")?)?,
        );
    }
    std::str::from_utf8(&bytes)
        .map(|value| Zeroizing::new(value.to_owned()))
        .map_err(|_| "Invalid proxy URL encoding")
}

#[cfg(test)]
mod tests {
    use super::{NO_IPV4, NO_PUBLIC_IPV4, NOT_FOUND, RESERVED_NAME, Request, parse, read_piped};
    use oblivion_transport::Transport;
    use std::net::SocketAddr;

    #[test]
    fn a_reserved_proxy_name_is_named_as_such() {
        // It is a hostname and port, so the generic sentence would be wrong (W-206).
        for value in ["socks5h://nonexistent-host.invalid:1080", "proxy.lan:1080:user:pass"] {
            assert_eq!(parse(value).err().map(|error| error.to_string()), Some(RESERVED_NAME.into()), "{value}");
        }
        assert_eq!(
            parse("socks5h://bad_host.com:1080").err().map(|error| error.to_string()),
            Some("Proxy endpoint must be an IPv4 address or hostname and port".into())
        );
    }

    #[test]
    fn provider_entry_resolves_only_the_proxy_and_pins_a_public_ipv4() {
        let Request::NeedsResolution(request) =
            parse("Proxy.Example.COM.:5000:fixture-user:p%40ss:word@").unwrap()
        else {
            panic!("expected hostname resolution");
        };
        let answers = [
            "[::1]:5000",
            "169.254.169.254:5000",
            "192.168.1.2:5000",
            "93.184.216.34:5000",
        ]
        .map(|address| address.parse::<SocketAddr>().unwrap());
        let transport = request
            .resolve_with(|host, port| {
                assert_eq!((host, port), ("proxy.example.com.", 5000));
                Ok(answers.into_iter())
            })
            .unwrap();
        let Transport::Socks5 {
            endpoint,
            authentication,
        } = transport
        else {
            panic!()
        };
        assert_eq!(endpoint.to_string(), "93.184.216.34:5000");
        let authentication = authentication.unwrap();
        assert_eq!(authentication.username.as_str(), "fixture-user");
        assert_eq!(authentication.password.as_str(), "p%40ss:word@");
    }

    #[test]
    fn a_piped_password_loses_only_its_final_line_break() {
        for (input, password) in [
            (b"fixture-pass".as_slice(), b"fixture-pass".as_slice()),
            (b"fixture-pass\n", b"fixture-pass"),
            (b"fixture-pass\r\n", b"fixture-pass"),
            (b" fixture pass \n\n", b" fixture pass \n"),
        ] {
            assert_eq!(read_piped(input).unwrap().as_slice(), password);
        }
        for input in [b"".as_slice(), b"\n", b"\r\n"] {
            assert_eq!(
                read_piped(input).err(),
                Some("No proxy password on standard input")
            );
        }
        assert!(read_piped([b'p'; 1024].as_slice()).is_ok());
        assert_eq!(
            read_piped([b'p'; 1025].as_slice()).err(),
            Some("The proxy password on standard input is too long")
        );
    }

    #[test]
    fn a_proxy_name_is_checked_before_its_password_is_asked() {
        let request = || match parse("socks5h://fixture-user@proxy.example.com:5000").unwrap() {
            Request::NeedsPassword(request) => request,
            _ => panic!("expected a password request"),
        };
        let private = "192.168.1.182:5000".parse().unwrap();
        assert_eq!(
            request()
                .resolved_with(|_, _| Ok(std::iter::once(private)))
                .err(),
            Some(NO_PUBLIC_IPV4)
        );
        let public = "93.184.216.34:5000".parse().unwrap();
        let resolved = request()
            .resolved_with(|host, _| {
                assert_eq!(host, "proxy.example.com.");
                Ok(std::iter::once(public))
            })
            .unwrap();
        // The password completes the pinned address without a second lookup.
        let Transport::Socks5 {
            endpoint,
            authentication,
        } = resolved
            .complete(zeroize::Zeroizing::new("fixture-pass".into()))
            .unwrap()
        else {
            panic!("expected a SOCKS5 transport")
        };
        assert_eq!(endpoint.to_string(), "93.184.216.34:5000");
        assert_eq!(authentication.unwrap().password.as_str(), "fixture-pass");
    }

    #[test]
    fn hostname_resolution_rejects_private_answers_and_hides_resolver_errors() {
        let hostname =
            || match parse("socks5h://fixture-user:fixture-pass@proxy.example.com:5000").unwrap() {
                Request::NeedsResolution(request) => request,
                _ => panic!("expected hostname resolution"),
            };
        let answer = "10.88.0.2:5000".parse().unwrap();
        assert_eq!(
            hostname()
                .resolve_with(|_, _| Ok(std::iter::once(answer)))
                .err(),
            Some(NO_PUBLIC_IPV4),
        );
        // A name with IPv6 addresses only, or none, is not a private name.
        let ipv6 = "[2001:4860:4860::8888]:5000".parse().unwrap();
        assert_eq!(
            hostname()
                .resolve_with(|_, _| Ok(std::iter::once(ipv6)))
                .err(),
            Some(NO_IPV4)
        );
        assert_eq!(
            hostname().resolve_with(|_, _| Ok(std::iter::empty())).err(),
            Some(NO_IPV4)
        );
        assert_eq!(
            hostname()
                .resolve_with::<std::iter::Empty<SocketAddr>>(|_, _| {
                    Err(std::io::Error::other("resolver included proxy.example.com"))
                })
                .err(),
            Some(NOT_FOUND),
        );
        assert!(matches!(
            parse("socks5://fixture-user@proxy.example.com:5000"),
            Ok(Request::NeedsPassword(_))
        ));
        for invalid in [
            "proxy.example.com:0:user:pass",
            "proxy.example.com:5000:user",
            "proxy.example.com:5000:user:",
            "proxy.example.com:5000::pass",
            "proxy..example.com:5000:user:pass",
        ] {
            assert!(parse(invalid).is_err());
        }
        for other in [
            "http://proxy.example.com:8080",
            "https://user@proxy.example.com:443",
        ] {
            assert_eq!(
                parse(other).err(),
                Some("Oblivion uses SOCKS5 proxies only. Write it as socks5h://[USER@]HOST:PORT")
            );
        }
    }
}
