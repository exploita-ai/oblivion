pub mod egress;
pub mod policy;
pub mod proxy_profiles;
pub mod rules;

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4};
use zeroize::Zeroizing;

// This type contains secrets: deliberately no Debug implementation. Only the
// trusted host and gateway receive it; manager status uses Metadata instead.
#[derive(Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Transport {
    Tor {},
    Socks5 {
        endpoint: SocketAddrV4,
        authentication: Option<Authentication>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authentication {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

impl Authentication {
    pub fn validate(&self) -> Result<(), &'static str> {
        for secret in [&self.username, &self.password] {
            if !(1..=255).contains(&secret.len()) || secret.chars().any(char::is_control) {
                return Err("invalid_proxy_authentication");
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Metadata {
    Tor {},
    Socks5 {
        endpoint: SocketAddrV4,
        authenticated: bool,
    },
}

impl Default for Transport {
    fn default() -> Self {
        Self::Tor {}
    }
}

impl Transport {
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Self::Socks5 {
            endpoint,
            authentication,
        } = self
        {
            // The gateway receives a pinned IPv4 endpoint. It cannot target
            // multicast or an unspecified address, nor Oblivion's own networks.
            let octets = endpoint.ip().octets();
            if endpoint.port() == 0 || octets[0] == 0 || octets[0] >= 224 {
                return Err("invalid_proxy_endpoint");
            }
            // From the gateway, 127.0.0.0/8 is the gateway itself with its own
            // Tor. 10.0.2.0/24 is QEMU user networking inside the controller,
            // where 10.0.2.2 is the controller, not the person's computer; the
            // Linux controller's own uplink uses the same range. 10.88.0.0/30
            // and 10.89.0.0/30 link a Safe and OnionShare to their gateways.
            if octets[0] == 127
                || octets[..3] == [10, 0, 2]
                || (matches!(octets[..3], [10, 88, 0] | [10, 89, 0]) && octets[3] < 4)
            {
                return Err("internal_proxy_endpoint");
            }
            if let Some(authentication) = authentication {
                authentication.validate()?;
            }
        }
        Ok(())
    }

    pub fn metadata(&self) -> Metadata {
        match self {
            Self::Tor {} => Metadata::Tor {},
            Self::Socks5 {
                endpoint,
                authentication,
            } => Metadata::Socks5 {
                endpoint: *endpoint,
                authenticated: authentication.is_some(),
            },
        }
    }

    pub fn endpoint(&self) -> SocketAddrV4 {
        match self {
            Self::Tor {} => SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9050),
            Self::Socks5 { endpoint, .. } => *endpoint,
        }
    }
}
