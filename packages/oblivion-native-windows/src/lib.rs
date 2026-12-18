//! Headless Windows HCS backend. Platform I/O is separate from the secret-free
//! configuration model; ordinary control keeps the existing private wire.
use std::fmt;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Error(pub &'static str);

impl fmt::Display for Error {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.0)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

pub mod auth;
#[cfg(windows)]
pub mod bridge;
pub mod broker;
#[cfg(windows)]
pub mod broker_pipe;
#[cfg(windows)]
pub mod bundle;
#[cfg(windows)]
pub mod client;
#[cfg(windows)]
mod clients;
pub mod config;
pub mod disk;
pub mod failure;
#[cfg(windows)]
pub mod files;
#[cfg(windows)]
pub mod hcs;
pub mod hcs_model;
pub mod installation;
#[cfg(windows)]
mod initialization;
#[cfg(windows)]
pub mod lifetime;
#[cfg(windows)]
pub mod network;
pub mod network_model;
#[cfg(windows)]
mod picker;
pub mod prerequisites;
#[cfg(windows)]
pub mod private;
#[cfg(all(windows, test))]
mod published_source_tests;
pub mod resources;
#[cfg(windows)]
pub mod runtime;
#[cfg(windows)]
pub mod scm;
#[cfg(windows)]
pub mod security;
pub mod setup;
#[cfg(windows)]
pub mod supervisor;
#[cfg(any(windows, test))]
pub mod user_command;
pub mod vhdx;
