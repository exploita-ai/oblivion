mod activation;

use oblivion_gateway::egress::{Credentials, Egress};
use std::{io, os::fd::FromRawFd, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixStream},
    signal::unix::{SignalKind, signal},
    time::timeout,
};
use zeroize::Zeroizing;

// Includes the bounded destination policy, supplied only on the private FD.
const FRAME_LIMIT: u64 = 128 * 1024;

fn main() {
    let result = activation::harden().and_then(|()| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(run())
    });
    if result.is_err() {
        eprintln!("oblivion-egress: service_failed");
        std::process::exit(1);
    }
}

async fn run() -> io::Result<()> {
    let control = unsafe { std::os::unix::net::UnixStream::from_raw_fd(3) };
    control.peer_addr()?;
    control.set_nonblocking(true)?;
    let listener = unsafe { std::net::TcpListener::from_raw_fd(4) };
    listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let mut control = BufReader::new(UnixStream::from_std(control)?);
    let mut bytes = Zeroizing::new(Vec::new());
    timeout(
        Duration::from_secs(5),
        (&mut control)
            .take(FRAME_LIMIT + 1)
            .read_until(b'\n', &mut bytes),
    )
    .await??;
    if bytes.len() as u64 > FRAME_LIMIT || !bytes.ends_with(b"\n") {
        return Err(io::Error::other("invalid_control"));
    }
    #[derive(serde::Deserialize)]
    #[serde(untagged, deny_unknown_fields)]
    enum Activation {
        Probe {
            probe: oblivion_transport::Transport,
        },
        Serve(Credentials),
    }
    let activation: Activation =
        serde_json::from_slice(&bytes).map_err(|_| io::Error::other("invalid_control"))?;
    let credentials = match activation {
        Activation::Probe { probe } => {
            match oblivion_gateway::egress::probe(&probe).await {
                Ok(()) => control.get_mut().write_all(b"{\"ready\":true}\n").await?,
                // The person can fix a refused login, so the supervisor
                // learns it; every other failure stays a plain failure.
                Err(error) if oblivion_gateway::egress::refused_login(&error) => {
                    control
                        .get_mut()
                        .write_all(oblivion_gateway::egress::LOGIN_REFUSED)
                        .await?;
                }
                // So is a proxy that took the connection and never answered.
                Err(error) if error.to_string() == "proxy_silent" => {
                    control
                        .get_mut()
                        .write_all(oblivion_gateway::egress::SILENT)
                        .await?;
                }
                Err(error) => return Err(error),
            }
            return Ok(());
        }
        Activation::Serve(credentials) => credentials,
    };
    drop(bytes);
    let egress = Arc::new(Egress::new(credentials).map_err(io::Error::other)?);
    let mut termination = signal(SignalKind::terminate())?;
    let mut interruption = signal(SignalKind::interrupt())?;
    // Validate listener placement before acknowledging startup.
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::other("loopback_required"));
    }
    control.get_mut().write_all(b"{\"ready\":true}\n").await?;
    let service = egress.clone().serve(listener);
    tokio::pin!(service);
    // The supervisor sends R to collect the destinations refused since its
    // last request, as one JSON line, and F to learn with 1 or 0 whether a
    // connection failed to reach the proxy. Any other byte or a closed
    // channel revokes.
    loop {
        tokio::select! {
            biased;
            request = control.read_u8() => {
                match request.ok() {
                    Some(b'R') => {
                        let mut reply = serde_json::to_vec(&egress.take_refused())?;
                        reply.push(b'\n');
                        control.get_mut().write_all(&reply).await?;
                    }
                    Some(b'F') => {
                        let reply = if egress.take_proxy_failed() { b"1" } else { b"0" };
                        control.get_mut().write_all(reply).await?;
                    }
                    _ => break,
                }
            },
            _ = termination.recv() => break,
            _ = interruption.recv() => break,
            result = &mut service => return result,
        }
    }
    egress.revoke();
    service.await
}
