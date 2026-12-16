//! Unix stream ownership for the shared Share engine. The native launcher and
//! Windows entrypoint consume the same parser, review and container workflow.
use oblivion_cli::controller::{Call, Controller};
use oblivion_cli::share::io::{Attachment, Lease, Native, REVIEW_LINE_LIMIT};
use oblivion_host::{autolock::Opening, control, scope};
use oblivion_transfer::channel::Channel;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub fn run(command: oblivion_cli::share::Command) -> control::Result<i32> {
    oblivion_cli::share::run(
        &mut super::UnixRuntime::new(),
        command,
        &mut io::stdout(),
        &mut super::messages(),
    )
}

pub struct ShareAttachment {
    channel: Option<Channel>,
    lease: Option<UnixStream>,
    client: String,
}
impl Attachment for ShareAttachment {
    type Stream = Channel;
    fn stream(&mut self) -> &mut Channel {
        self.channel.as_mut().expect("open Share attachment")
    }
    fn client_id(&self) -> &str {
        &self.client
    }
    fn close(&mut self) -> io::Result<()> {
        drop(self.channel.take());
        drop(self.lease.take());
        Ok(())
    }
}

pub struct ExportLease {
    signal: Option<UnixStream>,
    lease: Option<UnixStream>,
    stop: Option<crate::file_commands::StopSignals>,
    stopped: bool,
}
impl Lease for ExportLease {
    fn stop_on_interrupt(&mut self) -> io::Result<()> {
        if self.stop.is_none() {
            self.stop = Some(crate::file_commands::StopSignals::install()?);
        }
        Ok(())
    }
    fn interrupted(&self) -> bool {
        self.stopped || self.stop.as_ref().is_some_and(|stop| stop.requested())
    }
    fn check(&mut self) -> io::Result<()> {
        let mut watched = libc::pollfd {
            fd: self
                .signal
                .as_ref()
                .ok_or_else(|| io::Error::other("share_export_revoked"))?
                .as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut watched, 1, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if watched.revents != 0 {
            return Err(io::Error::other("share_export_revoked"));
        }
        Ok(())
    }
    fn close(&mut self) -> io::Result<()> {
        if let Some(stop) = self.stop.take() {
            self.stopped |= stop.restore();
        }
        // Shutdown also revokes descriptors copied into the source watches.
        if let Some(signal) = self.signal.take() {
            let _ = signal.shutdown(std::net::Shutdown::Both);
        }
        drop(self.lease.take());
        Ok(())
    }
}

impl Drop for ExportLease {
    fn drop(&mut self) {
        // A source watch owns a cloned descriptor. Closing only this object's
        // originals would leave that authorization connection alive.
        let _ = Lease::close(self);
    }
}

impl Native for super::UnixRuntime {
    type Attachment = ShareAttachment;
    type ExportLease = ExportLease;

    fn review_share(&mut self) -> control::Result<Option<String>> {
        let mut tty = OpenOptions::new()
            .read(true)
            .open("/dev/tty")
            .map_err(|_| "Share review requires an interactive terminal")?;
        let mut mode = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(tty.as_raw_fd(), mode.as_mut_ptr()) } != 0
            || unsafe { mode.assume_init() }.c_lflag & libc::ICANON == 0
        {
            return Err("Share review requires line-oriented terminal input".into());
        }
        let mut activity = oblivion_host::activity::Reporter::current_host()?;
        let mut buffer = [0; REVIEW_LINE_LIMIT + 2];
        let count = loop {
            match tty.read(&mut buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if count > 0 {
            if let Some(activity) = &mut activity {
                activity.touch(Instant::now());
            }
        }
        let bytes = &buffer[..count];
        let line = bytes.strip_suffix(b"\r\n").or_else(|| bytes.strip_suffix(b"\n"));
        if line.map_or(bytes.len(), <[u8]>::len) > REVIEW_LINE_LIMIT {
            if unsafe { libc::tcflush(tty.as_raw_fd(), libc::TCIFLUSH) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            return Err("Share review command is too long".into());
        }
        let Some(line) = line else { return Ok(None) };
        if line.iter().any(|byte| matches!(byte, 3 | 4 | 26)) {
            return Ok(None);
        }
        Ok(Some(
            std::str::from_utf8(line)
                .map_err(|_| "Invalid Share review command encoding")?
                .to_owned(),
        ))
    }

    fn lease_share_export(&mut self, export: &str) -> control::Result<ExportLease> {
        let (signal, lease, _) =
            scope::within(Default::default(), || control::attach_export(export))?;
        Ok(ExportLease {
            signal: Some(signal),
            lease: Some(lease),
            stop: None,
            stopped: false,
        })
    }
    fn attach_share_source(
        &mut self,
        opening: &Opening,
        lease: &mut ExportLease,
    ) -> control::Result<ShareAttachment> {
        lease.check()?;
        let mut attachment = attach("share-attach", opening)?;
        attachment.stream().watch(OwnedFd::from(
            lease
                .signal
                .as_ref()
                .ok_or("share_export_revoked")?
                .try_clone()?,
        ));
        if let Some(stop) = &lease.stop {
            attachment.stream().watch(stop.watch()?);
        }
        Ok(attachment)
    }
    fn attach_share_import(&mut self, opening: &Opening) -> control::Result<ShareAttachment> {
        attach("share-import-attach", opening)
    }
    fn cleanup(&mut self, call: Call<'_, scope::Slot>) -> control::Result<String> {
        control::Client::new().request(call)
    }
}

fn attach(operation: &str, opening: &Opening) -> control::Result<ShareAttachment> {
    scope::within(opening.slot, || {
        let (connection, lease, client) = control::attach_client(operation, &opening.safe_id)?;
        let channel = Channel::new(
            File::from(OwnedFd::from(connection)),
            Duration::from_secs(3600),
        )?;
        Ok(ShareAttachment {
            channel: Some(channel),
            lease: Some(lease),
            client,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::ExportLease;
    use oblivion_cli::share::io::Lease;
    use oblivion_transfer::channel::Channel;
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    #[test]
    fn dropping_export_owner_revokes_source_watches_that_retain_signal_descriptors() {
        let (signal, mut peer) = UnixStream::pair().unwrap();
        let watch = OwnedFd::from(signal.try_clone().unwrap());
        let lease = ExportLease {
            lease: Some(signal.try_clone().unwrap()),
            signal: Some(signal),
            stop: None,
            stopped: false,
        };
        let (data, _source) = UnixStream::pair().unwrap();
        let mut channel =
            Channel::new(File::from(OwnedFd::from(data)), Duration::from_secs(2)).unwrap();
        channel.watch(watch);
        assert!(channel.check().is_ok());
        drop(lease);
        assert!(channel.check().is_err());
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn ctrl_c_after_the_last_prompt_stops_the_share_copy_and_is_remembered() {
        let _turn = crate::file_commands::SIGNAL_TESTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Another test in this process may have left its own handler: the
        // lease must put back whatever was there, not assume the default.
        let earlier = unsafe { libc::signal(libc::SIGINT, libc::SIG_DFL) };
        unsafe { libc::signal(libc::SIGINT, earlier) };
        let (signal, _peer) = UnixStream::pair().unwrap();
        let mut lease = ExportLease {
            lease: Some(signal.try_clone().unwrap()),
            signal: Some(signal),
            stop: None,
            stopped: false,
        };
        assert!(!lease.interrupted());
        lease.stop_on_interrupt().unwrap();
        let (data, _source) = UnixStream::pair().unwrap();
        let mut channel =
            Channel::new(File::from(OwnedFd::from(data)), Duration::from_secs(2)).unwrap();
        channel.watch(lease.stop.as_ref().unwrap().watch().unwrap());
        assert!(channel.check().is_ok());
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        assert!(lease.interrupted());
        assert!(channel.check().is_err());
        lease.close().unwrap();
        assert!(lease.interrupted());
        let current = unsafe { libc::signal(libc::SIGINT, earlier) };
        assert_eq!(current, earlier);
    }
}
