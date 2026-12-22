//! A terminal line that shows a long start is still working.
//!
//! Copying a release and booting the runtime take seconds without output, so
//! a person cannot tell a slow start from a stuck one. The line turns, counts
//! seconds and is erased when the step ends. Start it only after any prompt or
//! warning of the step: it rewrites its own line and owns standard error until
//! dropped. Off a terminal it prints nothing, so logs keep the plain messages.
use std::io::{IsTerminal, Write};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(super) struct Progress {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Progress {
    /// Seconds are counted from `since`, so a line that starts late still
    /// shows the whole wait.
    pub(super) fn start(text: &'static str, since: Instant) -> Self {
        if !std::io::stderr().is_terminal() {
            return Self { stop: None, thread: None };
        }
        let (stop, stopped) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            // The manager's busy modal turns the same way.
            const FRAMES: [&str; 4] = ["|", "/", "−", "\\"];
            let mut frame = 0;
            loop {
                let mut error = std::io::stderr().lock();
                let _ = write!(error, "\r\x1b[2K{} {text} {}s", FRAMES[frame], since.elapsed().as_secs());
                let _ = error.flush();
                drop(error);
                frame = (frame + 1) % FRAMES.len();
                if !matches!(stopped.recv_timeout(Duration::from_millis(250)), Err(RecvTimeoutError::Timeout)) {
                    break;
                }
            }
            let _ = write!(std::io::stderr().lock(), "\r\x1b[2K");
        });
        Self { stop: Some(stop), thread: Some(thread) }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_ends_as_soon_as_its_step_does() {
        let started = Instant::now();
        drop(Progress::start("Setting up", Instant::now()));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
