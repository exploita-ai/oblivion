//! First boot is not an ordinary runtime. Its elevated worker issues the
//! fixed lifecycle sequence directly over the already provisioned transport.
use crate::{Error, Result, auth, bridge, config, private};
use oblivion_wire::control::{Operation, Request};
use oblivion_wire::control_client::{self, Framing};
use oblivion_wire::runtime_auth::Token;
use oblivion_wire::slot::Slot;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows_sys::core::GUID;

pub(crate) fn check_and_stop(
    vm: &GUID,
    token: &Token,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    finish(stop, deadline, |operation, deadline| {
        call(vm, token, stop, operation, deadline)
    })
}

fn finish(
    stop: &AtomicBool,
    deadline: Instant,
    mut request: impl FnMut(Operation, Instant) -> Result<String>,
) -> Result<()> {
    // Serial provisioning can finish before the relay starts listening. Only
    // the read-only status check may retry; never replay Lock or Shutdown.
    let ready = deadline.min(Instant::now() + Duration::from_secs(90));
    loop {
        let deadline = ready.min(Instant::now() + Duration::from_secs(3));
        match request(Operation::Status, deadline) {
            Ok(status) => {
                oblivion_wire::idle::View::<Slot>::decode_status(status.as_bytes())
                    .map_err(Error)?;
                break;
            }
            Err(Error(
                "runtime_control_unavailable" | "runtime_control_timeout" | "runtime_busy",
            )) => {
                check(stop, ready).map_err(|error| match error.kind() {
                    io::ErrorKind::TimedOut => Error(crate::failure::READY_TIMEOUT),
                    _ => Error("guest_control_cancelled"),
                })?;
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(error) => return Err(error),
        }
    }
    for operation in [Operation::Lock, Operation::ShutdownRuntime] {
        request(
            operation,
            deadline.min(Instant::now() + operation.response_budget()),
        )?;
    }
    Ok(())
}

fn call(
    vm: &GUID,
    token: &Token,
    stop: &AtomicBool,
    operation: Operation,
    deadline: Instant,
) -> Result<String> {
    let mut guest =
        bridge::connect_guest(vm, config::CONTROL_PORT, stop, deadline).map_err(transport)?;
    auth::authenticate(&mut guest, token, stop, deadline).map_err(transport)?;
    let mut stream = Stream {
        guest,
        stop,
        deadline,
    };
    let request = Request {
        expected_session: None,
        operation,
        secret_len: 0,
        session: None,
        slot: Slot::ZERO,
    };
    control_client::write_request(&mut stream, &request, &[], Framing::Native)
        .map_err(response_error)?;
    control_client::read_response(&mut stream, Framing::Native).map_err(response_error)
}

fn transport(error: Error) -> Error {
    match error.0 {
        "guest_control_unavailable" => Error("runtime_control_unavailable"),
        "guest_control_timeout" | "runtime_auth_timeout" => Error("runtime_control_timeout"),
        _ => error,
    }
}

fn response_error(error: control_client::Error) -> Error {
    match error {
        control_client::Error::Io(error) => Error(match error.kind() {
            io::ErrorKind::TimedOut => "runtime_control_timeout",
            io::ErrorKind::ConnectionAborted => "guest_control_cancelled",
            _ => "runtime_control_unavailable",
        }),
        control_client::Error::Rejected(code)
            if matches!(code.as_str(), "runtime_busy" | "controller_busy") =>
        {
            Error("runtime_busy")
        }
        _ => Error("runtime_control_rejected"),
    }
}

struct Stream<'a> {
    guest: bridge::Guest,
    stop: &'a AtomicBool,
    deadline: Instant,
}

impl Stream<'_> {
    fn retry<T>(
        &mut self,
        mut io: impl FnMut(&mut bridge::Guest) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            check(self.stop, self.deadline)?;
            match io(&mut self.guest) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => return result,
            }
        }
    }
}

impl Read for Stream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.retry(|guest| guest.read(buffer))
    }
}

impl Write for Stream<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.retry(|guest| guest.write(buffer))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.retry(Write::flush)
    }
}

fn check(stop: &AtomicBool, deadline: Instant) -> io::Result<()> {
    if stop.load(Ordering::Acquire) || private::drain_failed() {
        // read_exact/write_all retry Interrupted without checking cancellation.
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = r#"{"idle_lock":{"preferences":{"version":1,"safe_minutes":15,"host_minutes":30},"host":null,"safes":[],"last_error":null,"storage":"defaults","writable":false}}"#;

    #[test]
    fn first_boot_needs_valid_status_and_both_lifecycle_acknowledgements() {
        let stop = AtomicBool::new(false);
        for (invalid, failed, expected) in [
            (true, None, Err(Error("invalid_idle_status"))),
            (
                false,
                Some(Operation::Lock),
                Err(Error("runtime_control_timeout")),
            ),
            (
                false,
                Some(Operation::ShutdownRuntime),
                Err(Error("runtime_control_timeout")),
            ),
            (false, None, Ok(())),
        ] {
            let mut observed = vec![];
            let outcome = finish(
                &stop,
                Instant::now() + Duration::from_secs(1),
                |operation, _| {
                    observed.push(operation);
                    if Some(operation) == failed {
                        return Err(Error("runtime_control_timeout"));
                    }
                    Ok(match operation {
                        Operation::Status if invalid => "{}",
                        Operation::Status => STATUS,
                        _ => "",
                    }
                    .into())
                },
            );
            assert_eq!(outcome, expected);
            let allowed = [
                Operation::Status,
                Operation::Lock,
                Operation::ShutdownRuntime,
            ];
            let count = if invalid {
                1
            } else if failed == Some(Operation::Lock) {
                2
            } else {
                3
            };
            assert_eq!(observed, allowed[..count]);
        }
    }
}
