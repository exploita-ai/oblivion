use oblivion_host::control;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;

pub(super) fn confirm(word: &str) -> control::Result<bool> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            format!("Run this command in a terminal: it asks you to type {word} to confirm.")
        })?;
    let mut saved = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut saved) } != 0 {
        return Err(format!(
            "Run this command in a terminal: it asks you to type {word} to confirm."
        )
        .into());
    }
    // Key by key, as for passwords: Ctrl-C goes back like Enter, so a
    // command that has begun its work can undo it instead of being stopped.
    let mut keys = saved;
    keys.c_lflag &= !(libc::ECHO | libc::ISIG | libc::ICANON | libc::IEXTEN);
    keys.c_cc[libc::VMIN] = 1;
    keys.c_cc[libc::VTIME] = 0;
    if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSAFLUSH, &keys) } != 0 {
        return Err(format!(
            "Run this command in a terminal: it asks you to type {word} to confirm."
        )
        .into());
    }
    let mut answer = Vec::new();
    let result = (|| -> control::Result<bool> {
        write!(tty, "Type {word} to confirm, or press Enter to go back: ")?;
        tty.flush()?;
        let mut byte = [0];
        loop {
            tty.read_exact(&mut byte)?;
            let mut echo = Vec::new();
            let step = confirm_key(&mut answer, byte[0], &mut echo)?;
            tty.write_all(&echo)?;
            tty.flush()?;
            if let Some(confirmed) = step {
                return Ok(confirmed && answer == word.as_bytes());
            }
        }
    })();
    unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSAFLUSH, &saved) };
    writeln!(tty)?;
    result
}

/// One key of a typed confirmation, and what to show for it. Some(true) once
/// Enter ends it, Some(false) when Ctrl-C, Ctrl-D or Ctrl-Z go back.
fn confirm_key(answer: &mut Vec<u8>, key: u8, echo: &mut Vec<u8>) -> control::Result<Option<bool>> {
    match key {
        b'\r' | b'\n' => return Ok(Some(true)),
        3 | 4 | 26 => return Ok(Some(false)),
        8 | 127 => {
            if !answer.is_empty() {
                while answer.pop().is_some_and(|byte| byte & 0xc0 == 0x80) {}
                echo.extend_from_slice(b"\x08 \x08");
            }
        }
        21 => {
            while !answer.is_empty() {
                while answer.pop().is_some_and(|byte| byte & 0xc0 == 0x80) {}
                echo.extend_from_slice(b"\x08 \x08");
            }
        }
        _ if key < 0x20 => {}
        _ if answer.len() >= 64 => {
            return Err("That answer is too long. Nothing was changed.".into());
        }
        _ => {
            answer.push(key);
            echo.push(key);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::confirm_key;

    fn typed(keys: &[u8]) -> (Option<bool>, Vec<u8>, Vec<u8>) {
        let (mut answer, mut echo) = (Vec::new(), Vec::new());
        for key in keys {
            if let Some(done) = confirm_key(&mut answer, *key, &mut echo).unwrap() {
                return (Some(done), answer, echo);
            }
        }
        (None, answer, echo)
    }

    #[test]
    fn ctrl_c_at_a_confirmation_goes_back_like_enter() {
        for key in [3, 4, 26] {
            assert_eq!(typed(&[b'I', b'M', key]).0, Some(false));
        }
        let (done, answer, echo) = typed(b"IMPORT\r");
        assert_eq!(
            (done, answer.as_slice(), echo.as_slice()),
            (Some(true), b"IMPORT".as_slice(), b"IMPORT".as_slice())
        );
    }

    #[test]
    fn backspace_and_ctrl_u_edit_what_was_typed() {
        let (done, answer, _) = typed(b"IMPX\x7fORT\n");
        assert_eq!(
            (done, answer.as_slice()),
            (Some(true), b"IMPORT".as_slice())
        );
        let (done, answer, echo) = typed(b"NO\x15IMPORT\r");
        assert_eq!(
            (done, answer.as_slice()),
            (Some(true), b"IMPORT".as_slice())
        );
        assert!(echo.starts_with(b"NO\x08 \x08\x08 \x08IMPORT"));
        assert!(confirm_key(&mut vec![b'a'; 64], b'b', &mut Vec::new()).is_err());
    }
}
