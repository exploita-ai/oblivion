//! The physical screen is owned by Oblivion. Agent VT operations only affect the inset.
use super::{Screen, parser};
use oblivion_wire::{agent::Size, terminal_guard::Guard};
use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::{Duration, Instant};

const CLEAR_INPUT_MODES: &str = "\x1b[?1l\x1b>\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?2004l\x1b[0 q";

pub fn guest_size(size: Size) -> Size {
    Size {
        rows: size.rows.saturating_sub(2).max(1),
        cols: size.cols,
    }
}

pub struct Chrome {
    agent: Option<&'static str>,
    /// The full Safe ID, to name it in a command after the agent closed.
    safe_id: Option<String>,
    /// The Safe as commands show it; the hint after an exit names it.
    safe_name: Option<String>,
    screen: Screen,
    guard: Guard,
    physical: Size,
    heading: String,
    rows: Vec<String>,
    cursor: Option<(u16, u16)>,
    input_modes: String,
    inline_output: Option<Vec<u8>>,
    active: bool,
    dirty: bool,
    painted_at: Option<Instant>,
    /// The platform reads F6 as the key that leaves the Safe.
    leave: bool,
}

impl Chrome {
    /// Name F6 in the key bar, where the platform keeps it to leave the Safe.
    pub fn leaving(mut self) -> Self {
        self.leave = true;
        self
    }

    /// Name the Safe as commands show it, instead of its ID: in the heading
    /// (L-302) and in what is said after the agent exits.
    pub fn named(mut self, name: Option<&str>) -> Self {
        if let Some(name) = name {
            let label = self.agent.unwrap_or("Workspace");
            self.heading = format!(" OBLIVION  |  {name}  |  {label}");
        }
        self.safe_name = name.map(str::to_owned);
        self
    }

    pub fn new(physical: Size, safe: &str, agent: &str) -> Self {
        let agent = match agent {
            "codex" => Some("Codex"),
            "claude" => Some("Claude"),
            "opencode2" => Some("OpenCode"),
            _ => None,
        };
        let label = agent.unwrap_or("Workspace");
        let safe_id = (safe.len() == 32 && safe.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| safe.to_ascii_lowercase());
        let safe: String = safe
            .chars()
            .take(8)
            .filter(char::is_ascii_hexdigit)
            .collect();
        let size = guest_size(physical);
        let mut screen = parser(size.rows, size.cols);
        screen.enable_synchronized_output();
        Self {
            agent,
            safe_id,
            safe_name: None,
            screen,
            guard: Guard::virtual_viewport(),
            physical,
            heading: format!(" OBLIVION  |  Safe {safe}  |  {label}"),
            rows: Vec::new(),
            cursor: None,
            input_modes: String::new(),
            inline_output: Some(Vec::new()),
            active: false,
            dirty: true,
            painted_at: None,
            leave: false,
        }
    }

    pub fn process(&mut self, bytes: &[u8]) {
        let bytes = self.guard.filter(bytes);
        if !bytes.is_empty() {
            if let Some(mut inline) = self.inline_output.take() {
                if append_inline(&bytes, &mut inline) {
                    keep_last_lines(&mut inline, INLINE_LIMIT);
                    self.inline_output = Some(inline);
                }
            }
            self.screen.process(&bytes);
            self.dirty = true;
        }
    }

    pub fn write_replies(&mut self, output: &mut impl Write) -> io::Result<()> {
        self.screen.write_replies(output)
    }

    pub fn user_input(&mut self) {
        self.inline_output = None;
    }

    pub fn mouse_utf8(&self) -> bool {
        self.screen.parser.screen().mouse_protocol_encoding() == vt100::MouseProtocolEncoding::Utf8
    }

    pub fn resize(&mut self, physical: Size) {
        self.physical = physical;
        let size = guest_size(physical);
        self.screen.resize(size.rows, size.cols);
        self.rows.clear();
        self.dirty = true;
    }

    pub fn has_pending_frame(&self) -> bool {
        self.dirty
    }

    pub fn paint(&mut self, output: &mut impl Write, now: Instant) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let full = self.rows.is_empty();
        if self.active
            && !full
            && (self.screen.parser.callbacks().synchronized(now)
                || self.painted_at.is_some_and(|last| {
                    now.saturating_duration_since(last) < Duration::from_millis(16)
                }))
        {
            return Ok(());
        }
        let mut frame = String::new();
        if !self.active {
            // Set active before writing so cleanup also covers a partial write.
            self.active = true;
            frame.push_str("\x1b[?1049h\x1b[?6l\x1b[r\x1b[?7l\x1b[?25l");
        }
        if full {
            frame.push_str("\x1b[0m\x1b[2J");
            bar(
                &mut frame,
                1,
                self.physical.cols,
                &self.heading,
                "\x1b[1;37;48;2;133;26;26m",
            );
            if self.physical.rows >= 2 {
                bar(
                    &mut frame,
                    self.physical.rows,
                    self.physical.cols,
                    if self.leave {
                        " F6 Leave Safe  |  F7 Files  |  F9 Network"
                    } else {
                        " F7 Files  |  F9 Network"
                    },
                    "\x1b[37;48;2;42;44;52m",
                );
            }
            self.cursor = None;
        }
        let screen = self.screen.parser.screen();
        let (rows, cols) = screen.size();
        let (rows, cols) = (rows.get(), cols.get());
        let visible = self.physical.rows >= 3;
        for row in 0..if visible { rows } else { 0 } {
            let content = row_content(screen, row, cols);
            if self.rows.get(usize::from(row)) == Some(&content) {
                continue;
            }
            // CUP is physical here. No escape sequences from the guest reach this writer.
            let _ = write!(frame, "\x1b[{};1H\x1b[0m\x1b[2K{content}", row + 2);
            if full {
                self.rows.push(content);
            } else {
                self.rows[usize::from(row)] = content;
            }
        }
        // Keep a full-frame marker even when the terminal is too short for content.
        if self.rows.is_empty() {
            self.rows.push(String::new());
        }
        let modes = screen.input_mode_formatted();
        if full || modes != self.input_modes {
            frame.push_str(CLEAR_INPUT_MODES);
            frame.push_str(&modes);
            self.input_modes = modes;
        }
        let (row, col) = screen.cursor_position();
        let cursor = (visible && !screen.hide_cursor()).then_some((row + 2, col.min(cols - 1) + 1));
        if !frame.is_empty() || self.cursor != cursor {
            frame.push_str("\x1b[0m");
            if let Some((row, col)) = cursor {
                let _ = write!(frame, "\x1b[{row};{col}H\x1b[?25h");
            } else {
                frame.push_str("\x1b[?25l");
            }
            self.cursor = cursor;
            output.write_all(frame.as_bytes())?;
            output.flush()?;
        }
        self.dirty = false;
        self.painted_at = Some(now);
        Ok(())
    }

    pub fn suspend(&mut self, output: &mut impl Write) -> io::Result<()> {
        if self.active {
            output.write_all(CLEAR_INPUT_MODES.as_bytes())?;
            output.write_all(b"\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l")?;
            output.flush()?;
            self.active = false;
            self.rows.clear();
            self.dirty = true;
        }
        Ok(())
    }

    /// `code` is the agent's exit code, when it ended by itself.
    pub fn finish(&mut self, output: &mut impl Write, code: Option<i32>) -> io::Result<()> {
        self.suspend(output)?;
        // Preserve what a command such as `claude -p` printed, and early errors.
        // Interactive screens stay in the alternate buffer, including when an
        // agent crashes.
        if let Some(bytes) = self.inline_output.take().filter(|bytes| !bytes.is_empty()) {
            output.write_all(&bytes)?;
            output.write_all(b"\x1b[0m")?;
            output.flush()?;
            return Ok(());
        }
        // Its screen, and the reason it gave there, are gone: say what happened.
        // 130 is the agent stopped with Ctrl+C.
        if let (Some(agent), Some(code)) =
            (self.agent, code.filter(|code| !matches!(code, 0 | 130)))
        {
            // The terminal may still be raw here: end lines with \r\n.
            if code == 137 {
                // SIGKILL: the kernel's out-of-memory killer, or a command in
                // the Safe. The exit status does not say which.
                write!(
                    output,
                    "{agent} was stopped by a kill signal (exit code 137), and its screen closed with it. Its files are kept. If the Safe ran out of memory, close other programs in it. Then start {agent} again.\r\n"
                )?;
            } else {
                let safe = self
                    .safe_name
                    .as_deref()
                    .or(self.safe_id.as_deref())
                    .unwrap_or("SAFE");
                write!(
                    output,
                    "{agent} closed with exit code {code}, and its screen closed with it. If it could not connect, check the Safe's network with oblivion network status --safe {safe}.\r\n"
                )?;
            }
            output.flush()?;
        }
        Ok(())
    }
}

/// Most recent plain output that is printed again after the bars are gone.
const INLINE_LIMIT: usize = 1024 * 1024;

/// Add printed text and its colors. Returns false when the program draws a
/// screen of its own. The guard only passes complete sequences.
fn append_inline(mut bytes: &[u8], inline: &mut Vec<u8>) -> bool {
    while let Some((&byte, rest)) = bytes.split_first() {
        let length = if byte == 0x1b {
            let Some(sequence) = rest.strip_prefix(b"[") else {
                return false;
            };
            let Some(end) = sequence
                .iter()
                .position(|byte| (0x40..=0x7e).contains(byte))
            else {
                return false;
            };
            let (parameters, last) = (&sequence[..end], sequence[end]);
            let plain = parameters
                .iter()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b';' | b':'));
            match last {
                b'm' | b'K' if plain => inline.extend_from_slice(&bytes[..end + 3]),
                // Clients reset the cursor and the keyboard when they end,
                // also after printing nothing but text.
                b'h' if matches!(parameters, b"?25" | b"?2026") => {}
                b'l' if !matches!(parameters, b"?47" | b"?1047" | b"?1049") => {}
                b'm' if parameters.starts_with(b">") => {}
                b'u' if parameters.starts_with(b"<") => {}
                _ => return false,
            }
            end + 3
        } else if byte.is_ascii_control() && !matches!(byte, b'\t' | b'\r' | b'\n') {
            return false;
        } else {
            inline.push(byte);
            1
        };
        bytes = &bytes[length..];
    }
    true
}

fn keep_last_lines(inline: &mut Vec<u8>, limit: usize) {
    if inline.len() > limit {
        let start = inline.len() - limit / 2;
        let line = inline[start..].iter().position(|byte| *byte == b'\n');
        inline.drain(..line.map_or(inline.len(), |line| start + line + 1));
    }
}

fn bar(frame: &mut String, row: u16, cols: u16, text: &str, style: &str) {
    // A Safe's name may hold any printable character, escaped by the caller:
    // cut between characters, counting one that is not ASCII as two columns,
    // so a wide one never pushes the bar past the edge. EL paints the
    // background to the edge.
    let mut used = 0;
    let mut end = 0;
    for (index, character) in text.char_indices() {
        let width = if character.is_ascii() { 1 } else { 2 };
        if used + width > usize::from(cols) {
            break;
        }
        used += width;
        end = index + character.len_utf8();
    }
    let _ = write!(
        frame,
        "\x1b[{row};1H{style}\x1b[2K{}\x1b[0m",
        &text[..end]
    );
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Style {
    fg: vt100::Color,
    bg: vt100::Color,
    flags: u8,
}

impl Style {
    fn of(cell: &vt100::Cell) -> Self {
        Self {
            fg: cell.fgcolor(),
            bg: cell.bgcolor(),
            flags: u8::from(cell.bold())
                | u8::from(cell.dim()) << 1
                | u8::from(cell.italic()) << 2
                | u8::from(cell.underline()) << 3
                | u8::from(cell.inverse()) << 4,
        }
    }

    fn write(self, row: &mut String) {
        row.push_str("\x1b[0");
        for (bit, sgr) in [1, 2, 3, 4, 7].into_iter().enumerate() {
            if self.flags & (1 << bit) != 0 {
                let _ = write!(row, ";{sgr}");
            }
        }
        for (prefix, color) in [(38, self.fg), (48, self.bg)] {
            match color {
                vt100::Color::Default => {}
                vt100::Color::Idx(index) => {
                    let _ = write!(row, ";{prefix};5;{index}");
                }
                vt100::Color::Rgb(r, g, b) => {
                    let _ = write!(row, ";{prefix};2;{r};{g};{b}");
                }
            }
        }
        row.push('m');
    }
}

fn row_content(screen: &vt100::Screen, row: u16, cols: u16) -> String {
    let mut content = String::new();
    let mut style = Style::default();
    let mut last_visible = 0;
    for col in 0..cols {
        let Some(cell) = screen.cell(row, col) else {
            break;
        };
        if cell.is_wide_continuation() {
            continue;
        }
        let next = Style::of(cell);
        if style != next {
            next.write(&mut content);
            style = next;
        }
        if cell.has_contents() && (!cell.is_wide() || col + 1 < cols) {
            content.push_str(cell.contents());
            last_visible = content.len();
        } else {
            content.push(' ');
            if style != Style::default() {
                last_visible = content.len();
            }
        }
    }
    content.truncate(last_visible);
    content
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU16;

    fn terminal(rows: u16, cols: u16) -> vt100::Parser {
        vt100::Parser::new(
            NonZeroU16::new(rows).unwrap(),
            NonZeroU16::new(cols).unwrap(),
            0,
        )
    }

    #[test]
    fn the_key_bar_names_f6_only_where_it_leaves_the_safe() {
        for (chrome, bar) in [
            (Chrome::new(Size { rows: 6, cols: 60 }, "test", "codex"), " F7 Files  |  F9 Network"),
            (Chrome::new(Size { rows: 6, cols: 60 }, "test", "codex").leaving(), " F6 Leave Safe  |  F7 Files  |  F9 Network"),
        ] {
            let mut chrome = chrome;
            let mut output = Vec::new();
            chrome.paint(&mut output, Instant::now()).unwrap();
            let mut host = terminal(6, 60);
            host.process(&output);
            assert_eq!(host.screen().rows(0, 60).nth(5).unwrap().trim_end(), bar);
        }
    }

    #[test]
    fn the_heading_names_the_safe_and_is_cut_between_characters() {
        // L-302: the heading said "Safe b1fcb11c" in a Workspace.
        for cols in 1..48 {
            let size = Size { rows: 5, cols };
            let mut chrome = Chrome::new(size, &"b1fcb11c".repeat(4), "workspace")
                .named(Some("\"qa Nòte b 🔒\""));
            let mut output = Vec::new();
            chrome.paint(&mut output, Instant::now()).unwrap();
            let mut host = terminal(size.rows, size.cols);
            host.process(&output);
            let heading: String = host.screen().rows(0, size.cols).next().unwrap();
            assert!(" OBLIVION  |  \"qa Nòte b 🔒\"  |  Workspace".starts_with(heading.trim_end()), "{cols}: {heading}");
            if cols == 47 {
                assert_eq!(heading.trim_end(), " OBLIVION  |  \"qa Nòte b 🔒\"  |  Workspace");
            }
        }
    }

    #[test]
    fn full_screen_agents_cannot_overwrite_the_bars_and_use_relative_geometry() {
        let size = Size { rows: 7, cols: 48 };
        let now = Instant::now();
        let mut chrome = Chrome::new(size, "17d803c9deadbeef", "codex");
        let mut host = terminal(size.rows, size.cols);
        let mut output = Vec::new();
        chrome.paint(&mut output, now).unwrap();
        host.process(&output);
        output.clear();
        chrome.process(
            b"\x1b[?1049h\x1b[2J\x1b[1;3Hfirst\x1b[5;1H\x1b[38;2;17;34;51mlast\x1b[6n\x1b[18t",
        );
        chrome.write_replies(&mut output).unwrap();
        assert_eq!(output, b"\x1b[5;5R\x1b[8;5;48t");
        output.clear();
        chrome
            .paint(&mut output, now + Duration::from_millis(20))
            .unwrap();
        host.process(&output);
        let lines: Vec<_> = host.screen().rows(0, size.cols).collect();
        assert!(lines[0].contains("OBLIVION  |  Safe 17d803c9  |  Codex"));
        assert_eq!(lines[1], "  first");
        assert_eq!(lines[5], "last");
        assert!(lines[6].contains("F7 Files  |  F9 Network"));
        assert_eq!(
            host.screen().cell(5, 0).unwrap().fgcolor(),
            vt100::Color::Rgb(17, 34, 51)
        );
        assert_eq!(host.screen().cursor_position(), (5, 4));

        chrome.suspend(&mut Vec::new()).unwrap();
        chrome.resize(Size { rows: 9, cols: 48 });
        let mut host = terminal(9, 48);
        output.clear();
        chrome.paint(&mut output, now).unwrap();
        host.process(&output);
        let lines: Vec<_> = host.screen().rows(0, 48).collect();
        assert!(lines[0].contains("OBLIVION"));
        assert_eq!(lines[5], "last");
        assert!(lines[8].contains("F9 Network"));
    }

    #[test]
    fn very_long_output_keeps_its_last_whole_lines() {
        let mut inline = b"first\nsecond\nthird\nlast\n".to_vec();
        super::keep_last_lines(&mut inline, 100);
        assert_eq!(inline.len(), 24);
        super::keep_last_lines(&mut inline, 23);
        assert_eq!(inline, b"last\n");
    }

    #[test]
    fn keeps_command_output_without_replaying_interactive_screens() {
        let size = Size { rows: 24, cols: 80 };
        let mut chrome = Chrome::new(size, "17d803c9", "codex");
        chrome.process(b"\x1b[32mcodex-cli 0.159.2\x1b[0m\r\n");
        let mut output = Vec::new();
        chrome.finish(&mut output, Some(0)).unwrap();
        assert_eq!(output, b"\x1b[32mcodex-cli 0.159.2\x1b[0m\r\n\x1b[0m");

        // Claude shows the cursor again when it ends, and its help is long.
        let help = "  --option  Explain it\r\n".repeat(2000);
        let mut chrome = Chrome::new(size, "17d803c9", "claude");
        for chunk in help.as_bytes().chunks(4096) {
            chrome.process(chunk);
        }
        chrome.process(b"\x1b[?2004l\x1b[<u\x1b[>4m\x1b[?25h");
        output.clear();
        chrome.finish(&mut output, Some(0)).unwrap();
        assert_eq!(output, [help.as_bytes(), b"\x1b[0m"].concat());

        for screen in [
            "text\x1b[?1049h",
            "text\x1b[?1049l",
            "text\x1b[2A",
            "text\x1b[2J",
            "\x1b[?2004hprompt",
        ] {
            let mut chrome = Chrome::new(size, "17d803c9", "claude");
            chrome.process(screen.as_bytes());
            output.clear();
            chrome.finish(&mut output, Some(0)).unwrap();
            assert!(output.is_empty(), "{screen:?}");
        }

        let mut chrome = Chrome::new(size, "17d803c9", "codex");
        chrome.process(b"prompt");
        chrome.user_input();
        chrome.process(b"private echo");
        output.clear();
        chrome.finish(&mut output, Some(0)).unwrap();
        assert!(output.is_empty());
    }

    #[test]
    fn says_why_an_interactive_agent_vanished() {
        let size = Size { rows: 24, cols: 80 };
        let failed = |agent, code| {
            let mut chrome = Chrome::new(size, "17d803c9", agent);
            chrome.process(b"\x1b[2J\x1b[1;1HUnable to connect");
            let mut output = Vec::new();
            chrome.finish(&mut output, code).unwrap();
            String::from_utf8(output).unwrap()
        };
        let said = failed("claude", Some(1));
        assert!(said.ends_with("Claude closed with exit code 1, and its screen closed with it. If it could not connect, check the Safe's network with oblivion network status --safe SAFE.\r\n"));
        let mut chrome = Chrome::new(size, "17D803C9DEADBEEF17D803C9DEADBEEF", "claude");
        let mut output = Vec::new();
        chrome.finish(&mut output, Some(1)).unwrap();
        assert!(String::from_utf8(output).unwrap().ends_with(
            "check the Safe's network with oblivion network status --safe 17d803c9deadbeef17d803c9deadbeef.\r\n"
        ));
        // L-110: the hint names the Safe as other commands show it.
        let mut chrome = Chrome::new(size, "17D803C9DEADBEEF17D803C9DEADBEEF", "codex")
            .named(Some("\"login codex\""));
        let mut output = Vec::new();
        chrome.finish(&mut output, Some(1)).unwrap();
        assert!(String::from_utf8(output).unwrap().ends_with(
            "check the Safe's network with oblivion network status --safe \"login codex\".\r\n"
        ));
        assert!(failed("codex", Some(137)).ends_with(
            "Codex was stopped by a kill signal (exit code 137), and its screen closed with it. Its files are kept. If the Safe ran out of memory, close other programs in it. Then start Codex again.\r\n"
        ));
        // The screen itself stays out of the terminal's history.
        assert!(!said.contains("Unable"));
        for (agent, code) in [
            ("claude", Some(0)),
            ("claude", Some(130)),
            ("claude", None),
            ("workspace", Some(1)),
        ] {
            assert!(
                !failed(agent, code).contains("closed with"),
                "{agent} {code:?}"
            );
        }
    }
}
