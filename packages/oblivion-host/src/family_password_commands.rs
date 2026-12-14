use oblivion_host::{control, scope};
use std::io::{self, IsTerminal, Write};

pub fn run(command: oblivion_cli::family_password::Command) -> control::Result<i32> {
    let mut output: Box<dyn Write> = if command.prints_receipt() && io::stdout().is_terminal() {
        Box::new(io::sink())
    } else {
        Box::new(io::stdout())
    };
    scope::within(Default::default(), || {
        oblivion_cli::family_password::execute(
            &mut super::UnixRuntime::new(),
            command,
            &mut output,
            &mut super::messages(),
        )
    })
}
