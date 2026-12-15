// OpenTUI writes raw input, native calls or its console to files, or leaves
// the manager's screens in the terminal scrollback, when one of these is set.
// index.tsx runs this module before it loads OpenTUI. Deleting from Bun's
// process.env does not reach the C environment, so OpenTUI's native library
// still sees them: the launchers remove them before the manager starts.
export const openTuiDiagnostics = [
  "OTUI_STDIN_LOG",
  "OTUI_DEBUG",
  "OTUI_DEBUG_FFI",
  "OTUI_TRACE_FFI",
  "OTUI_DUMP_CAPTURES",
  "OTUI_GHOSTTY_LOG_LEVEL",
  "OTUI_USE_ALTERNATE_SCREEN",
  "SHOW_CONSOLE",
  "DEBUG",
]

for (const name of openTuiDiagnostics) delete process.env[name]
