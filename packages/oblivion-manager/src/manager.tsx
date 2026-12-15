import { createCliRenderer } from "@opentui/core"
import { render } from "@opentui/solid"
import { theme } from "./theme"
import { createManagerClipboard } from "./clipboard"
import { SafeManager } from "./safe-manager"
import { createNativeFileClient } from "./native-file-process"
import { createNativeFilePicker } from "./native-file-picker"
import { createNativeUsbClient } from "./native-usb"
import { launcherError } from "./launcher-error"
import { launchNativeAgent, type AgentEvent } from "./native-agent"
import { Startup } from "./startup"
import { chooseLiveStorage, launcherEnvironment, leaveManager, nativeLauncher, nativeOverlay, nativePreview, readNativeJson, readNativeStatus, reportNativeActivity, statusReader, type NativeRuntime } from "./native-control"

const demonstration = process.argv.includes("--preview")
const overlay = nativeOverlay(process.argv.slice(2))
const liveStorage = demonstration ? undefined : process.env.OBLIVION_LIVE_STORAGE
if (liveStorage !== undefined && liveStorage !== "persistent" && liveStorage !== "ephemeral") throw new Error("Invalid Live storage mode")
const intro = !demonstration && !overlay && liveStorage !== undefined && process.env.OBLIVION_SHOW_INTRO === "1"
delete process.env.OBLIVION_SHOW_INTRO
// A cold Linux virtual console may still interpret output as an 8-bit charset.
// Select UTF-8 before OpenTUI draws its borders or accepts non-ASCII input.
if (process.env.TERM === "linux") process.stdout.write("\u001b%G")
const renderer = await createCliRenderer({
  exitOnCtrlC: false, consoleMode: "disabled", openConsoleOnError: false,
  screenMode: "alternate-screen", backgroundColor: theme.background.base,
  useMouse: true, targetFps: 60, gatherStats: false,
})
const clipboard = createManagerClipboard(renderer)
const exit = () => { clipboard.dispose(); renderer.destroy(); process.exit(0) }

function runsWithoutTerminal(args: string[]) {
  return (args[0] === "settings" && args[1] === "idle")
    || (args[0] === "safe" && args[1] === "open" && args[3] === "--already-open")
    || (args[0] === "files" && (args[1] === "recover" || args[1] === "discard") && args.at(-1) === "--json")
    || (args[0] === "network" && args[1] === "set" && args[2] === "--safe"
      && (args[4] === "--policy" || args[4] === "--tor" || args[4] === "--proxy-profile"))
    // Rule changes and profile removal never ask a question in the terminal.
    || (args[0] === "network" && args[1] === "rule" && args[3] === "--safe")
    || (args[0] === "proxy" && args[1] === "remove")
}

// Leaving the manager's screen returns to the terminal as it was, with the
// questions and errors of earlier commands. Start each command on a clear
// screen, so that only its own text is in front of the person.
const terminal = {
  suspend: async () => { await renderer.suspend(); process.stdout.write("\x1b[0m\x1b[H\x1b[2J") },
  resume: () => renderer.resume(),
}

async function launch(args: string[], reportAgentEvent?: (event: AgentEvent) => void, explain?: (reason: string) => void) {
  if (runsWithoutTerminal(args)) {
    const child = Bun.spawn([nativeLauncher()], { env: launcherEnvironment(args), stdin: "ignore", stdout: "ignore", stderr: "pipe" })
    const reason = await launcherError(child.stderr).catch(() => undefined)
    const code = await child.exited
    if (code !== 0 && reason) explain?.(reason)
    return code
  }
  if (args[0] === "run" && reportAgentEvent && process.platform !== "win32") {
    return launchNativeAgent(nativeLauncher(), args, terminal, reportAgentEvent, explain)
  }
  await terminal.suspend()
  try {
    const child = Bun.spawn([nativeLauncher()], {
      // Explanations and questions then reach the terminal in their order.
      env: { ...launcherEnvironment(args), OBLIVION_TERMINAL_MESSAGES: "1" },
      stdin: "inherit", stdout: "inherit", stderr: "pipe",
    })
    const reason = await launcherError(child.stderr, (chunk) => { process.stderr.write(chunk) }).catch(() => undefined)
    const code = await child.exited
    if (code !== 0 && reason) explain?.(reason)
    return code
  } finally {
    await terminal.resume()
  }
}

const fileClient = { current: createNativeFileClient(nativeLauncher()) }
const usb = liveStorage ? createNativeUsbClient(nativeLauncher()) : undefined
const picker = !demonstration && !liveStorage && (process.platform !== "linux" || process.env.WAYLAND_DISPLAY || process.env.DISPLAY)
  ? createNativeFilePicker(nativeLauncher()) : undefined
const runtime: NativeRuntime = demonstration ? nativePreview(exit) : {
  get files() { return fileClient.current },
  usb,
  pickFiles: picker?.choose,
  status: statusReader((initial) => readNativeStatus(nativeLauncher(), initial && !overlay ? 400_000 : 10_000)),
  query: (args) => readNativeJson(nativeLauncher(), args),
  activity: (input) => reportNativeActivity(nativeLauncher(), input),
  run: launch,
  ...(liveStorage && !overlay ? { chooseLiveStorage: () => chooseLiveStorage(fileClient.current, launch, exit,
    () => { fileClient.current = createNativeFileClient(nativeLauncher()) }) } : {}),
  exit: () => leaveManager({ files: fileClient.current, usb, picker }, exit),
}
const initial = intro ? runtime.status().then((state) => ({ state, received: performance.now() })) : undefined
await render(() => intro ? <Startup runtime={runtime} initial={initial!} liveStorage={liveStorage} /> : <SafeManager runtime={runtime} preview={demonstration} overlay={overlay} liveStorage={liveStorage} />, renderer)
