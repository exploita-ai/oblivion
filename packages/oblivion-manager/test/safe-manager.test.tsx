import { expect, test } from "bun:test"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { testRender } from "@opentui/solid"
import { ManualClock } from "@opentui/core/testing"
import { SafeManager } from "../src/safe-manager"
import { leaveManager, nativePreview, nativeStatus, readNativeStatus, RuntimeStopped, type StoppedNeed } from "../src/native-control"

test.each([[80, 24], [160, 50]])("existing Safe agents distinguish New conversation and native Continue latest at %ix%i", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => { commands.push(args); return fixture.run(args) } }} />, { width, height, kittyKeyboard: true })
  try {
    for (const [index, agent, args] of [[0, "codex", ["resume", "--last"]], [1, "claude", ["--continue"]], [2, "opencode2", ["--continue"]]] as const) {
      await app.renderOnce()
      await app.mockInput.pressEnter()
      for (let row = 0; row < index; row++) await app.mockInput.pressArrow("down")
      await app.renderOnce()
      expect(app.captureCharFrame()).toContain("New conversation")
      expect(app.captureCharFrame()).toContain("Continue latest")
      await app.mockInput.pressEscape()
      await app.renderOnce()
      expect(commands).toHaveLength(index)
      await app.mockInput.pressEnter()
      for (let row = 0; row < index; row++) await app.mockInput.pressArrow("down")
      await app.mockInput.pressKey("c")
      await app.renderOnce()
      expect(commands.at(-1)).toEqual(["run", "--safe", initial.sessions[0], agent, ...args])
    }
  } finally { await app.dispose() }
})

test.each([[80, 24], [160, 50]])("an existing Safe offers its terminal after the agents, and a new Safe only agents, at %ix%i", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => { commands.push(args); return fixture.run(args) } }} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressEnter()
    for (let row = 0; row < 3; row++) await app.mockInput.pressArrow("down")
    await shown(app, "Open terminal")
    // A terminal has no conversation to continue.
    await app.mockInput.pressKey("c")
    await app.mockInput.pressEnter()
    await shown(app, "Your Safes")
    expect(commands).toEqual([["shell", "--safe", initial.sessions[0]]])
    await app.mockInput.pressKey("n")
    await shown(app, "Safe name")
    await app.mockInput.typeText("Work")
    for (let enter = 0; enter < 4; enter++) await app.mockInput.pressEnter()
    await shown(app, "Choose an agent")
    expect(app.captureCharFrame()).not.toContain("Open terminal")
  } finally { await app.dispose() }
})

test.each([[80, 24], [160, 50]])("native manager opens the chosen agent in the selected Safe at %ix%i", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const commands: string[][] = []
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => {
    commands.push(args)
    return fixture.run(args)
  } }} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Your Safes")
    expect(app.captureCharFrame()).toContain("Research")
    expect(app.captureCharFrame()).not.toContain("Keyboard")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Choose an agent")
    expect(app.captureCharFrame()).toContain("Sign in with Device Code")
    expect(app.captureCharFrame()).toContain("browser callback")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(commands).toEqual([["run", "--safe", "0123456789abcdef0123456789abcdef", "claude"]])
    expect(app.captureCharFrame()).toContain("Your Safes")
  } finally { await app.dispose() }
})

test("agent startup stays in a progress modal and reports the protected connection failure", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const launch = Promise.withResolvers<void>()
  const refreshed = Promise.withResolvers<void>()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, status: async () => {
    refreshed.resolve()
    return fixture.status()
  }, run: async (_args, report) => {
    report?.("connecting")
    await launch.promise
    report?.("gateway-timeout")
    return 1
  } }} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Waiting for the protected connection…")
    launch.resolve()
    await refreshed.promise
    await app.renderOnce()
    expect(app.captureCharFrame()).not.toContain("Waiting for the protected connection…")
    expect(app.captureCharFrame()).toContain("The protected connection timed out. The Safe stayed offline.")
  } finally { launch.resolve(); await app.dispose() }
})

test.each([
  ["confirmed closure", true, undefined, "The Safe closed, so its agent stopped. Not closed by you? See Settings (F2)."],
  ["guest exit", false, undefined, "The command ended with status 1."],
  ["a launcher error", false, "Wrong password.", "Wrong password."],
] as const)("the manager reports %s separately after returning from an agent", async (_name, closed, reason, notice) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const refreshed = Promise.withResolvers<void>()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, status: async () => {
    const status = await fixture.status()
    refreshed.resolve()
    return status
  }, run: async (_args, report, explain) => {
    if (closed) report?.("safe-closed-before-exit")
    if (reason) explain?.(reason)
    return 1
  } }} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await refreshed.promise
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Your Safes")
    expect(app.captureCharFrame()).toContain(notice)
  } finally { await app.dispose() }
})

test("welcome describes both modes and enters ephemeral mode through the CLI", async () => {
  const fixture = nativePreview(() => {})
  const commands: string[][] = []
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => {
    commands.push(args)
    return fixture.run(args)
  } }} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Unlock Oblivion")
    expect(app.captureCharFrame()).toContain("encrypted on this computer")
    expect(app.captureCharFrame()).toContain("through Tor")
    await app.mockInput.pressArrow("down")
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Work in RAM")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(commands).toEqual([["ephemeral"]])
    expect(app.captureCharFrame()).toContain("Your Safes")
    await app.mockInput.pressKey("n")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(commands.at(-1)).toEqual(["run", "--ephemeral", "codex"])
  } finally { await app.dispose() }
})

test("new named Safe and confirmed global lock stay distinct from agent arguments", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const commands: string[][] = []
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => {
    commands.push(args)
    return fixture.run(args)
  } }} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("n")
    await app.renderOnce()
    await app.mockInput.typeText("Research notes")
    for (let enter = 0; enter < 4; enter++) await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Choose an agent")
    expect(app.captureCharFrame()).toContain("Sign in with Device Code")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(commands).toEqual([["run", "--name", "Research notes", "opencode2"]])
    await app.mockInput.pressKey("q", { ctrl: true })
    await app.renderOnce()
    expect(commands).toHaveLength(1)
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(commands.at(-1)).toEqual(["lock"])
    expect(app.captureCharFrame()).toContain("Unlock Oblivion")
  } finally { await app.dispose() }
})

test.each([[80, 24], [160, 50]])("Lock and exit says it stops agents of other terminals, then only locks and leaves at %ix%i", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  await fixture.run(["safe", "open", "0123456789abcdef0123456789abcdef"])
  const commands: string[][] = []
  const left = Promise.withResolvers<void>()
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => {
    commands.push(args)
    return fixture.run(args)
  }, exit: () => { left.resolve() } }} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressEscape()
    await app.renderOnce()
    await app.mockInput.pressArrow("down")
    await app.renderOnce()
    const frame = app.captureCharFrame().replace(/\s+/g, " ")
    expect(frame).toContain("Lock and exit")
    expect(frame).toContain("Close the open Safe and stop its agents, also those started in other terminals.")
    expect(frame).toContain("lock encrypted storage and leave the manager.")
    expect(commands).toEqual([])
    await app.mockInput.pressEnter()
    await left.promise
    expect(commands).toEqual([["lock"]])
  } finally { await app.dispose() }
})

test("leaving a locked manager runs no command", async () => {
  const fixture = nativePreview(() => {})
  const commands: string[][] = []
  const left = Promise.withResolvers<void>()
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => {
    commands.push(args)
    return fixture.run(args)
  }, exit: () => { left.resolve() } }} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Exit")
    await app.mockInput.pressEscape()
    await left.promise
    expect(commands).toEqual([])
  } finally { await app.dispose() }
})

test.skipIf(process.platform === "win32")("a status request reports a stopped runtime as stopped", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "oblivion-stopped-status-"))
  try {
    const launcher = path.join(root, "oblivion")
    await writeFile(launcher, "#!/bin/sh\necho '{\"runtime\":\"stopped\"}'\n", { mode: 0o755 })
    await expect(readNativeStatus(launcher)).rejects.toBeInstanceOf(RuntimeStopped)
  } finally { await rm(root, { recursive: true }) }
})

test("a refresh shows a stopped runtime locked and starts it only when asked", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  let running = false
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, status: async () => {
    if (!running) throw new RuntimeStopped()
    return fixture.status()
  }, run: async (args) => {
    commands.push(args)
    running = true
    return fixture.run(args)
  } }} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Research")
    await app.mockInput.pressKey("r")
    await Bun.sleep(0)
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Oblivion is not running. Choose an option to start it again.")
    expect(app.captureCharFrame()).toContain("Unlock Oblivion")
    expect(app.captureCharFrame()).not.toContain("Research")
    expect(commands).toEqual([])
    await app.mockInput.pressEnter()
    await Bun.sleep(0)
    await app.renderOnce()
    expect(commands).toEqual([["unlock"]])
    expect(app.captureCharFrame()).not.toContain("Oblivion is not running")
  } finally { await app.dispose() }
})

// L-502: after a crash the launcher names what the stopped runtime needs, and
// the parser stays strict about it.
test.skipIf(process.platform === "win32")("a status request reports what a stopped runtime needs (L-502)", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "oblivion-stopped-needs-"))
  try {
    const launcher = path.join(root, "oblivion")
    const status = async (json: string) => {
      await writeFile(launcher, `#!/bin/sh\necho '${json}'\n`, { mode: 0o755 })
      return readNativeStatus(launcher).then(() => undefined, (failure: unknown) => failure)
    }
    for (const needs of ["recover", "repair", "recover-then-repair"] as const) {
      const failure = await status(JSON.stringify({ runtime: "stopped", needs }))
      expect(failure).toBeInstanceOf(RuntimeStopped)
      expect((failure as RuntimeStopped).needs).toBe(needs)
    }
    expect((await status('{"runtime":"stopped"}') as RuntimeStopped).needs).toBeUndefined()
    for (const json of ['{"runtime":"stopped","needs":"reboot"}', '{"runtime":"stopped","needs":"repair","more":1}']) {
      expect(await status(json)).not.toBeInstanceOf(RuntimeStopped)
    }
  } finally { await rm(root, { recursive: true }) }
})

// L-501, L-502: a runtime that stopped unexpectedly is shown locked with the
// step it needs first: runtime recover, typed in a terminal, or the repair
// the locked view offers. The note goes once a refresh finds it running.
test("a refresh names what a runtime that stopped unexpectedly needs (L-502)", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  let needs: StoppedNeed | undefined
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, status: async () => {
    if (needs) throw new RuntimeStopped(needs)
    return fixture.status()
  }, run: async () => { throw new Error("nothing starts the runtime here") } }} />, { width: 160, height: 30, kittyKeyboard: true, exitOnCtrlC: false })
  const refreshed = async (next: StoppedNeed | undefined) => {
    needs = next
    await app.mockInput.pressKey("r")
    await Bun.sleep(0)
    await app.renderOnce()
    return app.captureCharFrame()
  }
  try {
    await app.renderOnce()
    let frame = await refreshed("recover")
    expect(frame).toContain("Oblivion stopped unexpectedly. Run oblivion runtime recover in a terminal, then press R.")
    expect(frame).toContain("Unlock Oblivion")
    expect(frame).not.toContain("Repair storage backing")
    frame = await refreshed("recover-then-repair")
    expect(frame).toContain("Oblivion stopped unexpectedly. Run oblivion runtime recover in a terminal, then press R to repair the storage backing.")
    expect(frame).toContain("Repair storage backing")
    frame = await refreshed("repair")
    expect(frame).toContain("Oblivion stopped unexpectedly. Choose Repair storage backing to unlock it again.")
    expect(frame).toContain("Repair storage backing")
    expect(frame).not.toContain("Unlock Oblivion")
    frame = await refreshed(undefined)
    expect(frame).not.toContain("stopped unexpectedly")
    expect(frame).toContain("Research")
  } finally { await app.dispose() }
})

test("leaving closes only the manager's own clients and never stops the runtime", async () => {
  const calls: string[] = []
  const clients = (usb: () => Promise<void>) => ({
    picker: { close: async () => { calls.push("picker") } },
    usb: { close: async () => { calls.push("usb"); await usb() } },
    files: { close: async () => { calls.push("files") } },
  })
  await leaveManager(clients(async () => {}), () => { calls.push("exit") })
  expect(calls).toEqual(["picker", "usb", "files", "exit"])
  calls.length = 0
  await expect(leaveManager(clients(async () => { throw new Error("synthetic USB failure") }), () => { calls.push("exit") }))
    .rejects.toThrow("USB removal could not be confirmed")
  expect(calls).toEqual(["picker", "usb", "files"])
})

test.each([[80, 24], [160, 50]])("Workspace opens a shell separately from the three-agent picker at %ix%i", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const commands: string[][] = []
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => {
    commands.push(args)
    return fixture.run(args)
  } }} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Workspace")
    await app.mockInput.pressKey("w")
    await app.renderOnce()
    expect(commands).toEqual([["shell", "--safe", initial.sessions[0]]])
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Choose an agent")
    expect(app.captureCharFrame()).toContain("Codex")
    expect(app.captureCharFrame()).toContain("Claude")
    expect(app.captureCharFrame()).toContain("OpenCode 2")
    expect(app.captureCharFrame()).not.toContain("Workspace")
  } finally { await app.dispose() }
})

test("settings delete one closed Safe and report a cancelled deletion", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const commands: string[][] = []
  const initial = await fixture.status()
  let code = 130
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => {
    commands.push(args)
    return code || fixture.run(args)
  } }} />, { width: 100, height: 40, kittyKeyboard: true, exitOnCtrlC: false })
  const remove = async () => {
    await app.mockInput.pressKey("F2")
    await app.renderOnce()
    for (let index = 0; index < 9; index += 1) await app.mockInput.pressArrow("down")
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Remove this Safe")
    await app.mockInput.pressEnter()
    await app.renderOnce()
  }
  try {
    await app.renderOnce()
    await remove()
    expect(commands).toEqual([["safe", "delete", initial.sessions[0]]])
    expect(app.captureCharFrame()).toContain("Cancelled. The Safe is unchanged.")
    code = 0
    await remove()
    expect((await fixture.status()).sessions).toEqual(initial.sessions.slice(1))
    expect(app.captureCharFrame()).toContain("Safe deleted.")
    await app.mockInput.pressKey("F2")
    await app.renderOnce()
    expect(app.captureCharFrame()).not.toContain(initial.session_titles[initial.sessions[0]]!)
  } finally { await app.dispose() }
})

test("renaming a Safe says what is wrong with the name and keeps the form open", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args, report, explain) => { commands.push(args); return fixture.run(args, report, explain) } }} />, { width: 100, height: 30, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("\x1bOQ")
    await app.mockInput.pressArrow("down")
    await app.renderOnce()
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Rename Safe")
    for (let index = 0; index < 12; index++) await app.mockInput.pressBackspace()
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Enter a name.")
    expect(app.captureCharFrame()).not.toContain("leading or trailing")
    await app.mockInput.typeText("Development")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    // A name in use is refused in the form, which stays open.
    expect(app.captureCharFrame()).toContain("A Safe with this name already exists.")
    expect(app.captureCharFrame()).toContain("Rename Safe")
    expect(commands.filter((args) => args[1] === "rename")).toEqual([])
  } finally { await app.dispose() }
})

test("a name refused from the Rename action keeps the field usable and names the next problem", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args, report, explain) => { commands.push(args); return fixture.run(args, report, explain) } }} />, { width: 100, height: 30, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("\x1bOQ")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shown(app, "Rename Safe")
    for (let index = 0; index < 12; index++) await app.mockInput.pressBackspace()
    // Enter on the Rename action, not on the field.
    await app.mockInput.pressTab()
    await app.mockInput.pressEnter()
    await shown(app, "! Enter a name.")
    expect(app.captureCharFrame()).toContain("› Safe name")
    await app.mockInput.typeText("Development")
    await app.mockInput.pressEnter()
    await shown(app, "! A Safe with this name already exists. Choose another name.")
    await app.mockInput.pressTab()
    await app.mockInput.pressEnter()
    await shown(app, "! A Safe with this name already exists. Choose another name.")
    expect(app.captureCharFrame()).toContain("Development")
    expect(commands.filter((args) => args[1] === "rename")).toEqual([])
  } finally { await app.dispose() }
})

test("increasing storage to a size that is not larger is refused in the form", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args, report, explain) => { commands.push(args); return fixture.run(args, report, explain) } }} />, { width: 100, height: 30, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("\x1bOQ")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressArrow("down")
    await app.renderOnce()
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Increase storage")
    for (let index = 0; index < 6; index++) await app.mockInput.pressBackspace()
    await app.mockInput.typeText("3072")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Choose more than 3072 MiB: a Safe can only grow.")
    expect(commands.filter((args) => args[1] === "grow")).toEqual([])
  } finally { await app.dispose() }
})

async function shown(app: Awaited<ReturnType<typeof testRender>>, text: string) {
  const deadline = performance.now() + 2000
  while (performance.now() < deadline) {
    await app.renderOnce()
    if (app.captureCharFrame().replace(/\s+/g, " ").includes(text)) return
    await Bun.sleep(5)
  }
  throw new Error(`Missing ${text}\n${app.captureCharFrame()}`)
}

test("an invalid size refused from the actions row keeps the size field focused and usable", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args, report, explain) => { commands.push(args); return fixture.run(args, report, explain) } }} />, { width: 100, height: 30, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("\x1bOQ")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shown(app, "New total capacity (MiB)")
    for (let index = 0; index < 6; index++) await app.mockInput.pressBackspace()
    await app.mockInput.typeText("abc")
    await app.mockInput.pressEnter()
    await shown(app, "Enter a capacity of at least 512 MiB.")
    // From the actions row, Enter refuses the size again and returns to the field.
    await app.mockInput.pressTab({ shift: true })
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Enter a capacity of at least 512 MiB.")
    expect(app.captureCharFrame()).toContain("› New total capacity (MiB)")
    await app.mockInput.pressEnter()
    for (let index = 0; index < 3; index++) await app.mockInput.pressBackspace()
    await app.mockInput.typeText("8192")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await shown(app, "Your Safes")
    expect(commands.filter((args) => args[1] === "grow")).toEqual([["safe", "grow", initial.sessions[0], "8192"]])
  } finally { await app.dispose() }
})

test("a Safe page whose Safe was deleted elsewhere says so and never moves to another Safe", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const clock = new ManualClock()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => { commands.push(args); return fixture.run(args) } }} />, { width: 80, height: 24, clock, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("\x1bOQ")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shown(app, "Rename Safe")
    // Deleted from another terminal; the next status read finds it gone.
    await fixture.run(["safe", "delete", initial.sessions[0]])
    clock.advance(5000)
    await shown(app, "Safe 01234567 is not available")
    await shown(app, "This Safe is no longer in the archive. It was deleted or replaced from another window.")
    expect(app.captureCharFrame()).not.toContain("Development")
    await app.mockInput.pressEnter()
    await shown(app, "Your Safes")
    expect(commands).toEqual([])
  } finally { await app.dispose() }
})

test("a lock that fails keeps the manager open and says that Oblivion could not lock", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  await fixture.run(["safe", "open", "0123456789abcdef0123456789abcdef"])
  const initial = await fixture.status()
  const reason = "Oblivion is running, but its controller VM has not answered for two minutes. This command was not sent, and open Safes may still be open. Try again. If it still does not answer, run oblivion runtime stop, then oblivion runtime recover. (runtime_not_answering)"
  const commands: string[][] = []
  let frozen = false
  let left = false
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture,
    status: async () => { if (frozen) throw new Error("The Oblivion runtime is unavailable."); return fixture.status() },
    run: async (args, _report, explain) => { commands.push(args); frozen = true; explain?.(reason); return 1 },
    exit: () => { left = true } }} />, { width: 100, height: 30, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressEscape()
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shown(app, "Oblivion could not lock. Oblivion is running, but its controller VM has not answered for two minutes")
    expect(app.captureCharFrame().replace(/\s+/g, " ")).toContain("If it still does not answer, run oblivion runtime stop, then oblivion runtime recover.")
    expect(commands).toEqual([["lock"]])
    expect(left).toBe(false)
    expect(app.captureCharFrame()).toContain("Lock and exit")
  } finally { await app.dispose() }
})

test("a result line goes when the person moves to another page", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("F2")
    for (let index = 0; index < 4; index++) await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shown(app, "Apply automatic lock")
    await app.mockInput.pressTab()
    await app.mockInput.pressTab()
    await app.mockInput.pressEnter()
    await shown(app, "Automatic lock updated.")
    await app.mockInput.pressEscape()
    await shown(app, "Settings")
    expect(app.captureCharFrame()).not.toContain("Automatic lock updated.")
    await app.mockInput.pressKey("F1")
    await shown(app, "Your Safes")
    expect(app.captureCharFrame()).not.toContain("Automatic lock updated.")
  } finally { await app.dispose() }
})

test("closing a Safe keeps the cursor on it, and L says when there is nothing to close", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  await fixture.run(["safe", "open", "abcdef0123456789abcdef0123456789"])
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Lock Safe")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressKey("l")
    await shown(app, "Safe closed and locked.")
    // Still on Development, the second Safe.
    expect(app.captureCharFrame()).toContain("abcdef01 ·")
    await app.mockInput.pressKey("l")
    await shown(app, "This Safe is already closed and locked.")
    // L works on the Safes list only, so other pages do not offer it.
    await app.mockInput.pressKey("F2")
    await shown(app, "Settings")
    expect(app.captureCharFrame()).not.toContain("Lock Safe")
  } finally { await app.dispose() }
})

test("a Safe closed by the automatic lock is named under the list", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  await fixture.run(["safe", "open", "0123456789abcdef0123456789abcdef"])
  const opened = await fixture.status()
  const initial = { ...opened, idle_lock: { ...opened.idle_lock, safes: opened.idle_lock.safes.map((entry) => ({ ...entry, remaining_seconds: 3 })) } }
  await fixture.run(["close", "0123456789abcdef0123456789abcdef"])
  const clock = new ManualClock()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width: 80, height: 24, clock, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    clock.advance(5000)
    await shown(app, "The automatic lock closed Research.")
  } finally { await app.dispose() }
})

// W-225: six Safes do not fit the list of a small terminal.
async function sixSafes() {
  const ids = Array.from({ length: 6 }, (_, index) => String(index + 1).repeat(32))
  const fixture = nativePreview(() => {}, { sessions: ids, session_titles: Object.fromEntries(ids.map((id, index) => [id, `Safe number ${index + 1}`])), session_sizes: {}, safe_resources: null })
  await fixture.run(["unlock"])
  return { fixture, initial: await fixture.status() }
}

// The footer line is whole: nothing of a page runs into it.
function footer(frame: string) {
  return frame.trimEnd().split("\n").at(-1)!.trim()
}

test("the header keeps OBLIVION, the page keys and the count apart from 40 to 80 columns (W-225)", async () => {
  const { fixture, initial } = await sixSafes()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    const headers = new Map<number, string>()
    for (let width = 40; width <= 80; width++) {
      app.resize(width, 24)
      await app.renderOnce()
      const header = app.captureCharFrame().split("\n")[0]!.trim()
      headers.set(width, header)
      const parts = header.split(/ {2,}/)
      expect(parts[0]).toBe("OBLIVION")
      for (const [index, title] of ["Safes", "Settings", "System"].entries()) {
        const [name, key, ...rest] = parts[index + 1]!.split(" ")
        expect([key, rest]).toEqual([`F${index + 1}`, []])
        // A page name is whole, or cut with "…" in its place.
        expect(name === title || name!.endsWith("…") && name!.length > 2 && title.startsWith(name!.slice(0, -1))).toBe(true)
        // The count goes before any page name loses a letter.
        if (parts[4]) expect(name).toBe(title)
      }
      expect(parts.slice(4)).toEqual(parts[4] ? ["0 active Safe(s)"] : [])
    }
    expect(headers.get(80)).toEndWith("0 active Safe(s)")
    expect(headers.get(60)).toBe("OBLIVION                Safes F1  Settings F2  System F3")
    expect(headers.get(40)).toBe("OBLIVION  Safes F1  Set… F2  Sys… F3")
  } finally { await app.dispose() }
})

test.each([[60, "A rather long Safe name for the panel… / Files"], [100, "A rather long Safe name for the panel header / Files"]] as const)("the Safe panel header cuts a long Safe name with … at %i columns (W-225)", async (width, title) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const opened = await fixture.status()
  const id = opened.sessions[0]!
  const initial = { ...opened, session_titles: { ...opened.session_titles, [id]: "A rather long Safe name for the panel header" }, open_sessions: [{ slot: 0, id, mode: "agent" as const, recovery_required: false }] }
  const app = await testRender(() => <SafeManager initial={initial} overlay={{ page: "files", safe: id }} runtime={fixture} />, { width, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    const deadline = performance.now() + 2000
    while (performance.now() < deadline && !app.captureCharFrame().includes("OBLIVION")) { await Bun.sleep(5); await app.renderOnce() }
    const parts = app.captureCharFrame().split("\n")[0]!.trim().split(/ {2,}/)
    expect(parts).toEqual(width === 100 ? ["OBLIVION", title, "Safe panel"] : ["OBLIVION", title])
  } finally { await app.dispose() }
})

test.each([[60, 20], [80, 24]])("a small terminal keeps three Safe rows and the action, and says when Safes are out of view at %ix%i (W-225)", async (width, height) => {
  const { fixture, initial } = await sixSafes()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await shown(app, "1 of 6 · ↑↓ for more")
    const frame = app.captureCharFrame()
    expect(frame.match(/Safe number \d/g)!.length).toBeGreaterThanOrEqual(3)
    expect(frame).not.toContain("Safe number 6")
    expect(frame).toContain("11111111 · Unlock this Safe and open an agent in it.")
    expect(frame).toContain("Choose agent Enter")
    expect(footer(frame)).toEndWith("Lock Oblivion Ctrl+Q")
    // The cursor position follows the arrow keys, and the list scrolls to it.
    await app.mockInput.pressArrow("down")
    await shown(app, "2 of 6 · ↑↓ for more")
    for (let row = 2; row < 6; row++) await app.mockInput.pressArrow("down")
    await shown(app, "6 of 6 · ↑↓ for more")
    expect(app.captureCharFrame()).toContain("Safe number 6")
    expect(app.captureCharFrame()).toContain("66666666 · Unlock this Safe")
  } finally { await app.dispose() }
})

test("Choose an agent keeps every agent and its action at 60x20, and cuts the description with … when it must (W-225)", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width: 60, height: 20, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressEnter()
    await shown(app, "Choose an agent")
    for (const text of ["Codex", "Claude Code", "OpenCode 2", "Its browser callback stays inside.", "New conversation Enter"]) expect(app.captureCharFrame()).toContain(text)
    expect(app.captureCharFrame()).not.toContain("…")
    // Two rows shorter, the description gives way, never a row or the action.
    app.resize(60, 18)
    await shown(app, "open its link outside the Safe. …")
    for (const text of ["Codex", "Claude Code", "OpenCode 2", "New conversation Enter"]) expect(app.captureCharFrame()).toContain(text)
    expect(app.captureCharFrame()).not.toContain("Its browser callback stays inside.")
  } finally { await app.dispose() }
})

// M-503: at 40x20 the page of an existing Safe has a longer description and
// a toolbar, so the description of each agent gives way; the rows and the
// action line stay, for every agent. Two rows shorter, its page description
// gives way too.
test.each([["existing", 20], ["new", 20], ["existing", 18]] as const)("Choose an agent for an %s Safe keeps every row and the action line of each agent at 40x%i (M-503)", async (version, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width: 40, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    if (version === "existing") await app.mockInput.pressEnter()
    else {
      await app.mockInput.pressKey("n")
      await shown(app, "Safe name")
      await app.mockInput.typeText("Work")
      for (let enter = 0; enter < 4; enter++) await app.mockInput.pressEnter()
    }
    await shown(app, "Choose an agent")
    for (const [index, start] of ["Official Codex.", "Open the official Claude", "Open the official OpenCode"].entries()) {
      if (index) await app.mockInput.pressArrow("down")
      await shown(app, start)
      // The description settles over a frame or two.
      for (let frame = 0; frame < 3; frame++) { await Bun.sleep(5); await app.renderOnce() }
      const frame = app.captureCharFrame()
      for (const text of ["Codex", "Claude Code", "OpenCode 2", "New conversation Enter   Back Esc"]) expect(frame).toContain(text)
      expect(footer(frame)).toEndWith("Lock Oblivion Ctrl+Q")
      // A description is whole or ends with "…".
      const whole = ["Its browser callback stays inside.", "npm (130 MB).", "inside this Safe."][index]!
      if (version === "new" && height === 20) expect(frame.replace(/\s+/g, " ")).toContain(whole)
      else expect(frame.replace(/\s+/g, " ").includes(whole) !== frame.includes("…")).toBe(true)
    }
    if (version === "existing") expect(app.captureCharFrame()).toContain("Continue latest C")
    if (height === 18) expect(app.captureCharFrame()).toContain("Enter starts a new conversation. C …")
  } finally { await app.dispose() }
})

test.each([[60, 20], [80, 24]])("New Safe shows its whole name field, actions and keys at %ix%i (W-225)", async (width, height) => {
  const { fixture, initial } = await sixSafes()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("n")
    await shown(app, "Safe name")
    for (const refused of [false, true]) {
      const frame = app.captureCharFrame()
      expect(frame).toMatch(/┌─+┐/)
      expect(frame).toMatch(/└─+┘/)
      expect(frame).toContain("Choose agent Enter")
      expect(frame).toContain("Cancel Esc")
      expect(frame).toContain("Tab next · Shift+Tab previous · Enter continue")
      expect(footer(frame)).toEndWith("Lock Oblivion Ctrl+Q")
      if (refused) expect(frame.replace(/\s+/g, " ")).toContain("! Remove the spaces at the start or the end of the name.")
      else {
        // A refused name adds its reason; the field keeps its place.
        await app.mockInput.typeText(" Work")
        await app.mockInput.pressEnter()
        await shown(app, "Remove the spaces at the start")
      }
    }
  } finally { await app.dispose() }
})

// L-503: New Safe refuses, in its form, every name the launcher refuses as in
// use, and no other: one Unicode spelling (NFC), case and spaces as typed, and
// the full ID of another Safe.
test.each([[60, 20], [80, 24]])("New Safe refuses a name in use in its form, before any command or password, at %ix%i (L-503)", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const status = await fixture.status()
  const initial = { ...status, session_titles: { ...status.session_titles, [status.sessions[0]!]: "Café" } }
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => { commands.push(args); return 0 } }} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("n")
    await shown(app, "Safe name")
    for (const [typed, refusal] of [
      ["Development", "! A Safe with this name already exists. Choose another name."],
      // "Café" with a combining accent is the same name.
      ["Cafe\u0301", "! A Safe with this name already exists. Choose another name."],
      [status.sessions[1]!, "! This is the ID of another Safe. Choose another name."],
    ] as const) {
      await app.mockInput.typeText(typed)
      await app.mockInput.pressEnter()
      await shown(app, refusal)
      expect(app.captureCharFrame()).toContain("New Safe")
      expect(app.captureCharFrame()).toMatch(/└─+┘/)
      expect(app.captureCharFrame()).toContain("Choose agent Enter")
      expect(app.captureCharFrame()).not.toContain("--")
      for (const _ of Array.from(typed)) await app.mockInput.pressBackspace()
    }
    expect(commands).toEqual([])
    // Case counts: the launcher creates "development" next to "Development".
    await app.mockInput.typeText("development")
    for (let enter = 0; enter < 4; enter++) await app.mockInput.pressEnter()
    await shown(app, "Choose an agent")
    await app.mockInput.pressEnter()
    expect(commands).toEqual([["run", "--name", "development", "codex"]])
  } finally { await app.dispose() }
})

test("a name taken after the New Safe form is refused before the command, and the launcher's --name advice is never shown (L-503)", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  let current = initial
  const commands: string[][] = []
  const clock = new ManualClock()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, status: async () => current, run: async (args, _report, explain) => {
    commands.push(args)
    explain?.("A Safe named \"Fresh\" already exists. --name creates a new Safe; to use this one, run the same command with --safe \"Fresh\".")
    return 1
  } }} />, { width: 60, height: 20, clock, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("n")
    await shown(app, "Safe name")
    await app.mockInput.typeText("Fresh")
    for (let enter = 0; enter < 4; enter++) await app.mockInput.pressEnter()
    await shown(app, "Choose an agent")
    // Another terminal names a Safe "Fresh" while the agents are listed.
    current = { ...initial, session_titles: { ...initial.session_titles, [initial.sessions[1]!]: "Fresh" } }
    clock.advance(5000)
    await shown(app, "Unavailable: A Safe with this name already exists. Choose another name.")
    await app.mockInput.pressEnter()
    expect(commands).toEqual([])
    // The launcher still refuses a name taken between this check and its own.
    current = initial
    clock.advance(5000)
    await shown(app, "New conversation Enter")
    await app.mockInput.pressEnter()
    await shown(app, "A Safe with this name already exists, so no Safe was created. Press N to choose another name.")
    expect(commands).toEqual([["run", "--name", "Fresh", "codex"]])
    expect(app.captureCharFrame()).not.toContain("--")
  } finally { await app.dispose() }
})

test.each([[60, 20], [80, 24]])("System shows every row without running into the footer at %ix%i (W-225)", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = { ...await fixture.status(), system: { os: "Debian", architecture: "aarch64", cpu: "Guest CPU", cores: 4, memory_total: 6 * 1024 ** 3, memory_available: 4 * 1024 ** 3 } }
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("\x1bOR")
    await shown(app, "Encrypted storage 12.0 GiB available")
    for (const text of ["Operating system", "Debian", "Architecture", "CPU cores", "4096 MiB available / 6144 MiB"]) expect(app.captureCharFrame()).toContain(text)
    expect(app.captureCharFrame()).not.toContain("PgUp PgDn scroll")
    expect(footer(app.captureCharFrame())).toMatch(/^Network \[.\]  Tor \[.\]  SOCKS5 \[.\] +Lock Oblivion Ctrl\+Q$/)
  } finally { await app.dispose() }
})

test("Live System at 60x20 scrolls to USB media and its refresh action, and says it scrolls (W-225)", async () => {
  const fixture = nativePreview(() => {})
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} liveStorage="persistent" runtime={{ ...fixture, async query() {
    return { version: 1, devices: Array.from({ length: 4 }, (_, index) => ({ id: String(index).repeat(64), name: `sdc${index}`, bytes: 8 * 1024 ** 3, read_only: index % 2 === 0 })) }
  }, async run() { throw new Error("USB inspection must not run an action") } }} />, { width: 60, height: 20, clock: new ManualClock(), kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("F3")
    await shown(app, "↑ ↓ / PgUp PgDn scroll")
    expect(app.captureCharFrame()).toContain("sdc0")
    expect(app.captureCharFrame()).not.toContain("Refresh media")
    expect(footer(app.captureCharFrame())).toMatch(/^Network \[.\]  Tor \[.\]  SOCKS5 \[.\] +Exit Esc$/)
    for (let row = 0; row < 8; row++) await app.mockInput.pressArrow("down")
    await shown(app, "Refresh media R")
    expect(app.captureCharFrame()).toContain("sdc3")
    expect(footer(app.captureCharFrame())).toMatch(/^Network \[.\]  Tor \[.\]  SOCKS5 \[.\] +Exit Esc$/)
  } finally { await app.dispose() }
})

test("a lock made elsewhere clears the result line of an earlier command", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const refreshed = Promise.withResolvers<void>()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, status: async () => {
    const status = await fixture.status()
    refreshed.resolve()
    return status
  }, run: async (_args, _report, explain) => {
    explain?.("Oblivion: A new Safe needs 2112 MiB free in the encrypted archive and 264 MiB are free. (insufficient_space)")
    return 1
  } }} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await refreshed.promise
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("(insufficient_space)")
    // Another terminal locks Oblivion (W-402).
    await fixture.run(["lock"])
    await app.mockInput.pressKey("r")
    await Bun.sleep(0)
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Unlock Oblivion")
    expect(app.captureCharFrame()).not.toContain("(insufficient_space)")
  } finally { await app.dispose() }
})

test("the status boundary accepts Safe RAM and CPUs, null while the archive is closed, and refuses invalid values", async () => {
  const state = await nativePreview(() => {}).status()
  const own = { memory_mib: 4096, cpus: 4 }
  for (const accepted of [state, { ...state, safe_resources: null }, { ...state, safe_resources: undefined, session_resources: undefined }, { ...state, session_resources: { [state.sessions[0]!]: own } }]) {
    expect(nativeStatus.safeParse(accepted).success).toBe(true)
  }
  for (const refused of [
    { ...state, safe_resources: { default: { memory_mib: 0, cpus: 2 }, maximum: own } },
    { ...state, safe_resources: { default: { memory_mib: 2048, cpus: 1.5 }, maximum: own } },
    { ...state, safe_resources: { default: own } },
    { ...state, session_resources: { [state.sessions[0]!]: { memory_mib: 4096, cpus: -1 } } },
    { ...state, session_resources: { Research: own } },
  ]) expect(nativeStatus.safeParse(refused).success).toBe(false)
})

// Replaces the text of the focused field, then presses Enter.
async function retype(app: Awaited<ReturnType<typeof testRender>>, before: string, after: string) {
  for (const _ of before) await app.mockInput.pressBackspace()
  await app.mockInput.typeText(after)
  await app.mockInput.pressEnter()
}

test.each([[80, 24], [160, 50]])("a new Safe sends --memory and --cpus only when its form changed them, and never for an existing Safe, at %ix%i", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => { commands.push(args); return fixture.run(args) } }} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("n")
    await shown(app, "Safe name")
    await app.mockInput.typeText("Work")
    await app.mockInput.pressEnter()
    await shown(app, "› RAM (MiB)")
    await shown(app, "1024 to 13824 MiB · default 2048 MiB")
    expect(app.captureCharFrame()).toContain("2048")
    await app.mockInput.pressEnter()
    await shown(app, "› CPUs")
    await shown(app, "1 to 16 · default 2")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await shown(app, "Choose an agent")
    await app.mockInput.pressEnter()
    await shown(app, "Your Safes")
    expect(commands).toEqual([["run", "--name", "Work", "codex"]])
    // A value out of range keeps the form open and says what is allowed.
    await app.mockInput.pressKey("n")
    await shown(app, "Safe name")
    await app.mockInput.typeText("Lab")
    await app.mockInput.pressEnter()
    await retype(app, "2048", "512")
    await shown(app, "! Enter a RAM size from 1024 to 13824 MiB.")
    await retype(app, "512", "2048")
    await retype(app, "2", "17")
    await shown(app, "! Enter a number of CPUs from 1 to 16.")
    expect(app.captureCharFrame()).toContain("New Safe")
    expect(commands).toHaveLength(1)
    // Only CPUs changed: both values go, so the Safe has its own setting.
    await retype(app, "17", "3")
    await app.mockInput.pressEnter()
    await shown(app, "Choose an agent")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shown(app, "Your Safes")
    expect(commands.at(-1)).toEqual(["run", "--name", "Lab", "--memory", "2048", "--cpus", "3", "claude"])
    await app.mockInput.pressEnter()
    await shown(app, "Choose an agent")
    await app.mockInput.pressEnter()
    await shown(app, "Your Safes")
    expect(commands.at(-1)).toEqual(["run", "--safe", initial.sessions[0], "codex"])
  } finally { await app.dispose() }
})

test("a RAM-only Safe, and an archive that reports no RAM and CPUs, offer no RAM and CPUs", async () => {
  const ram = nativePreview(() => {})
  await ram.run(["ephemeral"])
  const commands: string[][] = []
  const locked = await ram.status()
  const app = await testRender(() => <SafeManager initial={locked} runtime={{ ...ram, run: async (args) => { commands.push(args); return ram.run(args) } }} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("n")
    await shown(app, "Choose an agent")
    expect(app.captureCharFrame()).not.toContain("RAM (MiB)")
    await app.mockInput.pressEnter()
    await shown(app, "Your Safes")
    expect(commands).toEqual([["run", "--ephemeral", "codex"]])
  } finally { await app.dispose() }
  const fixture = nativePreview(() => {}, { safe_resources: null })
  await fixture.run(["unlock"])
  const unlocked = await fixture.status()
  const other = await testRender(() => <SafeManager initial={unlocked} runtime={{ ...fixture, run: async (args) => { commands.push(args); return fixture.run(args) } }} />, { width: 80, height: 24, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await shown(other, "01234567 · 3.0 GiB · Unlock this Safe")
    expect(other.captureCharFrame()).not.toContain("RAM")
    await other.mockInput.pressKey("F2")
    await shown(other, "Increase storage")
    expect(other.captureCharFrame()).not.toContain("RAM and CPUs")
    await other.mockInput.pressKey("F1")
    await other.mockInput.pressKey("n")
    await shown(other, "Safe name")
    expect(other.captureCharFrame()).not.toContain("RAM (MiB)")
    await other.mockInput.typeText("Work")
    await other.mockInput.pressEnter()
    await other.mockInput.pressEnter()
    await shown(other, "Choose an agent")
    await other.mockInput.pressEnter()
    await shown(other, "Your Safes")
    expect(commands.at(-1)).toEqual(["run", "--name", "Work", "codex"])
  } finally { await other.dispose() }
})

test.each([[80, 24], [160, 50]])("RAM and CPUs in Settings saves the Safe's values and says when they apply at %ix%i", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const [research, development] = initial.sessions
  await fixture.run(["safe", "open", development!])
  const opened = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={opened} runtime={{ ...fixture, run: async (args) => { commands.push(args); return fixture.run(args) } }} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  const open = async () => {
    await app.mockInput.pressKey("F2")
    for (let index = 0; index < 3; index++) await app.mockInput.pressArrow("down")
    await shown(app, "Choose how much memory and how many processors this Safe's VM gets. Changes apply the next time it opens.")
    await app.mockInput.pressEnter()
  }
  try {
    await shown(app, "01234567 · 3.0 GiB · 2.0 GiB RAM · 2 CPUs ·")
    await open()
    await shown(app, "Research · The change applies the next time it opens.")
    for (const [typed, refusal] of [["1023", "! Enter a RAM size from 1024 to 13824 MiB."], ["13825", "! Enter a RAM size from 1024 to 13824 MiB."], ["8 GiB", "! Enter a RAM size from 1024 to 13824 MiB."]]) {
      await retype(app, "2048", typed!)
      await shown(app, refusal!)
      await retype(app, typed!, "2048")
      await app.mockInput.pressTab({ shift: true })
    }
    await retype(app, "2048", "8192")
    for (const typed of ["0", "17"]) {
      await retype(app, "2", typed)
      await shown(app, "! Enter a number of CPUs from 1 to 16.")
      await retype(app, typed, "2")
      await app.mockInput.pressTab({ shift: true })
    }
    expect(commands).toEqual([])
    await retype(app, "2", "6")
    await app.mockInput.pressEnter()
    await shown(app, "RAM and CPUs saved. They apply the next time the Safe opens.")
    expect(commands).toEqual([["safe", "resources", research, "--memory", "8192", "--cpus", "6"]])
    await shown(app, "01234567 · 3.0 GiB · 8.0 GiB RAM · 6 CPUs ·")
    // An open Safe starts from its own setting and keeps it until it reopens.
    await app.mockInput.pressArrow("down")
    await open()
    await shown(app, "Development is open. The change applies after you close and reopen it.")
    expect(app.captureCharFrame()).toContain("4096")
    await app.mockInput.pressTab()
    await app.mockInput.pressTab()
    await app.mockInput.pressEnter()
    await shown(app, "RAM and CPUs saved. Close and reopen the Safe to use them.")
    expect(commands.at(-1)).toEqual(["safe", "resources", development, "--memory", "4096", "--cpus", "4"])
  } finally { await app.dispose() }
})

test.each([[60, 20], [80, 24]])("New Safe and RAM and CPUs keep every field, their actions and keys at %ix%i (W-225)", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    for (const [open, labels, action] of [
      [async () => { await app.mockInput.pressKey("n") }, ["Safe name", "RAM (MiB)", "CPUs"], "Choose agent Enter"],
      [async () => { await app.mockInput.pressKey("F2"); for (let index = 0; index < 3; index++) await app.mockInput.pressArrow("down"); await app.mockInput.pressEnter() }, ["RAM (MiB)", "CPUs"], "Save Enter"],
    ] as const) {
      await open()
      for (const [index, label] of labels.entries()) {
        if (index) await app.mockInput.pressTab()
        await shown(app, `› ${label}`)
        const frame = app.captureCharFrame()
        expect(frame).toMatch(/┌─+┐/)
        for (const text of [action, "Cancel Esc", "Tab next · Shift+Tab previous · Enter continue"]) expect(frame).toContain(text)
        expect(footer(frame)).toEndWith("Lock Oblivion Ctrl+Q")
      }
      await app.mockInput.pressEscape()
      await app.mockInput.pressKey("F1")
      await shown(app, "Your Safes")
    }
  } finally { await app.dispose() }
})

test("RAM and CPUs of a Safe deleted elsewhere says so and never moves to another Safe", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const clock = new ManualClock()
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args) => { commands.push(args); return fixture.run(args) } }} />, { width: 80, height: 24, clock, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("F2")
    for (let index = 0; index < 3; index++) await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shown(app, "Research · The change applies the next time it opens.")
    await fixture.run(["safe", "delete", initial.sessions[0]])
    clock.advance(5000)
    await shown(app, "Safe 01234567 is not available")
    expect(app.captureCharFrame()).not.toContain("RAM (MiB)")
    await app.mockInput.pressEnter()
    await shown(app, "Your Safes")
    expect(commands).toEqual([])
  } finally { await app.dispose() }
})
