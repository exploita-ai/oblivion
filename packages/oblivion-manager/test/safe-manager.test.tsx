import { expect, test } from "bun:test"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { testRender } from "@opentui/solid"
import { ManualClock } from "@opentui/core/testing"
import { SafeManager } from "../src/safe-manager"
import { leaveManager, nativePreview, readNativeStatus, RuntimeStopped } from "../src/native-control"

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
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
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
    for (let index = 0; index < 8; index += 1) await app.mockInput.pressArrow("down")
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
  const reason = "Oblivion is running, but its controller VM has not answered for two minutes, so this command did nothing: Oblivion was not locked, and Safes that were open may still be open. Run oblivion runtime stop, then oblivion runtime recover, and try again. (runtime_not_answering)"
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
    expect(app.captureCharFrame().replace(/\s+/g, " ")).toContain("Run oblivion runtime stop, then oblivion runtime recover, and try again.")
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
    for (let index = 0; index < 3; index++) await app.mockInput.pressArrow("down")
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

test.each([[60, 20], [80, 24]])("a small terminal keeps header words apart and says when Safes are out of view at %ix%i", async (width, height) => {
  const ids = Array.from({ length: 6 }, (_, index) => String(index + 1).repeat(32))
  const fixture = nativePreview(() => {}, { sessions: ids, session_titles: Object.fromEntries(ids.map((id, index) => [id, `Safe number ${index + 1}`])), session_sizes: {} })
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const app = await testRender(() => <SafeManager initial={initial} runtime={fixture} />, { width, height, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await shown(app, "1 of 6 · ↑↓ for more")
    const header = app.captureCharFrame().split("\n")[0]!
    expect(header).toContain("Safes F1")
    expect(header).toContain("System F3")
    expect(header).not.toMatch(/OBLIVIONSafes|F3\S/)
    // The cursor position follows the arrow keys.
    await app.mockInput.pressArrow("down")
    await shown(app, "2 of 6 · ↑↓ for more")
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
