import { expect, test } from "bun:test"
import { testRender } from "@opentui/solid"
import { createSignal } from "solid-js"
import { nativePreview } from "../src/native-control"
import { NativePassword } from "../src/native-password"
import { SafeManager } from "../src/safe-manager"

const host = "a".repeat(32)
const family = "f".repeat(32)
const transaction = "b".repeat(32)
const digest = "c".repeat(64)

function fixture(count = 3) {
  const members = Array.from({ length: count }, (_, index) => ({ safe_id: (index + 1).toString(16).padStart(32, "0"), title: `Family member ${String(index).padStart(2, "0")}` }))
  const [opening, setOpening] = createSignal<string | undefined>(host)
  const [openIds, setOpenIds] = createSignal<string[]>([])
  const [writable, setWritable] = createSignal(true)
  const [blocked, setBlocked] = createSignal<string>()
  const [sha, setSha] = createSignal(digest)
  const [valid, setValid] = createSignal(true)
  const [records, setRecords] = createSignal<{ transaction: string; family_id: string; members: typeof members; outcome: "pending" | "complete" | "rolled-back" }[]>([])
  const [code, setCode] = createSignal(0)
  const queries: string[][] = []
  const commands: string[][] = []
  const entry = (outcome: "pending" | "complete" | "rolled-back") => ({ transaction, family_id: family, members, outcome })
  const runtime = { ...nativePreview(() => {}), query: async (args: string[]) => {
    queries.push(args)
    if (!valid()) throw new Error("Unavailable")
    if (args[2] === "status") return { host_opening: host, transactions: records() }
    return { host_opening: host, family_id: family, members, sha256: sha() }
  } }
  return { members, opening, setOpening, openIds, setOpenIds, writable, setWritable, blocked, setBlocked, setSha, setValid, records, setRecords, code, setCode, queries, commands, entry, runtime,
    run: async (args: string[]) => { commands.push(args); setRecords([entry(code() === 0 ? args.at(-1) === "--rollback" ? "rolled-back" : "complete" : "pending")]); return code() } }
}

async function visible(app: Awaited<ReturnType<typeof testRender>>, value: string) {
  const deadline = performance.now() + 2000
  while (performance.now() < deadline) {
    await app.renderOnce()
    if (app.captureCharFrame().includes(value)) return
    await Bun.sleep(5)
  }
  throw new Error(`Missing ${value}\n${app.captureCharFrame()}`)
}

test.each([[80, 24], [160, 50]])("password review scrolls real family members and binds the exact plan at %ix%i", async (width, height) => {
  const state = fixture(40)
  state.setOpenIds(["e".repeat(32)])
  const app = await testRender(() => <NativePassword safe={{ id: state.members[0].safe_id, name: "Research", persistent: true, closed: true }} opening={state.opening()} openIds={state.openIds()} writable={state.writable()} runtime={state.runtime} run={state.run} back={() => {}} />, { width, height, kittyKeyboard: true })
  try {
    await visible(app, "listed here (40)")
    expect(app.captureCharFrame()).toContain("Family member 00")
    expect(app.captureCharFrame()).not.toContain("Family member 39")
    expect(app.captureCharFrame()).toContain("Change password")
    for (let index = 0; index < 39; index++) await app.mockInput.pressArrow("down")
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Family member 39")
    expect(app.captureCharFrame()).toContain(state.members[39].safe_id)
    expect(app.captureCharFrame()).not.toContain("Family member 00")
    expect(state.commands).toHaveLength(0)
    await app.mockInput.pressKey("c")
    await visible(app, "Change this password?")
    expect(state.queries).toEqual([
      ["safe", "password", "status", "--json"], ["safe", "password", "preview", state.members[0].safe_id, "--json"],
      ["safe", "password", "status", "--json"], ["safe", "password", "preview", state.members[0].safe_id, "--json"],
    ])
    expect(app.captureCharFrame()).toContain("Continue in the terminal")
    await app.mockInput.pressEnter()
    await visible(app, "Completed")
    expect(state.commands).toEqual([["safe", "password", state.members[0].safe_id, "--confirmed-plan", digest]])
    expect(state.queries.at(-1)).toEqual(["safe", "password", "status", "--json"])
    await app.mockInput.pressEnter()
    await visible(app, "Safes in this change")
    await app.mockInput.pressEscape()
    await visible(app, "Password recovery")
    await app.mockInput.pressEscape()
    await visible(app, "Family member 00")
    await app.mockInput.pressKey("c")
    await visible(app, "Change this password?")
    await app.mockInput.pressEscape()
    await visible(app, "listed here (40)")
    expect(app.captureCharFrame()).not.toContain("Safes in this change")
    expect(state.commands).toHaveLength(1)
  } finally { await app.dispose() }
})

test("a changed plan must be reviewed again and cannot use an old confirmation digest", async () => {
  const state = fixture()
  const app = await testRender(() => <NativePassword safe={{ id: state.members[0].safe_id, name: "Research", persistent: true, closed: true }} opening={host} openIds={[]} writable runtime={state.runtime} run={state.run} back={() => {}} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await visible(app, "Family member 00")
    state.setSha("d".repeat(64))
    await app.mockInput.pressKey("c")
    await visible(app, "The list of Safes changed")
    expect(app.captureCharFrame()).not.toContain("Change this password?")
    expect(state.commands).toHaveLength(0)
    await app.mockInput.pressKey("c")
    await visible(app, "Change this password?")
    state.setSha("e".repeat(64))
    await app.mockInput.pressEnter()
    await visible(app, "The list of Safes changed")
    expect(state.commands).toHaveLength(0)
  } finally { await app.dispose() }
})

test("global barriers and every open family member prevent confirmation from mutating", async () => {
  const state = fixture()
  const app = await testRender(() => <NativePassword safe={{ id: state.members[0].safe_id, name: "Research", persistent: true, closed: true }} opening={host} openIds={state.openIds()} writable blocked={state.blocked()} runtime={state.runtime} run={state.run} back={() => {}} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await visible(app, "Family member 00")
    await app.mockInput.pressKey("c")
    await visible(app, "Change this password?")
    state.setBlocked("Host is closing.")
    await app.mockInput.pressEnter()
    await visible(app, "This is no longer possible")
    expect(state.commands).toHaveLength(0)
    state.setBlocked(undefined)
    state.setOpenIds([state.members[1].safe_id])
    await app.mockInput.pressEnter()
    await visible(app, "This is no longer possible")
    expect(state.commands).toHaveLength(0)
  } finally { await app.dispose() }
})

test.each([[80, 24], [160, 50]])("Settings can recover a password-fenced Safe without opening an agent at %ix%i", async (width, height) => {
  const safe = "0123456789abcdef0123456789abcdef"
  const fixture = nativePreview(() => {}, { family_password_pending: [safe] })
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const runtime = { ...fixture, query: async (args: string[]) => args[0] === "safe" && args[1] === "password" && args[2] === "status"
    ? { host_opening: initial.idle_lock.host!.nonce, transactions: [{ transaction, family_id: family, members: [{ safe_id: safe, title: "Research" }], outcome: "pending" }] }
    : fixture.query(args), run: async (args: string[]) => { commands.push(args); return fixture.run(args) } }
  const app = await testRender(() => <SafeManager initial={initial} runtime={runtime} />, { width, height, kittyKeyboard: true })
  try {
    await visible(app, "Password recovery")
    await app.mockInput.pressEnter()
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("pending password change")
    expect(app.captureCharFrame()).not.toContain("Choose an agent")
    expect(commands).toHaveLength(0)
    await app.mockInput.pressKey("\x1bOQ")
    for (let index = 0; index < 7; index++) await app.mockInput.pressArrow("down")
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("Change password")
    await app.mockInput.pressEnter()
    await visible(app, "did not finish")
    await app.mockInput.pressKey("t")
    await visible(app, "Not finished")
    await app.mockInput.pressEnter()
    await visible(app, "Safes in this change")
    expect(app.captureCharFrame()).toContain("Research")
    expect(app.captureCharFrame()).toContain("Complete")
    expect(app.captureCharFrame()).toContain("Undo")
    expect(commands).toHaveLength(0)
  } finally { await app.dispose() }
})

test("an unfinished change lists its Safes instead of counting none", async () => {
  const state = fixture()
  state.setRecords([state.entry("pending")])
  const app = await testRender(() => <NativePassword safe={{ id: state.members[0].safe_id, name: "Research", persistent: true, closed: true }} opening={host} openIds={state.openIds()} writable runtime={state.runtime} run={state.run} back={() => {}} />, { width: 120, height: 30, kittyKeyboard: true })
  try {
    await visible(app, "listed here (3) did not finish")
    expect(app.captureCharFrame()).toContain("Family member 02")
    expect(app.captureCharFrame()).not.toContain("(0)")
    expect(app.captureCharFrame()).not.toContain("No Safe to show")
    // No new plan is read while a change is unfinished.
    expect(state.queries).toEqual([["safe", "password", "status", "--json"]])
  } finally { await app.dispose() }
})

test.each(["complete", "rollback"] as const)("pending recovery requires member review and fresh status before %s", async (direction) => {
  const state = fixture()
  state.setRecords([state.entry("pending")])
  state.setOpenIds(["e".repeat(32)])
  const app = await testRender(() => <NativePassword safe={{ id: state.members[0].safe_id, name: "Research", persistent: true, closed: true }} opening={host} openIds={state.openIds()} writable runtime={state.runtime} run={state.run} back={() => {}} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await visible(app, "did not finish")
    await app.mockInput.pressKey("c")
    expect(state.commands).toHaveLength(0)
    await app.mockInput.pressKey("t")
    await visible(app, "Not finished")
    await app.mockInput.pressEnter()
    await visible(app, "Safes in this change")
    expect(app.captureCharFrame()).toContain("Family member 00")
    await app.mockInput.pressKey(direction === "complete" ? "c" : "b")
    await visible(app, direction === "complete" ? "Complete the password change?" : "Undo the password change?")
    await app.mockInput.pressEnter()
    await visible(app, direction === "complete" ? "Completed" : "Undone")
    expect(state.commands).toEqual([["safe", "password", "recover", transaction, direction === "complete" ? "--complete" : "--rollback"]])
    expect(state.queries.filter((args) => args[2] === "preview")).toHaveLength(0)
    expect(state.queries.at(-1)).toEqual(["safe", "password", "status", "--json"])
  } finally { await app.dispose() }
})

test.each([[80, 24], [160, 50]])("completed transactions are inspectable and read-only at %ix%i", async (width, height) => {
  const state = fixture()
  state.setRecords([state.entry("complete")])
  const app = await testRender(() => <NativePassword opening={host} openIds={[]} writable={state.writable()} runtime={state.runtime} run={state.run} back={() => {}} />, { width, height, kittyKeyboard: true })
  try {
    await visible(app, "Choose a persistent Safe")
    await app.mockInput.pressKey("t")
    await visible(app, "Completed")
    await app.mockInput.pressEnter()
    await visible(app, "Family member 00")
    expect(app.captureCharFrame()).toContain("This change is finished")
    state.setWritable(false)
    await app.mockInput.pressKey("c")
    await app.mockInput.pressKey("b")
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain("open to read only")
    expect(app.captureCharFrame()).not.toContain("Continue in the terminal")
    expect(state.commands).toHaveLength(0)
  } finally { await app.dispose() }
})

test("status failure and a new host opening remove authority instead of using cached review", async () => {
  const state = fixture()
  const app = await testRender(() => <NativePassword safe={{ id: state.members[0].safe_id, name: "Research", persistent: true, closed: true }} opening={state.opening()} openIds={[]} writable runtime={state.runtime} run={state.run} back={() => {}} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await visible(app, "Family member 00")
    state.setValid(false)
    await app.mockInput.pressKey("c")
    await visible(app, "Password information could not be read")
    expect(app.captureCharFrame()).not.toContain("Family member 00")
    expect(state.commands).toHaveLength(0)
    state.setValid(true)
    await app.mockInput.pressKey("r")
    await visible(app, "Family member 00")
    await app.mockInput.pressKey("c")
    await visible(app, "Change this password?")
    state.setOpening("e".repeat(32))
    await visible(app, "Password information could not be read")
    await app.mockInput.pressEnter()
    expect(app.captureCharFrame()).not.toContain("Continue in the terminal")
    expect(state.commands).toHaveLength(0)
  } finally { await app.dispose() }
})

test("exit130 and a lost change response require authoritative pending recovery, not an automatic retry", async () => {
  const state = fixture()
  state.setCode(130)
  const app = await testRender(() => <NativePassword safe={{ id: state.members[0].safe_id, name: "Research", persistent: true, closed: true }} opening={host} openIds={[]} writable runtime={state.runtime} run={state.run} back={() => {}} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await visible(app, "Family member 00")
    await app.mockInput.pressKey("c")
    await visible(app, "Change this password?")
    await app.mockInput.pressEnter()
    await visible(app, "Not finished")
    expect(app.captureCharFrame()).toContain("interrupted or not completed")
    expect(app.captureCharFrame()).not.toContain("Completed")
    expect(state.commands).toHaveLength(1)
    await app.mockInput.pressEnter()
    await visible(app, "Family member 00")
    expect(state.commands).toHaveLength(1)
    expect(state.queries.at(-1)).toEqual(["safe", "password", "status", "--json"])
  } finally { await app.dispose() }
})

test("C waits for a read already running, then opens the review instead of doing nothing", async () => {
  const state = fixture(2)
  let gate: PromiseWithResolvers<void> | undefined
  const runtime = { ...state.runtime, query: async (args: string[]) => { if (gate) await gate.promise; return state.runtime.query(args) } }
  const app = await testRender(() => <NativePassword safe={{ id: state.members[0].safe_id, name: "Research", persistent: true, closed: true }} opening={state.opening()} openIds={state.openIds()} writable={state.writable()} runtime={runtime} run={state.run} back={() => {}} />, { width: 100, height: 30, kittyKeyboard: true })
  try {
    await visible(app, "listed here (2)")
    // A slow read (as on Windows) is still running when C is pressed.
    gate = Promise.withResolvers<void>()
    const held = gate
    await app.mockInput.pressKey("r")
    await app.mockInput.pressKey("c")
    await visible(app, "Reading password information")
    gate = undefined
    held.resolve()
    await visible(app, "Change this password?")
    expect(app.captureCharFrame()).toContain("Continue in the terminal")
  } finally { await app.dispose() }
})

test("a Safe that shares the password and is open is named, and C says to close it first", async () => {
  const root = "1".repeat(32)
  const child = "2".repeat(32)
  const fixture = nativePreview(() => {}, { sessions: [root, child], safe_parents: [{ id: child, parent: root }], session_titles: { [root]: "qa-m-fam", [child]: "qa-m-fam-g2" }, session_sizes: {} })
  await fixture.run(["unlock"])
  await fixture.run(["safe", "open", child])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args, report, explain) => { commands.push(args); return fixture.run(args, report, explain) } }} />, { width: 100, height: 32, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("\x1bOQ")
    for (let index = 0; index < 7; index++) await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await visible(app, "Close qa-m-fam-g2 first: Safes that share this password must be closed to change it.")
    expect(app.captureCharFrame()).toContain("Open · must close")
    expect(app.captureCharFrame()).not.toContain("Password information could not be read")
    await app.mockInput.pressKey("c")
    await app.renderOnce()
    expect(app.captureCharFrame()).not.toContain("Change this password?")
    expect(commands).toEqual([])
  } finally { await app.dispose() }
})

test("c and C both open the review, and a declined CHANGE says nothing was changed", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const initial = await fixture.status()
  const commands: string[][] = []
  const app = await testRender(() => <SafeManager initial={initial} runtime={{ ...fixture, run: async (args, report, explain) => {
    commands.push(args)
    // The terminal asked to type CHANGE and the person pressed Enter.
    return args[1] === "password" ? 130 : fixture.run(args, report, explain)
  } }} />, { width: 100, height: 32, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await app.renderOnce()
    await app.mockInput.pressKey("\x1bOQ")
    for (let index = 0; index < 7; index++) await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await visible(app, "listed here (1)")
    await app.mockInput.pressKey("C", { shift: true })
    await visible(app, "Change this password?")
    await app.mockInput.pressEscape()
    await visible(app, "listed here (1)")
    await app.mockInput.pressKey("c")
    await visible(app, "Change this password?")
    await app.mockInput.pressEnter()
    await visible(app, "Cancelled. Nothing was changed.")
    expect(commands.filter((args) => args[1] === "password")).toHaveLength(1)
    expect(app.captureCharFrame()).not.toContain("status 130")
    expect(app.captureCharFrame()).not.toContain("interrupted")
  } finally { await app.dispose() }
})

test("password recovery lists unfinished changes first, then the newest, with UTC times and deleted Safes marked", async () => {
  // L-303: the list was in transaction order, without times, and named Safes deleted long ago as if they existed.
  const known = "1".padStart(32, "0")
  const gone = "2".padStart(32, "0")
  const record = (id: string, outcome: "pending" | "complete", updated: number | undefined, safe: string, title: string) => ({ transaction: id.repeat(32), family_id: family, members: [{ safe_id: safe, title }], outcome, ...updated === undefined ? {} : { updated } })
  const transactions = [record("1", "complete", 1797449170, known, "Old"), record("2", "complete", undefined, gone, "Gone"), record("3", "complete", 1797449178, known, "New"), record("4", "pending", 1700000000, known, "Unfinished")]
  const runtime = { ...nativePreview(() => {}), query: async () => ({ host_opening: host, transactions }) }
  const app = await testRender(() => <NativePassword safe={{ id: known, name: "Research", persistent: true, closed: false }} opening={host} openIds={[known]} known={[known]} writable runtime={runtime} run={async () => 0} back={() => {}} />, { width: 60, height: 30 })
  try {
    await visible(app, "Change password")
    await app.mockInput.typeText("t")
    await visible(app, "Password recovery")
    const frame = app.captureCharFrame()
    const order = ["2023-11-14 22:13 UTC · 44444444", "2026-12-16 19:26 UTC · 33333333", "2026-12-16 19:26 UTC · 11111111", "Time unknown · 22222222"].map((name) => frame.indexOf(name))
    expect(order.every((position) => position >= 0)).toBe(true)
    expect([...order].sort((a, b) => a - b)).toEqual(order)
    expect(frame).toContain("Password change 44444444. For Unfinished.")
    for (let index = 0; index < 3; index++) await app.mockInput.pressArrow("down")
    await visible(app, "Password change 22222222. For Gone (deleted).")
    // A finished change asks nothing of its Safes; a deleted one is not "Closed" (L-401).
    await app.mockInput.pressEnter()
    await visible(app, "Safes in this change: 1.")
    expect(app.captureCharFrame()).not.toContain("Keep them closed")
    expect(app.captureCharFrame()).toContain("Deleted")
    expect(app.captureCharFrame()).not.toContain("Closed")
  } finally {
    app.renderer.destroy()
  }
})
