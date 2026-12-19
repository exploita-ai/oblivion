import { expect, test } from "bun:test"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { testRender } from "@opentui/solid"
import { NativeFiles, LocalChooser } from "../src/native-files"
import { nativePreview } from "../src/native-control"
import type { FileCopyRequest, FileEvent, FileFinished, NativeFileClient } from "../src/native-file-events"
import { revealLocalPath } from "../src/native-file-reveal"

const safe = "0123456789abcdef0123456789abcdef"
const opening = "d".repeat(32)
const digest = "f".repeat(64)

async function visible(app: Awaited<ReturnType<typeof testRender>>, text: string) {
  const deadline = performance.now() + 2500
  while (performance.now() < deadline) { await app.renderOnce(); if (app.captureCharFrame().includes(text)) return; await Bun.sleep(5) }
  throw new Error(`Missing ${text}\n${app.captureCharFrame()}`)
}

async function fixture(workspace: string[] = []) {
  const root = await mkdtemp(path.join(os.tmpdir(), "oblivion-explorer-ui-"))
  const first = path.join(root, "one.txt")
  const second = path.join(root, "two.txt")
  await writeFile(first, "one")
  await writeFile(second, "two")
  const base = nativePreview(() => {})
  await base.run(["unlock"])
  const names = [...workspace]
  const commands: string[][] = []
  type Copy = {
    input: FileCopyRequest
    emit: (event: FileEvent) => void
    approved: Promise<void>
    finish: (reason?: string) => void
    failed: () => void
  }
  const copies: Copy[] = []
  const files: NativeFileClient = {
    start(input, emit) {
      const approved = Promise.withResolvers<void>()
      const completion = Promise.withResolvers<{ code: number; finished?: FileFinished; reason?: string }>()
      const entry: Copy = {
        input, emit, approved: approved.promise,
        finish(reason) {
          const event: FileFinished = { event: "finished", identity: input.identity, outcome: reason ? "interrupted" : "completed", receipt: reason ? null : { id: input.identity.operation_id, manifest_sha256: digest, entries: 1, bytes: 3 } }
          emit(event)
          completion.resolve(reason ? { code: 1, finished: event, reason } : { code: 0, finished: event })
        },
        failed() {
          const event: FileFinished = { event: "finished", identity: input.identity, outcome: "interrupted", receipt: null }
          emit(event); completion.resolve({ code: 1, finished: event, reason: "simulated failure" })
        },
      }
      copies.push(entry)
      return {
        async approve(_hash: string) { approved.resolve() },
        async cancel() { entry.failed() },
        done: completion.promise,
      }
    },
    async close() {},
  }
  const runtime = { ...base, files,
    status: async () => {
      const state = await base.status()
      return { ...state, idle_lock: { ...state.idle_lock, safes: state.idle_lock.safes.map((entry) => ({ ...entry, opening: { ...entry.opening, nonce: opening } })) } }
    },
    query: async (args: string[]) => {
      if (args[0] === "files" && args[1] === "list") {
        const json = args.indexOf("--json")
        const folder = args[4] === "--json" ? "" : args.slice(4, json).join("/")
        if (!folder) return { path: "", entries: [{ name: "workspace", path: "workspace", kind: "directory", bytes: 0 }], next_cursor: null, skipped: 0 }
        if (folder !== "workspace") return { path: folder, entries: [], next_cursor: null, skipped: 0 }
        // A conflict is injected through names and the kind map below.
        return { path: "workspace", entries: names.map((name) => ({ name, path: `workspace/${name}`, kind: name.endsWith("/") ? "directory" : "file", bytes: 3 })), next_cursor: null, skipped: 0 }
      }
      if (args[0] === "files" && args[1] === "status") {
        const id = args[args.indexOf("--operation") + 1] ?? "0".repeat(32)
        return { operation_id: id, safe_id: safe, opening, source_opening: opening, state: "published", receipt: { id, manifest_sha256: digest, entries: 1, bytes: 3 }, can_recover: false, can_discard: false }
      }
      throw new Error(`Unexpected query ${args.join(" ")}`)
    },
  }
  return { root, first, second, copies, runtime, names,
    run: async (args: string[]) => { commands.push(args); return await base.run(args) === 0 },
    commands,
  }
}

function review(copy: Awaited<ReturnType<typeof fixture>>["copies"][number], name: string) {
  const selected = name
  const entries = [{ input_index: 0, alias: name, covered_by: null }]
  const mapping_sha256 = new Bun.CryptoHasher("sha256").update(JSON.stringify([selected, entries.map((entry) => [entry.input_index, entry.alias, entry.covered_by])])).digest("hex")
  copy.emit({ event: "mapping", identity: copy.input.identity, selected, start: 0, total: 1, entries, mapping_sha256 })
  copy.emit({ event: "review", identity: copy.input.identity, direction: copy.input.direction, name: copy.input.name,
    summary: { manifest_sha256: digest, mapping_sha256, entries: 1, files: 1, directories: 0, skipped_links: 0, bytes: 3 } })
}

async function until(check: () => boolean) {
  const deadline = performance.now() + 2500
  while (performance.now() < deadline) { if (check()) return; await Bun.sleep(5) }
  throw new Error("Timed out waiting for the copy")
}

async function addHostPath(app: Awaited<ReturnType<typeof testRender>>, value: string, count: number) {
  await app.mockInput.pressKey("p")
  await visible(app, "Enter path on this computer")
  await app.mockInput.pressKey("END")
  await app.mockInput.pressKey("u", { ctrl: true })
  await app.mockInput.pasteBracketedText(value)
  await app.mockInput.pressEnter()
  await app.mockInput.pressEnter()
  await visible(app, `Import (${count})`)
}

test("the unified panel imports a host selection as a per-item queue and completes every item", async () => {
  const state = await fixture()
  const app = await testRender(() => <NativeFiles safe={safe} name="Research" opening={opening} runtime={state.runtime} run={state.run} back={() => {}} />, { width: 120, height: 30, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await visible(app, "This computer")
    await visible(app, "Safe · Research")
    await app.mockInput.pressKey("p")
    await visible(app, "Enter path on this computer")
    await app.mockInput.pressKey("END")
    await app.mockInput.pressKey("u", { ctrl: true })
    await app.mockInput.pasteBracketedText(state.first)
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await visible(app, "Import (1)")
    await addHostPath(app, state.second, 2)
    await app.mockInput.pressKey("i")
    await until(() => state.copies.length === 1)
    review(state.copies[0]!, "one.txt")
    await visible(app, "Confirm import")
    await app.mockInput.pressEnter()
    await state.copies[0]!.approved
    state.copies[0]!.finish()
    await until(() => state.copies.length === 2)
    review(state.copies[1]!, "two.txt")
    await visible(app, "Confirm import")
    await app.mockInput.pressEnter()
    await state.copies[1]!.approved
    state.copies[1]!.finish()
    await visible(app, "2 of 2 completed")
    expect(state.copies[0]!.input.args).toContain("one.txt")
    expect(state.copies[1]!.input.args).toContain("two.txt")
  } finally { await app.dispose(); await rm(state.root, { recursive: true }) }
})

test("conflicts ask before copying and apply-to-all replace uses explicit --replace", async () => {
  const state = await fixture(["one.txt", "two.txt"])
  const app = await testRender(() => <NativeFiles safe={safe} name="Research" opening={opening} runtime={state.runtime} run={state.run} back={() => {}} />, { width: 120, height: 30, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await addHostPath(app, state.first, 1)
    await addHostPath(app, state.second, 2)
    await app.mockInput.pressKey("i")
    await visible(app, "Destination already exists")
    expect(state.copies).toHaveLength(0)
    await app.mockInput.pressKey("a")
    await visible(app, "Apply to all: On")
    await app.mockInput.pressKey("r")
    await until(() => state.copies.length === 1)
    expect(state.copies[0]!.input.args).toContain("--replace")
    review(state.copies[0]!, "one.txt")
    await visible(app, "Confirm import")
    await app.mockInput.pressEnter()
    await state.copies[0]!.approved
    state.copies[0]!.finish()
    await until(() => state.copies.length === 2)
    expect(state.copies[1]!.input.args).toContain("--replace")
    review(state.copies[1]!, "two.txt")
    await visible(app, "Confirm import")
    await app.mockInput.pressEnter()
    await state.copies[1]!.approved
    state.copies[1]!.finish()
    await visible(app, "2 of 2 completed")
  } finally { await app.dispose(); await rm(state.root, { recursive: true }) }
})

test("rename keeps the existing item and failed queue entries can be retried", async () => {
  const state = await fixture(["one.txt"])
  const app = await testRender(() => <NativeFiles safe={safe} name="Research" opening={opening} runtime={state.runtime} run={state.run} back={() => {}} />, { width: 120, height: 30, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await addHostPath(app, state.first, 1)
    await app.mockInput.pressKey("i")
    await visible(app, "Destination already exists")
    await app.mockInput.pressKey("n")
    await visible(app, "Rename new copy")
    await visible(app, "one (2).txt")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await until(() => state.copies.length === 1)
    expect(state.copies[0]!.input.name).toBe("one (2).txt")
    expect(state.copies[0]!.input.args).not.toContain("--replace")
    review(state.copies[0]!, "one (2).txt")
    await visible(app, "Confirm import")
    await app.mockInput.pressEnter()
    await state.copies[0]!.approved
    state.copies[0]!.failed()
    await visible(app, "simulated failure")
    await app.mockInput.pressKey("r")
    await until(() => state.copies.length === 2)
    review(state.copies[1]!, "one (2).txt")
    await visible(app, "Confirm import")
    await app.mockInput.pressEnter()
    await state.copies[1]!.approved
    state.copies[1]!.finish()
    await visible(app, "1 of 1 completed")
  } finally { await app.dispose(); await rm(state.root, { recursive: true }) }
})

test("recent export folders are offered and choosing one is validated", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "oblivion-recent-"))
  const chosen: string[] = []
  const app = await testRender(() => <LocalChooser directoryOnly initialDirectory={root} recents={[root]} choose={(value) => chosen.push(value)} back={() => {}} />, { width: 100, height: 28, kittyKeyboard: true })
  try {
    await app.renderOnce()
    await visible(app, "Recent folders")
    await app.mockInput.pressKey("r")
    await visible(app, "Recent export folders")
    await app.mockInput.pressEnter()
    await until(() => chosen.length === 1)
    expect(chosen).toEqual([root])
  } finally { await app.dispose(); await rm(root, { recursive: true }) }
})

test("show in folder rejects relative and missing paths without opening anything", async () => {
  await expect(revealLocalPath("relative/path")).rejects.toThrow("Only an absolute local path")
  await expect(revealLocalPath("/definitely/not/a/real/oblivion/path")).rejects.toThrow()
})
