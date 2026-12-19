import path from "node:path"
import { lstat, readdir, stat } from "node:fs/promises"
import { createEffect, createMemo, createSignal, For, on, onCleanup, onMount, Show } from "solid-js"
import { useKeyboard, usePaste } from "@opentui/solid"
import { ScrollBoxRenderable } from "@opentui/core"
import { z } from "zod"
import { Menu } from "./menu"
import { FormView } from "./form"
import { PageHeader } from "./page-header"
import { BusyModal } from "./busy-modal"
import { ActionBar } from "./action-bar"
import { FilePicker } from "./vendor/termcn/file-picker"
import { theme } from "./theme"
import { capacity, type NativeRuntime } from "./native-control"
import { liveMedia, type LiveDevice, type UsbBrowser } from "./native-usb"
import { NativeUsbTransfers } from "./native-usb-transfers"
import { createFileTransfers, fileInventory, fileOutcome, type FileInventory, type FileOutcome, type FileReference, type FileTransfer } from "./native-file-transfers"
import type { FileMappingEntry, FileReview, RunningFileCopy } from "./native-file-events"
import { SelectionBasket, selectionError, type FileSelection } from "./file-selection"
import { inspectLocalPaths, inspectSelectedLocalPaths, maximumPathBytes, unsafePathText } from "./local-path"
import { NativeFileExplorer } from "./native-file-explorer"
import { revealLocalPath } from "./native-file-reveal"

const directory = z.object({
  path: z.string(), entries: z.array(z.object({ name: z.string(), path: z.string(), kind: z.enum(["directory", "file"]), bytes: z.number().nonnegative() })),
  next_cursor: z.string().nullable(), skipped: z.number().optional(),
})

type UsbTransfer = { kind: "import"; device: LiveDevice; opening: string; browser: UsbBrowser } | { kind: "export"; device?: LiveDevice }
type ConflictDecision = "replace" | "rename" | "skip"
type ConflictRequest = {
  kind: "import" | "export"
  sources: string[]
  name: string
  destination: string
  existingKind: "file" | "directory" | "other"
  incomingKind: "file" | "directory"
  replaceable: boolean
  queuedIndex?: number
}
type QueueItem = {
  key: string
  kind: "import" | "export"
  sources: string[]
  name: string
  destination: string
  state: "queued" | "checking" | "conflict" | "preparing" | "review" | "copying" | "finalizing" | "done" | "failed" | "skipped"
  detail?: string
  operation?: string
  replace?: boolean
}
type CopyOptions = {
  kind?: "import" | "export"
  sources?: string[]
  name?: string
  destination?: string
  replace?: boolean
  queuedIndex?: number
  conflictChecked?: boolean
  skipOpen?: boolean
}

export function NativeFiles(props: { safe: string; name: string; opening?: string; blocked?: string; transfers?: ReturnType<typeof createFileTransfers>; runtime: NativeRuntime; run: (args: string[]) => Promise<boolean>; back: () => void }) {
  const transfers = props.transfers ?? createFileTransfers()
  const [page, setPage] = createSignal<"explorer" | "menu" | "source" | "guest" | "usb-devices" | "usb-source" | "usb-operations" | "destination" | "name" | "transfer" | "records" | "record-destination" | "outcome" | "recover" | "discard" | "conflict" | "rename" | "queue">("explorer")
  const [selected, setSelected] = createSignal(0)
  const [operation, setOperation] = createSignal<"import" | "export">("import")
  const [sources, setSources] = createSignal<string[]>([])
  const [destination, setDestination] = createSignal("")
  const [name, setName] = createSignal("")
  const [notice, setNotice] = createSignal("")
  const [reference, setReference] = createSignal<{ entry: FileReference; location: "recent" | "inventory" }>()
  const [recordsScope, setRecordsScope] = createSignal<"import" | "export" | "recent">("import")
  const [inventory, setInventory] = createSignal<FileInventory>()
  const [inventoryCursors, setInventoryCursors] = createSignal<string[]>([])
  const [inventoryDestination, setInventoryDestination] = createSignal<string>()
  const [inventoryBusy, setInventoryBusy] = createSignal(false)
  const [inventoryNeedsOpen, setInventoryNeedsOpen] = createSignal(false)
  const [observed, setObserved] = createSignal<FileOutcome>()
  // An export the CLI reported as not done: its operation ID and the CLI's
  // sentence, which the outcome page keeps after a refresh.
  const [nothingExported, setNothingExported] = createSignal<{ id: string; reason: string }>()
  const [confirmation, setConfirmation] = createSignal<FileOutcome>()
  const [working, setWorking] = createSignal(false)
  const [copyStage, setCopyStage] = createSignal<"preparing" | "review" | "copying" | "finalizing" | "cancelling" | "reconciling">()
  const [copyReview, setCopyReview] = createSignal<FileReview>()
  const [copyMappings, setCopyMappings] = createSignal<FileMappingEntry[]>([])
  const [copied, setCopied] = createSignal(0)
  const [devices, setDevices] = createSignal<LiveDevice[]>([])
  const [usb, setUsb] = createSignal<UsbTransfer>()
  const [hostSelection, setHostSelection] = createSignal<string[]>([])
  const [safeSelection, setSafeSelection] = createSignal<string[]>([])
  const [recentDestinations, setRecentDestinations] = createSignal<string[]>([])
  const [pendingConflict, setPendingConflict] = createSignal<ConflictRequest>()
  const [conflictCursor, setConflictCursor] = createSignal(0)
  const [applyAllConflict, setApplyAllConflict] = createSignal(false)
  const [queue, setQueue] = createSignal<QueueItem[]>([])
  const [queueCursor, setQueueCursor] = createSignal(0)
  const [queuedIndex, setQueuedIndex] = createSignal<number>()
  const [queueDestination, setQueueDestination] = createSignal<{ kind: "import" | "export"; sources: string[] }>()
  const [usbInspection, setUsbInspection] = createSignal<{ returnPage: "records" | "outcome"; operation?: string; expectedManifest?: string }>()
  const usbImport = createMemo(() => { const media = usb(); return media?.kind === "import" ? media : undefined })
  let running: RunningFileCopy | undefined
  let queueApplyAll: ConflictDecision | undefined
  let queueStopped = false
  let queueSeed = 0
  let decision: { requested: boolean } | undefined
  let copyEpoch = 0
  let inventoryEpoch = 0
  let stopped = false
  let reviewScroll: ScrollBoxRenderable | undefined
  const records = () => transfers.entries().filter((entry) => entry.safe === props.safe)
  const current = () => reference()?.entry
  const details = () => reference()?.location === "recent" ? records().find((entry) => entry.id === current()?.id && entry.opening === current()?.opening) : undefined
  const generation = createMemo(() => `${props.safe}/${props.opening ?? ""}`)
  const availability = createMemo(() => props.blocked)
  const recoverable = () => !!current() && !props.blocked && observed()?.state === "ready" && observed()?.can_recover
  const discardable = () => !!current() && !props.blocked && ["ready", "incomplete"].includes(observed()?.state ?? "") && observed()?.can_discard

  function queueBaseName(kind: "import" | "export", source: string) {
    return kind === "import" ? path.basename(source) : source.split("/").at(-1) ?? source
  }

  function updateQueue(index: number, patch: Partial<QueueItem>) {
    setQueue((before) => before.map((item, position) => position === index ? { ...item, ...patch } : item))
  }

  function rememberDestination(value: string) {
    setRecentDestinations((before) => [value, ...before.filter((item) => item !== value)].slice(0, 8))
  }

  async function listSafeFolder(folder: string) {
    const entries: z.infer<typeof directory>["entries"] = []
    let cursor: string | null = null
    for (let pages = 0; pages < 50; pages++) {
      const listed = directory.parse(await props.runtime.query(["files", "list", "--safe", props.safe, ...(folder ? [folder] : []), "--json", ...(cursor ? ["--cursor", cursor] : [])]))
      entries.push(...listed.entries)
      cursor = listed.next_cursor
      if (!cursor) break
    }
    return entries
  }

  async function workspaceEntry(name: string) {
    try { return (await listSafeFolder("workspace")).find((entry) => entry.name === name) } catch { return undefined }
  }

  async function safePathKind(source: string): Promise<"file" | "directory"> {
    const parent = path.posix.dirname(source)
    const leaf = source.split("/").at(-1) ?? source
    try {
      const entry = (await listSafeFolder(parent === "." ? "" : parent)).find((value) => value.name === leaf)
      return entry?.kind === "directory" ? "directory" : "file"
    } catch { return "file" }
  }

  async function incomingKind(kind: "import" | "export", list: string[]): Promise<"file" | "directory"> {
    if (list.length !== 1) return "directory"
    if (kind === "export") return safePathKind(list[0]!)
    try { return (await stat(list[0]!)).isDirectory() ? "directory" : "file" } catch { return "file" }
  }

  async function checkConflict(kind: "import" | "export", list: string[], copyName: string, folder: string) {
    const incoming = await incomingKind(kind, list)
    const existing = kind === "import"
      ? (await workspaceEntry(copyName))?.kind
      : await lstat(path.join(folder, copyName)).then((info) => info.isFile() ? "file" as const : info.isDirectory() ? "directory" as const : "other" as const).catch((error: unknown) => {
          if (error instanceof Error && "code" in error && error.code === "ENOENT") return undefined
          throw error
        })
    if (!existing) return { exists: false, incomingKind: incoming, existingKind: undefined, replaceable: false }
    return { exists: true, incomingKind: incoming, existingKind: existing, replaceable: existing === "file" && incoming === "file" }
  }

  async function candidateExists(kind: "import" | "export", candidate: string, folder: string) {
    if (kind === "import") return !!(await workspaceEntry(candidate))
    return lstat(path.join(folder, candidate)).then(() => true).catch((error: unknown) => {
      if (error instanceof Error && "code" in error && error.code === "ENOENT") return false
      throw error
    })
  }

  async function nextAvailableName(kind: "import" | "export", original: string, folder: string, incoming: "file" | "directory") {
    const split = incoming === "file" ? (() => {
      const dot = original.lastIndexOf(".")
      return dot > 0 ? [original.slice(0, dot), original.slice(dot)] as const : [original, ""] as const
    })() : [original, ""] as const
    for (let ordinal = 2; ordinal < 1000; ordinal++) {
      const candidate = `${split[0]} (${ordinal})${split[1]}`
      if (!(await candidateExists(kind, candidate, folder))) return candidate
    }
    return `${split[0]} (${Date.now()})${split[1]}`
  }

  function startQueue(kind: "import" | "export", list: string[], folder: string) {
    if (!list.length || selectionError(list) || props.blocked || running || working() || copyStage()) return
    queueApplyAll = undefined
    queueStopped = false
    queueSeed++
    const items: QueueItem[] = list.map((source, index) => {
      const itemName = queueBaseName(kind, source)
      return {
        key: `q${queueSeed}-${index}`,
        kind,
        sources: [source],
        name: itemName,
        destination: kind === "import" ? `workspace/${itemName}` : folder,
        state: "queued",
      }
    })
    setPendingConflict(undefined); setQueuedIndex(undefined); setQueueCursor(0); setQueue(items); setNotice(""); setPage("queue")
    void advanceQueue()
  }

  async function startQueued(index: number, copyName: string, replace: boolean) {
    const item = queue()[index]
    if (!item || stopped) return
    updateQueue(index, { name: copyName, replace, state: "preparing", detail: "" })
    setOperation(item.kind); setSources(item.sources); setName(copyName); setDestination(item.destination); setPage("transfer")
    await beginCopy({ kind: item.kind, sources: item.sources, name: copyName, destination: item.destination, replace, conflictChecked: true, queuedIndex: index, skipOpen: true })
  }

  async function advanceQueue() {
    if (stopped || queueStopped || running || working() || copyStage()) return
    const nextIndex = queue().findIndex((item) => item.state === "queued")
    if (nextIndex < 0) { setQueuedIndex(undefined); if (page() !== "explorer" && page() !== "menu" && page() !== "records") setPage("queue"); return }
    setQueuedIndex(nextIndex); setQueueCursor(nextIndex)
    const item = queue()[nextIndex]!
    updateQueue(nextIndex, { state: "checking", detail: "Checking destination" })
    let opened = false
    try { opened = await props.run(["safe", "open", props.safe]) } catch { opened = false }
    if (stopped || queueStopped) return
    if (!opened) { updateQueue(nextIndex, { state: "failed", detail: "The Safe could not be opened." }); setPage("queue"); return }
    let conflict: Awaited<ReturnType<typeof checkConflict>>
    try { conflict = await checkConflict(item.kind, item.sources, item.name, item.destination) } catch { updateQueue(nextIndex, { state: "failed", detail: "The destination could not be checked." }); setPage("queue"); return }
    if (stopped || queueStopped) return
    if (conflict.exists) {
      if (queueApplyAll === "skip") {
        updateQueue(nextIndex, { state: "skipped", detail: "Skipped an existing destination." })
        void advanceQueue(); return
      }
      if (queueApplyAll === "rename") {
        const renamed = await nextAvailableName(item.kind, item.name, item.destination, conflict.incomingKind)
        if (stopped || queueStopped) return
        await startQueued(nextIndex, renamed, false); return
      }
      if (queueApplyAll === "replace" && conflict.replaceable) {
        await startQueued(nextIndex, item.name, true); return
      }
      updateQueue(nextIndex, { state: "conflict", detail: "Existing destination needs a choice." })
      setPendingConflict({ kind: item.kind, sources: item.sources, name: item.name, destination: item.destination,
        existingKind: conflict.existingKind!, incomingKind: conflict.incomingKind, replaceable: conflict.replaceable, queuedIndex: nextIndex })
      setConflictCursor(0); setApplyAllConflict(false); setNotice(""); setPage("conflict"); return
    }
    await startQueued(nextIndex, item.name, false)
  }

  function resolveConflict(choice: ConflictDecision) {
    const pending = pendingConflict()
    if (!pending || working() || copyStage()) return
    if (choice === "replace" && !pending.replaceable) {
      setNotice("Only an existing regular file can be replaced. Choose Rename or Skip.")
      return
    }
    if (applyAllConflict() && pending.queuedIndex !== undefined) queueApplyAll = choice
    if (choice === "rename") { setNotice(""); setPage("rename"); return }
    if (choice === "skip") {
      setPendingConflict(undefined)
      if (pending.queuedIndex !== undefined) {
        updateQueue(pending.queuedIndex, { state: "skipped", detail: "Skipped an existing destination." })
        setPage("queue"); void advanceQueue(); return
      }
      setNotice("Skipped. Nothing was copied."); setPage("explorer"); return
    }
    setPendingConflict(undefined)
    if (pending.queuedIndex !== undefined) { void startQueued(pending.queuedIndex, pending.name, true); return }
    setOperation(pending.kind); setSources(pending.sources); setName(pending.name); setDestination(pending.destination)
    void beginCopy({ kind: pending.kind, sources: pending.sources, name: pending.name, destination: pending.destination, replace: true, conflictChecked: true })
  }

  async function submitRename(copyName: string) {
    const pending = pendingConflict()
    if (!pending) return
    setNotice("")
    let conflict: Awaited<ReturnType<typeof checkConflict>>
    try { conflict = await checkConflict(pending.kind, pending.sources, copyName, pending.destination) } catch {
      setNotice("The destination could not be checked. Try again."); return
    }
    if (stopped) return
    if (conflict.exists) {
      setPendingConflict({ ...pending, name: copyName, existingKind: conflict.existingKind!, incomingKind: conflict.incomingKind, replaceable: conflict.replaceable })
      setPage("conflict"); setNotice(`${copyName} already exists. Choose another name or option.`); return
    }
    if (applyAllConflict() && pending.queuedIndex !== undefined) queueApplyAll = "rename"
    setPendingConflict(undefined)
    if (pending.queuedIndex !== undefined) { void startQueued(pending.queuedIndex, copyName, false); return }
    setOperation(pending.kind); setSources(pending.sources); setName(copyName); setDestination(pending.destination)
    void beginCopy({ kind: pending.kind, sources: pending.sources, name: copyName, destination: pending.destination, conflictChecked: true })
  }

  function suggestedRename(original: string, incoming: "file" | "directory") {
    if (incoming === "file") {
      const dot = original.lastIndexOf(".")
      if (dot > 0) return `${original.slice(0, dot)} (2)${original.slice(dot)}`
    }
    return `${original} (2)`
  }

  function cancelQueue() {
    queueStopped = true
    setQueue((before) => before.map((item) => item.state === "queued" ? { ...item, state: "skipped", detail: "Not started." } : item))
    if (running) { void cancelCopy(); return }
    if (copyStage()) return
    setQueuedIndex(undefined); setPage("explorer")
  }

  function retryQueue(index = queueCursor()) {
    const item = queue()[index]
    if (!item || item.state !== "failed" || running || working() || copyStage() || props.blocked) return
    queueStopped = false
    updateQueue(index, { state: "queued", detail: "", replace: false, operation: undefined })
    setQueuedIndex(undefined); setPage("queue"); void advanceQueue()
  }

  function retryCurrent() {
    const entry = details()
    if (!entry || props.blocked || !entry.sources.length) { if (!entry) setNotice("The original source list is not available for this record. Choose files again."); return }
    setUsb(undefined); setNotice("Review and confirm the new copy. Nothing has been copied yet.")
    if (entry.kind === "import") { setOperation("import"); setSources(entry.sources); setName(entry.name); setPage("name") }
    else { setOperation("export"); setSources(entry.sources); setName(entry.name); setPage("destination") }
  }

  function explorerImport(list: string[]) {
    if (!list.length || props.blocked) return
    setHostSelection([]); setSafeSelection([]); startQueue("import", list, "")
  }

  function explorerExport(list: string[], destination?: string) {
    if (!list.length || props.blocked) return
    if (destination) { rememberDestination(destination); setSafeSelection([]); startQueue("export", list, destination); return }
    setOperation("export"); setSources(list); setSafeSelection([]); setQueueDestination({ kind: "export", sources: list }); setPage("destination")
  }

  async function showInFolder() {
    const entry = current()
    if (!entry || entry.kind !== "export" || entry.usbExport) return
    try { await revealLocalPath(path.join(entry.destination, entry.name)); setNotice("") }
    catch (error) { setNotice(error instanceof Error ? error.message : "The file manager could not be opened.") }
  }

  async function read(entry: FileReference) {
    if (entry.usbExport || entry.exported) {
      const receipt = entry.exported ?? entry.usbExport?.receipt ?? null
      return fileOutcome.parse({ operation_id: entry.id, safe_id: entry.safe, opening: entry.opening, source_opening: receipt ? entry.opening : null,
        state: receipt ? "published" : "unknown", receipt, can_recover: false, can_discard: false })
    }
    const expected = generation()
    const state = await props.runtime.status()
    const opened = state.idle_lock.safes.find((safe) => safe.opening.safe_id === entry.safe && !safe.closing)?.opening
    if (stopped || !state.app_open || !state.idle_lock.host || state.idle_lock.host.closing || !opened || props.opening && props.opening !== opened.nonce || expected !== generation()) throw new Error("Safe opening unavailable")
    const result = fileOutcome.parse(await props.runtime.query(["files", "status", "--safe", entry.safe, "--operation", entry.id, "--opening", opened.nonce,
      ...(entry.kind === "export" ? ["--destination", entry.destination] : []), "--json"]))
    if (expected !== generation() || entry.safe !== props.safe || result.operation_id !== entry.id || result.safe_id !== entry.safe || result.opening !== opened.nonce || result.source_opening && result.source_opening !== entry.opening) throw new Error("Copy identity changed")
    return result
  }

  async function listTransfers(kind: "import" | "export", cursors: string[] = []) {
    const expected = generation()
    const folder = inventoryDestination()
    const epoch = ++inventoryEpoch
    const after = cursors.at(-1)
    setRecordsScope(kind); setInventory(undefined); setInventoryCursors(cursors); setSelected(0); setInventoryBusy(true); setInventoryNeedsOpen(false); setNotice("")
    try {
      const state = await props.runtime.status()
      const opened = state.idle_lock.safes.find((safe) => safe.opening.safe_id === props.safe && !safe.closing)?.opening
      if (stopped || epoch !== inventoryEpoch || expected !== generation()) return
      if (!state.app_open || !state.idle_lock.host || state.idle_lock.host.closing || !opened) {
        setInventoryNeedsOpen(state.app_open && !!state.idle_lock.host && !state.idle_lock.host.closing && !opened)
        throw new Error("Safe opening unavailable")
      }
      if (props.opening && props.opening !== opened.nonce || kind === "export" && !folder) throw new Error("Receiver unavailable")
      const result = fileInventory.parse(await props.runtime.query(["files", "transfers", "--safe", props.safe, "--opening", opened.nonce,
        ...(kind === "export" ? ["--destination", folder!] : []), ...(after ? ["--cursor", after] : []), "--limit", "8", "--json"]))
      if (stopped || epoch !== inventoryEpoch || expected !== generation()) return
      if (result.safe_id !== props.safe || result.opening !== opened.nonce || result.direction !== kind
        || after && (result.entries.some((entry) => entry.operation_id <= after) || result.next_cursor && result.next_cursor <= after)) throw new Error("Transfer inventory changed")
      setInventory(result)
    } catch {
      if (!stopped && epoch === inventoryEpoch && expected === generation()) setNotice(inventoryNeedsOpen() ? "Open this Safe to read its recorded transfers, then refresh." : "Receiver records are unavailable. Refresh before inspecting a transfer; no copy will be retried.")
    } finally { if (!stopped && epoch === inventoryEpoch) setInventoryBusy(false) }
  }

  function showTransfers(kind: "import" | "export" = "import") { setPage("records"); void listTransfers(kind) }
  function showRecent() { inventoryEpoch++; setInventoryBusy(false); setInventory(undefined); setInventoryCursors([]); setInventoryNeedsOpen(false); setNotice(""); setSelected(0); setRecordsScope("recent"); setPage("records") }
  function chooseExportReceiver() { inventoryEpoch++; setInventoryBusy(false); setInventory(undefined); setInventoryNeedsOpen(false); setNotice(""); setPage("record-destination") }
  function inspectUsb(entry?: FileReference) {
    if (!props.runtime.usb || props.blocked || working() || copyStage()) return
    setNotice("")
    setUsbInspection({ returnPage: entry ? "outcome" : "records", operation: entry?.id, expectedManifest: entry?.usbExport?.receipt?.manifest_sha256 })
    setPage("usb-operations")
  }
  async function openInventorySafe() {
    if (working()) return
    const expected = generation()
    setWorking(true)
    try { if (await props.run(["safe", "open", props.safe]) && !stopped && expected === generation()) await listTransfers(recordsScope() === "export" ? "export" : "import") }
    catch { if (!stopped && expected === generation()) setNotice("The Safe could not be opened. Reopen it before refreshing receiver records.") }
    finally { if (!stopped) setWorking(false) }
  }

  function inspectInventory(index: number) {
    const row = inventory()?.entries[index]
    const kind = recordsScope()
    if (!row || kind === "recent" || inventoryBusy()) return
    const destination = kind === "import" ? `workspace/${row.name}` : inventoryDestination()
    if (!destination) return
    void inspect({ id: row.operation_id, safe: props.safe, opening: row.source_opening, kind, name: row.name, destination }, "inventory")
  }

  async function refresh() {
    const entry = current()
    if (!entry || working() || stopped) return
    const expected = generation()
    setWorking(true)
    try {
      const result = await read(entry)
      if (!stopped && expected === generation() && current()?.id === entry.id) { setObserved(result); setNotice("") }
      return result
    } catch {
      if (!stopped && expected === generation()) { setObserved(undefined); setNotice("Recorded status is unavailable. The destination may already contain this copy. Inspect it before trying another copy.") }
    } finally { if (!stopped) setWorking(false) }
  }

  async function inspect(entry: FileReference, location: "recent" | "inventory" = "recent") {
    if (working()) return
    setReference({ entry, location }); setObserved(undefined); setConfirmation(undefined); setNotice(""); setPage("outcome")
    if (entry.usbExport || entry.exported) { await refresh(); return }
    try {
      if (!await props.run(["safe", "open", props.safe])) { setNotice("Open this Safe to inspect the recorded outcome. No copy will be retried automatically."); return }
      await refresh()
    } catch { if (!stopped) setNotice("The Safe could not be opened. Keep the operation ID; no copy will be retried automatically.") }
  }

  async function finishCopy(copy: RunningFileCopy, entry: FileTransfer, approval: { requested: boolean }, epoch: number, fromUsb: boolean, queuedIndex?: number) {
    let beforeApproval: "cancelled-before-copy" | "interrupted" | undefined
    let usbUnconfirmed = fromUsb
    let reason: string | undefined
    try {
      const result = await copy.done
      const finished = result.finished
      // The CLI's own advice names its --name option; here the name is typed in the form.
      if (finished?.outcome !== "completed") reason = result.reason?.replace(" with --name", "")
      // The CLI looked at the destination: an export it reports as not done is not unknown.
      if (entry.kind === "export" && finished?.outcome !== "completed" && reason?.includes("Nothing was exported")) setNothingExported({ id: entry.id, reason })
      usbUnconfirmed = fromUsb && (!finished || finished.outcome === "interrupted")
      if (!approval.requested && finished && finished.outcome !== "completed") beforeApproval = finished.outcome
      if (entry.kind === "export" && finished?.outcome === "completed" && finished.receipt) {
        const updated = entry.usbExport ? { ...entry, usbExport: { receipt: finished.receipt } } : { ...entry, exported: finished.receipt }
        transfers.remember(updated)
        if (!stopped && epoch === copyEpoch && current()?.id === entry.id) setReference({ entry: updated, location: "recent" })
      }
    }
    catch {
      try { await copy.cancel() }
      catch { if (!stopped && epoch === copyEpoch) { setCopyStage("cancelling"); setNotice("Copy cleanup is not confirmed. No new copy can start; check the runtime before continuing.") }; return }
      if (!stopped && epoch === copyEpoch) setNotice("The copy result was lost. Checking its recorded outcome; no copy will be retried automatically.")
    }
    if (running === copy) running = undefined
    if (beforeApproval) transfers.forget(entry.id, entry.safe)
    if (stopped || epoch !== copyEpoch) return
    setCopyStage(undefined); setWorking(false)
    if (queuedIndex !== undefined) {
      if (beforeApproval) updateQueue(queuedIndex, { state: "skipped", detail: beforeApproval === "cancelled-before-copy" ? "Cancelled before copying." : "Stopped before copying." })
      else if (reason) updateQueue(queuedIndex, { state: "failed", detail: reason })
      else updateQueue(queuedIndex, { state: "done", detail: "Copy completed and verified." })
      setReference(undefined); setSelected(0); setPage("queue")
      if (!beforeApproval && reason) setNotice(reason)
      if (stopped || queueStopped) { setQueuedIndex(undefined); return }
      void advanceQueue()
      return
    }
    if (beforeApproval) {
      setObserved(undefined); setCopyReview(undefined); setSelected(0); setPage("explorer")
      setNotice(beforeApproval === "cancelled-before-copy" ? "Cancelled before copying. No file contents were copied." : usbUnconfirmed ? "USB preparation stopped. Check the runtime before removing the device." : reason ?? "Preparation stopped before approval. Check the source and destination.")
      return
    }
    setPage(current() ? "outcome" : "records")
    await refresh()
    if (!stopped && epoch === copyEpoch && reason && !notExported()) setNotice(reason)
    if (!stopped && epoch === copyEpoch && usbUnconfirmed) setNotice("The USB transfer was interrupted. Check the recorded outcome and runtime before removing the device.")
  }

  async function cancelCopy() {
    const copy = running
    if (!copy) return
    if (queuedIndex() !== undefined) queueStopped = true
    setCopyStage("cancelling")
    try { await copy.cancel() }
    catch { if (!stopped) setNotice("Copy cleanup is not confirmed. Inspect the recorded outcome before another attempt.") }
  }

  async function beginCopy(options?: CopyOptions) {
    if (working() || copyStage() || props.blocked) return
    const copyKind = options?.kind ?? operation()
    const copySources = options?.sources ?? sources()
    const copyName = options?.name ?? name()
    const copyDestination = options?.destination ?? destination()
    const queued = options?.queuedIndex
    if (!copySources.length || selectionError(copySources)) return
    const safe = props.safe
    setNotice(""); setWorking(true)
    try {
      if (!options?.skipOpen && !await props.run(["safe", "open", safe]) || stopped || props.safe !== safe) return
      const expected = generation()
      const state = await props.runtime.status()
      if (stopped || expected !== generation()) return
      const opened = state.idle_lock.safes.find((entry) => entry.opening.safe_id === safe && !entry.closing)?.opening
      if (!state.app_open || !state.idle_lock.host || state.idle_lock.host.closing || !opened) { setNotice("The Safe is no longer available. Reopen it before copying."); if (queued !== undefined) { updateQueue(queued, { state: "failed", detail: "The Safe is no longer available." }); setPage("queue") } return }
      if (props.opening && props.opening !== opened.nonce) { setNotice("The Safe opening changed. Refresh Files and review the copy again."); if (queued !== undefined) { updateQueue(queued, { state: "failed", detail: "The Safe opening changed." }); setPage("queue") } return }
      const media = usb()
      if (media?.kind === "import" && media.opening !== opened.nonce) { setNotice("The Safe opening changed. Select the USB files again."); return }
      if (media?.kind === "export" && !media.device) return
      if (media?.kind !== "export" && !options?.replace && !options?.conflictChecked) {
        let conflict: Awaited<ReturnType<typeof checkConflict>>
        try { conflict = await checkConflict(copyKind, copySources, copyName, copyDestination) } catch {
          if (!stopped && !queued) { setCopyStage(undefined); setNotice("The destination could not be checked. Check it before trying again.") }
          if (queued !== undefined) { updateQueue(queued, { state: "failed", detail: "The destination could not be checked." }); setPage("queue") }
          return
        }
        if (stopped || expected !== generation()) return
        if (conflict.exists) {
          setPendingConflict({ kind: copyKind, sources: copySources, name: copyName, destination: copyDestination,
            existingKind: conflict.existingKind!, incomingKind: conflict.incomingKind, replaceable: conflict.replaceable, queuedIndex: queued })
          setConflictCursor(0); setApplyAllConflict(false); setPage("conflict")
          if (queued !== undefined) updateQueue(queued, { state: "conflict", detail: "Existing destination needs a choice." })
          return
        }
      }
      const id = crypto.randomUUID().replaceAll("-", "")
      const usbExport = media?.kind === "export" ? media.device : undefined
      const publishedName = usbExport ? `Oblivion-${id}` : copyName
      const entry: FileTransfer = { id, safe, opening: opened.nonce, kind: copyKind, name: publishedName, sources: copySources,
        destination: usbExport ? `USB ${usbExport.name} · /${publishedName}/files` : copyKind === "import" ? `workspace/${publishedName}` : copyDestination,
        ...(usbExport ? { usbExport: {} } : {}),
      }
      transfers.remember(entry)
      if (queued !== undefined) updateQueue(queued, { state: "preparing", operation: id, detail: "Preparing copy" })
      setOperation(copyKind); setSources(copySources); setName(copyName); setDestination(copyDestination)
      setReference({ entry, location: "recent" }); setObserved(undefined); setCopyReview(undefined); setCopyMappings([]); setCopied(0); setCopyStage("preparing"); setPage("transfer")
      const replace = options?.replace ? ["--replace"] : []
      const args = entry.kind === "import"
        ? ["files", "import", "--safe", entry.safe, ...(media?.kind === "import" ? ["--usb", media.device.id] : []), ...entry.sources.flatMap((source) => ["--source", source]), "--name", entry.name, ...replace]
        : ["files", "export", "--safe", entry.safe, ...entry.sources.flatMap((source) => ["--path", source]), ...(usbExport ? ["--usb", usbExport.id] : ["--destination", entry.destination, "--name", entry.name, ...replace])]
      const epoch = ++copyEpoch
      const approval = { requested: false }
      decision = approval
      const copy = props.runtime.files.start({ args: [...args, "--operation", entry.id, "--opening", opened.nonce],
        identity: { operation_id: entry.id, safe_id: entry.safe, opening: entry.opening }, direction: entry.kind,
        name: entry.name, sources: entry.sources,
      }, (event) => {
        if (stopped || epoch !== copyEpoch) return
        if (event.event === "mapping") setCopyMappings((entries) => [...entries, ...event.entries])
        if (event.event === "review") { setCopyReview(event); setCopyStage("review"); if (queued !== undefined) updateQueue(queued, { state: "review", detail: "Waiting for approval" }) }
        if (event.event === "progress") { setCopied(event.bytes); setCopyStage(event.phase); if (queued !== undefined) updateQueue(queued, { state: event.phase === "finalizing" ? "finalizing" : "copying", detail: `${event.bytes.toLocaleString("en-US")} B transferred` }) }
        if (event.event === "finished") { setCopyStage("reconciling"); if (queued !== undefined) updateQueue(queued, { state: "finalizing", detail: "Checking recorded outcome" }) }
      })
      running = copy
      void finishCopy(copy, entry, approval, epoch, !!media, queued)
    } catch {
      if (!stopped) {
        setCopyStage(undefined); setNotice("The copy could not be prepared. Check the runtime before confirming again.")
        if (queued !== undefined) { updateQueue(queued, { state: "failed", detail: "The copy could not be prepared." }); setPage("queue") }
        else if (current()) { setPage("outcome"); }
      }
    }
    finally { if (!stopped) setWorking(false) }
  }

  async function approveCopy() {
    const copy = running
    const review = copyReview()
    const entry = current()
    const epoch = copyEpoch
    const approval = decision
    if (!copy || !review || !entry || !approval || working() || props.blocked || copyStage() !== "review") return
    let allowed = false
    setWorking(true)
    try {
      const state = await props.runtime.status()
      const opened = state.idle_lock.safes.find((safe) => safe.opening.safe_id === entry.safe && !safe.closing)?.opening
      if (stopped || epoch !== copyEpoch || running !== copy) return
      if (!state.app_open || !state.idle_lock.host || state.idle_lock.host.closing || !opened || opened.nonce !== entry.opening || props.opening && props.opening !== opened.nonce) { void cancelCopy(); return }
      allowed = true
    } catch { void cancelCopy() }
    finally { if (!stopped && epoch === copyEpoch) setWorking(false) }
    if (!allowed || stopped || epoch !== copyEpoch || running !== copy) return
    setCopyStage("copying")
    approval.requested = true
    try { await copy.approve(review.summary.manifest_sha256) }
    catch { await cancelCopy() }
  }

  async function prepare(action: "recover" | "discard") {
    if (working() || props.blocked) return
    const result = await refresh()
    if (!result || stopped || (action === "recover" ? !recoverable() : !discardable())) return
    setConfirmation(result); setPage(action)
  }

  async function execute() {
    const entry = current()
    const reviewed = confirmation()
    const action = page()
    if (!entry || !reviewed || working() || props.blocked || !["recover", "discard"].includes(action)) return
    const result = await refresh()
    if (!result || stopped) return
    if (JSON.stringify(result) !== JSON.stringify(reviewed) || (action === "recover" ? !recoverable() : !discardable())) {
      setConfirmation(undefined); setPage("outcome"); setNotice("The recorded outcome changed. Review its current state before continuing."); return
    }
    setWorking(true); setPage("outcome"); setConfirmation(undefined)
    try {
      await props.run(["files", action, "--safe", entry.safe, "--operation", entry.id, "--opening", result.opening,
        ...(entry.kind === "export" ? ["--destination", entry.destination] : []), "--json"])
    } catch { /* Always inspect authoritative status after a lost reply. */ }
    finally { if (!stopped) { setWorking(false); await refresh(); if (reference()?.location === "inventory" && recordsScope() !== "recent") await listTransfers(recordsScope() === "export" ? "export" : "import", inventoryCursors()) } }
  }

  function back() {
    if (page() === "transfer" && running) { void cancelCopy(); return }
    if (working() || copyStage()) return
    if (page() === "explorer") { props.back(); return }
    if (page() === "conflict") {
      const pending = pendingConflict()
      setPendingConflict(undefined); setConflictCursor(0); setApplyAllConflict(false)
      if (pending?.queuedIndex !== undefined) { updateQueue(pending.queuedIndex, { state: "skipped", detail: "Cancelled at conflict." }); setPage("queue"); void advanceQueue(); return }
      setNotice("Cancelled. Nothing was copied."); setPage("explorer"); return
    }
    if (page() === "rename") { setPage("conflict"); setConflictCursor(0); return }
    if (page() === "queue") { cancelQueue(); return }
    if (page() === "destination" && queueDestination()) { setQueueDestination(undefined); setPage("explorer"); return }
    if (page() === "usb-source") { void endUsb(false); return }
    if (page() === "usb-devices" && usb()?.kind === "export") { setPage("guest"); setSelected(0); return }
    if (page() === "menu") { props.back(); return }
    if (page() === "recover" || page() === "discard") { setConfirmation(undefined); setPage("outcome"); return }
    if (page() === "outcome") { setPage("records"); setSelected(0); return }
    if (page() === "record-destination") { setPage("records"); if (recordsScope() !== "recent") void listTransfers(recordsScope() === "export" ? "export" : "import"); return }
    if (page() === "records") { inventoryEpoch++; setInventoryBusy(false) }
    setPage("menu"); setSelected(0)
  }

  function continueSelection() {
    if (!sources().length) return
    if (usb()?.kind === "export") { void refreshUsb(); return }
    setName(sources().length === 1 ? path.basename(sources()[0]!) : operation() === "import" ? "Imported files" : "Exported files")
    setPage(operation() === "import" || sources().length > 1 ? "name" : "destination")
  }

  async function refreshUsb() {
    if (working() || !props.runtime.usb) return
    setWorking(true); setSelected(0); setDevices([]); setNotice(""); setPage("usb-devices")
    try {
      const result = liveMedia.parse(await props.runtime.query(["runtime", "live-media", "--json"]))
      if (!stopped) setDevices(result.devices)
    } catch { if (!stopped) setNotice("USB media could not be inspected. Press R to retry.") }
    finally { if (!stopped) setWorking(false) }
  }

  async function openUsb(device: LiveDevice) {
    if (working() || props.blocked || !props.runtime.usb) return
    setWorking(true); setNotice("")
    try {
      if (!await props.run(["safe", "open", props.safe]) || stopped) return
      const state = await props.runtime.status()
      const opening = state.idle_lock.safes.find((entry) => entry.opening.safe_id === props.safe && !entry.closing)?.opening.nonce
      if (stopped) return
      if (!state.app_open || !state.idle_lock.host || state.idle_lock.host.closing || !opening || props.opening && props.opening !== opening) throw new Error("The Safe is no longer open.")
      setUsb({ kind: "import", device, opening, browser: props.runtime.usb.open(props.safe, device.id, opening) })
      setOperation("import"); setSources([]); setPage("usb-source")
    } catch { if (!stopped) setNotice("The USB could not be opened for this Safe. Refresh media and retry.") }
    finally { if (!stopped) setWorking(false) }
  }

  function chooseUsb(device: LiveDevice) {
    if (working() || props.blocked) return
    if (usb()?.kind === "export") {
      if (device.read_only) return
      setUsb({ kind: "export", device })
      void beginCopy()
      return
    }
    void openUsb(device)
  }

  async function endUsb(keepSelection: boolean) {
    const media = usb()
    if (media?.kind !== "import" || working()) return
    setWorking(true); setNotice("")
    try {
      await media.browser.close()
      if (stopped || usb() !== media) return
      if (keepSelection && !props.blocked && props.opening === media.opening) { continueSelection(); return }
      setUsb(undefined); setSources([]); setPage("usb-devices"); setSelected(0)
    } catch {
      if (!stopped && usb() === media) {
        setUsb(undefined); setSources([]); setPage("usb-devices"); setSelected(0)
        setNotice("USB removal was not confirmed. Check the runtime before continuing.")
      }
    } finally { if (!stopped) setWorking(false) }
  }

  function startExport(toUsb: boolean) {
    void props.run(["safe", "open", props.safe]).then((ok) => {
      if (!ok || stopped) return
      setUsb(toUsb ? { kind: "export" } : undefined)
      setOperation("export"); setSources([]); setPage("guest")
    })
  }

  const actions = () => [
    { name: "Import", description: "Choose local files or folders across directories. A verified copy is published into this Safe's writable workspace.", action: "Choose source", disabled: props.blocked, run: () => { setUsb(undefined); setOperation("import"); setSources([]); setPage("source") } },
    ...(props.runtime.usb ? [{ name: "Import from USB", description: "Open a separate USB device in an isolated transfer VM. Choose files to copy into this Safe's workspace.", action: "Choose USB", disabled: props.blocked, run: () => { setUsb(undefined); void refreshUsb() } }] : []),
    { name: "Export", description: "Choose files or folders under workspace and imports, then a destination on this computer.", action: "Choose Safe files", disabled: props.blocked, run: () => startExport(false) },
    ...(props.runtime.usb ? [{ name: "Export to USB", description: "Choose Safe files, then approve copying them to a separate USB drive.", action: "Choose Safe files", disabled: props.blocked, run: () => startExport(true) }] : []),
    { name: "Transfers and recovery", description: "Find receiver records after restarting this manager. Inspect current status before recovering or discarding; no copy is retried automatically.", action: "Inspect transfers", run: () => showTransfers() },
  ]
  const label = () => observed()?.state === "published" ? current()?.usbExport ? "USB export verified and device released." : "Copy completed and verified."
    : observed()?.state === "ready" ? "Verified copy · publication unconfirmed"
    : observed()?.state === "incomplete" ? "Copy incomplete · inspect staging"
    : observed()?.state === "discarded" ? "Private staging discarded"
    : notExported() ? "Nothing was exported"
    : "Outcome unknown · inspect before another copy"
  // The CLI said this export wrote nothing, and no record says otherwise.
  const notExported = () => current()?.id === nothingExported()?.id && (!observed() || observed()?.state === "unknown") ? nothingExported()!.reason : undefined
  const description = () => { const entry = current(); const device = page() === "transfer" ? usb()?.device : undefined; return entry ? `${entry.kind === "import" ? "Import" : "Export"} · ${props.name}${device ? ` · USB ${device.name}` : ""}\nOperation ${entry.id}` : "Choose a recorded operation." }
  function mappedDestination(mapping: FileMappingEntry) {
    if (mapping.covered_by !== null) return `Included in selection ${mapping.covered_by + 1}`
    const entry = current()
    if (entry?.usbExport) return `${entry.name}/files/${sources().length === 1 ? "" : "selection/"}${mapping.alias}`
    return `${entry?.name ?? name()}${sources().length === 1 ? "" : `/${mapping.alias}`}`
  }

  createEffect(on([generation, availability], () => {
    const media = usb()
    if (page() === "usb-source" && media?.kind === "import" && (props.blocked || props.opening !== media.opening)) void endUsb(false)
    setObserved(undefined); setConfirmation(undefined)
    inventoryEpoch++; setInventory(undefined); setInventoryCursors([]); setInventoryDestination(undefined); setInventoryBusy(false); setInventoryNeedsOpen(false); setRecordsScope("import")
    if (reference()?.location === "inventory") { setReference(undefined); setSelected(0); if (["outcome", "recover", "discard", "record-destination"].includes(page())) setPage("records") }
    if (["recover", "discard"].includes(page())) setPage("outcome")
    const copy = running
    if (!copy) return
    const entry = details()
    const approval = decision
    running = undefined
    const epoch = ++copyEpoch
    setCopyStage("cancelling")
    void copy.cancel().catch(() => {}).then(async () => {
      if (entry && approval) { const qi = queue().findIndex((item) => item.operation === entry.id); await finishCopy(copy, entry, approval, epoch, !!media, qi >= 0 ? qi : undefined); return }
      if (!stopped && epoch === copyEpoch) { setWorking(false); setCopyStage(undefined); setPage("records") }
    })
  }, { defer: true }))
  createEffect(() => { if (reference()?.location === "recent" && !details()) { setObserved(undefined); setConfirmation(undefined); setReference(undefined); setPage("records"); if (running) void cancelCopy() } })
  onCleanup(() => { stopped = true; copyEpoch++; inventoryEpoch++; void running?.cancel().catch(() => {}); const media = usb(); if (media?.kind === "import") void media.browser.close().catch(() => {}) })
  useKeyboard((key) => {
    if (key.defaultPrevented) return
    if (page() === "explorer") return
    if (page() === "transfer" && key.name === "escape") { key.preventDefault(); void cancelCopy(); return }
    if (page() === "transfer" && ["pageup", "pagedown", "home", "end"].includes(key.name)) {
      key.preventDefault()
      if (key.name === "home") reviewScroll?.scrollTo(0)
      if (key.name === "end") reviewScroll?.scrollTo(reviewScroll.scrollHeight)
      if (key.name === "pageup" || key.name === "pagedown") reviewScroll?.scrollBy((key.name === "pageup" ? -1 : 1) * Math.max(1, (reviewScroll?.viewport.height ?? 2) - 1))
      return
    }
    if (working()) return
    if (key.name === "escape" && ["menu", "records", "outcome", "conflict", "rename", "queue"].includes(page())) { key.preventDefault(); back(); return }
    if (page() === "conflict" && pendingConflict()) {
      const pending = pendingConflict()!
      const choices = 3
      if (key.name === "up" || key.name === "k") { key.preventDefault(); setConflictCursor((conflictCursor() + choices - 1) % choices); return }
      if (key.name === "down" || key.name === "j") { key.preventDefault(); setConflictCursor((conflictCursor() + 1) % choices); return }
      if (key.name === "a" && pending.queuedIndex !== undefined) { key.preventDefault(); setApplyAllConflict(!applyAllConflict()); return }
      if (key.name === "r" || key.name === "return" && conflictCursor() === 0) { key.preventDefault(); resolveConflict("replace"); return }
      if (key.name === "n" || key.name === "return" && conflictCursor() === 1) { key.preventDefault(); resolveConflict("rename"); return }
      if (key.name === "s" || key.name === "return" && conflictCursor() === 2) { key.preventDefault(); resolveConflict("skip"); return }
      return
    }
    if (page() === "queue") {
      const items = queue()
      if (key.name === "up" || key.name === "k") { key.preventDefault(); setQueueCursor((queueCursor() + Math.max(1, items.length) - 1) % Math.max(1, items.length)); return }
      if (key.name === "down" || key.name === "j") { key.preventDefault(); setQueueCursor((queueCursor() + 1) % Math.max(1, items.length)); return }
      if (key.name === "r") { key.preventDefault(); const at = items[queueCursor()]?.state === "failed" ? queueCursor() : items.findIndex((item) => item.state === "failed"); if (at >= 0) retryQueue(at); return }
      if (key.name === "h") { key.preventDefault(); showTransfers(); return }
      return
    }
    if (page() === "records") {
      if (key.name === "i") { key.preventDefault(); showTransfers(); return }
      if (key.name === "e") { key.preventDefault(); chooseExportReceiver(); return }
      if (key.name === "u" && props.runtime.usb) { key.preventDefault(); inspectUsb(); return }
      if (key.name === "m") { key.preventDefault(); showRecent(); return }
      if (key.name === "o" && inventoryNeedsOpen()) { key.preventDefault(); void openInventorySafe(); return }
      if (recordsScope() === "recent") return
      const kind = recordsScope() === "export" ? "export" : "import"
      if (key.name === "r") { key.preventDefault(); void listTransfers(kind); return }
      if (inventoryBusy()) return
      if (key.name === "pagedown" && inventory()?.next_cursor) { key.preventDefault(); void listTransfers(kind, [...inventoryCursors(), inventory()!.next_cursor!]); return }
      if (key.name === "pageup" && inventoryCursors().length) { key.preventDefault(); void listTransfers(kind, inventoryCursors().slice(0, -1)); return }
    }
    if (page() !== "outcome") return
    if (key.name === "u" && current()?.usbExport && props.runtime.usb) { key.preventDefault(); inspectUsb(current()); return }
    if (key.name === "r" && !current()?.usbExport) { key.preventDefault(); void refresh() }
    if (key.name === "f" && observed()?.state === "published" && current()?.kind === "export" && !current()?.usbExport) { key.preventDefault(); void showInFolder(); return }
    if (key.name === "t" && current() && !current()?.usbExport && observed()?.state !== "published" && !recoverable()) { key.preventDefault(); retryCurrent(); return }
    if (key.name === "c" && recoverable()) { key.preventDefault(); void prepare("recover") }
    if (key.name === "d" && discardable()) { key.preventDefault(); void prepare("discard") }
  })

  return <box flexGrow={1} minHeight={0} flexDirection="column" gap={1}>
    <Show when={page() === "explorer"}><NativeFileExplorer safe={props.safe} name={props.name} runtime={props.runtime} blocked={props.blocked} opening={props.opening}
      hostSelection={hostSelection()} safeSelection={safeSelection()} onHostSelection={setHostSelection} onSafeSelection={setSafeSelection}
      onImportHost={explorerImport} onExportSafe={explorerExport}
      onHistory={() => showTransfers()} onMenu={() => { setPage("menu"); setSelected(0) }} onBack={props.back} /></Show>
    <Show when={page() === "conflict" && pendingConflict()}>
      <Menu title="Destination already exists" description={`${pendingConflict()!.kind === "import" ? "Import into this Safe" : "Export to this computer"} · ${props.name}\nName · ${pendingConflict()!.name}\nExisting · ${pendingConflict()!.existingKind}\nIncoming · ${pendingConflict()!.incomingKind}\nExisting items are never overwritten silently.`}
        items={[
          { name: "Replace existing", description: "Replace the existing regular file with this incoming file. Other files are not touched.", action: "Replace file", disabled: pendingConflict()!.replaceable ? undefined : "Only a regular file can replace an existing regular file. Choose Rename or Skip.", run: () => resolveConflict("replace") },
          { name: "Rename new copy", description: "Keep the existing item and copy this one under a new name.", action: "Choose name", run: () => resolveConflict("rename") },
          { name: "Skip this item", description: pendingConflict()!.queuedIndex !== undefined ? "Leave the existing item unchanged and move to the next queued item." : "Leave the existing item unchanged. Nothing is copied.", action: "Skip", run: () => resolveConflict("skip") },
        ]}
        selected={conflictCursor()} change={setConflictCursor} focused disabled={working()}
        choose={(index) => { const choice = index === 0 ? "replace" : index === 1 ? "rename" : "skip"; resolveConflict(choice) }} back={back}
        toolbar={[
          ...(pendingConflict()?.queuedIndex !== undefined ? [{ title: applyAllConflict() ? "Apply to all: On" : "Apply to all", key: "A", run: () => setApplyAllConflict(!applyAllConflict()) }] : []),
          { title: "Back", key: "Esc", run: back },
        ]} />
    </Show>
    <Show when={page() === "rename" && pendingConflict()} keyed>{(pending) => <FormView form={{ title: "Rename new copy", description: `Keep the existing ${pending.name} and copy this item under a new name.\nDestination · ${pending.destination}`,
      fields: [{ id: "name", label: "New name", value: suggestedRename(pending.name, pending.incomingKind), validate: (value) => !value || unsafePathText.test(value) || value.includes("/") || value.includes("\\") || value === "." || value === ".." || Buffer.byteLength(value) > 255 ? "Choose a single file or folder name." : undefined }],
      submit: "Use this name", run: async () => {} }} cancel={() => setPage("conflict")} submit={(values) => { void submitRename(values.name) }} />}</Show>
    <Show when={page() === "queue"}>
      <PageHeader title="Copy queue" description={`${props.name} · ${queue().filter((item) => item.state === "done").length} of ${queue().length} completed · History stays consistent with files status.`} />
      <scrollbox flexGrow={1} minHeight={0}><box flexDirection="column" gap={1}>
        <For each={queue()}>{(item, index) => <box flexDirection="column">
          <text fg={item.state === "failed" ? theme.feedback.warning : item.state === "done" ? theme.feedback.success : theme.text.base}>{`${queueCursor() === index() ? "› " : "  "}${index() + 1}. ${item.name} · ${item.state}`}</text>
          <text fg={theme.text.muted}>{`   ${item.kind === "import" ? "Import" : "Export"} → ${item.kind === "import" ? `workspace/${item.name}` : item.destination}${item.replace ? " · replace" : ""}${item.detail ? ` · ${item.detail}` : ""}${item.operation ? ` · ${item.operation.slice(0, 8)}` : ""}`}</text>
        </box>}</For>
      </box></scrollbox>
      <ActionBar focused disabled={false} actions={[
        { title: "Retry failed", key: "R", disabled: !queue().some((item) => item.state === "failed") || working() || !!copyStage(), run: () => retryQueue() },
        { title: "Transfers", key: "H", run: () => showTransfers() },
        { title: "Cancel queue", key: "Esc", run: cancelQueue },
      ]} />
    </Show>
    <Show when={page() === "menu"}><Menu title="Files" description={`${props.name} · Explicit copies between this computer and this Safe.`}
      items={actions()} selected={selected()} change={setSelected} focused disabled={working()} choose={(index) => { const action = actions()[index]; if (!action?.disabled) action?.run() }} back={props.back} />
      <text fg={theme.text.muted}>Agents running in another terminal keep working. Files are shared by agents in this Safe.</text>
    </Show>
    <Show when={page() === "usb-devices"}><Menu title="Choose USB device" description={usb()?.kind === "export" ? `Export from ${props.name} · Writing starts after manifest approval.` : `Import into ${props.name} · The device will open in read-only mode.`}
      items={devices().map((device) => ({ name: device.name, badge: capacity(device.bytes), description: usb()?.kind === "export" ? `Review the selected Safe files before writing to ${device.name}.` : `Copy files from ${device.name} into the Safe workspace.`, action: usb()?.kind === "export" ? "Review export" : "Browse files", disabled: props.blocked || (usb()?.kind === "export" && device.read_only ? "Read-only device" : undefined), run: () => {} }))}
      selected={selected()} change={setSelected} focused disabled={working()} choose={(index) => { const device = devices()[index]; if (device) chooseUsb(device) }} back={back}
      toolbar={[{ title: "Refresh", key: "R", disabled: working(), run: () => { void refreshUsb() } }, { title: "Back", key: "Esc", run: back }]}
      empty={working() ? "Inspecting USB devices…" : "No available devices. Connect a separate USB drive and refresh."} />
    </Show>
    <Show when={page() === "records"}><Menu title="File transfers" description={recordsScope() === "recent" ? "Recent operations · The latest 32 references stay in this manager's RAM, including copies with an uncertain outcome."
      : recordsScope() === "import" ? `In this Safe · ${props.name}\nImports recorded in the encrypted volume. Choose an item to check its current outcome.`
      : `On this computer · ${inventoryDestination()}\nExports recorded in this folder. Choose an item to check its current outcome.`}
      items={recordsScope() === "recent" ? records().map((entry) => ({ name: `${entry.kind === "import" ? "Import" : "Export"} ${entry.name}`, badge: entry.id.slice(0, 8), description: `Operation ${entry.id}\nFrom ${entry.sources.join("\n")}\nTo ${entry.destination}`, action: "Inspect outcome", run: () => { void inspect(entry) } }))
        : (inventory()?.entries ?? []).map((entry) => ({ name: entry.name, badge: entry.operation_id.slice(0, 8), description: "Check the recorded outcome before recovering or discarding.", run: () => {} }))}
      selected={selected()} change={setSelected} focused disabled={working() || inventoryBusy()} details={recordsScope() === "recent"}
      choose={(index) => { if (recordsScope() !== "recent") { inspectInventory(index); return }; const entry = records()[index]; if (entry) void inspect(entry) }} back={back}
      toolbar={[
        { title: "In this Safe", key: "I", run: () => showTransfers() },
        { title: "Choose export folder", key: "E", run: chooseExportReceiver },
        ...(props.runtime.usb ? [{ title: "USB exports", key: "U", run: () => inspectUsb() }] : []),
        { title: `Recent in RAM (${records().length})`, key: "M", run: showRecent },
        ...(recordsScope() !== "recent" ? [
          { title: "Refresh", key: "R", run: () => { void listTransfers(recordsScope() === "export" ? "export" : "import") } },
          ...(inventoryNeedsOpen() ? [{ title: "Open Safe", key: "O", run: () => { void openInventorySafe() } }] : []),
          { title: "Previous", key: "PageUp", disabled: !inventoryCursors().length || inventoryBusy(), run: () => { void listTransfers(recordsScope() === "export" ? "export" : "import", inventoryCursors().slice(0, -1)) } },
          { title: "Next", key: "PageDown", disabled: !inventory()?.next_cursor || inventoryBusy(), run: () => { void listTransfers(recordsScope() === "export" ? "export" : "import", [...inventoryCursors(), inventory()!.next_cursor!]) } },
        ] : []),
        { title: "Back", key: "Esc", run: back },
      ]}
      empty={recordsScope() === "recent" ? "No operations recorded in this manager yet." : inventoryBusy() ? "Reading receiver records…" : !inventory() ? "Refresh to read this receiver's records."
        : inventory()?.next_cursor ? "No records for this Safe on this page. Continue to the next page." : "No receiver records in this location."} />
      <Show when={inventory()?.skipped}><text flexShrink={0} fg={theme.feedback.info}>{inventory()!.skipped} receiver records skipped on this page.</text></Show>
    </Show>
    <Show when={page() === "usb-operations" && usbInspection()} keyed>{(inspection) => <NativeUsbTransfers
      safe={props.safe} name={props.name} opening={props.opening} blocked={props.blocked} operation={inspection.operation} expectedManifest={inspection.expectedManifest}
      runtime={props.runtime} run={props.run} back={() => { setUsbInspection(undefined); setPage(inspection.returnPage) }} />}</Show>
    <Show when={page() === "record-destination"}><LocalChooser directoryOnly title="Find exported transfers" back={back} choose={(value) => { setInventoryDestination(value); showTransfers("export") }} /></Show>
    <Show when={page() === "outcome"}><PageHeader title="Copy outcome" description={description()} />
      <scrollbox flexGrow={1} minHeight={0}><box flexDirection="column" gap={1}>
        <text fg={observed()?.state === "published" ? theme.feedback.success : theme.feedback.warning}>{label()}</text>
        <Show when={notExported()}>{(reason) => <text fg={theme.text.base}>{reason()}</text>}</Show>
        <Show when={details()}>{(entry) => <text fg={theme.text.muted}>{`From · ${entry().sources.join("\n")}`}</text>}</Show>
        <text fg={theme.text.muted}>{`Name · ${current()?.name}\nTo · ${current()?.kind === "export" && !current()?.usbExport ? path.join(current()!.destination, current()!.name) : current()?.destination}`}</text>
        <Show when={observed()?.receipt}>{(receipt) => <text fg={theme.text.muted}>{`Manifest entries · ${receipt().entries} · ${receipt().bytes.toLocaleString("en-US")} B\nSHA-256 ${receipt().manifest_sha256}`}</text>}</Show>
        <Show when={observed()?.state === "published"}><text fg={theme.text.muted}>{current()?.usbExport ? "USB receipt from this manager run. The device's current contents have not been rechecked." : current()?.exported ? "Receipt from this manager run. The destination keeps no Oblivion record. Later changes to its files are not checked." : "Recorded publication receipt. Later changes to destination files are not checked."}</text></Show>
        <Show when={observed()?.source_opening && observed()?.source_opening !== observed()?.opening}><text fg={theme.feedback.info}>This copy belongs to an earlier opening. Its status was checked against the current Safe opening.</text></Show>
        <Show when={(!observed() || observed()?.state === "unknown") && !notExported()}><text fg={theme.text.muted}>{current()?.usbExport ? "The copy may have reached the USB. Check removal status and the operation folder before trying again." : "The copy may have reached its destination. Check recorded status and the destination before creating another operation."}</text></Show>
        <Show when={props.blocked}><text fg={theme.feedback.warning}>{props.blocked}</text></Show>
      </box></scrollbox>
      <ActionBar focused disabled={working()} actions={[
        ...(current()?.usbExport ? [] : [{ title: "Refresh status", key: "R", run: () => { void refresh() } }]),
        ...(observed()?.state === "published" && current()?.kind === "export" && !current()?.usbExport ? [{ title: "Show in folder", key: "F", run: () => { void showInFolder() } }] : []),
        ...(current()?.usbExport && props.runtime.usb ? [{ title: "Inspect USB", key: "U", run: () => inspectUsb(current()) }] : []),
        ...(recoverable() ? [{ title: "Recover verified copy", key: "C", run: () => { void prepare("recover") } }] : []),
        ...(discardable() ? [{ title: "Discard staging", key: "D", run: () => { void prepare("discard") } }] : []),
        ...(current() && !current()?.usbExport && observed()?.state !== "published" && !recoverable() ? [{ title: "Retry copy", key: "T", run: retryCurrent }] : []),
        { title: "Back", key: "Esc", run: back },
      ]} />
    </Show>
    <Show when={page() === "recover" || page() === "discard"}><FormView form={{ title: page() === "recover" ? "Publish verified copy?" : "Discard incomplete copy?",
      description: `${description()}\nDestination · ${current()?.destination}\n${page() === "recover" ? "Confirm publication using the verified copy. No source files are copied again; an existing destination is never overwritten." : "Remove only this operation's private staging. Published files and other operations are kept."}`,
      fields: [], submit: page() === "recover" ? "Publish verified copy" : "Discard private staging", run: async () => {},
    }} cancel={back} submit={() => { void execute() }} /></Show>
    <Show when={page() === "source" || page() === "destination"}><LocalChooser directoryOnly={page() === "destination"} back={back}
      recents={page() === "destination" ? recentDestinations() : undefined}
      pickFiles={props.runtime.pickFiles} pickerScope={page() === "source" && !props.blocked ? generation() : undefined}
      selection={page() === "source" ? { paths: sources(), change: setSources, continue: continueSelection } : undefined} choose={(value) => {
      if (page() === "destination") {
        rememberDestination(value)
        const queued = queueDestination()
        if (queued) { setQueueDestination(undefined); startQueue("export", queued.sources, value); return }
        setDestination(value); void beginCopy()
        return
      }
      setDestination(value); void beginCopy()
    }} /></Show>
    <Show when={page() === "guest"}><GuestChooser safe={props.safe} runtime={props.runtime} back={back} selection={{ paths: sources(), change: setSources, continue: continueSelection }} /></Show>
    <Show when={page() === "usb-source" && !working() && usbImport()} keyed>{(media) => <GuestChooser safe={props.safe} runtime={props.runtime} media={media} back={back} selection={{ paths: sources(), change: setSources, continue: () => { void endUsb(true) } }} />}</Show>
    <Show when={page() === "name"}><FormView form={{ title: sources().length > 1 ? "Name the collection" : "Name the imported copy", description: `${sources().length > 1 ? "One folder will hold all selected items. You review their names next.\n" : ""}${usbImport() ? `USB ${usbImport()?.device.name}` : operation() === "import" ? "Source on this computer" : "Source in the Safe"} · ${sources().length > 3
      // A long selection would push the name field off the screen. The next page lists every item.
      ? `${sources().length} selected items\n${sources().slice(0, 2).join("\n")}\nand ${sources().length - 2} more, listed on the next page` : sources().join("\n")}`, fields: [{ id: "name", label: operation() === "import" ? "Workspace name" : "Export folder name", value: name(), validate: (value) => !value || unsafePathText.test(value) || value.includes("/") || value.includes("\\") || value === "." || value === ".." || Buffer.byteLength(value) > 255 ? "Choose a single file or folder name." : undefined }], submit: operation() === "import" ? "Review copy" : "Choose destination", run: async () => {} }} cancel={back} submit={(values) => { setName(values.name); if (operation() === "export") { setPage("destination"); return }; void beginCopy() }} /></Show>
    <Show when={page() === "transfer"}><PageHeader title={copyStage() === "review" ? operation() === "import" ? "Confirm import" : "Confirm export" : copyStage() === "copying" ? "Copying files" : copyStage() === "finalizing" ? "Finalizing copy" : copyStage() === "cancelling" ? "Cancelling copy" : "Preparing copy"} description={description()} />
      <Show when={copyStage() === "copying" || copyStage() === "finalizing"}><text flexShrink={0} fg={theme.feedback.info}>{`${copied().toLocaleString("en-US")} B / ${copyReview()?.summary.bytes.toLocaleString("en-US") ?? "?"} B transferred`}</text></Show>
      <Show when={copyStage() === "finalizing"}><text flexShrink={0} fg={theme.text.muted}>All payload bytes were sent. Verification and publication are still in progress.</text></Show>
      <scrollbox ref={(value: ScrollBoxRenderable) => { reviewScroll = value }} flexGrow={1} minHeight={0}><box flexDirection="column" gap={1}>
        <text fg={theme.text.muted}>{`From · ${sources().length === 1 ? details()?.sources[0] : `${sources().length} selected items`}\nTo · ${current()?.destination}`}</text>
        <Show when={copyReview() && copyStage() === "review"}><text fg={theme.text.base}><b>Destination names · PageUp / PageDown to scroll</b></text>
          <For each={copyMappings()}>{(mapping) => <text fg={mapping.covered_by === null ? theme.text.base : theme.text.muted}>{`${mapping.input_index + 1}. ${details()?.sources[mapping.input_index]}\n   → ${mappedDestination(mapping)}`}</text>}</For>
        </Show>
        <Show when={copyReview()}>{(review) => <>
          <text fg={theme.text.base}>{`${review().summary.files.toLocaleString("en-US")} selected files · ${review().summary.directories.toLocaleString("en-US")} selected folders\n${review().summary.bytes.toLocaleString("en-US")} B total · ${review().summary.entries.toLocaleString("en-US")} manifest entries`}</text>
          <Show when={review().summary.skipped_links}><text fg={theme.feedback.warning}>{`${review().summary.skipped_links.toLocaleString("en-US")} symbolic ${review().summary.skipped_links === 1 ? "link is" : "links are"} left out: links are not copied.`}</text></Show>
          <text fg={theme.text.muted}>{`Manifest SHA-256\n${review().summary.manifest_sha256}`}</text>
        </>}</Show>
        <Show when={copyStage() === "review"}><text fg={theme.feedback.info}>These counts cover the recursive selection. File contents are not transferred until you approve this manifest.</text></Show>
        <Show when={copyStage() === "review" && current()?.kind === "export"}><text fg={theme.text.muted}>{current()?.usbExport ? "Approval opens this USB for writing. Exported files are readable outside the Safe." : "Exported copies use the destination filesystem's protection."}</text></Show>
        <Show when={copyStage() === "cancelling" || copyStage() === "reconciling"}><text fg={theme.feedback.warning}>Waiting for the owned copy process and checking its recorded outcome. A destination may already have been published.</text></Show>
      </box></scrollbox>
      <ActionBar focused disabled={working() || ["cancelling", "reconciling"].includes(copyStage() ?? "")} actions={[
        ...(copyStage() === "review" ? [{ title: current()?.usbExport ? "Write to USB" : "Approve copy", key: "Enter", run: () => { void approveCopy() } }] : []),
        { title: "Cancel copy", key: "Esc", run: () => { void cancelCopy() } },
      ]} />
    </Show>
    <Show when={props.blocked && page() !== "outcome"}><text flexShrink={0} fg={theme.feedback.warning}>{props.blocked}</text></Show>
    <Show when={notice()}><text flexShrink={0} fg={theme.feedback.warning}>{notice()}</text></Show>
    <Show when={working() || inventoryBusy() && page() === "records"}><BusyModal text={inventoryBusy() ? "Reading receiver records" : page() === "outcome" ? "Checking copy outcome" : page() === "usb-source" ? "Disconnecting USB device" : page() === "usb-devices" ? "Preparing USB selection" : "Checking Safe opening"} /></Show>
    <Show when={copyStage() === "preparing"}><BusyModal text="Preparing recursive copy review" cancellable cancel={() => { void cancelCopy() }} /></Show>
  </box>
}

export function LocalChooser(props: { directoryOnly: boolean; filesOnly?: boolean; title?: string; initialDirectory?: string; recents?: string[]; selection?: FileSelection; pickFiles?: NativeRuntime["pickFiles"]; pickerScope?: string; choose: (value: string) => void; back: () => void }) {
  const [current, setCurrent] = createSignal(props.initialDirectory ?? process.cwd())
  const [entries, setEntries] = createSignal<{ name: string; directory: boolean; bytes: number }[]>([])
  const [selected, setSelected] = createSignal(0)
  const [offset, setOffset] = createSignal(0)
  const [total, setTotal] = createSignal(0)
  const [error, setError] = createSignal("")
  const [working, setWorking] = createSignal(false)
  const [view, setView] = createSignal<"browse" | "path" | "review" | "basket" | "recents">("browse")
  const [recentSelected, setRecentSelected] = createSignal(0)
  const [entered, setEntered] = createSignal("")
  const [candidates, setCandidates] = createSignal<{ path: string; directory: boolean; bytes: number }[]>([])
  const [picker, setPicker] = createSignal<AbortController>()
  const candidate = () => candidates().length === 1 ? candidates()[0] : undefined
  let stopped = false

  function parentDir() { const parent = path.dirname(current()); return parent === current() ? null : parent }
  function enterPath() { setError(""); setView("path") }
  function cancelPath() { setCandidates([]); setError(""); setView("browse") }
  function browseCandidate() { const value = candidate(); if (!value?.directory || working()) return; cancelPath(); void load(value.path) }
  function updateSelection(paths: string[]) {
    const error = selectionError(paths)
    if (error) { setError(error); return false }
    props.selection?.change(paths); setError(""); return true
  }
  function toggle(value: string) {
    const selection = props.selection
    if (!selection) { props.choose(value); return true }
    return updateSelection(selection.paths.includes(value) ? selection.paths.filter((path) => path !== value) : [...selection.paths, value])
  }
  function useCandidates() {
    if (working() || !candidates().length || props.filesOnly && candidate()?.directory) return
    const selection = props.selection
    if (!selection) { const value = candidate(); if (value) props.choose(value.path); return }
    if (updateSelection([...new Set([...selection.paths, ...candidates().map((value) => value.path)])])) cancelPath()
  }

  async function reviewPaths(read: () => ReturnType<typeof inspectLocalPaths>, message: string, valid = () => true) {
    if (working()) return
    const from = view()
    setWorking(true)
    setError("")
    try {
      const selected = await read()
      if (stopped || view() !== from || !valid() || !selected.length) return
      if (selected.some(({ info }) => info.isSymbolicLink() || !info.isDirectory() && !info.isFile())) { setError("Choose a regular local file or directory. Symbolic links are not selectable."); return }
      if (props.directoryOnly && selected.some(({ info }) => !info.isDirectory())) { setError("This operation requires a directory. Choose a local folder."); return }
      setCandidates(selected.map(({ path, info }) => ({ path, directory: info.isDirectory(), bytes: info.size })))
      setView("review")
    } catch {
      if (!stopped && view() === from && valid()) setError(message)
    }
    finally { if (!stopped) setWorking(false) }
  }

  function inspect(value: string, drop = false) {
    if (working()) return
    if (!drop) setEntered(value)
    return reviewPaths(() => inspectLocalPaths(value, current(), drop), drop
      ? "Could not read the dropped paths. Drop existing local files or use Enter path to inspect one path at a time."
      : "Enter one existing local path or local file:// URL. Controls, remote authorities and multiple paths are not accepted.")
  }

  async function chooseRecent(value: string) {
    if (working()) return
    setWorking(true)
    try {
      const info = await stat(value)
      if (stopped) return
      if (!info.isDirectory()) throw new Error("not a directory")
      setView("browse"); props.choose(value)
    } catch { if (!stopped) { setView("browse"); setError("This recent folder is no longer available. Choose another location.") } }
    finally { if (!stopped) setWorking(false) }
  }

  async function openDesktopPicker() {
    const scope = props.pickerScope
    const choose = props.pickFiles
    if (!scope || !choose || !props.selection || working() || view() !== "browse") return
    const request = new AbortController()
    setPicker(request)
    const valid = () => !request.signal.aborted && scope === props.pickerScope
    try {
      await reviewPaths(async () => {
        const paths = await choose(request.signal)
        return valid() ? inspectSelectedLocalPaths(paths) : []
      }, "The desktop selection is unavailable. Use the file list or Enter path.", valid)
    } finally { if (!stopped) setPicker(undefined) }
  }

  function choose(index: number) {
    if (working()) return
    const entry = entries()[index]
    if (!entry) return
    if (entry.directory) { void load(path.join(current(), entry.name)); return }
    toggle(path.join(current(), entry.name))
  }

  async function load(next: string, start = 0) {
    if (working()) return
    setWorking(true)
    try {
      const available = (await readdir(next, { withFileTypes: true })).filter((item) => (item.isDirectory() || !props.directoryOnly && item.isFile()) && !unsafePathText.test(item.name)).sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name))
      const page = await Promise.all(available.slice(start, start + 100).map(async (item) => ({ name: item.name, directory: item.isDirectory(), bytes: item.isFile() ? (await stat(path.join(next, item.name))).size : 0 })))
      if (stopped) return
      setCurrent(next); setEntries(page); setOffset(start); setTotal(available.length); setSelected(0); setError("")
    } catch { if (!stopped) setError("This directory cannot be read. Choose another location.") }
    finally { if (!stopped) setWorking(false) }
  }
  onMount(() => { void load(current()) })
  onCleanup(() => { stopped = true; picker()?.abort() })
  // A new status that names the same opening must not close a chooser in use.
  createEffect(on(createMemo(() => props.pickerScope), () => {
    picker()?.abort()
    if (view() === "review") cancelPath()
  }, { defer: true }))
  usePaste((event) => {
    if (event.defaultPrevented) return
    const drop = view() === "browse" && !!props.selection
    if (!drop && view() !== "path") return
    if (drop && working()) { event.preventDefault(); return }
    if (event.bytes.length > maximumPathBytes) { event.preventDefault(); setError("Pasted paths exceed 64 KiB."); return }
    try {
      const value = new TextDecoder("utf-8", { fatal: true }).decode(event.bytes)
      if (!unsafePathText.test(value)) {
        if (drop) { event.preventDefault(); void inspect(value, true) }
        return
      }
    } catch { /* Invalid UTF-8 cannot name a selectable path. */ }
    event.preventDefault()
    setError(drop ? "Drop paths without control characters or line breaks." : "Paste one path without control characters or line breaks.")
  })
  useKeyboard((key) => {
    if (key.defaultPrevented) return
    if (picker() && key.name === "escape") { key.preventDefault(); picker()?.abort(); return }
    if (working()) return
    if (view() === "path") return
    if (view() === "basket") return
    if (view() === "recents") {
      const values = props.recents ?? []
      if (key.name === "escape") { key.preventDefault(); setView("browse"); return }
      if (key.name === "up" || key.name === "k") { key.preventDefault(); setRecentSelected((recentSelected() + Math.max(1, values.length) - 1) % Math.max(1, values.length)); return }
      if (key.name === "down" || key.name === "j") { key.preventDefault(); setRecentSelected((recentSelected() + 1) % Math.max(1, values.length)); return }
      if (key.name === "return" || key.name === "enter") { key.preventDefault(); const value = values[recentSelected()]; if (value) void chooseRecent(value) }
      return
    }
    if (view() === "review") {
      if (candidates().length > 1) {
        if (key.name === "escape") { key.preventDefault(); cancelPath() }
        if (key.name === "return") { key.preventDefault(); useCandidates() }
        return
      }
      if (key.name === "b" && candidate()?.directory) { key.preventDefault(); browseCandidate() }
      return
    }
    if (key.name === "escape") { key.preventDefault(); props.back(); return }
    if (key.name === "d" && props.pickFiles && props.pickerScope && props.selection) { key.preventDefault(); void openDesktopPicker(); return }
    if (key.name === "p") { key.preventDefault(); enterPath(); return }
    if (key.name === "r" && props.directoryOnly && props.recents?.length) { key.preventDefault(); setView("recents"); return }
    if (key.name === "b" && props.selection) { key.preventDefault(); setView("basket"); return }
    if (key.name === "c" && props.selection?.paths.length) { key.preventDefault(); props.selection.continue(); return }
    if (key.name === "backspace") { key.preventDefault(); void load(path.dirname(current())); return }
    if (key.name === "." && props.directoryOnly) { key.preventDefault(); props.choose(current()); return }
    if (key.name === "." && props.selection) { key.preventDefault(); toggle(current()); return }
    if (key.name === "space" && !props.selection) { key.preventDefault(); const entry = entries()[selected()]; if (entry && (!props.filesOnly || !entry.directory)) props.choose(path.join(current(), entry.name)); return }
    if (key.name === "pagedown" && offset() + 100 < total()) { key.preventDefault(); void load(current(), offset() + 100) }
    if (key.name === "pageup" && offset()) { key.preventDefault(); void load(current(), Math.max(0, offset() - 100)) }
  })
  return <box flexGrow={1} minHeight={0} flexDirection="column">
    <Show when={view() === "basket" && props.selection}><SelectionBasket selection={props.selection!} back={() => setView("browse")} /></Show>
    <Show when={view() === "recents" && props.recents?.length}><Menu title="Recent export folders" description="Choose a recently used destination on this computer."
      items={props.recents!.map((value) => ({ name: value, description: "Use this folder for the export.", run: () => {} }))}
      selected={recentSelected()} change={setRecentSelected} focused disabled={working()}
      choose={(index) => { const value = props.recents?.[index]; if (value) void chooseRecent(value) }} back={() => setView("browse")}
      toolbar={[{ title: "Back", key: "Esc", run: () => setView("browse") }]} /></Show>
    <Show when={view() === "path"}><FormView form={{ title: "Enter local path", description: "Type, paste or drop one local path. A local file:// URL also works.",
      fields: [{ id: "path", label: "File or directory on this computer", value: entered(), validate: (value) => !value || unsafePathText.test(value) ? "Enter one path without control characters or line breaks." : undefined }],
      submit: "Inspect path", run: async () => {} }} cancel={cancelPath} submit={(values) => { void inspect(values.path) }} /></Show>
    <Show when={view() === "review" && candidate()}><FormView form={{ title: "Review local path", description: `${candidate()?.path}\n${candidate()?.directory ? "Directory" : `Regular file · ${candidate()?.bytes.toLocaleString("en-US")} B`}\n${props.filesOnly && candidate()?.directory ? "This operation accepts files. Browse this folder to choose one." : props.selection ? "Add this path to the import selection." : "Choose this path to continue to the operation's review."}`,
      fields: [], submit: props.filesOnly && candidate()?.directory ? "Browse folder" : props.selection ? "Add to selection" : candidate()?.directory ? "Choose folder" : "Choose file", run: async () => {} }} cancel={cancelPath} submit={() => { if (props.filesOnly && candidate()?.directory) { browseCandidate(); return }; useCandidates() }} /></Show>
    <Show when={view() === "review" && candidate()?.directory && !props.filesOnly}><ActionBar actions={[{ title: "Browse folder", key: "B", disabled: working(), run: browseCandidate }]} /></Show>
    <Show when={view() === "review" && candidates().length > 1}>
      <PageHeader title="Review selected paths" description={`${candidates().length} local files and folders to add to the import selection.`} />
      <scrollbox flexGrow={1} minHeight={1} focused>
        <For each={candidates()}>{(value) => <box flexDirection="column" paddingBottom={1}>
          <text fg={theme.text.base}>{value.path}</text>
          <text fg={theme.text.muted}>{value.directory ? "Directory" : `Regular file · ${value.bytes.toLocaleString("en-US")} B`}</text>
        </box>}</For>
      </scrollbox>
      <ActionBar actions={[
        { title: "Add to selection", key: "Enter", run: useCandidates },
        { title: "Cancel", key: "Esc", run: cancelPath },
      ]} />
    </Show>
    <Show when={view() === "browse" && props.selection}><PageHeader title="Choose local files" description={props.pickFiles ? "Use Desktop picker to drop files or choose them in a window. Enter opens folders. Space selects." : "Drop or paste paths in a supported terminal. Enter opens folders. Space selects."} />
      <FilePicker currentDir={current()} parentDir={parentDir()} entries={entries().map((entry) => ({ ...entry, path: path.join(current(), entry.name) }))} selected={props.selection!.paths} focused busy={working()}
        next={offset() + 100 < total()} previous={offset() > 0} onNavigate={(next) => { void load(next) }} onChange={updateSelection}
        onNext={() => { void load(current(), offset() + 100) }} onPrevious={() => { void load(current(), Math.max(0, offset() - 100)) }} onBack={props.back} />
      <ActionBar actions={[
        ...(props.pickFiles && props.pickerScope ? [{ title: "Desktop picker", key: "D", disabled: working(), run: () => { void openDesktopPicker() } }] : []),
        { title: "Enter path", key: "P", run: enterPath },
        { title: `Selected items (${props.selection!.paths.length})`, key: "B", run: () => setView("basket") },
        { title: "Select this folder", key: ".", run: () => toggle(current()) },
        { title: "Continue", key: "C", disabled: !props.selection!.paths.length, run: props.selection!.continue },
      ]} />
    </Show>
    <Show when={view() === "browse" && !props.selection}><Menu title={props.title ?? (props.directoryOnly ? "Choose destination directory" : "Choose a local file or folder")} description={`${current()}\n${props.filesOnly ? "Space chooses a file" : "Space chooses an entry"} · Enter opens folders · ${total()} entries`} selected={selected()} change={setSelected} focused disabled={working()}
    items={entries().map((entry, index) => ({ name: `${entry.name}${entry.directory ? "/" : ""}`, badge: entry.directory ? "Folder" : `${entry.bytes.toLocaleString("en-US")} B`, description: "", run: () => choose(index) }))}
    choose={choose}
    toolbar={[
      { title: "Enter path", key: "P", run: enterPath },
      ...(props.directoryOnly && props.recents?.length ? [{ title: "Recent folders", key: "R", run: () => setView("recents") }] : []),
      { title: "Parent", key: "Backspace", run: () => { void load(path.dirname(current())) } },
      ...(props.directoryOnly ? [{ title: "Use this folder", key: ".", run: () => props.choose(current()) }] : []),
      { title: "Previous", key: "PageUp", disabled: offset() === 0, run: () => { void load(current(), Math.max(0, offset() - 100)) } },
      { title: "Next", key: "PageDown", disabled: offset() + 100 >= total(), run: () => { void load(current(), offset() + 100) } },
    ]}
    empty={error() || (working() ? "Reading directory…" : "No selectable entries. Backspace opens the parent directory.")}
    details={false} back={props.back} /></Show><Show when={error()}><text flexShrink={0} fg={theme.feedback.warning}>{error()}</text></Show><Show when={working()}><BusyModal text={picker() ? "Choose files in the desktop window" : "Reading local path"} cancel={picker() ? () => picker()?.abort() : undefined} /></Show></box>
}

export function GuestChooser(props: { safe: string; runtime: NativeRuntime; media?: { device: LiveDevice; browser: UsbBrowser }; selection: FileSelection; back: () => void }) {
  const [page, setPage] = createSignal<z.infer<typeof directory>>({ path: "", entries: [], next_cursor: null })
  const [cursors, setCursors] = createSignal<string[]>([])
  const [working, setWorking] = createSignal(false)
  const [error, setError] = createSignal("")
  const [basket, setBasket] = createSignal(false)
  let stopped = false
  function parentDir() { if (!page().path) return null; const parent = path.posix.dirname(page().path); return parent === "." ? "" : parent }
  async function load(path: string, history: string[] = []) {
    if (working()) return
    setWorking(true)
    try {
      const cursor = history.at(-1)
      const next = directory.parse(await (props.media ? props.media.browser.page(path, cursor)
        : props.runtime.query(["files", "list", "--safe", props.safe, ...(path ? [path] : []), "--json", ...(cursor ? ["--cursor", cursor] : [])])))
      if (!stopped) { setPage(next); setCursors(history); setError("") }
    } catch { if (!stopped) setError(props.media ? "This USB folder is unavailable. Return to the device list to retry." : "Safe files are unavailable. Return and reopen Files to retry.") }
    finally { if (!stopped) setWorking(false) }
  }
  onMount(() => { void load("") })
  onCleanup(() => { stopped = true })
  useKeyboard((key) => {
    if (key.defaultPrevented) return
    if (props.media && working() && key.name === "escape") { key.preventDefault(); props.back(); return }
    if (working() || basket()) return
    if (key.name === "b") { key.preventDefault(); setBasket(true) }
    if (key.name === "c" && props.selection.paths.length) { key.preventDefault(); props.selection.continue() }
  })
  return <box flexGrow={1} minHeight={0} flexDirection="column" gap={1}>
    <Show when={basket()}><SelectionBasket selection={props.selection} back={() => setBasket(false)} /></Show>
    <Show when={!basket()}><PageHeader title={props.media ? `Browse USB ${props.media.device.name}` : "Choose Safe files"} description={props.media ? "Read-only USB · Space selects files or folders. Continue when your selection is ready." : "Select files or folders across workspace and imports. Space selects; continue when your selection is ready."} />
    <FilePicker currentDir={`/${page().path}`} parentDir={parentDir()} entries={page().entries.map((entry) => ({ ...entry, directory: entry.kind === "directory" }))} selected={props.selection.paths} focused busy={working()}
      next={!!page().next_cursor} previous={!!cursors().length} onNavigate={(path) => { void load(path) }} onChange={(paths) => { const error = selectionError(paths); if (error) { setError(error); return }; props.selection.change(paths); setError("") }}
      onNext={() => { const cursor = page().next_cursor; if (cursor) void load(page().path, [...cursors(), cursor]) }}
      onPrevious={() => { void load(page().path, cursors().slice(0, -1)) }} onBack={props.back} />
    <ActionBar actions={[{ title: `Selected items (${props.selection.paths.length})`, key: "B", run: () => setBasket(true) }, { title: "Continue", key: "C", disabled: !props.selection.paths.length, run: props.selection.continue }]} /></Show>
    <Show when={error()}><text fg={theme.feedback.warning}>{error()}</text></Show>
    <Show when={working()}><BusyModal text={props.media ? "Reading USB files" : "Reading Safe files"} /></Show>
  </box>
}
