import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show } from "solid-js"
import { useKeyboard, usePaste, useRenderer, useTerminalDimensions } from "@opentui/solid"
import { ActionItem } from "@oblivion/tui-kit"
import { ActionBar } from "./action-bar"
import { BusyModal } from "./busy-modal"
import { Menu, type MenuItem } from "./menu"
import { FormView } from "./form"
import { palette, theme } from "./theme"
import { capacity, nativeStatus, resourceSummary, RuntimeStopped, stoppedStatus, type NativeOverlay, type NativeRuntime, type NativeStatus, type StoppedNeed } from "./native-control"
import { NativeNetwork, NativeNetworkIndicator, NativeSystem, scopedNetworkObservation, type NetworkObservation } from "./native-network"
import { NativeFiles } from "./native-files"
import { createFileTransfers } from "./native-file-transfers"
import { NativeIdle } from "./native-idle"
import { NativeStorage, storageUnavailable, type StorageReview } from "./native-storage"
import { NativeShare, type ShareSelection } from "./native-share"
import { NativeImports } from "./native-imports"
import { requestedAgentName, SafeInspector } from "./safe-inspector"
import { NativeTask } from "./native-task"
import { NativeBackups } from "./native-backups"
import { NativePassword } from "./native-password"
import { useCompact } from "./page-header"
import { conversationArgs } from "./native-conversation"
import type { AgentStartup } from "./native-agent"

const agents = [
  { id: "codex", name: "Codex", description: "Official Codex. First login: choose Sign in with Device Code for ChatGPT, then open its link outside the Safe. Its browser callback stays inside." },
  { id: "claude", name: "Claude Code", description: "Open the official Claude Code CLI with this Safe's files. Its first launch in a Safe downloads it from npm (130 MB)." },
  { id: "opencode2", name: "OpenCode 2", description: "Open the official OpenCode 2 TUI and choose your provider inside this Safe." },
] as const

const pages = [
  { title: "Safes", id: "safes" as const, key: "F1" },
  { title: "Settings", id: "settings" as const, key: "F2" },
  { title: "System", id: "system" as const, key: "F3" },
]

// White space at either end of a Safe name, as the launcher trims it: the
// Unicode White_Space characters. JavaScript's trim also removes U+FEFF,
// which the launcher keeps in a name (L-503).
const edgeSpace = /^[\t-\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]|[\t-\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$/

// The launcher's reason for a failed command, in the manager's words where it
// names options that only a command line types. Each sentence is found by a
// stable part of it; a sentence that changes is shown as the launcher wrote it.
// Sentences that name a command stay: this is a terminal, and the command is a
// next step (L-503).
function ownWords(args: string[], reason: string) {
  // A Safe with this name appeared after the New Safe form checked it.
  if (args[0] === "run" && args.includes("--name") && reason.includes("--name creates a new Safe")) return "A Safe with this name already exists, so no Safe was created. Press N to choose another name."
  // The Network page then shows the rules again, refreshed.
  if (args[0] === "network" && args[1] === "rule" && reason.includes("has no rule for that destination and port")) return "This rule is no longer there. It may have been removed elsewhere. The list of rules has been refreshed."
  if (args[0] === "network" && args[1] === "rule" && reason.includes("at most 128 network rules")) return "A Safe can have at most 128 network rules. Removing one on this page frees a place: press Esc for the list of rules."
  // Include conversations is the manager's own switch; --no-chats is not.
  if (args[0] === "share") return reason.replace(", or add --no-chats,", "")
  return reason
}

const notRunning = "Oblivion is not running. Choose an option to start it again."
// What a stopped runtime needs before it can unlock, as after a crash, in the
// manager's words. It offers the repair itself; runtime recover is typed in a
// terminal, and no start succeeds before it (L-501, L-502).
const stoppedNeeding: Record<StoppedNeed, string> = {
  repair: "Oblivion stopped unexpectedly. Choose Repair storage backing to unlock it again.",
  recover: "Oblivion stopped unexpectedly. Run oblivion runtime recover in a terminal, then press R.",
  "recover-then-repair": "Oblivion stopped unexpectedly. Run oblivion runtime recover in a terminal, then press R to repair the storage backing.",
}
const stoppedNotices = [notRunning, ...Object.values(stoppedNeeding)]
// The same before the manager has seen any state, when it has no locked view
// to offer: the steps are the launcher's.
const stoppedNeedingCommand: Record<StoppedNeed, string> = {
  repair: "Oblivion stopped unexpectedly. Leave the manager and run oblivion repair-backing.",
  recover: "Oblivion stopped unexpectedly. Leave the manager and run oblivion runtime recover.",
  "recover-then-repair": "Oblivion stopped unexpectedly. Leave the manager and run oblivion runtime recover, then oblivion repair-backing.",
}
// Pages opened for one Safe. They keep that Safe by its ID: when it leaves the
// catalog they say so, and never move to another Safe.
const targetPages = ["inspect", "task", "network", "files", "rename", "grow", "resources", "password", "backups"]

export function SafeManager(props: { runtime: NativeRuntime; initial?: NativeStatus; initialReceived?: number; initialError?: string; preview?: boolean; overlay?: NativeOverlay; liveStorage?: "persistent" | "ephemeral" }) {
  const size = useTerminalDimensions()
  const clock = useRenderer().clock
  const fileTransfers = createFileTransfers()
  const [state, setState] = createSignal(props.initial)
  const [error, setError] = createSignal(props.initialError ?? "")
  const [notice, setNotice] = createSignal("")
  const [busy, setBusy] = createSignal(!props.initial && !props.initialError)
  const [attached, setAttached] = createSignal(false)
  const [agentStartup, setAgentStartup] = createSignal<AgentStartup>()
  const [selected, setSelected] = createSignal(0)
  const [area, setArea] = createSignal<"list" | "actions">("list")
  const [page, setPage] = createSignal<"safes" | "name" | "agents" | "lock" | "settings" | "system" | "network" | "files" | "rename" | "grow" | "resources" | "idle" | "storage" | "share" | "imports" | "backups" | "password" | "inspect" | "task">(props.overlay?.page ?? "safes")
  const [sharing, setSharing] = createSignal<ShareSelection>()
  const [storageReview, setStorageReview] = createSignal<StorageReview>()
  const [context, setContext] = createSignal<string | undefined>(props.overlay?.safe)
  const [observed, setObserved] = createSignal<NetworkObservation>()
  const [now, setNow] = createSignal(performance.now())
  const [hostReceived, setHostReceived] = createSignal(props.initial ? props.initialReceived ?? performance.now() : 0)
  const [target, setTarget] = createSignal<string>()
  const [safeName, setSafeName] = createSignal<string>()
  // The --memory and --cpus of a new named Safe, when its form changed them.
  const [newResources, setNewResources] = createSignal<string[]>([])
  const [ephemeral, setEphemeral] = createSignal(false)
  const [quitAfterLock, setQuitAfterLock] = createSignal(false)
  // Why the last lock asked for on the lock page did not happen.
  const [lockFailure, setLockFailure] = createSignal<string>()
  const active = () => state()?.open_sessions.filter((safe) => safe.id) ?? []
  createEffect(() => { if (state()?.app_open === false) fileTransfers.clear() })
  const safeRows = createMemo(() => {
    const ids = Array.from(new Set([...(state()?.app_mode !== "persistent" ? [] : state()?.sessions ?? []),
      ...(state()?.app_open ? state()?.agent_safes.filter((entry) => entry.ephemeral || state()?.app_mode === "persistent").map((entry) => entry.id) ?? [] : []),
      ...active().flatMap((safe) => safe.id ? [safe.id] : [])]))
    const parents = new Map(state()?.safe_parents.map((entry) => [entry.id, entry.parent]))
    state()?.agent_safes.filter((entry) => entry.ephemeral).forEach((entry) => parents.set(entry.id, entry.parent))
    const known = new Set(ids)
    const seen = new Set<string>()
    const children = new Map<string, string[]>()
    ids.forEach((id) => { const parent = parents.get(id); if (parent) children.set(parent, [...children.get(parent) ?? [], id]) })
    const rows: { id: string; depth: number }[] = []
    function visit(id: string, depth: number) {
      if (seen.has(id)) return
      seen.add(id); rows.push({ id, depth })
      children.get(id)?.forEach((child) => visit(child, depth + 1))
    }
    ids.filter((id) => !known.has(parents.get(id) ?? "")).forEach((id) => visit(id, 0))
    ids.forEach((id) => visit(id, 0))
    return rows
  })
  const safeIds = () => safeRows().map((row) => row.id)
  const selectedId = () => page() === "safes" ? safeIds()[selected()] : undefined
  const safe = () => selectedId() ?? context()
  const safeTitle = () => safe() ? state()?.session_titles[safe()!] ?? `Safe ${safe()!.slice(0, 8)}` : "Choose a Safe"
  // Each problem with the name of a new or renamed Safe, said in its form
  // before any command or password. The rules are the launcher's, so the
  // form refuses exactly what it would: 1 to 80 characters in at most 256
  // bytes, no white space at either end, no control or text-direction
  // characters, and not the name or full ID of another Safe it can name.
  // Names are compared in one Unicode spelling (NFC); case and inner spaces
  // count, as for the launcher (L-503).
  const nameProblem = (value: string, except?: string) => {
    const others = [...new Set([...state()?.sessions ?? [], ...active().flatMap((opened) => opened.id ? [opened.id] : []),
      ...state()?.agent_safes.filter((entry) => entry.ephemeral).map((entry) => entry.id) ?? []])].filter((id) => id !== except)
    return !value ? "Enter a name."
      : edgeSpace.test(value) ? "Remove the spaces at the start or the end of the name."
      : Array.from(value).length > 80 || Buffer.byteLength(value) > 256 ? "Use at most 80 characters."
      : /[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(value) ? "Remove control and text-direction characters from the name."
      : others.includes(value) ? "This is the ID of another Safe. Choose another name."
      : others.some((id) => state()?.session_titles[id]?.normalize("NFC") === value.normalize("NFC")) ? "A Safe with this name already exists. Choose another name."
      : undefined
  }
  // A size that is not larger is refused here, before the password is asked.
  // An open Safe accepts its current size so an interrupted grow can finish.
  const growProblem = (value: string) => {
    const current = safe() ? state()?.session_sizes?.[safe()!] : undefined
    const mib = current === undefined ? undefined : Math.floor(current / 1024 ** 2)
    const opened = active().some((entry) => entry.id === safe())
    return !/^\d+$/.test(value) || Number(value) < 512 ? "Enter a capacity of at least 512 MiB."
      : mib !== undefined && (opened ? Number(value) < mib : Number(value) <= mib)
        ? opened ? `Choose at least ${mib} MiB: a Safe can only grow.` : `Choose more than ${mib} MiB: a Safe can only grow.`
      : undefined
  }
  // The RAM and processors of a Safe's VM, from 1024 MiB and one processor
  // to the most the controller allows on this computer. Called only while
  // the archive reports them.
  const resourceFields = (current: { memory_mib: number; cpus: number }) => {
    const limits = state()!.safe_resources!
    const within = (value: string, minimum: number, maximum: number) => /^\d+$/.test(value) && Number(value) >= minimum && Number(value) <= maximum
    return [
      { id: "memory", label: "RAM (MiB)", value: String(current.memory_mib), description: `1024 to ${limits.maximum.memory_mib} MiB · default ${limits.default.memory_mib} MiB`,
        validate: (value: string) => within(value, 1024, limits.maximum.memory_mib) ? undefined : `Enter a RAM size from 1024 to ${limits.maximum.memory_mib} MiB.` },
      { id: "cpus", label: "CPUs", value: String(current.cpus), description: `1 to ${limits.maximum.cpus} · default ${limits.default.cpus}`,
        validate: (value: string) => within(value, 1, limits.maximum.cpus) ? undefined : `Enter a number of CPUs from 1 to ${limits.maximum.cpus}.` },
    ]
  }
  const selectedOpen = () => active().find((opened) => opened.id === safe())
  const gone = () => state()?.app_mode === "persistent" ? "This Safe is no longer in the archive. It was deleted or replaced from another window."
    : "This Safe is gone. A RAM-only Safe is discarded when it closes."
  // The Safe of this page left the catalog after the page opened.
  const vanished = () => !props.overlay && !!state()?.app_open && !!context() && targetPages.includes(page()) && !safeIds().includes(context()!)
  const hostClosing = () => state()?.idle_lock.host?.closing ?? false
  const safeClosing = (id: string | undefined) => state()?.idle_lock.safes.some((entry) => entry.opening.safe_id === id && entry.closing) ?? false
  const agentRecord = (id: string | undefined) => state()?.agent_safes.find((entry) => entry.id === id)
  const openingBlocked = (id: string) => !state()?.app_open ? "Unlock Oblivion before opening this Safe."
    : error() ? "Runtime status is unavailable. Press R to refresh before opening."
    : !state()?.sessions.includes(id) && !agentRecord(id) && !active().some((entry) => entry.id === id) ? gone()
    : hostClosing() || safeClosing(id) ? "This Safe is closing and locking."
    : state()?.family_password_pending.includes(id) ? "Complete or roll back this family's pending password change in Settings before opening this Safe."
    : state()?.recovery_required || active().some((entry) => entry.id === id && entry.recovery_required) || agentRecord(id)?.state === "recovery-required" ? "Recovery is required before this Safe can open."
    : agentRecord(id)?.state === "failed" ? "This Safe's creation failed. No interactive client can start from this record."
    : agentRecord(id)?.ephemeral && !active().some((entry) => entry.id === id)
      && (!active().some((entry) => entry.id === agentRecord(id)!.parent) || safeClosing(agentRecord(id)!.parent)) ? "The parent Safe must stay open to unlock this RAM child."
    : undefined
  const spacious = () => size().width >= 110 && size().height >= 32
  const compact = useCompact()
  // W-225: the header row never runs its parts together. When it is short,
  // the status label goes first, then the longest page names lose letters to
  // a "…".
  const header = createMemo(() => {
    const label = props.overlay ? "Safe panel" : props.preview ? "Preview" : state()?.app_open ? state()?.app_mode === "ram-only" ? "Ephemeral mode" : state()?.app_mode === "read-only" ? "Read-only archive" : `${active().length} active Safe(s)` : "Privacy layer"
    // Columns left beside OBLIVION, its gap and the side padding.
    const room = size().width - 14
    if (props.overlay) {
      const page = ` / ${props.overlay.page === "files" ? "Files" : "Network"}`
      const full = Bun.stringWidth(safeTitle()) + page.length + 2 + label.length <= room
      return { title: fit(safeTitle(), (full ? Infinity : room) - page.length) + page, titles: [], label: full ? label : undefined }
    }
    const lengths = pages.map((entry) => entry.title.length)
    const width = () => lengths.reduce((sum, length, index) => sum + length + 1 + pages[index]!.key.length, 0) + 2 * (pages.length - 1)
    if (width() + 2 + label.length <= room) return { title: "", titles: pages.map((entry) => entry.title), label }
    // Of two names as long, the one further right is cut first.
    while (width() > room && Math.max(...lengths) > 3) lengths[lengths.lastIndexOf(Math.max(...lengths))]!--
    return { title: "", titles: pages.map((entry, index) => fit(entry.title, lengths[index]!)), label: undefined }
  })
  let refreshInFlight = false
  let awaitingInitialRetry = !!props.initialError
  let stopped = false
  let activityAt = -Infinity
  let activityInFlight = false

  function activity() {
    const host = state()?.idle_lock.host
    if (attached() || !host || host.closing || activityInFlight || performance.now() - activityAt < 1000) return
    const opening = state()!.idle_lock.safes.find((entry) => entry.opening.safe_id === safe() && !entry.closing)?.opening ?? null
    activityAt = performance.now()
    activityInFlight = true
    void props.runtime.activity({ host: host.nonce, safe: opening }).catch(() => {}).finally(() => { activityInFlight = false })
  }
  usePaste(() => activity())

  async function refresh(afterCommand = false) {
    if (refreshInFlight || attached()) return
    refreshInFlight = true
    awaitingInitialRetry = false
    const beforeId = selectedId()
    try {
      const next = await props.runtime.status()
      if (stopped) return
      const closedByTimer = automaticallyClosed(state(), next)
      // A lock or unlock made elsewhere ends the state an old result line
      // describes (W-402).
      const lockedElsewhere = !afterCommand && !!state() && state()!.app_open !== next.app_open
      setState(next)
      setHostReceived(performance.now())
      setError("")
      if (stoppedNotices.includes(notice()) || lockedElsewhere) setNotice("")
      // After a command of this manager, its own result line stays.
      if (closedByTimer && !afterCommand) setNotice(closedByTimer)
      // The cursor stays on the same Safe. When that Safe is gone, it stays
      // at the same place in the list, on the Safe that followed it.
      const kept = page() === "safes" && beforeId ? safeIds().indexOf(beforeId) : -1
      setSelected((before) => kept >= 0 ? kept : Math.min(before, Math.max(0, items().length - 1)))
      if (!props.overlay && next.app_open && context() && !safeIds().includes(context()!) && !targetPages.includes(page())) setContext(undefined)
      if (!context() && page() === "safes" && next.sessions[0]) setContext(next.sessions[0])
      const id = safe()
      if (page() !== "network" && id && next.open_sessions.some((opened) => opened.id === id)) {
        try {
          const observation = nativeStatus.safeParse(await props.runtime.query(["network", "status", "--safe", id, "--json"]))
          if (!stopped) setObserved(observation.success ? { safe: id, state: observation.data, received: performance.now() } : undefined)
        } catch { if (!stopped) setObserved(undefined) }
      } else if (!id || !next.open_sessions.some((opened) => opened.id === id)) setObserved(undefined)
    } catch (failure) {
      // Refreshing never starts a stopped runtime. Its locked view offers
      // what starts it again: Unlock, storage setup or ephemeral mode.
      if (failure instanceof RuntimeStopped && state()) {
        if (stopped) return
        setState(stoppedStatus(state()!, failure.needs))
        setHostReceived(performance.now())
        setObserved(undefined)
        setError("")
        setNotice(failure.needs ? stoppedNeeding[failure.needs] : notRunning)
        return
      }
      awaitingInitialRetry = !state()
      if (!stopped) setError(failure instanceof RuntimeStopped ? failure.needs ? stoppedNeedingCommand[failure.needs] : "Oblivion is not running. Leave the manager and run oblivion to start it."
        : "The Oblivion runtime is unavailable. In Safes, press R to retry.")
    } finally {
      refreshInFlight = false
      if (!stopped) setBusy(false)
    }
  }

  // What the automatic lock closed between two status reads. A Safe or the
  // archive whose timer was about to end, or was already closing, and is now
  // closed was closed by it.
  function automaticallyClosed(before: NativeStatus | undefined, next: NativeStatus) {
    if (!before?.app_open) return undefined
    const ending = (entry: { remaining_seconds: number | null; closing: boolean }) => entry.closing || entry.remaining_seconds !== null && entry.remaining_seconds <= 10
    if (before.idle_lock.host && ending(before.idle_lock.host) && !next.app_open) return "The automatic lock closed every Safe and locked Oblivion."
    const names = before.idle_lock.safes.filter((entry) => ending(entry) && !next.open_sessions.some((opened) => opened.id === entry.opening.safe_id))
      .map((entry) => before.session_titles[entry.opening.safe_id] ?? `Safe ${entry.opening.safe_id.slice(0, 8)}`)
    if (!names.length) return undefined
    return `The automatic lock closed ${names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0]}.`
  }

  async function execute(args: string[], message?: string, returnToSafes = true, explain?: (reason: string) => void): Promise<number> {
    if (attached() || busy()) return 1
    // The Safe this command names. Back on the list, the cursor stays on it.
    const acted = args.find((value) => safeIds().includes(value))
    setAttached(true)
    setObserved(undefined)
    setError("")
    setNotice("")
    if (args[0] === "run") setAgentStartup("opening")
    try {
      let closedBeforeExit = false
      let reason: string | undefined
      const code = await props.runtime.run(args, args[0] === "run" ? (event) => {
        if (event === "safe-closed-before-exit") closedBeforeExit = true
        else setAgentStartup(event)
      } : undefined, (text) => { reason = text; explain?.(text) })
      // The password page reports its own outcome, with the CLI's reason.
      if (code !== 0 && !(args[0] === "safe" && args[1] === "password")) setNotice(closedBeforeExit ? "The Safe closed, so its agent stopped. Not closed by you? See Settings (F2)."
        : agentStartup() === "gateway-failed" ? "The protected connection could not start. The Safe stayed offline."
        : agentStartup() === "gateway-timeout" ? "The protected connection timed out. The Safe stayed offline."
        : agentStartup() === "ephemeral-storage-full" ? "RAM-only storage is full. Close an unused RAM-only Safe and retry."
        : args[0] === "repair-backing" ? "Storage backing repair could not be confirmed."
        : code === 130 && args[1] === "delete" ? "Cancelled. The Safe is unchanged."
        : reason ? ownWords(args, reason) : `The command ended with status ${code}.`)
      else if (message) setNotice(message)
      return code
    } catch {
      setNotice("The command could not be started. Check the Oblivion runtime.")
      return 1
    } finally {
      setAgentStartup(undefined)
      setAttached(false)
      if (returnToSafes && !props.overlay) { setPage("safes"); setSelected(acted ? Math.max(0, safeIds().indexOf(acted)) : 0) }
      await refresh(true)
    }
  }

  function section(next: "safes" | "settings" | "system" | "network" | "files" | "rename" | "grow" | "resources" | "idle" | "imports" | "backups" | "password") {
    if (attached() || busy()) return
    if (selectedId()) setContext(selectedId())
    if (["network", "files", "rename", "grow", "resources"].includes(next) && !safe()) return
    // A result line belongs to the page that showed it.
    if (next !== page()) setNotice("")
    setPage(next)
    setSelected(next === "safes" ? Math.max(0, safeIds().indexOf(context() ?? "")) : 0)
    setArea("list")
  }

  function chooseAgent(id?: string, temporary = false, name?: string, resources: string[] = []) {
    if (id ? openingBlocked(id) : state()?.recovery_required || hostClosing()) return
    setTarget(id)
    setSafeName(name)
    setNewResources(resources)
    setEphemeral(temporary)
    setNotice("")
    setSelected(0)
    setArea("list")
    setPage("agents")
  }

  function inspect(id: string) {
    if (attached() || busy()) return
    setContext(id); setNotice(""); setPage("inspect"); setArea("list"); setSelected(0)
  }

  async function reviewTask(id: string) {
    if (openingBlocked(id) || attached() || busy()) return
    setContext(id)
    // Explicit offline ownership keeps the Safe open when the login client
    // exits; merely switching pages never submits the saved task.
    const code = await execute(["safe", "open", id], undefined, false)
    if (code === 0 && !openingBlocked(id)) { setPage("task"); setSelected(0); setArea("list") }
  }

  function backFromAgents() {
    if (target() && agentRecord(target())) { inspect(target()!); return }
    section("safes")
  }

  function continueLatest() {
    const agent = agents[selected()]
    const id = target()
    if (page() !== "agents" || !state()?.app_open || !id || !agent || openingBlocked(id) || attached() || busy()) return
    void execute(["run", "--safe", id, agent.id, ...conversationArgs(agent.id, "latest")])
  }

  function newSafe() {
    if (state()?.recovery_required || hostClosing()) return
    if (state()?.app_mode !== "persistent") { chooseAgent(undefined, true); return }
    setPage("name")
    setArea("list")
  }

  function workspace() {
    const id = selectedId()
    if (!id || openingBlocked(id)) return
    void execute(["shell", "--safe", id])
  }

  function share(operation: "import" | "export") {
    if (attached() || busy() || state()?.recovery_required || hostClosing()) return
    if (state()?.app_mode !== "persistent") { setNotice("Share requires writable encrypted storage. Lock Oblivion and unlock persistent mode first."); return }
    const id = selectedId()
    if (operation === "export") {
      if (!id || safeClosing(id)) return
      if (!state()?.sessions.includes(id)) { setNotice("Only published persistent Safes can be shared."); return }
      if (active().some((safe) => safe.id === id)) { setNotice("Close and lock this Safe before Share. Other Safes can keep working."); return }
      setContext(id)
      const branch = branchMembers(id)
      setSharing({ operation, scope: "safe", safe: id, name: state()?.session_titles[id] ?? `Safe ${id.slice(0, 8)}`, closed: true,
        branch: branch.length > 1 ? { count: branch.length, closed: !active().some((safe) => branch.includes(safe.id!)) } : undefined })
    } else {
      setContext(undefined)
      setSharing({ operation })
    }
    setNotice(""); setArea("list"); setPage("share")
  }

  function branchMembers(id: string) {
    const seen = new Set([id])
    const known = new Set(state()?.sessions ?? [])
    function visit(parents: string[]) {
      const children = (state()?.safe_parents ?? []).filter((record) => known.has(record.id) && parents.includes(record.parent) && !seen.has(record.id)).map((record) => record.id)
      children.forEach((child) => seen.add(child))
      if (children.length) visit(children)
    }
    visit([id])
    return Array.from(seen)
  }

  // The Safes that share a password: the first Safe of its line of creation
  // and every Safe created from that one, directly or through others.
  function passwordRelatives(id: string) {
    const parents = new Map(state()?.safe_parents.map((entry) => [entry.id, entry.parent]))
    const line = [id]
    while (parents.has(line.at(-1)!) && !line.includes(parents.get(line.at(-1)!)!)) line.push(parents.get(line.at(-1)!)!)
    return branchMembers(line.at(-1)!).filter((member) => state()?.sessions.includes(member))
      .map((member) => ({ safe_id: member, title: state()?.session_titles[member] ?? `Safe ${member.slice(0, 8)}` }))
  }

  function shareAll() {
    if (attached() || busy() || state()?.app_mode !== "persistent" || state()?.recovery_required || hostClosing() || !state()?.sessions.length) return
    if (active().length) { setNotice("Close the included Safes before Share all."); return }
    setContext(undefined)
    setSharing({ operation: "export", scope: "all", count: state()!.sessions.length, closed: true })
    setNotice(""); setArea("list"); setPage("share")
  }

  function reviewStorage(reset: boolean) {
    if (storageUnavailable(state())) return
    setStorageReview(reset ? { mode: "reset" } : { mode: "create", bytes: state()!.general_bytes })
    setPage("storage")
  }

  function submitStorage(review: StorageReview) {
    if (review.mode === "repair") {
      void execute(["repair-backing", "--confirmed"], "Storage backing repaired. Oblivion remains locked.")
      return
    }
    if (review.mode === "reset") {
      void execute(["init", "--reset-incomplete", "--confirmed-reset"], "Incomplete setup removed. Review storage to create a new archive.")
      return
    }
    void execute(["init"], "Storage created and unlocked.")
  }

  async function leave() {
    try { await props.runtime.exit() }
    catch (failure) { setNotice(props.overlay ? "The Safe panel could not close. Try again." : failure instanceof Error ? failure.message : "The manager could not close. Try again.") }
  }

  const canChooseLiveStorage = () => !!props.liveStorage && !props.overlay && !!props.runtime.chooseLiveStorage
    && !!state() && !state()!.app_open && state()!.app_mode === "locked" && !state()!.general_open
    && !active().length && !state()!.recovery_required && !hostClosing()
    && !state()!.idle_lock.safes.some((entry) => entry.closing) && !error()

  async function chooseStorage() {
    if (!canChooseLiveStorage() || attached() || busy()) return
    setAttached(true)
    setNotice("")
    awaitingInitialRetry = true
    try {
      await props.runtime.chooseLiveStorage!()
    } catch {
      setError("Live storage selection could not be prepared. In Safes, press R to inspect the runtime.")
    } finally {
      // A status request can start the runtime. After stopping, only an explicit
      // retry may do that; the successful path exits to the display's R prompt.
      setAttached(false)
    }
  }

  function closeSelected() {
    const id = selectedId()
    if (!id) return
    if (!active().some((safe) => safe.id === id)) { setNotice("This Safe is already closed and locked."); return }
    if (hostClosing() || safeClosing(id)) return
    void execute(["close", id], "Safe closed and locked.")
  }

  function lock(quit = false) {
    if (!state()?.app_open) { if (quit) void leave(); return }
    setQuitAfterLock(quit)
    setLockFailure(undefined)
    setPage("lock")
    setSelected(0)
    setArea("list")
  }

  const items = createMemo<MenuItem[]>(() => {
    if (page() === "settings") return [...(safe() ? [
      { name: "Network", description: `Change ${safeTitle()}'s gateway policy and inspect its verified route.`, action: "Open network settings", run: () => section("network") },
      { name: "Rename Safe", description: "Change this Safe's title while preserving its files and conversations.", action: "Rename", run: () => section("rename") },
      { name: "Increase storage", description: "Increase the encrypted capacity of a Safe. While it stays open, files and agents keep running. This requires its password.", action: "Increase storage", run: () => section("grow") },
      ...(state()?.app_mode === "persistent" && state()?.safe_resources && state()?.sessions.includes(safe()!) ? [{ name: "RAM and CPUs",
        description: "Choose how much memory and how many processors this Safe's VM gets. Changes apply the next time it opens.", action: "Choose RAM and CPUs", run: () => section("resources") }] : []),
    ] : []),
      { name: "Automatic lock", description: "Set inactivity timers for every Safe and Oblivion. Only human input keeps work open.", action: "Configure automatic lock", run: () => section("idle") },
      { name: "Personal backups", description: "Back up a complete closed Safe, including saved logins, or restore its original encrypted volume. Inspect interrupted transfers separately from Share.", disabled: state()?.app_mode !== "persistent" ? "Unlock writable encrypted storage first." : undefined,
        action: "Open backup and recovery", run: () => section("backups") },
      { name: "Share all Safes", description: "Export every persistent Safe into one encrypted Share. Provider login stores are excluded; content scanning is best effort.",
        disabled: state()?.app_mode !== "persistent" ? "Unlock writable encrypted storage first." : !state()?.sessions.length ? "There are no persistent Safes to export." : active().length ? "Close the included Safes before Share all." : hostClosing() || state()?.recovery_required ? "Wait for verified teardown and recovery." : undefined,
        action: "Choose destination", run: shareAll },
      { name: "Share imports", description: "Inspect pending and interrupted imports, or discard unpublished data explicitly. Completed imports are read-only.", disabled: state()?.app_mode === "ram-only" ? "Unlock your encrypted archive to inspect Share imports." : undefined,
        action: "Inspect imports", run: () => section("imports") },
      { name: "Change password", description: "Change the password of the selected Safe and of the Safes created from it, or recover an interrupted change. Old backups keep their password.", disabled: state()?.app_mode !== "persistent" ? "Unlock writable encrypted storage first." : undefined,
        action: "Review family and recovery", run: () => section("password") },
      ...(safe() && state()?.app_mode === "persistent" ? [{ name: "Delete Safe", description: "Remove this Safe, its files, conversations and logins for good. The terminal asks you to type DELETE. Exported backups and Shares are not touched.", disabled: selectedOpen() ? "Close this Safe before deleting it." : undefined, action: "Delete", run: () => { void execute(["safe", "delete", safe()!], "Safe deleted.") } }] : [])]
    if (page() === "lock") {
      // Lock closes every Safe, including one whose agent another terminal started.
      const count = active().length
      const closing = count === 1 ? "Close the open Safe and stop its agents" : `Close all ${count} open Safes and stop their agents`
      return [
        { name: "Keep working", description: "Return to your Safes.", run: () => { setPage("safes"); setSelected(0) } },
        { name: quitAfterLock() ? "Lock and exit" : "Lock Oblivion", description: `${count ? `${closing}, also those started in other terminals. Then lock` : "Lock"} encrypted storage${quitAfterLock() ? " and leave the manager" : ""}.`, run: () => {
          // A failed lock keeps this page and the manager open, and says why.
          let reason: string | undefined
          void execute(["lock"], undefined, false, (text) => { reason = text }).then((code) => {
            if (code !== 0) { setNotice(""); setLockFailure(`Oblivion could not lock. ${reason ?? "Check the runtime before you exit: Safes that were open may still be open."}`); return }
            setPage("safes"); setSelected(0)
            if (quitAfterLock()) void leave()
          })
        } },
      ]
    }
    if (page() === "agents") return [...agents.map((agent) => ({
      name: agent.name,
      description: agent.description,
      action: "New conversation",
      // A name taken after the New Safe form checked it is refused here too.
      disabled: target() ? openingBlocked(target()!) : safeName() ? nameProblem(safeName()!) : undefined,
      run: () => { void execute(["run", ...(target() ? ["--safe", target()!] : safeName() ? ["--name", safeName()!, ...newResources()] : []), ...(ephemeral() ? ["--ephemeral"] : []), agent.id]) },
    })), ...(target() ? [{
      name: "Terminal",
      description: "A shell in this Safe's Workspace, without an agent.",
      action: "Open terminal",
      disabled: openingBlocked(target()!),
      run: () => { void execute(["shell", "--safe", target()!]) },
    }] : [])]
    if (!state()?.app_open) return [
      ...(props.liveStorage === "ephemeral" ? [] : state()?.backing_recovery_required ? [{
        name: "Repair storage backing", badge: "Recovery required",
        description: "The runtime storage filesystem needs repair before encrypted storage can open.",
        action: "Review repair",
        disabled: state()?.recovery_required ? "Complete runtime recovery before repairing the storage backing." : undefined,
        run: () => { setStorageReview({ mode: "repair" }); setPage("storage") },
      }] : [{
        name: state()?.general_present ? "Unlock Oblivion" : state()?.general_incomplete ? "Reset incomplete storage setup" : "Create encrypted storage",
        badge: state()?.general_present ? "Saved encrypted" : state()?.general_incomplete ? "Setup incomplete" : "First-time setup",
        description: storageUnavailable(state()) ?? (state()?.general_incomplete ? "Review and reset only the unfinished app archive before creating encrypted storage." : "Keep Safes, files and agent logins encrypted on this computer. Each Safe has its own password and goes online through Tor."),
        action: state()?.general_present ? "Unlock" : state()?.general_incomplete ? "Review incomplete setup" : "Review storage",
        disabled: storageUnavailable(state()),
        run: () => { if (state()?.general_present) { void execute(["unlock"]); return }; reviewStorage(state()?.general_incomplete ?? false) },
      }]),
      ...(props.liveStorage === "persistent" ? [] : [{ name: "Ephemeral mode", badge: "RAM only", description: `Work in RAM for this run${state()?.ephemeral_session_bytes ? ` with ${capacity(state()!.ephemeral_session_bytes!)} per Safe` : ""}. New Safes and files are discarded when they close or the computer restarts.`, action: "Enter ephemeral mode", run: () => { void execute(["ephemeral"]) } }]),
      ...(canChooseLiveStorage() ? [{ name: "Change storage mode", description: "Stop the Live runtime and choose persistent or RAM-only storage at the next start. Existing encrypted data is preserved. Press R on the closed screen to start the new choice.", action: "Choose next mode", run: () => { void chooseStorage() } }] : []),
    ]
    return safeRows().map(({ id, depth }) => {
      const opened = active().find((safe) => safe.id === id)
      const origin = agentRecord(id)
      return {
        name: `${depth ? "  ".repeat(Math.min(depth - 1, 4)) + "└─ " : ""}${state()?.session_titles[id] ?? `Safe ${id.slice(0, 8)}`}`,
        badge: `${origin ? "Agent-created · " : ""}${safeClosing(id) || opened && hostClosing() ? "Closing" : state()?.family_password_pending.includes(id) ? "Password recovery" : opened ? opened.recovery_required ? "Recovery required" : "Open" : origin?.state === "failed" ? "Creation failed" : origin?.state === "recovery-required" ? "Recovery required" : "Locked"}`,
        description: `${id.slice(0, 8)} · ${state()?.session_sizes?.[id] ? capacity(state()!.session_sizes![id]) + " · " : ""}${state()?.safe_resources ? resourceSummary(state()!.session_resources?.[id] ?? state()!.safe_resources!.default) + " · " : ""}${origin ? `Agent-created · requested ${requestedAgentName(origin.agent)}. Review its origin and creation record before opening.` : opened ? "Open another agent in this Safe's VM. All agents in this Safe share its files." : "Unlock this Safe and open an agent in it."}`,
        action: origin ? "Review Safe" : "Choose agent",
        disabled: origin ? undefined : openingBlocked(id),
        run: () => origin ? inspect(id) : chooseAgent(id),
      }
    })
  })

  const toolbar = () => page() === "agents" && target() ? [{ title: "Continue latest", key: "C", disabled: !state()?.app_open || !!openingBlocked(target()!) || !agents[selected()], run: continueLatest }] : state()?.app_open && page() === "safes" ? [
    { title: "New Safe", key: "N", disabled: state()?.recovery_required || hostClosing(), run: () => newSafe() },
    { title: "Refresh", key: "R", run: () => { void refresh() } },
    { title: "Import Share", key: "I", disabled: state()?.app_mode !== "persistent" || state()?.recovery_required || hostClosing(), run: () => share("import") },
    ...(selectedId() ? [
      { title: "Details", key: "D", run: () => { if (selectedId()) inspect(selectedId()!) } },
      { title: "Workspace", key: "W", disabled: !!openingBlocked(selectedId()!), run: workspace },
      { title: "Files", key: "F7", disabled: !!openingBlocked(selectedId()!), run: () => section("files") },
      { title: "Network", key: "F9", disabled: !!openingBlocked(selectedId()!), run: () => section("network") },
      { title: "Share", key: "S", disabled: state()?.app_mode !== "persistent" || !state()?.sessions.includes(selectedId()!) || !!selectedOpen() || state()?.recovery_required || hostClosing() || safeClosing(selectedId()), run: () => share("export") },
    ] : []),
  ] : []

  onMount(() => {
    if (!props.initial && !props.initialError) void refresh()
    const timer = clock.setInterval(() => { if (!awaitingInitialRetry) void refresh() }, 5000)
    const tick = clock.setInterval(() => setNow(performance.now()), 1000)
    onCleanup(() => { clock.clearInterval(timer); clock.clearInterval(tick) })
  })
  onCleanup(() => { stopped = true })

  useKeyboard((key) => {
    if (key.name !== "unknown" && !/^\x1b\[(?:[?>]?[0-9;]*[cnyRt]|[IO]|\?[0-9;]*u)$/.test(key.sequence ?? "")) activity()
    if (key.defaultPrevented || attached()) return
    // A result line is about the action before it. Moving on with Enter, Esc
    // or a page key clears it, so it never stays under an unrelated page.
    if (notice() && !busy() && ["return", "escape", "f1", "f2", "f3", "f7", "f9"].includes(key.name)) setNotice("")
    if (props.overlay) {
      if (["escape", "f7", "f9"].includes(key.name) || key.ctrl && key.name === "q") { key.preventDefault(); void leave(); return }
      if (["f1", "f2", "f3"].includes(key.name)) { key.preventDefault(); return }
    }
    if (busy()) return
    if (key.ctrl && key.name === "q") { key.preventDefault(); lock(); return }
    if (["f1", "f2", "f3"].includes(key.name)) { key.preventDefault(); if (key.name !== "f2" || state()?.app_open) section(key.name === "f1" ? "safes" : key.name === "f2" ? "settings" : "system"); return }
    if (key.name === "f7" && state()?.app_open) { key.preventDefault(); section("files"); return }
    if (key.name === "f9" && state()?.app_open) { key.preventDefault(); section("network"); return }
    if (key.name === "escape") {
      if (["files", "network", "rename", "grow", "resources", "idle", "storage", "share", "imports", "backups", "password", "task"].includes(page())) return
      key.preventDefault()
      if (page() === "agents") { backFromAgents(); return }
      if (page() !== "safes") { section("safes"); return }
      lock(true)
      return
    }
    if (["name", "files", "network", "rename", "grow", "resources", "idle", "storage", "share", "imports", "backups", "password", "task"].includes(page())) return
    // A terminal can report Shift+N as "N": letters work in either case.
    const letter = key.ctrl || key.meta ? undefined : key.name.toLowerCase()
    if (letter === "r" && ["safes", "inspect"].includes(page())) { key.preventDefault(); void refresh(); return }
    if (key.name === "tab" && toolbar().length) { key.preventDefault(); setArea((value) => value === "list" ? "actions" : "list"); return }
    if (page() === "agents" && letter === "c" && target()) { key.preventDefault(); continueLatest(); return }
    if (page() === "safes" && state()?.app_open) {
      if (letter === "n") { key.preventDefault(); newSafe(); return }
      if (letter === "w") { key.preventDefault(); workspace(); return }
      if (letter === "d" && selectedId()) { key.preventDefault(); inspect(selectedId()!); return }
      if (letter === "s") { key.preventDefault(); share("export"); return }
      if (letter === "i") { key.preventDefault(); share("import"); return }
      if (letter === "l") { key.preventDefault(); closeSelected() }
    }
  })

  return <box width="100%" height="100%" flexDirection="column" backgroundColor={theme.background.base} onMouse={() => activity()}>
    <box flexShrink={0} flexDirection="row" justifyContent="space-between" columnGap={2} paddingLeft={2} paddingRight={2} paddingTop={spacious() ? 1 : 0} paddingBottom={compact() ? 0 : 1} border={["bottom"]} borderColor={theme.border.base}>
      <text flexShrink={0} fg={theme.text.brand}><b>OBLIVION</b></text>
      <Show when={!props.overlay} fallback={<text flexShrink={0} fg={theme.text.base}>{header().title}</text>}><box flexShrink={0} flexDirection="row" gap={2}><For each={pages}>{(item, index) => <ActionItem theme={palette} modern flush variant={(page() === item.id || item.id === "settings" && ["network", "rename", "grow", "resources", "idle", "imports", "backups", "password"].includes(page()) || item.id === "safes" && ["name", "agents", "files", "share", "inspect", "task"].includes(page())) ? "primary" : "secondary"}
        action={{ title: header().titles[index()]!, key: item.key, disabled: attached() || busy() || item.id === "settings" && !state()?.app_open, onTrigger: () => section(item.id) }} />}</For></box></Show>
      <Show when={header().label}>{(label) => <text flexShrink={0} fg={theme.text.muted}>{label()}</text>}</Show>
    </box>
    <box flexGrow={1} minHeight={0} flexDirection="column" paddingLeft={spacious() ? 5 : 2} paddingRight={spacious() ? 5 : 2} paddingTop={spacious() ? 2 : compact() ? 0 : 1} paddingBottom={compact() ? 0 : 1}>
      <Show when={page() === "system"}><NativeSystem state={state()} live={props.liveStorage ? props.runtime : undefined} /></Show>
      <Show when={page() === "inspect" && context() && state()}><SafeInspector state={state()!} id={context()!} blocked={openingBlocked(context()!)} task={() => { void reviewTask(context()!) }} launch={(agent) => { if (!openingBlocked(context()!)) void execute(["run", "--safe", context()!, agent]) }} choose={() => chooseAgent(context())} back={() => section("safes")} /></Show>
      <Show when={page() === "task" && context() && state()}><NativeTask runtime={props.runtime} state={state()!} safe={context()!} name={safeTitle()} policy={scopedNetworkObservation(observed(), context(), state(), now())?.safe_access.current} blocked={openingBlocked(context()!)} run={(args) => execute(args, undefined, false)} back={() => inspect(context()!)} /></Show>
      <Show when={page() === "imports"}><NativeImports runtime={props.runtime} writable={state()?.app_mode === "persistent" && !hostClosing()} run={(args) => execute(args, undefined, false)} back={() => section("settings")} /></Show>
      <Show when={page() === "password"}><NativePassword runtime={props.runtime} writable={state()?.app_mode === "persistent" && !hostClosing()} opening={state()?.idle_lock.host?.nonce}
        blocked={error() ? "Runtime status is unavailable. Refresh before changing a password." : state()?.recovery_required ? "Complete verified teardown and recovery first." : undefined}
        safe={safe() && !vanished() ? { id: safe()!, name: safeTitle(), persistent: state()?.sessions.includes(safe()!) ?? false, closed: !selectedOpen() } : undefined}
        related={safe() && !vanished() ? passwordRelatives(safe()!) : undefined}
        openIds={active().flatMap((entry) => entry.id ? [entry.id] : [])} known={state()?.sessions} run={(args, explain) => execute(args, undefined, false, explain)} back={() => section("settings")} /></Show>
      <Show when={page() === "backups"}><NativeBackups runtime={props.runtime} writable={state()?.app_mode === "persistent" && !hostClosing()} opening={state()?.idle_lock.host?.nonce}
        blocked={state()?.recovery_required ? "Complete storage recovery before creating or restoring a backup." : undefined}
        safe={safe() && !vanished() ? { id: safe()!, name: safeTitle(), persistent: state()?.sessions.includes(safe()!) ?? false, closed: !active().some((entry) => entry.id === safe()) } : undefined}
        run={(args, explain) => execute(args, undefined, false, explain)} back={() => section("settings")} /></Show>
      <Show when={page() === "share" && sharing()} keyed>{(selection) => <NativeShare
        opening={state()?.idle_lock.host?.nonce}
        selection={selection.operation === "import" ? selection : selection.scope === "all" ? { ...selection, count: state()?.sessions.length ?? 0, closed: !active().length }
          : { ...selection, closed: !active().some((safe) => safe.id === selection.safe), branch: selection.branch ? { count: branchMembers(selection.safe).length, closed: !active().some((safe) => branchMembers(selection.safe).includes(safe.id!)) } : undefined }}
        run={(args) => execute(args, undefined, false)} back={() => section("safes")} />}</Show>
      <Show when={page() === "storage" && storageReview()} keyed>{(review) => <NativeStorage review={review} back={() => { setPage("safes"); setSelected(0) }} submit={() => submitStorage(review)} />}</Show>
      <Show when={page() === "idle" && state()}><NativeIdle state={state()!} back={() => section("settings")} save={(safe, host) => {
        if (hostClosing()) { setNotice("Automatic lock is already closing Oblivion. Wait for teardown to finish."); return }
        void execute(["settings", "idle", "--safe-minutes", String(safe), "--host-minutes", String(host)], "Automatic lock updated.", false)
      }} /></Show>
      <Show when={props.overlay && state() && !selectedOpen()}><text fg={theme.feedback.warning}>This Safe is no longer open. Return to the agent terminal to continue.</text></Show>
      <Show when={page() === "network" && (!props.overlay || selectedOpen()) && !vanished() && safe()} keyed>{(id) => <NativeNetwork safe={id} name={safeTitle()} open={active().some((opened) => opened.id === id)} host={state()} runtime={props.runtime} run={async (args) => await execute(args, undefined, false) === 0} observed={setObserved} back={() => props.overlay ? void leave() : section("settings")} />}</Show>
      <Show when={page() === "files" && (!props.overlay || selectedOpen()) && !vanished() && safe()} keyed>{(id) => <NativeFiles safe={id} name={safeTitle()} transfers={fileTransfers} opening={state()?.idle_lock.safes.find((safe) => safe.opening.safe_id === id)?.opening.nonce}
        blocked={hostClosing() || safeClosing(id) ? "This Safe is closing and locking." : error() || undefined} runtime={props.runtime} run={async (args) => {
          const alreadyOpen = args[0] === "safe" && args[1] === "open" && (props.overlay || selectedOpen())
          return await execute(alreadyOpen ? [...args, "--already-open"] : args, undefined, false) === 0
        }} back={() => props.overlay ? void leave() : section("safes")} />}</Show>
      <Show when={(page() === "rename" || page() === "grow") && !vanished()}><FormView form={{ title: page() === "rename" ? "Rename Safe" : "Increase storage", description: page() === "grow" && selectedOpen() ? `${safeTitle()} · expands while the Safe stays open` : safeTitle(), fields: [{ id: "value", label: page() === "rename" ? "Safe name" : "New total capacity (MiB)", value: page() === "rename" ? safeTitle() : String(Math.max(2048, Math.ceil((state()?.session_sizes?.[safe()!] ?? 0) / 1024 ** 2) + 1024)), validate: (value) => page() === "rename" ? nameProblem(value, safe()) : growProblem(value) }], submit: page() === "rename" ? "Rename" : "Increase storage", run: async () => {} }} cancel={() => section("settings")} submit={(values) => { void execute(["safe", page() === "rename" ? "rename" : "grow", safe()!, values.value]) }} /></Show>
      <Show when={page() === "resources" && !vanished()}><Show when={state()?.safe_resources} fallback={<FormView form={{ title: "RAM and CPUs", description: "RAM and CPUs can be changed while writable encrypted storage is unlocked.", fields: [], submit: "Back to Settings", run: async () => {} }}
        cancel={() => section("settings")} submit={() => section("settings")} />}><FormView form={{ title: "RAM and CPUs", description: selectedOpen() ? `${safeTitle()} is open. The change applies after you close and reopen it.` : `${safeTitle()} · The change applies the next time it opens.`,
          fields: resourceFields(state()?.session_resources?.[safe()!] ?? state()!.safe_resources!.default), submit: "Save", run: async () => {} }} cancel={() => section("settings")}
          submit={(values) => { void execute(["safe", "resources", safe()!, "--memory", String(Number(values.memory)), "--cpus", String(Number(values.cpus))], selectedOpen() ? "RAM and CPUs saved. Close and reopen the Safe to use them." : "RAM and CPUs saved. They apply the next time the Safe opens.") }} /></Show></Show>
      <Show when={vanished() && ["network", "files", "rename", "grow", "resources"].includes(page())}><FormView form={{ title: `Safe ${context()!.slice(0, 8)} is not available`, description: `${gone()}\nNothing on this page can act on another Safe.`, fields: [], submit: "Back to Safes", run: async () => {} }}
        cancel={() => section("safes")} submit={() => section("safes")} /></Show>
      <Show when={vanished() && ["password", "backups"].includes(page())}><text flexShrink={0} fg={theme.feedback.warning}>{gone()}</text></Show>
      <Show when={["safes", "settings", "name", "agents", "lock"].includes(page())}>
      <Show when={page() === "name"} fallback={<Menu title={page() === "settings" ? "Settings" : page() === "lock" ? "Close and lock" : page() === "agents" ? "Choose an agent" : state()?.app_open ? items().length > 1 ? `Your Safes (${items().length})` : "Your Safes" : "Welcome to Oblivion"}
        description={page() === "settings" ? `${safeTitle()} · Automatic lock applies to every Safe.` : page() === "agents" ? target() ? `${state()?.session_titles[target()!] ?? target()!.slice(0, 8)} · Shared files, independent agent conversations\nEnter starts a new conversation. C continues the highlighted agent's latest saved conversation.` : ephemeral() ? "Create a Safe that exists only in RAM. Its contents are discarded when closed." : `${safeName() ?? "New Safe"} · Own password, encrypted files, online through Tor.` : page() === "lock" ? "A lock closes every Safe, wherever its agent was started." : state()?.app_open ? "Choose a Safe to continue, or create a separate environment." : props.liveStorage ? `${props.liveStorage === "ephemeral" ? "RAM-only Live run. Persistent storage is not attached." : "Persistent Live run. Encrypted data stays on the selected boot device."} ${canChooseLiveStorage() ? "Use Change storage mode below to choose again." : "Close active work and complete recovery before changing modes."}` : "Encrypted Safes for your coding agents, online through Tor. Choose how to keep your work."}
        items={items()} selected={selected()} change={setSelected} focused={area() === "list"} disabled={attached() || busy() || !!error()}
        choose={(index) => { const item = items()[index]; if (item && !item.disabled) item.run() }}
        toolbar={toolbar()} actionsFocused={area() === "actions"} focusActions={() => setArea("actions")} focus={() => setArea("list")}
        empty="No Safes yet. Press N to create your first Safe." back={page() !== "safes" ? () => { if (page() === "agents") { backFromAgents(); return }; section("safes") } : undefined} />}>
        <FormView form={{ title: "New Safe", description: "Files and logins in this Safe are encrypted with its own password. Choose a name now; the terminal then asks for the password.", submit: "Choose agent",
          fields: [{ id: "name", label: "Safe name", validate: (value) => nameProblem(value) }, ...(state()?.app_mode === "persistent" && state()?.safe_resources ? resourceFields(state()!.safe_resources!.default) : [])], run: async () => {} }}
          cancel={() => { setPage("safes"); setSelected(0) }} submit={(values) => {
            // Only a changed value is sent, so a Safe left at the default keeps following it.
            const preset = state()?.app_mode === "persistent" ? state()?.safe_resources?.default : undefined
            const changed = !!preset && (Number(values.memory) !== preset.memory_mib || Number(values.cpus) !== preset.cpus)
            chooseAgent(undefined, false, values.name, changed ? ["--memory", String(Number(values.memory)), "--cpus", String(Number(values.cpus))] : [])
          }} />
      </Show>
      </Show>
      <Show when={state()?.recovery_required}><text flexShrink={0} fg={theme.feedback.warning}>Recovery is required. Close and lock Oblivion before opening more Safes.</text></Show>
      <Show when={state()?.idle_lock.host?.closing || state()?.idle_lock.safes.some((entry) => entry.closing)}><text flexShrink={0} fg={theme.feedback.warning}>Closing inactive work. Waiting for verified teardown.</text></Show>
      <Show when={state()?.idle_lock.last_error}><text flexShrink={0} fg={theme.feedback.warning}>Automatic lock requires recovery: {state()?.idle_lock.last_error}</text></Show>
      <Show when={page() === "lock" && lockFailure()}><text flexShrink={0} fg={theme.feedback.warning}>{lockFailure()}</text></Show>
      <Show when={error() || notice()}><text flexShrink={0} fg={error() ? theme.feedback.error : theme.feedback.info}>{error() || notice()}</text></Show>
    </box>
    <box flexShrink={0} flexDirection="row" flexWrap="wrap" columnGap={2} justifyContent="space-between" paddingLeft={2} paddingRight={2} paddingTop={spacious() ? 1 : 0} paddingBottom={spacious() ? 1 : 0} border={["top"]} borderColor={theme.border.base}>
      <NativeNetworkIndicator observation={observed()} safe={safe()} host={state()} hostReceived={hostReceived()} />
      <ActionBar actions={props.overlay ? [{ title: "Back to agent", key: "Esc", run: () => { void leave() } }] : state()?.app_open ? [
        // L works on the Safes list only: other pages use letters themselves.
        ...(page() === "safes" ? [{ title: "Lock Safe", key: "L", disabled: !selectedOpen() || hostClosing() || safeClosing(safe()), run: closeSelected }] : []),
        { title: "Lock Oblivion", key: "Ctrl+Q", run: () => lock() },
      ] : [{ title: "Exit", key: "Esc", run: () => { void leave() } }]} disabled={attached() || busy()} />
    </box>
    <Show when={busy() || agentStartup()}><BusyModal text={agentStartup() === "connecting" ? "Waiting for the protected connection…"
      : agentStartup() ? "Opening Safe" : props.overlay ? "Opening Safe panel" : "Opening Oblivion"} /></Show>
  </box>
}

// Text cut to a number of terminal columns, with "…" where it was cut.
function fit(text: string, columns: number) {
  if (Bun.stringWidth(text) <= columns) return text
  const kept = Array.from(text)
  while (kept.length && Bun.stringWidth(kept.join("") + "…") > columns) kept.pop()
  return kept.join("") + "…"
}
