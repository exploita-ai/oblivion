import { z } from "zod"
import { managerLauncherPath, systemManagerTarget } from "./manager-target"
import type { FileOutcome } from "./native-file-transfers"
import type { FileEvent, NativeFileClient, RunningFileCopy } from "./native-file-events"
import type { NativeUsbClient } from "./native-usb"
import type { AgentEvent } from "./native-agent"
import { launcherError } from "./launcher-error"

// RAM in MiB and processors of a Safe's VM.
const resources = z.object({ memory_mib: z.number().int().positive(), cpus: z.number().int().positive() })
const opening = z.object({ slot: z.number().int().min(0).max(31), safe_id: z.string().regex(/^[a-f0-9]{32}$/), nonce: z.string().regex(/^[a-f0-9]{32}$/) })
export const nativeActivity = z.object({ host: z.string().regex(/^[a-f0-9]{32}$/), safe: opening.nullable() })
export const idleLock = z.object({
  preferences: z.object({ version: z.literal(1), safe_minutes: z.number().int().min(0).max(1440), host_minutes: z.number().int().min(0).max(1440) }),
  storage: z.enum(["defaults", "saved-encrypted", "ram-only"]), writable: z.boolean(),
  host: z.object({ nonce: z.string().regex(/^[a-f0-9]{32}$/), remaining_seconds: z.number().nonnegative().nullable(), closing: z.boolean() }).nullable(),
  safes: z.array(z.object({ opening, remaining_seconds: z.number().nonnegative().nullable(), closing: z.boolean() })),
  last_error: z.string().nullable(),
})

export const nativeStatus = z.object({
  app_open: z.boolean(), app_mode: z.enum(["locked", "persistent", "read-only", "ram-only"]),
  idle_lock: idleLock,
  general_present: z.boolean(),
  general_incomplete: z.boolean(),
  general_bytes: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  general_open: z.boolean(),
  general_readonly: z.boolean(),
  recovery_required: z.boolean(),
  backing_recovery_required: z.boolean(),
  family_password_pending: z.array(z.string().regex(/^[a-f0-9]{32}$/)).max(32768),
  sessions: z.array(z.string().regex(/^[a-f0-9]{32}$/)),
  safe_parents: z.array(z.object({ id: z.string().regex(/^[a-f0-9]{32}$/), parent: z.string().regex(/^[a-f0-9]{32}$/) })),
  agent_safes: z.array(z.object({
    id: z.string().regex(/^[a-f0-9]{32}$/), parent: z.string().regex(/^[a-f0-9]{32}$/), created_by_agent: z.literal(true),
    agent: z.enum(["codex", "claude", "opencode2"]), ephemeral: z.boolean(), mib: z.number().int().positive(),
    state: z.enum(["awaiting-start", "failed", "recovery-required"]),
  })).max(128),
  session_titles: z.record(z.string(), z.string()),
  open_sessions: z.array(z.object({
    slot: z.number().int(),
    id: z.string().nullable(),
    mode: z.string().nullable(),
    recovery_required: z.boolean(),
  })),
  session_sizes: z.record(z.string(), z.number()).optional(),
  // What a Safe's VM gets when it opens: the default and the most this
  // computer allows. Null while the archive is closed.
  safe_resources: z.object({ default: resources, maximum: resources }).nullable().optional(),
  // Only the Safes with a setting of their own; any other uses the default.
  session_resources: z.record(z.string().regex(/^[a-f0-9]{32}$/), resources).optional(),
  available_bytes: z.number().nullable().optional(),
  ephemeral_session_bytes: z.number().nonnegative().optional(),
  system: z.object({ os: z.string(), architecture: z.string(), cpu: z.string(), cores: z.number(), memory_total: z.number(), memory_available: z.number() }).optional(),
  network_status: z.object({
    // Every label the controller's route_label and status can send.
    label: z.enum(["NOT STARTED", "CONNECTING", "TOR READY", "SOCKS5 READY", "OFFLINE", "OFFLINE · NO NETWORK DEVICE", "PROXY LOGIN REFUSED", "STATUS UNKNOWN"]),
    direct_blocked: z.boolean(),
    host_link: z.enum(["CONNECTED", "OFFLINE", "STATUS UNKNOWN"]),
    age_ms: z.number().nonnegative(),
    tor_progress: z.number().nullable().optional(),
  }).optional(),
  egress: z.object({ selected: z.object({ mode: z.enum(["tor", "socks5"]), endpoint: z.string().optional() }) }).nullable().optional(),
  network_policy: z.object({
    policy: z.object({ version: z.literal(1), rules: z.array(z.object({
      destination: z.string(), port: z.number().int().min(1).max(65535), action: z.enum(["allow", "ask", "deny"]),
      session: z.string().regex(/^[a-f0-9]{32}$/).optional(),
    })).max(128) }),
    enabled: z.boolean(), temporary: z.boolean(),
  }).nullable().optional(),
  safe_access: z.object({ current: z.enum(["open", "strict", "offline"]), saved: z.enum(["open", "strict", "offline"]).nullable(), temporary: z.boolean() }),
  gateway_mode: z.enum(["dedicated", "pooled"]).optional(),
  gateway_pool: z.object({ cells: z.number().int().min(1).max(4), max_vms: z.number().int().min(1).max(8),
    active_vms: z.number().int().nonnegative(), busy_cells: z.number().int().nonnegative() }).nullable().optional(),
})

export type NativeStatus = z.infer<typeof nativeStatus>
export type NativeOverlay = { page: "files" | "network"; safe: string }
export type NativeRuntime = {
  status: () => Promise<NativeStatus>
  run: (args: string[], reportAgentEvent?: (event: AgentEvent) => void, explain?: (reason: string) => void) => Promise<number>
  query: (args: string[]) => Promise<unknown>
  files: NativeFileClient
  usb?: NativeUsbClient
  pickFiles?: (signal: AbortSignal) => Promise<string[]>
  activity: (input: z.infer<typeof nativeActivity>) => Promise<void>
  chooseLiveStorage?: () => Promise<void>
  exit: () => Promise<void> | void
}

export async function chooseLiveStorage(files: Pick<NativeFileClient, "close">, run: NativeRuntime["run"], exit: () => void, restoreFiles: () => void) {
  await files.close()
  try {
    if (await run(["runtime", "stop"]) !== 0) throw new Error("The Live runtime could not stop. Storage mode is unchanged.")
    if (await run(["runtime", "choose-storage"]) !== 0) throw new Error("The next Live storage choice could not be prepared.")
  } catch (error) { restoreFiles(); throw error }
  exit()
}

/** Leaving closes only the manager's own file, picker and USB clients. It never
 * stops the runtime: an agent started with oblivion run in another terminal may
 * still use it. The runtime stops by itself once no client and no Safe remain;
 * stopping everything is what Lock is for. */
export async function leaveManager(clients: { files: Pick<NativeFileClient, "close">; usb?: Pick<NativeUsbClient, "close">; picker?: { close: () => Promise<void> } }, exit: () => void) {
  await clients.picker?.close()
  const usbClosed = await clients.usb?.close().then(() => true, () => false) ?? true
  await clients.files.close()
  if (!usbClosed) throw new Error("USB removal could not be confirmed. Do not unplug the device yet, and try again.")
  exit()
}

export function capacity(bytes: number) {
  return bytes >= 1024 ** 3 ? `${(bytes / 1024 ** 3).toFixed(1)} GiB` : `${Math.floor(bytes / 1024 ** 2)} MiB`
}

export function resourceSummary(value: z.infer<typeof resources>) {
  return `${capacity(value.memory_mib * 1024 ** 2)} RAM · ${value.cpus} ${value.cpus === 1 ? "CPU" : "CPUs"}`
}

export function nativeLauncher() {
  return process.env.OBLIVION_LAUNCHER ?? managerLauncherPath(process.execPath, systemManagerTarget())
}

// Other programs of the same user can read a command line while it runs. The
// launcher reads its arguments from OBLIVION_ARGUMENTS when it has none, so
// Safe titles, file names and paths never appear on its command line.
export function launcherEnvironment(args: string[]) {
  return { ...process.env, OBLIVION_ARGUMENTS: JSON.stringify(args) }
}

export function nativeOverlay(args: string[]): NativeOverlay | undefined {
  if (!args.includes("--native-overlay")) return undefined
  const parsed = z.tuple([z.literal("--native-overlay"), z.enum(["files", "network"]), z.literal("--safe"), z.string().regex(/^[a-f0-9]{32}$/)]).safeParse(args)
  if (!parsed.success) throw new Error("Usage: oblivion-manager --native-overlay files|network --safe SAFE_ID")
  return { page: parsed.data[1], safe: parsed.data[3] }
}

export function statusReader(read: (initial: boolean) => Promise<NativeStatus>) {
  let initial = true
  let pending: Promise<NativeStatus> | undefined
  return () => {
    if (pending) return pending
    const starting = initial
    pending = read(starting).then((state) => { initial = false; return state }).finally(() => { pending = undefined })
    return pending
  }
}

/** What a stopped runtime needs before Oblivion can unlock again, as after a
 * crash: oblivion runtime recover, a repair of the storage backing, or both in
 * this order. The launcher names it only when one is needed (L-502). */
const stoppedNeed = z.enum(["recover", "repair", "recover-then-repair"])
export type StoppedNeed = z.infer<typeof stoppedNeed>

/** A status request never starts the runtime. When it is stopped, the
 * launcher says so instead of printing the state. */
export class RuntimeStopped extends Error {
  constructor(readonly needs?: StoppedNeed) { super("Oblivion is not running.") }
}

const stoppedRuntime = z.object({ runtime: z.literal("stopped"), needs: stoppedNeed.optional() }).strict()

export async function readNativeStatus(launcher: string, timeout = 10_000) {
  const value = await readNativeJson(launcher, ["status", "--json"], timeout)
  const stopped = stoppedRuntime.safeParse(value)
  if (stopped.success) throw new RuntimeStopped(stopped.data.needs)
  return nativeStatus.parse(value)
}

/** A stopped runtime has every Safe and the archive locked. What the manager
 * last saw of the archive itself stays: whether it exists, and its recovery
 * state, decide how it can start again. A repair the launcher names is
 * offered too (L-502). */
export function stoppedStatus(last: NativeStatus, needs?: StoppedNeed): NativeStatus {
  return {
    ...last, app_open: false, app_mode: "locked", general_open: false, general_readonly: false,
    backing_recovery_required: last.backing_recovery_required || needs === "repair" || needs === "recover-then-repair",
    idle_lock: { ...last.idle_lock, host: null, safes: [] },
    family_password_pending: [], sessions: [], safe_parents: [], agent_safes: [], session_titles: {}, open_sessions: [],
    session_sizes: undefined, safe_resources: null, session_resources: undefined, network_status: undefined, egress: undefined, network_policy: undefined,
  }
}

/** A launcher query that failed. Its reason is the launcher's last
 * "Oblivion: …" line, when it printed one. */
export class LauncherFailure extends Error {
  constructor(readonly reason?: string) { super("The Oblivion runtime is unavailable. Press R to retry.") }
}

export async function readNativeJson(launcher: string, args: string[], timeout = 10_000) {
  const child = Bun.spawn([launcher], {
    env: launcherEnvironment(args), stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout,
  })
  const reason = launcherError(child.stderr).catch(() => undefined)
  const output = await new Response(child.stdout).text()
  if (await child.exited !== 0) throw new LauncherFailure(await reason)
  return JSON.parse(output) as unknown
}

export async function reportNativeActivity(launcher: string, input: z.infer<typeof nativeActivity>) {
  const child = Bun.spawn([launcher], {
    env: launcherEnvironment(["activity"]), stdin: "pipe", stdout: "ignore", stderr: "ignore", timeout: 2000,
  })
  child.stdin.write(JSON.stringify(input))
  child.stdin.end()
  await child.exited
}

export function nativePreview(exit: () => void, initial: Partial<NativeStatus> = {}): NativeRuntime {
  const ids = ["0123456789abcdef0123456789abcdef", "abcdef0123456789abcdef0123456789"]
  const tasks = new Map<string, { attempts: number; request: string; state: "running" | "cancelled" }>()
  const copies = new Map<string, FileOutcome>()
  const copyRecords = new Map<string, { safe: string; opening: string; direction: "import" | "export"; name: string; destination?: string }>()
  const passwordChanges: { transaction: string; family_id: string; members: { safe_id: string; title: string }[]; outcome: "complete" }[] = []
  const pendingCopies = new Set<RunningFileCopy>()
  let access: NativeStatus["safe_access"]["current"] = "open"
  const rules: NonNullable<NativeStatus["network_policy"]>["policy"]["rules"] = []
  // What a Strict gateway refused for want of a rule; a rule for it settles it.
  const blocked = [{ destination: "api.example.net", port: 443, count: 3, age_seconds: 125 }, { destination: "cdn.example.org", port: 8443, count: 1, age_seconds: 4 }]
  const profiles = [{ name: "Office", transport: { mode: "socks5" as const, endpoint: "192.0.2.10:1080", authenticated: true }, temporary: false }]
  const files: NativeFileClient = {
    start(request, event) {
      const mapping = request.sources.map((_, input_index) => ({ input_index, alias: `preview-${input_index + 1}`, covered_by: null }))
      const selected = mapping.length === 1 ? mapping[0]!.alias : "selection"
      const mapping_sha256 = new Bun.CryptoHasher("sha256").update(JSON.stringify([selected, mapping.map((entry) => [entry.input_index, entry.alias, entry.covered_by])])).digest("hex")
      const review: Extract<FileEvent, { event: "review" }> = { event: "review", identity: request.identity, direction: request.direction, name: request.name,
        summary: { manifest_sha256: "f".repeat(64), mapping_sha256, entries: mapping.length + Number(mapping.length > 1), files: mapping.length, directories: 0, skipped_links: 0, bytes: 24 } }
      const completion = Promise.withResolvers<{ code: number; finished?: Extract<FileEvent, { event: "finished" }> }>()
      let approved = false
      let stopped = false
      const copy: RunningFileCopy = {
        async approve(digest) {
          if (stopped || approved || digest !== review.summary.manifest_sha256) throw new Error("Review the current preview copy first.")
          approved = true
          event({ event: "progress", identity: request.identity, phase: "copying", bytes: 24, total_bytes: 24 })
          event({ event: "progress", identity: request.identity, phase: "finalizing", bytes: 24, total_bytes: 24 })
          const receipt = { id: request.identity.operation_id, manifest_sha256: review.summary.manifest_sha256, entries: review.summary.entries, bytes: 24 }
          copies.set(receipt.id, { operation_id: receipt.id, safe_id: request.identity.safe_id, opening: request.identity.opening, source_opening: request.identity.opening,
            state: "published", receipt, can_recover: false, can_discard: false })
          copyRecords.set(receipt.id, { safe: request.identity.safe_id, opening: request.identity.opening, direction: request.direction, name: request.name,
            ...(request.direction === "export" ? { destination: request.args[request.args.indexOf("--destination") + 1] } : {}) })
          const finished = { event: "finished" as const, identity: request.identity, outcome: "completed" as const, receipt }
          event(finished); stopped = true; completion.resolve({ code: 0, finished }); pendingCopies.delete(copy)
        },
        async cancel() {
          if (stopped) return
          stopped = true
          const finished = { event: "finished" as const, identity: request.identity, outcome: approved ? "interrupted" as const : "cancelled-before-copy" as const, receipt: null }
          event(finished); completion.resolve({ code: 130, finished }); pendingCopies.delete(copy)
        },
        done: completion.promise,
      }
      pendingCopies.add(copy)
      queueMicrotask(() => {
        if (stopped) return
        for (let start = 0; start < mapping.length; start += 4) event({ event: "mapping", identity: request.identity, selected, start, total: mapping.length, entries: mapping.slice(start, start + 4), mapping_sha256 })
        event(review)
      })
      return copy
    },
    async close() { await Promise.all([...pendingCopies].map((copy) => copy.cancel())) },
  }
  let current: NativeStatus = {
    app_open: false, app_mode: "locked",
    safe_access: { current: "open", saved: null, temporary: false },
    idle_lock: { preferences: { version: 1, safe_minutes: 15, host_minutes: 30 }, storage: "defaults", writable: false, host: null, safes: [], last_error: null },
    general_present: true, general_open: false, general_readonly: false,
    general_incomplete: false, general_bytes: 8 * 1024 ** 3,
    recovery_required: false, backing_recovery_required: false, family_password_pending: [], sessions: ids,
    safe_parents: [],
    agent_safes: [],
    session_titles: { [ids[0]]: "Research", [ids[1]]: "Development" },
    open_sessions: [], session_sizes: { [ids[0]]: 3 * 1024 ** 3, [ids[1]]: 1024 ** 3 },
    safe_resources: { default: { memory_mib: 2048, cpus: 2 }, maximum: { memory_mib: 13824, cpus: 16 } },
    session_resources: { [ids[1]]: { memory_mib: 4096, cpus: 4 } },
    available_bytes: 12 * 1024 ** 3,
    ...initial,
  }
  return {
    files,
    async activity() {},
    async status() { return current },
    async query(args) {
      if (args[0] === "files" && args[1] === "transfers") {
        const safe = args[args.indexOf("--safe") + 1]
        const nonce = args[args.indexOf("--opening") + 1]
        if (!current.idle_lock.safes.some((entry) => entry.opening.safe_id === safe && entry.opening.nonce === nonce && !entry.closing)) throw new Error("Open the preview Safe before reading receiver records.")
        const folder = args.includes("--destination") ? args[args.indexOf("--destination") + 1] : undefined
        const direction = folder ? "export" : "import"
        const after = args.includes("--cursor") ? args[args.indexOf("--cursor") + 1] : undefined
        const entries = [...copyRecords].filter(([id, record]) => record.safe === safe && record.direction === direction && record.destination === folder && (!after || id > after))
          .sort(([first], [second]) => first.localeCompare(second)).map(([operation_id, record]) => ({ operation_id, source_opening: record.opening, name: record.name }))
        return { safe_id: safe, opening: nonce, direction, entries: entries.slice(0, 8), next_cursor: entries.length > 8 ? entries[7]!.operation_id : null, skipped: 0 }
      }
      if (args[0] === "safe" && args[1] === "password") {
        if (!current.idle_lock.host || current.app_mode !== "persistent") throw new Error("Unlock the preview storage first.")
        if (args[2] === "status") return { host_opening: current.idle_lock.host.nonce, transactions: passwordChanges }
        const id = args[3]
        if (args[2] !== "preview" || !current.sessions.includes(id)) throw new Error("Choose a preview Safe.")
        // Like the controller: a Safe shares the password of the Safe that created it, and all of them must be closed.
        const parents = new Map(current.safe_parents.map((entry) => [entry.id, entry.parent]))
        const root = (value: string): string => current.sessions.includes(parents.get(value) ?? "") ? root(parents.get(value)!) : value
        const family = current.sessions.filter((member) => root(member) === root(id))
        const open = family.filter((member) => current.open_sessions.some((entry) => entry.id === member)).map((member) => `"${current.session_titles[member]}"`)
        if (open.length) throw new LauncherFailure(`A Safe that shares this password is open. Close the Safes that share it, then retry. Open now: ${open.join(", ")}. Nothing was changed. (safe_must_be_closed)`)
        return { host_opening: current.idle_lock.host.nonce, family_id: root(id), members: family.map((member) => ({ safe_id: member, title: current.session_titles[member] })), sha256: "f".repeat(64) }
      }
      if (args[0] === "safe" && args[1] === "task") {
        const origin = current.agent_safes.find((record) => record.id === args[3])
        if (!origin || !current.open_sessions.some((opened) => opened.id === origin.id)) throw new Error("Open the preview Safe to review its task.")
        const attempt = tasks.get(origin.id)
        const status = { version: 1, safe_id: origin.id, agent: origin.agent, request_id: "e".repeat(32),
          attempt_request_id: attempt?.request ?? null, attempts: attempt?.attempts ?? 0, attempt_limit: 16,
          phase: attempt ? "submitted" : "not-started", job: attempt ? { job_id: "a".repeat(32), request_id: attempt.request, agent: origin.agent, state: attempt.state, native_chat_id: null, reason: null } : null,
          can_start: !attempt, can_retry: attempt?.state === "cancelled" && attempt.attempts < 16, can_cancel: attempt?.state === "running", blocked: null }
        return args[2] === "review" ? { status, task: "Preview task: inspect the workspace and describe the project. This local preview does not submit a task or start an agent." } : status
      }
      if (args[0] === "share" && args[1] === "imports") return []
      if (args[0] === "backup" && args[1] === "status") return { transactions: [] }
      if (args[0] === "network" && args[1] === "rule") return { policy: { version: 1, rules }, enabled: true, temporary: false,
        refused: access === "strict" ? blocked.filter((entry) => !rules.some((rule) => rule.destination === entry.destination && rule.port === entry.port)) : [] }
      if (args[0] === "network") return { ...current, network_status: { label: "NOT STARTED", direct_blocked: false, host_link: "STATUS UNKNOWN", age_ms: 0 },
        safe_access: { current: access, saved: access, temporary: false }, network_policy: { policy: { version: 1, rules }, enabled: true, temporary: false } }
      if (args[0] === "proxy" && args[1] === "list") return { entries: profiles }
      if (args[0] === "files" && args[1] === "status") {
        const safe = args[args.indexOf("--safe") + 1]
        const operation = args[args.indexOf("--operation") + 1]
        const nonce = args[args.indexOf("--opening") + 1]
        if (!current.idle_lock.safes.some((entry) => entry.opening.safe_id === safe && entry.opening.nonce === nonce && !entry.closing)) throw new Error("Open the preview Safe before inspecting a copy.")
        const previous = copies.get(operation)
        return { operation_id: operation, safe_id: safe, opening: nonce, source_opening: previous?.source_opening ?? null,
          state: previous?.state ?? "unknown", receipt: previous?.receipt ?? null, can_recover: previous?.state === "ready", can_discard: previous?.state === "ready" || previous?.state === "incomplete" }
      }
      if (args[0] === "files" && args[1] === "list") {
        const selected = args.find((value) => value === "workspace" || value === "imports" || value.startsWith("workspace/") || value.startsWith("imports/")) ?? ""
        return { path: selected, next_cursor: null, skipped: 0, entries: selected ? selected === "workspace" ? [{ name: "project", path: "workspace/project", kind: "directory", bytes: 0 }] : [] : ["workspace", "imports"].map((name) => ({ name, path: name, kind: "directory", bytes: 0 })) }
      }
      throw new Error("Preview data is unavailable for this operation.")
    },
    async run(args) {
      if (args[0] === "network" && args[1] === "set" && args[4] === "--policy") access = args[5] === "open-internet" ? "open" : args[5] === "strict" ? "strict" : "offline"
      if (args[0] === "network" && args[1] === "rule") {
        // The fixture keeps the controller's canonical form: lowercase, port 443 by default.
        const target = /^\[?([^\]]*?)\]?(?::([0-9]+))?$/.exec(args[5]!.toLowerCase())
        if (!target) return 1
        const rule = { destination: target[1]!, port: Number(target[2] ?? 443), action: args[2] === "block" ? "deny" as const : "allow" as const }
        const index = rules.findIndex((entry) => entry.destination === rule.destination && entry.port === rule.port)
        if (args[2] === "remove") { if (index < 0) return 1; rules.splice(index, 1); return 0 }
        if (index >= 0) rules.splice(index, 1)
        rules.push(rule)
        return 0
      }
      if (args[0] === "proxy" && (args[1] === "add" || args[1] === "remove")) {
        const index = profiles.findIndex((profile) => profile.name === args[2])
        if (args[1] === "remove") { if (index < 0) return 1; profiles.splice(index, 1); return 0 }
        const endpoint = args[4]?.replace(/^socks5h?:\/\/(?:[^@]*@)?/, "") ?? "192.0.2.20:1080"
        if (index >= 0) profiles.splice(index, 1)
        profiles.push({ name: args[2]!, transport: { mode: "socks5", endpoint, authenticated: !!args[4]?.includes("@") }, temporary: current.app_mode !== "persistent" })
        return 0
      }
      if (args[0] === "files" && ["recover", "discard"].includes(args[1])) {
        const operation = args[args.indexOf("--operation") + 1]
        const safe = args[args.indexOf("--safe") + 1]
        const nonce = args[args.indexOf("--opening") + 1]
        if (!current.idle_lock.safes.some((entry) => entry.opening.safe_id === safe && entry.opening.nonce === nonce && !entry.closing)) return 1
        copies.set(operation, { operation_id: operation, safe_id: safe, opening: nonce, source_opening: copies.get(operation)?.source_opening ?? nonce,
          state: args[1] === "discard" ? "discarded" : "published", can_recover: false, can_discard: false,
          receipt: args[1] === "discard" ? null : { id: operation, manifest_sha256: "f".repeat(64), entries: 1, bytes: 24 } })
      }
      if (args[0] === "safe" && args[1] === "password") {
        const id = args[2]
        if (!current.idle_lock.host || current.app_mode !== "persistent" || !current.sessions.includes(id)
          || current.open_sessions.some((entry) => entry.id === id) || args[3] !== "--confirmed-plan" || args[4] !== "f".repeat(64)) return 130
        passwordChanges.push({ transaction: passwordChanges.length.toString(16).padStart(32, "0"), family_id: id,
          members: [{ safe_id: id, title: current.session_titles[id] }], outcome: "complete" })
        return 0
      }
      if (args[0] === "safe" && args[1] === "task") {
        const previous = tasks.get(args[3])
        if (args[2] === "start" && !previous) tasks.set(args[3], { attempts: 1, request: "e".repeat(32), state: "running" })
        if (args[2] === "retry" && previous?.state === "cancelled" && previous.attempts < 16) tasks.set(args[3], { attempts: previous.attempts + 1, request: (previous.attempts + 1).toString(16).padStart(32, "0"), state: "running" })
        if (args[2] === "cancel" && previous) tasks.set(args[3], { ...previous, state: "cancelled" })
      }
      if (args[0] === "repair-backing") {
        if (args[1] !== "--confirmed" || current.app_open || current.recovery_required || !current.backing_recovery_required) return 1
        current = { ...current, backing_recovery_required: false }
      }
      if (current.backing_recovery_required && ["init", "unlock"].includes(args[0])) return 1
      if (args[0] === "init") current = { ...current, general_present: !args.includes("--reset-incomplete"), general_incomplete: false }
      const unlocks = args[0] === "unlock" || args[0] === "init" && !args.includes("--reset-incomplete")
      if (unlocks || args[0] === "ephemeral") current = { ...current, app_open: true, app_mode: args[0] === "ephemeral" ? "ram-only" : args[1] === "--read-only" ? "read-only" : "persistent", general_open: args[0] !== "ephemeral", general_readonly: args[0] === "unlock" && args[1] === "--read-only", idle_lock: { ...current.idle_lock, writable: unlocks && args[1] !== "--read-only", host: { nonce: "c".repeat(32), remaining_seconds: 1800, closing: false } } }
      if (args[0] === "lock") current = { ...current, app_open: false, app_mode: "locked", general_open: false, general_readonly: false, open_sessions: [], idle_lock: { ...current.idle_lock, writable: false, host: null, safes: [] } }
      if (args[0] === "close") current = { ...current, open_sessions: current.open_sessions.filter((safe) => safe.id !== args[1]), idle_lock: { ...current.idle_lock, safes: current.idle_lock.safes.filter((safe) => safe.opening.safe_id !== args[1]) } }
      if (args[0] === "settings" && args[1] === "idle") current = { ...current, idle_lock: { ...current.idle_lock, storage: current.app_mode === "persistent" ? "saved-encrypted" : "ram-only", preferences: { version: 1, safe_minutes: Number(args[args.indexOf("--safe-minutes") + 1]), host_minutes: Number(args[args.indexOf("--host-minutes") + 1]) } } }
      if (args[0] === "safe" && args[1] === "resources") current = { ...current, session_resources: { ...current.session_resources,
        [args[2]]: { memory_mib: Number(args[args.indexOf("--memory") + 1]), cpus: Number(args[args.indexOf("--cpus") + 1]) } } }
      if (args[0] === "safe" && args[1] === "delete") current = { ...current, sessions: current.sessions.filter((id) => id !== args[2]) }
      if (args[0] === "safe" && args[1] === "open" && !current.open_sessions.some((opened) => opened.id === args[2])) current = { ...current, open_sessions: [...current.open_sessions, { slot: current.open_sessions.length, id: args[2], mode: "documents", recovery_required: false }], idle_lock: { ...current.idle_lock, safes: [...current.idle_lock.safes, { opening: { slot: current.open_sessions.length, safe_id: args[2], nonce: "d".repeat(32) }, remaining_seconds: 900, closing: false }] } }
      return 0
    },
    exit() { if (!pendingCopies.size) { exit(); return }; return files.close().then(exit) },
  }
}
