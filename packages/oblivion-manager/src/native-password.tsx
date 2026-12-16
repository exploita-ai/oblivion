import { useKeyboard } from "@opentui/solid"
import { createEffect, createMemo, createSignal, onCleanup, onMount, Show, untrack } from "solid-js"
import { z } from "zod"
import { BusyModal } from "./busy-modal"
import { FormView } from "./form"
import { Menu } from "./menu"
import { theme } from "./theme"
import { LauncherFailure, type NativeRuntime } from "./native-control"

const identity = z.string().regex(/^[a-f0-9]{32}$/)
const members = z.array(z.object({ safe_id: identity, title: z.string().refine((value) => !!value.trim() && value.trim() === value && Buffer.byteLength(value) <= 256 && Array.from(value).length <= 80 && !/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(value)) }).strict()).min(1).max(256)
  .refine((value) => new Set(value.map((member) => member.safe_id)).size === value.length)
const planSchema = z.object({ host_opening: identity, family_id: identity, members, sha256: z.string().regex(/^[a-f0-9]{64}$/) }).strict()
const entrySchema = z.object({ transaction: identity, family_id: identity, members, outcome: z.enum(["pending", "complete", "rolled-back"]), updated: z.number().int().nonnegative().optional() }).strict()
const statusSchema = z.object({ host_opening: identity, transactions: z.array(entrySchema).max(128).refine((value) => new Set(value.map((entry) => entry.transaction)).size === value.length) }).strict()
type Confirmation = { kind: "change"; plan: z.infer<typeof planSchema> } | { kind: "complete" | "rollback"; entry: z.infer<typeof entrySchema> }

export function NativePassword(props: {
  safe?: { id: string; name: string; persistent: boolean; closed: boolean }
  /** The Safes that share the selected Safe's password by their creation
   * records, itself included. Named when one of them is open. */
  related?: { safe_id: string; title: string }[]
  opening?: string
  openIds: string[]
  /** The archive's persistent Safes: a change's Safe missing here was deleted. */
  known?: string[]
  writable: boolean
  blocked?: string
  runtime: NativeRuntime
  /** Runs a command in the terminal; explain receives the CLI's own reason. */
  run: (args: string[], explain?: (reason: string) => void) => Promise<number>
  back: () => void
}) {
  const [plan, setPlan] = createSignal<z.infer<typeof planSchema>>()
  const [status, setStatus] = createSignal<z.infer<typeof statusSchema>>()
  const [page, setPage] = createSignal<"family" | "recovery" | "members" | "confirm">("family")
  const [transaction, setTransaction] = createSignal<string>()
  const [confirmation, setConfirmation] = createSignal<Confirmation>()
  const [selected, setSelected] = createSignal(0)
  const [area, setArea] = createSignal<"list" | "actions">("list")
  const [loading, setLoading] = createSignal(true)
  const [working, setWorking] = createSignal(false)
  const [received, setReceived] = createSignal(0)
  const [now, setNow] = createSignal(performance.now())
  const [error, setError] = createSignal("")
  const [notice, setNotice] = createSignal("")
  // The controller refused the review because a Safe that shares this
  // password is open. The reason is the launcher's own sentence.
  const [refused, setRefused] = createSignal<{ reason?: string }>()
  const generation = createMemo(() => props.opening ? `${props.opening}/${props.safe?.id ?? ""}` : undefined)
  const current = () => status()?.transactions.find((entry) => entry.transaction === transaction())
  const fresh = () => !!status() && status()!.host_opening === props.opening && !error() && now() - received() <= 10_000
  const pendingEntry = () => status()?.transactions.find((entry) => entry.outcome === "pending" && entry.members.some((member) => member.safe_id === props.safe?.id))
  const pendingFamily = () => !!pendingEntry()
  const related = () => props.related ?? (props.safe ? [{ safe_id: props.safe.id, title: props.safe.name }] : [])
  // While a Safe that shares this password is open, no review can be read.
  const familyOpen = () => !!props.safe?.persistent && !pendingFamily() && (!props.safe.closed || !!refused())
  const closeFirst = () => {
    const names = related().filter((member) => props.openIds.includes(member.safe_id)).map((member) => member.title)
    if (names.length) return `Close ${names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0]} first: Safes that share this password must be closed to change it.`
    return refused()?.reason ?? "A Safe that shares this password is open. Close it first: Safes that share this password must be closed to change it."
  }
  let reading: Promise<void> | undefined
  let waiting = 0
  let stopped = false

  function barrier(affected?: z.infer<typeof members>) {
    if (!props.opening) return "Unlock Oblivion before changing a password."
    if (!props.writable) return "The archive is open to read only, so passwords cannot be changed."
    if (props.blocked) return props.blocked
    if (affected?.some((member) => props.openIds.includes(member.safe_id))) return "Close every Safe listed here before continuing. Other Safes can stay open."
    return undefined
  }

  const changeBlocked = () => barrier(plan()?.members) ?? (!props.safe?.persistent ? "Choose a persistent Safe. RAM-only Safes have no saved password."
    : pendingFamily() ? "A password change for this Safe did not finish. Open Recovery to complete or undo it."
    : familyOpen() ? closeFirst()
    : !fresh() || !plan() ? "Refresh this page before continuing."
    : undefined)
  const recoveryBlocked = () => barrier(current()?.members) ?? (!fresh() ? "Refresh this page before continuing."
    : current()?.outcome !== "pending" ? "This change is finished."
    : undefined)

  async function read(includePlan: boolean) {
    const expected = generation()
    if (!expected) throw new Error("No current opening")
    const value = statusSchema.parse(await props.runtime.query(["safe", "password", "status", "--json"]))
    if (expected !== generation() || value.host_opening !== props.opening) throw new Error("Opening changed")
    const review = includePlan && props.safe?.persistent && props.safe.closed && props.writable && !value.transactions.some((entry) => entry.outcome === "pending" && entry.members.some((member) => member.safe_id === props.safe?.id))
      ? await props.runtime.query(["safe", "password", "preview", props.safe.id, "--json"]).then((answer) => ({ plan: planSchema.parse(answer), refused: undefined }), (failure: unknown) => {
        // The launcher's reason can be cut short; an open related Safe is the same refusal.
        if (failure instanceof LauncherFailure && (failure.reason?.endsWith("(safe_must_be_closed)") || related().some((member) => props.openIds.includes(member.safe_id))))
          return { plan: undefined, refused: { reason: failure.reason?.endsWith("(safe_must_be_closed)") ? failure.reason : undefined } }
        throw failure
      }) : undefined
    const next = review?.plan
    if (expected !== generation() || next && (next.host_opening !== props.opening || !next.members.some((member) => member.safe_id === props.safe?.id))) throw new Error("Family review changed")
    return { status: value, plan: next, refused: review?.refused }
  }

  async function refresh(includePlan = page() === "family") {
    if (working() || !generation()) return undefined
    // What a key acts on must be read after the key: wait for a periodic
    // read still running, then read again.
    waiting++
    while (reading) await reading
    waiting--
    const expected = generation()
    const done = Promise.withResolvers<void>()
    reading = done.promise
    try {
      if (stopped || working() || !expected) return undefined
      const value = await read(includePlan)
      if (stopped || expected !== generation()) return undefined
      setStatus(value.status)
      if (includePlan) { setPlan(value.plan); setRefused(value.refused) }
      setReceived(performance.now())
      setError("")
      setSelected((before) => Math.min(before, Math.max(0, items().length - 1)))
      return value
    } catch {
      if (!stopped && expected === generation()) {
        setPlan(undefined)
        setStatus(undefined)
        setRefused(undefined)
        setConfirmation(undefined)
        if (page() === "confirm") setPage("family")
        setError("Password information could not be read. Press R to try again, or T for Recovery.")
      }
      return undefined
    } finally {
      reading = undefined
      done.resolve()
      // A key that waits for this read keeps its progress window open.
      if (!stopped && !waiting) setLoading(false)
    }
  }

  async function prepare(kind: Confirmation["kind"]) {
    if (working() || loading() || (kind === "change" ? changeBlocked() : recoveryBlocked())) return
    const previous = kind === "change" ? plan()?.sha256 : JSON.stringify(current())
    setLoading(true)
    setNotice("")
    const value = await refresh(kind === "change")
    if (!value || stopped) return
    if (kind === "change") {
      if (changeBlocked() || !value.plan) return
      if (value.plan.sha256 !== previous) {
        setNotice("The list of Safes changed. Review it before continuing.")
        return
      }
      setConfirmation({ kind, plan: value.plan })
    } else {
      if (recoveryBlocked() || !current()) return
      if (JSON.stringify(current()) !== previous) {
        setNotice("This change moved on in the meantime. Review it before continuing.")
        return
      }
      setConfirmation({ kind, entry: current()! })
    }
    setPage("confirm")
  }

  async function execute() {
    const reviewed = confirmation()
    if (!reviewed || working() || loading()) return
    if (reviewed.kind === "change" ? changeBlocked() : recoveryBlocked()) { setNotice("This is no longer possible. Refresh before continuing."); return }
    setLoading(true)
    const value = await refresh(reviewed.kind === "change")
    if (!value || stopped) return
    if (reviewed.kind === "change" ? changeBlocked() || value.plan?.sha256 !== reviewed.plan.sha256 : recoveryBlocked() || JSON.stringify(current()) !== JSON.stringify(reviewed.entry)) {
      setConfirmation(undefined)
      setPage(reviewed.kind === "change" ? "family" : "members")
      setNotice("The list of Safes changed. Review it before continuing.")
      return
    }
    const expected = generation()
    const before = JSON.stringify(status()?.transactions ?? [])
    setWorking(true)
    setConfirmation(undefined)
    setPage("recovery")
    setSelected(0)
    setArea("list")
    let code: number | undefined
    let reason: string | undefined
    try {
      code = await props.run(reviewed.kind === "change" ? ["safe", "password", props.safe!.id, "--confirmed-plan", reviewed.plan.sha256]
        : ["safe", "password", "recover", reviewed.entry.transaction, reviewed.kind === "complete" ? "--complete" : "--rollback"], (text) => { reason = text })
    } catch {
      if (!stopped && expected === generation()) setNotice("The result was lost. Check it here: nothing is repeated automatically.")
    } finally {
      if (!stopped) { setWorking(false); await refresh(false) }
    }
    if (stopped || expected !== generation() || code === undefined) return
    // 130 is a declined confirmation or Ctrl+C. When the records read after it
    // are the ones read before it, nothing was changed.
    const unchanged = code === 130 && fresh() && JSON.stringify(status()?.transactions ?? []) === before
    setNotice(code === 0 ? "Done. The result is listed here."
      : unchanged ? "Cancelled. Nothing was changed."
      : `${reason ?? "The change was interrupted or not completed."} Check its result here before trying again.`)
  }

  function recovery() {
    setPage("recovery")
    setConfirmation(undefined)
    setSelected(0)
    setArea("list")
    setLoading(true)
    void refresh(false)
  }

  function back() {
    const kind = confirmation()?.kind
    setConfirmation(undefined)
    if (page() === "confirm") { setPage(kind === "change" ? "family" : "members"); return }
    if (page() === "members") { recovery(); return }
    if (page() === "recovery") { setTransaction(undefined); setPage("family"); setSelected(0); setLoading(true); void refresh(true); return }
    props.back()
  }

  const label = (outcome: z.infer<typeof entrySchema>["outcome"]) => outcome === "pending" ? "Not finished" : outcome === "complete" ? "Completed" : "Undone"
  const confirmationCount = () => { const value = confirmation(); return value?.kind === "change" ? value.plan.members.length : value?.entry.members.length ?? 0 }
  // While a change is unfinished there is no new plan: show the Safes in that change.
  // While a Safe that shares the password is open, show the Safes its creation records link.
  const shownMembers = () => page() === "members" ? current()?.members ?? [] : plan()?.members ?? pendingEntry()?.members ?? (familyOpen() ? related() : [])
  // As oblivion safe password status: unfinished first, then newest first,
  // with the time of the last step in UTC (L-303).
  const recoveryEntries = () => [...status()?.transactions ?? []].sort((a, b) => Number(b.outcome === "pending") - Number(a.outcome === "pending") || (b.updated ?? -1) - (a.updated ?? -1))
  const deleted = (id: string) => !!props.known && !props.known.includes(id)
  const memberTitle = (member: { safe_id: string; title: string }) => deleted(member.safe_id) ? `${member.title} (deleted)` : member.title
  const items = () => page() === "recovery" ? recoveryEntries().map((entry) => ({
    name: `${changedAt(entry.updated)} · ${entry.transaction.slice(0, 8)}`, badge: label(entry.outcome), description: `Password change ${entry.transaction.slice(0, 8)}. For ${entry.members.map(memberTitle).join(", ")}.${entry.outcome === "pending" ? " Complete it or undo it." : ""}`, action: "Show Safes",
    run: () => { setTransaction(entry.transaction); setPage("members"); setSelected(0); setArea("list") },
  })) : shownMembers().map((member) => ({
    name: memberTitle(member), badge: deleted(member.safe_id) ? "Deleted" : props.openIds.includes(member.safe_id) ? "Open · must close" : "Closed",
    description: `Safe ${member.safe_id}\n${deleted(member.safe_id) ? "This Safe was deleted after the change." : props.openIds.includes(member.safe_id) ? "Close this Safe before changing its password." : "Uses this password."}`, run: () => {},
  }))
  const toolbar = () => page() === "members" ? [
    ...(current()?.outcome === "pending" ? [{ title: "Complete", key: "C", disabled: !!recoveryBlocked(), run: () => { void prepare("complete") } }, { title: "Undo", key: "B", disabled: !!recoveryBlocked(), run: () => { void prepare("rollback") } }] : []),
    { title: "Refresh", key: "R", run: () => { void refresh(false) } }, { title: "Back", key: "Esc", run: back },
  ] : page() === "recovery" ? [{ title: "Refresh", key: "R", run: () => { void refresh(false) } }, { title: "Back", key: "Esc", run: back }] : [
    { title: "Change password", key: "C", disabled: !!changeBlocked(), run: () => { void prepare("change") } }, { title: "Recovery", key: "T", run: recovery },
    { title: "Refresh", key: "R", run: () => { void refresh(true) } }, { title: "Back", key: "Esc", run: back },
  ]

  createEffect(() => {
    const expected = generation()
    setPlan(undefined); setStatus(undefined); setRefused(undefined); setConfirmation(undefined); setTransaction(undefined)
    setPage("family"); setSelected(0); setNotice("")
    if (!expected) { setLoading(false); setError("Unlock Oblivion before changing passwords."); return }
    setError(""); setLoading(true)
    untrack(() => { void refresh(true) })
  })
  onMount(() => {
    const timer = setInterval(() => { if (!reading) void refresh() }, 5000)
    const clock = setInterval(() => setNow(performance.now()), 1000)
    onCleanup(() => { clearInterval(timer); clearInterval(clock) })
  })
  onCleanup(() => { stopped = true })
  useKeyboard((key) => {
    if (key.defaultPrevented || working() || loading() || page() === "confirm") return
    if (key.name === "escape") { key.preventDefault(); back(); return }
    if (key.name === "tab") { key.preventDefault(); setArea((value) => value === "list" ? "actions" : "list"); return }
    // A terminal can report Shift+C as "C": letters work in either case.
    const letter = key.ctrl || key.meta ? undefined : key.name.toLowerCase()
    if (letter === "r") { key.preventDefault(); if (!reading) void refresh(); return }
    if (letter === "t" && page() === "family") { key.preventDefault(); recovery(); return }
    if (letter === "c" && page() !== "recovery") { key.preventDefault(); void prepare(page() === "members" ? "complete" : "change"); return }
    if (letter === "b" && page() === "members") { key.preventDefault(); void prepare("rollback") }
  })

  return <box flexGrow={1} minHeight={0} flexDirection="column" gap={1}>
    <Show when={page() === "confirm" && confirmation()} fallback={<Menu title={page() === "recovery" ? "Password recovery" : page() === "members" ? `Password change · ${current() ? label(current()!.outcome) : "Unavailable"}` : "Change password"}
      description={page() === "recovery" ? "Password changes made in this archive. One that did not finish must be completed or undone."
        : page() === "members" ? `${changedAt(current()?.updated)}. Safes in this change: ${shownMembers().length}.${current()?.outcome === "pending" ? " Keep them closed until it is finished." : ""}`
        : `${props.safe?.name ?? "Choose a persistent Safe"} · ${pendingEntry() ? `A password change for the Safes listed here (${shownMembers().length}) did not finish. Open Recovery (T) to complete or undo it.`
          : plan() ? `The new password applies to every Safe listed here (${shownMembers().length}): this Safe and the ones created from it. Backups you exported keep their old password.`
          : familyOpen() ? "The new password applies to this Safe and the ones created from it. All of them must be closed to change it."
          : "The new password applies to this Safe and the ones created from it. Backups you exported keep their old password."}`}
      items={items()} selected={selected()} change={setSelected} focused={area() === "list"} disabled={working() || loading()}
      choose={(index) => items()[index]?.run()} toolbar={toolbar()} actionsFocused={area() === "actions"} focusActions={() => setArea("actions")} focus={() => setArea("list")}
      actions={page() === "recovery"} empty={page() === "recovery" ? "No password changes yet." : "No Safe to show."} />}>
      <FormView form={{ title: confirmation()?.kind === "change" ? "Change this password?" : confirmation()?.kind === "complete" ? "Complete the password change?" : "Undo the password change?",
        description: `Safes with this password: ${confirmationCount()}. Keep them closed.\n${confirmation()?.kind === "change" ? "The terminal will ask you to type CHANGE, then the current password and the new one. Old backups still open with the old password." : confirmation()?.kind === "complete" ? "The new password will work for all of them. The terminal will ask you to type COMPLETE." : "The previous password will work again for all of them. The terminal will ask you to type ROLLBACK."}`,
        fields: [], submit: "Continue in the terminal", run: async () => {} }} cancel={back} submit={() => { void execute() }} />
    </Show>
    <Show when={error() || notice() || (page() === "family" ? changeBlocked() : page() === "members" ? recoveryBlocked() : barrier())}><text flexShrink={0} fg={error() ? theme.feedback.warning : theme.text.muted}>{error() || notice() || (page() === "family" ? changeBlocked() : page() === "members" ? recoveryBlocked() : barrier())}</text></Show>
    <Show when={loading() || working()}><BusyModal text={working() ? "Changing the password" : "Reading password information"} /></Show>
  </box>
}

/** The time of a password change's last step, as the CLI prints it. */
export function changedAt(seconds: number | undefined) {
  return seconds === undefined ? "Time unknown" : `${new Date(seconds * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`
}
