import path from "node:path"
import { readdir, stat } from "node:fs/promises"
import { createSignal, Show, onCleanup, onMount } from "solid-js"
import { useKeyboard, usePaste, useTerminalDimensions } from "@opentui/solid"
import { SelectList } from "@oblivion/tui-kit"
import { z } from "zod"
import { ActionBar } from "./action-bar"
import { BusyModal } from "./busy-modal"
import { FormView } from "./form"
import { PageHeader, useCompact } from "./page-header"
import { palette, theme } from "./theme"
import { inspectLocalPaths, inspectSelectedLocalPaths, maximumPathBytes, unsafePathText } from "./local-path"
import { selectionError } from "./file-selection"
import type { NativeRuntime } from "./native-control"

const directory = z.object({
  path: z.string(),
  entries: z.array(z.object({ name: z.string(), path: z.string(), kind: z.enum(["directory", "file"]), bytes: z.number().nonnegative() })),
  next_cursor: z.string().nullable(),
  skipped: z.number().optional(),
})
type SafeEntry = z.infer<typeof directory>["entries"][number]
type HostEntry = { name: string; path: string; directory: boolean; bytes: number }

function breadcrumb(value: string, separator: string, root: string) {
  const parts = value.split(separator).filter(Boolean)
  return [root, ...parts].join(" / ")
}

export function NativeFileExplorer(props: {
  safe: string
  name: string
  runtime: NativeRuntime
  blocked?: string
  opening?: string
  hostSelection: string[]
  safeSelection: string[]
  onHostSelection: (paths: string[]) => void
  onSafeSelection: (paths: string[]) => void
  onImportHost: (paths: string[]) => void
  onExportSafe: (paths: string[], destination?: string) => void
  onHistory: () => void
  onMenu: () => void
  onBack: () => void
}) {
  const dimensions = useTerminalDimensions()
  const compact = useCompact()
  const wide = () => dimensions().width >= 110
  const [focus, setFocus] = createSignal<"host" | "safe">("host")
  const [hostPath, setHostPath] = createSignal(process.cwd())
  const [hostEntries, setHostEntries] = createSignal<HostEntry[]>([])
  const [hostOffset, setHostOffset] = createSignal(0)
  const [hostTotal, setHostTotal] = createSignal(0)
  const [hostCursor, setHostCursor] = createSignal(0)
  const [hostWorking, setHostWorking] = createSignal(false)
  const [safePath, setSafePath] = createSignal("")
  const [safeEntries, setSafeEntries] = createSignal<SafeEntry[]>([])
  const [safeCursors, setSafeCursors] = createSignal<string[]>([])
  const [safeNext, setSafeNext] = createSignal<string | null>(null)
  const [safeCursor, setSafeCursor] = createSignal(0)
  const [safeWorking, setSafeWorking] = createSignal(false)
  const [error, setError] = createSignal<Record<"host" | "safe", string>>({ host: "", safe: "" })
  const [notice, setNotice] = createSignal("")
  const [view, setView] = createSignal<"browse" | "path">("browse")
  const [enteredPath, setEnteredPath] = createSignal("")
  const [picker, setPicker] = createSignal<AbortController>()
  let stopped = false
  const hostRows = () => {
    const parent = path.dirname(hostPath())
    const up = parent === hostPath() ? [] : [{ name: "..", path: parent, directory: true, bytes: 0, parent: true }]
    return [...up, ...hostEntries().map((entry) => ({ ...entry, parent: false }))]
  }
  const safeRows = () => {
    const parent = safePath() ? path.posix.dirname(safePath()) : null
    const up = parent === null ? [] : [{ name: "..", path: parent === "." ? "" : parent, directory: true, bytes: 0, parent: true }]
    return [...up, ...safeEntries().map((entry) => ({ name: entry.name, path: entry.path, directory: entry.kind === "directory", bytes: entry.bytes, parent: false }))]
  }
  const activeSelected = () => new Set(focus() === "host" ? props.hostSelection : props.safeSelection)
  const title = (side: "host" | "safe") => side === "host" ? "This computer" : `Safe · ${props.name}`

  async function loadHost(next: string, start = 0) {
    if (hostWorking()) return
    setHostWorking(true)
    try {
      const available = (await readdir(next, { withFileTypes: true }))
        .filter((item) => (item.isDirectory() || item.isFile()) && !unsafePathText.test(item.name))
        .sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name))
      const page = await Promise.all(available.slice(start, start + 100).map(async (item) => ({
        name: item.name,
        path: path.join(next, item.name),
        directory: item.isDirectory(),
        bytes: item.isFile() ? (await stat(path.join(next, item.name))).size : 0,
      })))
      if (stopped) return
      setHostPath(next); setHostEntries(page); setHostOffset(start); setHostTotal(available.length)
      setHostCursor(0); setError((value) => ({ ...value, host: "" }))
    } catch {
      if (!stopped) setError((value) => ({ ...value, host: "This directory cannot be read. Choose another location." }))
    } finally { if (!stopped) setHostWorking(false) }
  }

  async function loadSafe(next: string, history: string[] = []) {
    if (safeWorking()) return
    setSafeWorking(true)
    try {
      const cursor = history.at(-1)
      const page = directory.parse(await props.runtime.query([
        "files", "list", "--safe", props.safe, ...(next ? [next] : []), "--json", ...(cursor ? ["--cursor", cursor] : []),
      ]))
      if (stopped) return
      setSafePath(page.path); setSafeEntries(page.entries); setSafeCursors(history); setSafeNext(page.next_cursor)
      setSafeCursor(0); setError((value) => ({ ...value, safe: "" }))
    } catch {
      if (!stopped) setError((value) => ({ ...value, safe: "Safe files are unavailable. Open the Safe or refresh to retry." }))
    } finally { if (!stopped) setSafeWorking(false) }
  }

  async function refresh() {
    if (focus() === "host") await loadHost(hostPath(), hostOffset())
    else await loadSafe(safePath(), safeCursors())
  }

  function toggle(side: "host" | "safe", value: string) {
    const current = side === "host" ? props.hostSelection : props.safeSelection
    const next = current.includes(value) ? current.filter((item) => item !== value) : [...current, value]
    const problem = selectionError(next)
    if (problem) { setError((state) => ({ ...state, [side]: problem })); return }
    if (side === "host") props.onHostSelection(next)
    else props.onSafeSelection(next)
    setError((state) => ({ ...state, [side]: "" }))
  }

  function openRow(side: "host" | "safe", index: number) {
    const row = side === "host" ? hostRows()[index] : safeRows()[index]
    if (!row) return
    if (row.directory) {
      if (side === "host") void loadHost(row.path)
      else void loadSafe(row.path)
      return
    }
    toggle(side, row.path)
  }

  function openPathInput() {
    setEnteredPath(hostPath()); setError((value) => ({ ...value, host: "" })); setView("path")
  }

  async function useEnteredPath(value: string) {
    const selected = await inspectLocalPaths(value, hostPath(), false).catch(() => { throw new Error("invalid") })
    const first = selected[0]
    if (!first || first.info.isSymbolicLink() || !first.info.isDirectory() && !first.info.isFile()) throw new Error("invalid")
    if (first.info.isDirectory()) { setView("browse"); await loadHost(first.path) }
    else { setView("browse"); toggle("host", first.path) }
  }

  async function openDesktopPicker() {
    const choose = props.runtime.pickFiles
    if (!choose || picker() || hostWorking()) return
    const request = new AbortController()
    setPicker(request)
    try {
      const paths = await choose(request.signal)
      if (request.signal.aborted || stopped) return
      const selected = await inspectSelectedLocalPaths(paths)
      if (selected.some(({ info }) => info.isSymbolicLink() || !info.isDirectory() && !info.isFile())) {
        setError((value) => ({ ...value, host: "Choose regular local files or folders." }))
        return
      }
      const additions = selected.map(({ path: value }) => value)
      const next = [...new Set([...props.hostSelection, ...additions])]
      const problem = selectionError(next)
      if (problem) { setError((value) => ({ ...value, host: problem })); return }
      props.onHostSelection(next)
      setFocus("host"); setError((value) => ({ ...value, host: "" }))
      setNotice(`${additions.length} dropped or chosen item${additions.length === 1 ? "" : "s"} added. Press I to copy into this Safe.`)
    } catch {
      if (!stopped && !request.signal.aborted) setError((value) => ({ ...value, host: "The desktop selection is unavailable. Use Drop/Space or Enter path." }))
    } finally { if (!stopped) setPicker(undefined) }
  }

  onMount(() => { void loadHost(hostPath()); void loadSafe("") })
  onCleanup(() => { stopped = true; picker()?.abort() })

  usePaste((event) => {
    if (event.defaultPrevented || view() !== "browse" || hostWorking()) return
    if (event.bytes.length > maximumPathBytes) { event.preventDefault(); setError((value) => ({ ...value, host: "Dropped paths exceed 64 KiB." })); return }
    let text: string
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(event.bytes) } catch { return }
    if (unsafePathText.test(text)) { event.preventDefault(); setError((value) => ({ ...value, host: "Drop paths without control characters or line breaks." })); return }
    if (!text.trim()) return
    event.preventDefault()
    void inspectLocalPaths(text, hostPath(), true).then((selected) => {
      if (stopped) return
      if (selected.some(({ info }) => info.isSymbolicLink() || !info.isDirectory() && !info.isFile())) {
        setError((value) => ({ ...value, host: "Drop regular local files or folders." })); return
      }
      if (focus() === "safe" && props.safeSelection.length) {
        if (selected.length !== 1 || !selected[0]!.info.isDirectory()) {
          setError((value) => ({ ...value, safe: "To export selected Safe items, drop one existing local folder." })); return
        }
        setError((value) => ({ ...value, safe: "" }))
        props.onExportSafe(props.safeSelection, selected[0]!.path)
        return
      }
      const additions = selected.map(({ path: value }) => value)
      const next = [...new Set([...props.hostSelection, ...additions])]
      const problem = selectionError(next)
      if (problem) { setError((value) => ({ ...value, host: problem })); return }
      props.onHostSelection(next)
      if (focus() === "safe") props.onImportHost(next)
      else setNotice(`${additions.length} dropped item${additions.length === 1 ? "" : "s"} selected. Press I to copy into this Safe.`)
    }).catch(() => { if (!stopped) setError((value) => ({ ...value, host: "Drop existing local files or use Enter path." })) })
  })

  useKeyboard((key) => {
    if (key.defaultPrevented || view() !== "browse") return
    if (picker() && key.name === "escape") { key.preventDefault(); picker()?.abort(); return }
    if (key.name === "tab") { key.preventDefault(); setFocus((side) => side === "host" ? "safe" : "host"); return }
    if (key.name === "escape") { key.preventDefault(); props.onBack(); return }
    if (key.name === "p") { key.preventDefault(); openPathInput(); return }
    if (key.name === "d" && props.runtime.pickFiles) { key.preventDefault(); void openDesktopPicker(); return }
    if (key.name === "r") { key.preventDefault(); void refresh(); return }
    if (key.name === "h") { key.preventDefault(); props.onHistory(); return }
    if (key.name === "m") { key.preventDefault(); props.onMenu(); return }
    if (key.name === "o" && error().safe) { key.preventDefault(); void props.runtime.run(["safe", "open", props.safe]).then(() => { void loadSafe(safePath(), safeCursors()) }); return }
    if (key.name === "i") { key.preventDefault(); if (props.hostSelection.length) props.onImportHost(props.hostSelection); else setNotice("Select files on this computer with Space first."); return }
    if (key.name === "e") { key.preventDefault(); if (props.safeSelection.length) props.onExportSafe(props.safeSelection); else setNotice("Select Safe files with Space first."); return }
    if (key.name === "c") {
      key.preventDefault()
      if (focus() === "host" && props.hostSelection.length) props.onImportHost(props.hostSelection)
      else if (focus() === "safe" && props.safeSelection.length) props.onExportSafe(props.safeSelection)
      else setNotice(focus() === "host" ? "Select files on this computer with Space first." : "Select Safe files with Space first.")
      return
    }
    if (key.name === "space" || key.sequence === " ") {
      key.preventDefault()
      const row = focus() === "host" ? hostRows()[hostCursor()] : safeRows()[safeCursor()]
      if (row && !row.parent) toggle(focus(), row.path)
    }
  })

  const pane = (side: "host" | "safe") => {
    const rows = () => side === "host" ? hostRows() : safeRows()
    const cursor = () => side === "host" ? hostCursor() : safeCursor()
    const setCursor = side === "host" ? setHostCursor : setSafeCursor
    const selection = () => side === "host" ? props.hostSelection : props.safeSelection
    const paneWidth = () => Math.max(12, (wide() ? Math.floor((dimensions().width - 3) / 2) : dimensions().width) - 4)
    const fit = (value: string) => value.length <= paneWidth() ? value : `…${value.slice(value.length - (paneWidth() - 1))}`
    const currentPath = () => fit(side === "host" ? breadcrumb(hostPath(), path.sep, path.parse(hostPath()).root) : breadcrumb(safePath(), "/", "/"))
    const working = () => side === "host" ? hostWorking() : safeWorking()
    const pageTargets = () => side === "safe" ? [
      ...(safeCursors().length ? [() => { void loadSafe(safePath(), safeCursors().slice(0, -1)) }] : []),
      ...(safeNext() ? [() => { void loadSafe(safePath(), [...safeCursors(), safeNext()!]) }] : []),
    ] : [
      ...(hostOffset() > 0 ? [() => { void loadHost(hostPath(), Math.max(0, hostOffset() - 100)) }] : []),
      ...(hostOffset() + 100 < hostTotal() ? [() => { void loadHost(hostPath(), hostOffset() + 100) }] : []),
    ]
    return <box flexGrow={1} flexShrink={1} flexBasis={0} minWidth={0} minHeight={5} flexDirection="column" border borderColor={focus() === side ? theme.border.focused : theme.border.base}>
      <box flexShrink={0} paddingLeft={1} paddingRight={1} height={compact() ? 2 : 3} flexDirection="column" overflow="hidden">
        <text fg={focus() === side ? theme.text.base : theme.text.muted}><b>{title(side)}{focus() === side ? " · focused" : ""}</b></text>
        <text fg={theme.text.muted}>{`${currentPath()} · ${selection().length} selected`}</text>
      </box>
      <SelectList theme={palette} focused={focus() === side && !picker()} disabled={working()} selected={cursor()} onFocus={() => setFocus(side)} onChange={setCursor}
        onSelect={(index) => { const base = rows().length; if (index < base) openRow(side, index); else pageTargets()[index - base]?.() }}
        items={[
          ...rows().map((row) => ({
            title: `${row.parent ? "   " : activeSelected().has(row.path) ? "[x]" : "[ ]"} ${row.directory ? "/" : " "} ${row.name}${row.directory ? "/" : ""}`,
            footer: row.directory ? "Folder" : `${row.bytes.toLocaleString("en-US")} B`,
          })),
          ...(side === "safe" && safeCursors().length ? [{ title: "← Previous page" }] : []),
          ...(side === "safe" && safeNext() ? [{ title: "Next page →" }] : []),
          ...(side === "host" && hostOffset() > 0 ? [{ title: "← Previous page" }] : []),
          ...(side === "host" && hostOffset() + 100 < hostTotal() ? [{ title: "Next page →" }] : []),
        ]} />
      <Show when={error()[side]}><text flexShrink={0} fg={theme.feedback.warning}>{error()[side]}</text></Show>
      <text flexShrink={0} fg={theme.text.muted}>{working() ? "Reading…" : `${focus() === side ? "Space select · Enter open · Tab switch" : ""}`}</text>
    </box>
  }

  return <box flexGrow={1} minHeight={0} flexDirection="column" gap={1}>
    <Show when={view() === "path"}>
      <FormView form={{
        title: "Enter path on this computer",
        description: "Type, paste or drop one local path or local file:// URL. Enter a folder to browse it or a file to select it.",
        fields: [{ id: "path", label: "File or directory on this computer", value: enteredPath(), validate: (value) => !value || unsafePathText.test(value) ? "Enter one path without control characters or line breaks." : undefined }],
        submit: "Open path", run: async () => {},
      }} cancel={() => setView("browse")} submit={(values) => { void useEnteredPath(values.path).catch(() => setError((state) => ({ ...state, host: "Enter one existing local file or folder." }))) }} />
    </Show>
    <Show when={view() === "browse"}>
      <PageHeader title="Files" description={`${props.name} · No host mount · Select with Space, drop files here to import, Tab switches panes.`} />
      <box flexGrow={1} minHeight={0} flexDirection={wide() ? "row" : "column"} gap={1}>
        {pane("host")}
        {pane("safe")}
      </box>
      <Show when={notice()}><text flexShrink={0} fg={theme.feedback.info}>{notice()}</text></Show>
      <Show when={props.blocked}><text flexShrink={0} fg={theme.feedback.warning}>{props.blocked}</text></Show>
      <ActionBar actions={[
        { title: `Import (${props.hostSelection.length})`, key: "I", disabled: !props.hostSelection.length || !!props.blocked, run: () => props.onImportHost(props.hostSelection) },
        { title: `Export (${props.safeSelection.length})`, key: "E", disabled: !props.safeSelection.length || !!props.blocked, run: () => props.onExportSafe(props.safeSelection) },
        { title: "Enter path", key: "P", run: openPathInput },
        ...(props.runtime.pickFiles ? [{ title: "Desktop picker", key: "D", run: () => { void openDesktopPicker() } }] : []),
        ...(error().safe ? [{ title: "Open Safe", key: "O", disabled: !!props.blocked, run: () => { void props.runtime.run(["safe", "open", props.safe]).then(() => { void loadSafe(safePath(), safeCursors()) }) } }] : []),
        { title: "Refresh", key: "R", run: () => { void refresh() } },
        { title: "Transfers", key: "H", run: props.onHistory },
        { title: "More", key: "M", run: props.onMenu },
        { title: "Back", key: "Esc", run: props.onBack },
      ]} />
    </Show>
    <Show when={hostWorking() || safeWorking() || picker()}><BusyModal text={picker() ? "Choose files in the desktop window" : hostWorking() ? "Reading local folder" : "Reading Safe files"} cancel={picker() ? () => picker()?.abort() : undefined} /></Show>
  </box>
}
