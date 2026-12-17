import { createSignal, Show } from "solid-js"
import type { BoxRenderable } from "@opentui/core"
import { useTerminalDimensions } from "@opentui/solid"
import { ActionItem, SelectList } from "@oblivion/tui-kit"
import { palette, theme } from "./theme"
import { ActionBar, type PageAction } from "./action-bar"
import { PageHeader, useCompact } from "./page-header"

export type MenuItem = { name: string; description: string; disabled?: string; badge?: string; action?: string; run: () => void }

export function Menu(props: { title: string; description: string; toolbar?: PageAction[]; actionsFocused?: boolean; focusActions?: () => void; empty?: string; details?: boolean; items: MenuItem[]; selected: number; focused: boolean; disabled?: boolean; actions?: boolean; back?: () => void; focus?: () => void; change: (index: number) => void; choose: (index: number) => void }) {
  const dimensions = useTerminalDimensions()
  const compact = useCompact()
  const spacious = () => dimensions().width >= 110 && dimensions().height >= 32
  // Blank lines between rows must not hide the last ones: 24 and 27 are the
  // lines around the list without and with a toolbar.
  const spacing = () => spacious() && props.items.length * 2 <= dimensions().height - (props.toolbar?.length ? 27 : 24) ? 1 : 0
  const current = () => props.items[props.selected]
  // Rows the list has room for. When some do not fit, the line under the list
  // says so. With details, the words sit in their top border, so they take no
  // row from the list.
  const [room, setRoom] = createSignal(Infinity)
  const rows = () => Math.max(1, props.items.length * (1 + spacing()))
  const hidden = () => rows() > room()
  const hint = () => hidden() ? ` ${props.selected + 1} of ${props.items.length} · ↑↓ for more ` : undefined
  // W-225: in a short terminal the list keeps three rows (all of them, when
  // fewer) and the action of the selected item keeps its line. The description
  // of the item gives way first, down to one line, from the bottom. A
  // description cut short ends with "…" in its last line.
  const [described, setDescribed] = createSignal(0)
  const [shown, setShown] = createSignal(0)
  return <box flexGrow={1} minHeight={0} flexDirection="column" gap={spacing()} overflow="hidden">
    <PageHeader title={props.title} description={props.description} />
    <Show when={props.toolbar?.length}><box flexShrink={0} paddingBottom={compact() ? 0 : 1} border={["bottom"]} borderColor={theme.border.base}>
      <ActionBar actions={props.toolbar!} focused={props.actionsFocused} disabled={props.disabled} activate={props.focusActions} />
    </box></Show>
    <Show when={props.items.length} fallback={<text fg={theme.text.muted}>{props.empty ?? "No items yet."}</text>}><box flexGrow={1} flexShrink={0}
      flexBasis={Math.min(rows(), 3 * (1 + spacing()))} maxHeight={rows()}
      onSizeChange={function (this: BoxRenderable) { setRoom(this.height) }}><SelectList theme={palette} items={props.items.map((item) => ({ title: item.name, footer: item.badge }))}
      selected={props.selected} focused={props.focused} disabled={props.disabled} spacing={spacing()} maxHeight={rows()}
      onFocus={props.focus} onChange={props.change} onSelect={props.choose} /></box></Show>
    {/* Without details, the line under the list still says when rows are out of view (W-225). */}
    <Show when={props.details === false && hint()}><box flexShrink={0} border={["top"]} borderColor={theme.border.base} titleColor={theme.text.muted} title={hint()} /></Show>
    <Show when={props.details !== false && current()}>{(item) => <box flexShrink={1} flexDirection="column" gap={compact() ? 0 : 1} paddingTop={compact() ? 0 : 1} marginTop={spacious() ? 1 : 0}
      border={["top"]} borderColor={theme.border.base} titleColor={theme.text.muted} title={hint()}>
      {/* One line stays: a box of no height would not hide what it holds. */}
      <box flexShrink={1} minHeight={1} overflow="hidden" onSizeChange={function (this: BoxRenderable) { setShown(this.height) }}>
        <box flexShrink={0} onSizeChange={function (this: BoxRenderable) { setDescribed(this.height) }}><text fg={theme.text.muted}>{item().description}</text></box>
        <Show when={shown() < described()}><text position="absolute" right={0} bottom={0} fg={theme.text.muted}>…</text></Show>
      </box>
      <Show when={item().disabled}>
        <text flexShrink={0} fg={theme.feedback.info}>Unavailable: {item().disabled}</text>
      </Show>
      <Show when={props.actions !== false}><box flexShrink={0} flexDirection="row" gap={3}>
        <Show when={!item().disabled}><ActionItem theme={palette} modern flush variant="primary"
          action={{ title: item().action ?? item().name.replace(/^\+ /, ""), key: "Enter", disabled: props.disabled, onTrigger: () => props.choose(props.selected) }} /></Show>
        <Show when={props.back}><ActionItem theme={palette} modern flush variant="secondary"
          action={{ title: "Back", key: "Esc", disabled: props.disabled, onTrigger: props.back }} /></Show>
      </box></Show>
    </box>}</Show>
  </box>
}
