import { createSignal, Show } from "solid-js"
import type { BoxRenderable } from "@opentui/core"
import { useTerminalDimensions } from "@opentui/solid"
import { ActionItem, SelectList } from "@oblivion/tui-kit"
import { palette, theme } from "./theme"
import { ActionBar, type PageAction } from "./action-bar"
import { PageHeader } from "./page-header"

export type MenuItem = { name: string; description: string; disabled?: string; badge?: string; action?: string; run: () => void }

export function Menu(props: { title: string; description: string; toolbar?: PageAction[]; actionsFocused?: boolean; focusActions?: () => void; empty?: string; details?: boolean; items: MenuItem[]; selected: number; focused: boolean; disabled?: boolean; actions?: boolean; back?: () => void; focus?: () => void; change: (index: number) => void; choose: (index: number) => void }) {
  const dimensions = useTerminalDimensions()
  const spacious = () => dimensions().width >= 110 && dimensions().height >= 32
  // Blank lines between rows must not hide the last ones: 24 and 27 are the
  // lines around the list without and with a toolbar.
  const spacing = () => spacious() && props.items.length * 2 <= dimensions().height - (props.toolbar?.length ? 27 : 24) ? 1 : 0
  const current = () => props.items[props.selected]
  // Rows the list has room for. When some do not fit, the line under the list
  // says so. The words sit in that line, so they take no row from the list.
  const [room, setRoom] = createSignal(Infinity)
  const hidden = () => props.items.length * (1 + spacing()) > room()
  return <box flexGrow={1} minHeight={0} flexDirection="column" gap={spacing()} overflow="hidden">
    <PageHeader title={props.title} description={props.description} />
    <Show when={props.toolbar?.length}><box flexShrink={0} paddingBottom={1} border={["bottom"]} borderColor={theme.border.base}>
      <ActionBar actions={props.toolbar!} focused={props.actionsFocused} disabled={props.disabled} activate={props.focusActions} />
    </box></Show>
    <Show when={props.items.length} fallback={<text fg={theme.text.muted}>{props.empty ?? "No items yet."}</text>}><box flexGrow={1} flexShrink={1} minHeight={1} maxHeight={Math.max(1, props.items.length * (1 + spacing()))}
      onSizeChange={function (this: BoxRenderable) { setRoom(this.height) }}><SelectList theme={palette} items={props.items.map((item) => ({ title: item.name, footer: item.badge }))}
      selected={props.selected} focused={props.focused} disabled={props.disabled} spacing={spacing()} maxHeight={Math.max(1, props.items.length * (1 + spacing()))}
      onFocus={props.focus} onChange={props.change} onSelect={props.choose} /></box></Show>
    <Show when={props.details !== false && current()}>{(item) => <box flexShrink={0} flexDirection="column" gap={1} paddingTop={1} marginTop={spacious() ? 1 : 0}
      border={["top"]} borderColor={theme.border.base} titleColor={theme.text.muted}
      title={hidden() ? ` ${props.selected + 1} of ${props.items.length} · ↑↓ for more ` : undefined}>
      <text fg={theme.text.muted}>{item().description}</text>
      <Show when={item().disabled}>
        <text fg={theme.feedback.info}>Unavailable: {item().disabled}</text>
      </Show>
      <Show when={props.actions !== false}><box flexDirection="row" gap={3}>
        <Show when={!item().disabled}><ActionItem theme={palette} modern flush variant="primary"
          action={{ title: item().action ?? item().name.replace(/^\+ /, ""), key: "Enter", disabled: props.disabled, onTrigger: () => props.choose(props.selected) }} /></Show>
        <Show when={props.back}><ActionItem theme={palette} modern flush variant="secondary"
          action={{ title: "Back", key: "Esc", disabled: props.disabled, onTrigger: props.back }} /></Show>
      </box></Show>
    </box>}</Show>
  </box>
}
