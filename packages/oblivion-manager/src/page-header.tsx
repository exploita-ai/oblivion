import { createSignal, Show } from "solid-js"
import type { BoxRenderable } from "@opentui/core"
import { useTerminalDimensions } from "@opentui/solid"
import { theme } from "./theme"

// W-225: a terminal shorter than the usual 80x24 drops blank lines first, so
// list rows, fields and actions keep their place. Every page uses this rule.
export function useCompact() {
  const dimensions = useTerminalDimensions()
  return () => dimensions().height < 24
}

// M-503: a page that has no other line left to give can keep fewer lines of
// its description: they end with "…". It learns how many lines the whole
// description takes from described.
export function PageHeader(props: { title: string; description: string; lines?: number; described?: (lines: number) => void }) {
  const dimensions = useTerminalDimensions()
  const spacious = () => dimensions().width >= 110 && dimensions().height >= 32
  const [described, setDescribed] = createSignal(0)
  const lines = () => Math.max(1, Math.min(props.lines ?? Infinity, described() || 1))
  return <box flexShrink={0} flexDirection="column" gap={spacious() ? 1 : 0} paddingBottom={spacious() ? 2 : 1}>
    <text fg={theme.text.base}><b>{props.title}</b></text>
    <Show when={props.described} fallback={<text fg={theme.text.muted}>{props.description}</text>}>
      <box flexShrink={0} height={lines()} overflow="hidden">
        <box flexShrink={0} onSizeChange={function (this: BoxRenderable) { setDescribed(this.height); props.described?.(this.height) }}><text fg={theme.text.muted}>{props.description}</text></box>
        <Show when={lines() < described()}><text position="absolute" right={0} bottom={0} fg={theme.text.muted}>…</text></Show>
      </box>
    </Show>
  </box>
}
