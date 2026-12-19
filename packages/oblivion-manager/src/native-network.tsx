import { isIP } from "node:net"
import { createSignal, For, onCleanup, onMount, Show } from "solid-js"
import { useKeyboard } from "@opentui/solid"
import type { ScrollBoxRenderable } from "@opentui/core"
import { z } from "zod"
import { ActionBar } from "./action-bar"
import { Menu } from "./menu"
import { PageHeader, useCompact } from "./page-header"
import { FormView } from "./form"
import { capacity, nativeStatus, type NativeRuntime, type NativeStatus } from "./native-control"
import { theme } from "./theme"
import { liveMedia, type LiveDevice } from "./native-usb"

export type NetworkObservation = { safe: string; state: NativeStatus; received: number }

export function scopedNetworkObservation(observation: NetworkObservation | undefined, safe: string | undefined, host: NativeStatus | undefined, now: number) {
  if (!observation || !safe || observation.safe !== safe || !host?.app_open || !observation.state.app_open
    || host.recovery_required || observation.state.recovery_required || host.idle_lock.host?.closing || !host.idle_lock.host
    || observation.state.idle_lock.host?.closing
    || host.idle_lock.host.nonce !== observation.state.idle_lock.host?.nonce
    || now - observation.received + (observation.state.network_status?.age_ms ?? 10_001) > 10_000) return undefined
  const current = host.idle_lock.safes.find((entry) => entry.opening.safe_id === safe)
  const reported = observation.state.idle_lock.safes.find((entry) => entry.opening.safe_id === safe)
  const active = host.open_sessions.find((entry) => entry.id === safe)
  if (!current || current.closing || !reported || reported.closing || !active || active.recovery_required
    || active.slot !== current.opening.slot || current.opening.slot !== reported.opening.slot
    || current.opening.nonce !== reported.opening.nonce) return undefined
  return observation.state
}
const policies = [
  { id: "open-internet", value: "open", name: "Open Internet", description: "Allow TCP to public destinations through this Safe's Tor or SOCKS5 route. Private and local addresses stay blocked, and so do destinations with a block rule." },
  { id: "strict", value: "strict", name: "Strict", description: "Only destinations with an allow rule. Oblivion does not add your provider for you: with no allow rule every destination is blocked, provider requests included. Press E to edit the rules and see what this Safe recently blocked." },
  { id: "offline", value: "offline", name: "Offline", description: "Block this Safe's network access, including provider requests. Local file operations remain available." },
] as const

const proxyProfiles = z.object({ entries: z.array(z.object({
  name: z.string(), transport: z.object({ mode: z.literal("socks5"), endpoint: z.string(), authenticated: z.boolean() }), temporary: z.boolean(),
})).max(64) })
// Kept by the gateway only in memory while the Safe is open. needs_tor marks an
// onion address that the gateway kept from a SOCKS5 proxy: only Tor reaches it.
const refusedList = z.object({ refused: z.array(z.object({
  destination: z.string(), port: z.number().int().min(1).max(65535), count: z.number().int().min(1), age_seconds: z.number().int().min(0),
  needs_tor: z.boolean().optional(),
})).max(32) })
type ProxyProfile = z.infer<typeof proxyProfiles>["entries"][number]
type Refused = z.infer<typeof refusedList>["refused"][number]
type Rule = NonNullable<NativeStatus["network_policy"]>["policy"]["rules"][number]
type View = "policy" | "transport" | "proxy" | "rules" | "rule" | "forget" | "admit" | "profiles" | "profile" | "unsave"
const forms: View[] = ["proxy", "rule", "forget", "admit", "profile", "unsave"]

function validateProxyEndpoint(value: string) {
  const message = "Enter a hostname or IPv4 address and port, for example proxy.example.com:1080."
  const endpoint = /^([a-z0-9.-]+):([0-9]{1,5})$/i.exec(value)
  if (!endpoint || endpoint[0] !== value || Number(endpoint[2]) < 1 || Number(endpoint[2]) > 65535) return message

  const host = endpoint[1].replace(/\.$/, "")
  const labels = host.split(".")
  if (/^[0-9.]+$/.test(host)) {
    if (host !== endpoint[1] || labels.length !== 4 || !labels.every((label) => /^(0|[1-9][0-9]{0,2})$/.test(label) && Number(label) <= 255)) return message
    // The same ranges the launcher refuses: the gateway itself, Oblivion's
    // controller behind QEMU user networking, and the Safe and OnionShare links.
    if (/^(127\.|10\.0\.2\.|10\.8[89]\.0\.[0-3]$)/.test(host)) return "This address leads inside Oblivion, not to this computer. For a proxy on this computer, give its address on your local network, such as 192.168.1.20:1080."
    return
  }
  const suffix = labels.at(-1)!
  if (host.length > 253 || labels.length < 2 || !/[a-z]/i.test(suffix) || /^(localhost|local|internal|home|lan|arpa|invalid|test|example)$/i.test(suffix)
    || !labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) return message
}

// The launcher checks public addresses and ports again before anything is sent.
function validateRuleDestination(value: string) {
  if (isIP(value)) return
  const message = "Enter a public hostname, *.domain or IP address, for example api.example.com or *.example.com."
  const host = value.replace(/^\*\./, "").replace(/\.$/, "")
  const labels = host.split(".")
  const suffix = labels.at(-1)!
  if (/^[0-9.]+$/.test(host) || host.length > 253 || labels.length < 2 || !/[a-z]/i.test(suffix)
    || !labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) return message
  if (/^(localhost|local|internal|home|lan|arpa|invalid|test|example)$/i.test(suffix)) return "Local and reserved names are always blocked. A rule needs a public destination."
}

function validatePort(value: string) {
  if (!/^[0-9]{1,5}$/.test(value) || Number(value) < 1 || Number(value) > 65535) return "Enter a port from 1 to 65535."
}

function validateProfileName(value: string) {
  if (!value || value.trim() !== value || Buffer.byteLength(value) > 64 || /[\x00-\x1f\x7f-\x9f/\\]/.test(value)) return "Enter a name of up to 64 characters, without / or \\ and without spaces at either end."
}

function ruleTarget(rule: { destination: string; port: number }) {
  return isIP(rule.destination) === 6 ? `[${rule.destination}]:${rule.port}` : `${rule.destination}:${rule.port}`
}

function ruleLabel(rule: Rule) {
  return rule.action === "allow" ? "Allow" : rule.action === "deny" ? "Block" : "Ask"
}

function refusedDescription(entry: Refused) {
  const minutes = Math.floor(entry.age_seconds / 60)
  const ago = minutes < 1 ? "less than a minute ago" : minutes < 60 ? `${minutes} minute${minutes === 1 ? "" : "s"} ago` : `${Math.floor(minutes / 60)} hour${minutes < 120 ? "" : "s"} ago`
  const times = entry.count === 1 ? "once" : `${entry.count} times`
  if (entry.needs_tor) return `Only Tor reaches onion addresses. This Safe blocked ${ruleTarget(entry)} ${times}, last ${ago}, and never sent it to the SOCKS5 proxy. Choose Tor to reach it. Oblivion keeps blocked names only in memory until the Safe closes.`
  return `No rule allows ${ruleTarget(entry)}, so this Safe blocked it ${times}, last ${ago}. Oblivion keeps blocked names only in memory until the Safe closes.`
}

function ruleDescription(rule: Rule) {
  const subdomains = rule.destination.startsWith("*.") ? ` The rule covers every subdomain of ${rule.destination.slice(2)}, not ${rule.destination.slice(2)} itself.` : ""
  if (rule.action === "allow") return `In Strict, agents and tools in this Safe can reach ${ruleTarget(rule)}. Open Internet reaches it anyway.${subdomains}`
  if (rule.action === "deny") return `${ruleTarget(rule)} stays blocked for this Safe in every policy, Open Internet included.${subdomains}`
  return `${ruleTarget(rule)} stays blocked until you allow it.${subdomains}`
}

export function NativeNetwork(props: { safe: string; name: string; open: boolean; host?: NativeStatus; runtime: NativeRuntime; run: (args: string[]) => Promise<boolean>; observed: (value: NetworkObservation) => void; back: () => void }) {
  const [observation, setObservation] = createSignal<NetworkObservation>()
  const [selected, setSelected] = createSignal(0)
  const [error, setError] = createSignal("")
  const [working, setWorking] = createSignal(false)
  const [view, setView] = createSignal<View>("policy")
  const [routeSelected, setRouteSelected] = createSignal(0)
  const [ruleSelected, setRuleSelected] = createSignal(0)
  const [ruleAction, setRuleAction] = createSignal<"allow" | "block">("allow")
  const [forgetting, setForgetting] = createSignal<Rule>()
  const [refused, setRefused] = createSignal<Refused[]>([])
  const [admitting, setAdmitting] = createSignal<Refused>()
  const [profiles, setProfiles] = createSignal<ProxyProfile[]>()
  const [profileSelected, setProfileSelected] = createSignal(0)
  const [profileError, setProfileError] = createSignal("")
  const [unsaving, setUnsaving] = createSignal<ProxyProfile>()
  const [now, setNow] = createSignal(performance.now())
  let pending = false
  let stopped = false

  async function command(args: string[], next: View) {
    if (working()) return
    setWorking(true)
    try {
      if (await props.run(args)) { setView(next); await refresh(); if (next === "rules") await loadRefused() }
      // A rule that could not be removed, for example one already removed
      // elsewhere: the rules are shown again as they are now (L-503).
      else if (args[1] === "rule" && args[2] === "remove") { setView("rules"); await refresh(); await loadRefused() }
    } finally { setWorking(false) }
  }
  const change = (args: string[]) => command(["network", "set", "--safe", props.safe, ...args], "policy")

  function unavailable(policy: typeof policies[number]) {
    if (policy.value === "offline") return
    const current = scopedNetworkObservation(observation(), props.safe, props.host, now())
    if (current?.network_status?.label !== "OFFLINE · NO NETWORK DEVICE"
      || !current.open_sessions.some((entry) => entry.id === props.safe && entry.mode === "agent" && !entry.recovery_required)) return
    return current.sessions.includes(props.safe)
      ? "Close the Safe and set its policy before starting the agent again."
      : "Start a new RAM Safe with network access. Closing this Safe discards its contents."
  }

  function apply(index: number) {
    const policy = policies[index]
    if (!policy || unavailable(policy)) return
    void change(["--policy", policy.id])
  }
  function route(index: number) {
    if (index === 0) { void change(["--tor"]); return }
    if (index === 1) { setView("proxy"); return }
    if (index === 2) { void change(["--proxy-prompt"]); return }
    if (index === 3) { setView("profiles"); void loadProfiles() }
  }
  function addRule(action: "allow" | "block") { setRuleAction(action); setView("rule") }
  function forget(rule: Rule | undefined) { if (!rule) return; setForgetting(rule); setView("forget") }
  function openRules() { setView("rules"); void loadRefused() }
  // Rules come first, then what the gateway blocked for want of one.
  function choose(index: number) {
    if (index < rules().length) { forget(rules()[index]); return }
    const entry = refused()[index - rules().length]
    if (!entry) return
    // No rule opens an onion address without Tor: offer the route instead.
    if (entry.needs_tor) { setView("transport"); void loadProfiles(); return }
    setAdmitting(entry)
    setView("admit")
  }
  function unsave(profile: ProxyProfile | undefined) { if (!profile) return; setUnsaving(profile); setView("unsave") }
  function chooseProfile(profile: ProxyProfile | undefined) { if (profile) void change(["--proxy-profile", profile.name]) }
  const snapshot = () => observation()?.state
  const rules = () => snapshot()?.network_policy?.policy.rules ?? []
  const ruleIndex = () => Math.min(ruleSelected(), Math.max(0, rules().length + refused().length - 1))
  const allowed = () => rules().filter((rule) => rule.action === "allow").length
  const policyName = () => policies.find((policy) => policy.value === snapshot()?.safe_access.current)?.name ?? "Unknown"
  const transportLabel = () => now() - (observation()?.received ?? 0) + (snapshot()?.network_status?.age_ms ?? 10_001) > 10_000 ? "STATUS UNKNOWN" : snapshot()?.network_status?.label ?? "STATUS UNKNOWN"

  async function refresh() {
    if (pending || !props.open) return
    pending = true
    const safe = props.safe
    try {
      const value = nativeStatus.parse(await props.runtime.query(["network", "status", "--safe", safe, "--json"]))
      if (stopped) return
      const next = { safe, state: value, received: performance.now() }
      setNow(next.received)
      setObservation(next)
      setError("")
      props.observed(next)
    } catch {
      if (!stopped) { setObservation(undefined); setError("Network status is unavailable. No protected route has been verified.") }
    } finally { pending = false }
  }

  async function loadRefused() {
    // Best effort: without a running gateway there is nothing to show.
    const value = await props.runtime.query(["network", "rule", "list", "--safe", props.safe, "--json"]).then((result) => refusedList.safeParse(result).data?.refused ?? [], () => [])
    if (!stopped) setRefused(value)
  }

  async function loadProfiles() {
    try {
      const value = proxyProfiles.parse(await props.runtime.query(["proxy", "list", "--json"]))
      if (stopped) return
      setProfiles(value.entries)
      setProfileSelected((index) => Math.min(index, Math.max(0, value.entries.length - 1)))
      setProfileError("")
    } catch {
      if (!stopped) { setProfiles(undefined); setProfileError("Saved proxies are unavailable. Press R to retry.") }
    }
  }

  async function saveProfile(values: Record<string, string>) {
    await command(["proxy", "add", values.name, ...values.endpoint
      ? ["-x", `socks5h://${values.username ? encodeURIComponent(values.username) + "@" : ""}${values.endpoint}`] : []], "profiles")
    await loadProfiles()
  }

  async function removeProfile(name: string) {
    await command(["proxy", "remove", name], "profiles")
    await loadProfiles()
  }

  onMount(() => {
    void refresh()
    const timer = setInterval(() => { void refresh(); if (view() === "rules") void loadRefused() }, 5000)
    const clock = setInterval(() => setNow(performance.now()), 1000)
    onCleanup(() => { clearInterval(timer); clearInterval(clock) })
  })
  onCleanup(() => { stopped = true })
  useKeyboard((key) => {
    if (key.defaultPrevented || working()) return
    if (!props.open) { if (key.name === "escape") { key.preventDefault(); props.back() }; return }
    if (forms.includes(view())) return
    if (key.name === "escape") {
      key.preventDefault()
      if (view() === "profiles") setView("transport")
      else if (view() !== "policy") setView("policy")
      else props.back()
      return
    }
    if (key.name === "t") { key.preventDefault(); setView("transport"); void loadProfiles(); return }
    if (key.name === "r") { key.preventDefault(); void refresh(); if (view() === "profiles") void loadProfiles(); if (view() === "rules") void loadRefused(); return }
    if (view() === "policy" && key.name === "e") { key.preventDefault(); openRules(); return }
    if (view() === "rules" && (key.name === "a" || key.name === "b")) { key.preventDefault(); addRule(key.name === "a" ? "allow" : "block"); return }
    if (view() === "rules" && key.name === "d") { key.preventDefault(); forget(rules()[ruleIndex()]); return }
    if (view() === "profiles" && key.name === "a") { key.preventDefault(); setView("profile"); return }
    if (view() === "profiles" && key.name === "d") { key.preventDefault(); unsave(profiles()?.[profileSelected()]) }
  })

  return <box flexGrow={1} minHeight={0} flexDirection="column" gap={1}>
    <Show when={props.open} fallback={<Menu title="Network" description={`${props.name} is locked. Open it offline to inspect or change its gateway settings.`}
      items={[{ name: "Open Safe offline", description: "Unlock this Safe without starting an agent or connecting a protected route.", action: "Open Safe", run: () => { void props.run(["safe", "open", props.safe]).then(async (ok) => { if (ok) await refresh() }) } }]}
      selected={0} change={() => {}} focused choose={() => { void props.run(["safe", "open", props.safe]).then(async (ok) => { if (ok) await refresh() }) }} back={props.back} />}>
    <Show when={view() === "proxy"}><FormView form={{ title: "SOCKS5 proxy", description: "This Safe uses remote DNS through the proxy. A password is requested privately in the terminal when a username is supplied.", fields: [
      { id: "endpoint", label: "Hostname or IPv4 address and port", value: snapshot()?.egress?.selected.endpoint ?? "", validate: validateProxyEndpoint },
      { id: "username", label: "Username (optional)" },
    ], submit: "Apply proxy", run: async () => {} }} cancel={() => setView("transport")} submit={(values) => { void change(["-x", `socks5h://${values.username ? encodeURIComponent(values.username) + "@" : ""}${values.endpoint}`]) }} /></Show>
    <Show when={view() === "transport"}><Menu title="Connection privacy" description={`${props.name} · ${transportLabel()}`}
      items={[
        { name: "Tor", badge: snapshot()?.egress?.selected.mode === "tor" ? "Selected" : undefined, description: "Use this Safe's independent Tor gateway. Status becomes ready only after verification.", action: "Use Tor", run: () => route(0) },
        { name: "SOCKS5 proxy", badge: snapshot()?.egress?.selected.mode === "socks5" ? "Selected" : undefined, description: "Configure a proxy for this Safe, with optional authentication and remote DNS.", action: "Configure proxy", run: () => route(1) },
        { name: "Paste SOCKS5 details", description: "Paste a SOCKS5 URL or host:port:user:password at a private terminal prompt.", action: "Open private prompt", run: () => route(2) },
        { name: "Saved proxies", badge: profiles() ? String(profiles()!.length) : undefined, description: "Use a proxy saved in Oblivion for this Safe, or add and remove saved proxies.", action: "Open saved proxies", run: () => route(3) },
      ]} selected={routeSelected()} change={setRouteSelected} focused disabled={working()} choose={route} back={() => setView("policy")} /></Show>
    <Show when={view() === "profiles"}><Menu title="Saved proxies" description="Ready for any Safe. Using one changes this Safe's route and interrupts its open connections."
      toolbar={[{ title: "Add proxy", key: "A", run: () => setView("profile") }, { title: "Remove", key: "D", disabled: !profiles()?.length, run: () => unsave(profiles()?.[profileSelected()]) },
        { title: "Refresh", key: "R", run: () => { void loadProfiles() } }]}
      items={(profiles() ?? []).map((profile) => ({ name: profile.name, badge: profile.temporary ? "RAM only" : "Saved encrypted",
        description: `${profile.transport.endpoint} · ${profile.transport.authenticated ? "With user and password" : "No authentication"}`, action: "Use for this Safe", run: () => chooseProfile(profile) }))}
      empty={profileError() || (profiles() ? "No saved proxies. Press A to add one." : "Reading saved proxies…")}
      selected={profileSelected()} change={setProfileSelected} focused disabled={working()} choose={(index) => chooseProfile(profiles()?.[index])} back={() => setView("transport")} /></Show>
    <Show when={view() === "profile"}><FormView form={{ title: "Save a SOCKS5 proxy", description: "Oblivion keeps saved proxies encrypted. With a username, the password is asked privately in the terminal. Leave the address empty to paste the SOCKS5 details at a private prompt instead.", fields: [
      { id: "name", label: "Name", validate: validateProfileName },
      { id: "endpoint", label: "Hostname or IPv4 address and port (optional)", validate: (value, values) => value ? validateProxyEndpoint(value) : values.username ? "Enter the address too, or leave both empty to use the private prompt." : undefined },
      { id: "username", label: "Username (optional)" },
    ], submit: "Save proxy", run: async () => {} }} cancel={() => setView("profiles")} submit={(values) => { void saveProfile(values) }} /></Show>
    <Show when={view() === "unsave" && unsaving()}>{(profile) => <FormView form={{ title: "Remove saved proxy?", description: `${profile().name} · ${profile().transport.endpoint}\nSafes that use it keep their current connection. Its saved details are deleted.`, fields: [], submit: "Remove proxy", run: async () => {} }}
      cancel={() => setView("profiles")} submit={() => { void removeProfile(profile().name) }} />}</Show>
    <Show when={view() === "rules"}><Menu title="Network rules" description={`${props.name} · ${policyName()} policy · Allow rules open destinations in Strict. Block rules apply in every policy.${refused().some((entry) => !entry.needs_tor) ? " Blocked entries had no rule; Enter allows one." : ""}${refused().some((entry) => entry.needs_tor) ? " Onion addresses need Tor; Enter changes the route." : ""}`}
      toolbar={[{ title: "Allow", key: "A", run: () => addRule("allow") }, { title: "Block", key: "B", run: () => addRule("block") },
        { title: "Remove", key: "D", disabled: !rules()[ruleIndex()], run: () => forget(rules()[ruleIndex()]) }]}
      items={[
        ...rules().map((rule) => ({ name: ruleTarget(rule), badge: ruleLabel(rule), description: ruleDescription(rule), action: "Remove rule", run: () => forget(rule) })),
        ...refused().map((entry, index) => ({ name: ruleTarget(entry), badge: entry.needs_tor ? "Needs Tor" : entry.count === 1 ? "Blocked" : `Blocked ${entry.count}×`, description: refusedDescription(entry), action: entry.needs_tor ? "Choose Tor" : "Allow destination", run: () => choose(rules().length + index) })),
      ]}
      empty={error() || `No rules yet.${snapshot()?.safe_access.current === "strict" ? " Strict blocks every destination until you allow one." : ""} Press A to allow a destination or B to block one.`}
      selected={ruleIndex()} change={setRuleSelected} focused disabled={working()} choose={choose} back={() => setView("policy")} /></Show>
    <Show when={view() === "admit" && admitting()}>{(entry) => <FormView form={{ title: "Allow this destination?", description: `${ruleTarget(entry())}\nIn Strict, agents and tools in this Safe can reach it.\nAgents running in this Safe lose their open connections while the rules change.`, fields: [], submit: "Allow destination", run: async () => {} }}
      cancel={() => setView("rules")} submit={() => { void command(["network", "rule", "allow", "--safe", props.safe, ruleTarget(entry())], "rules") }} />}</Show>
    <Show when={view() === "rule"}><FormView form={{ title: ruleAction() === "allow" ? "Allow a destination" : "Block a destination",
      description: `${ruleAction() === "allow" ? "In Strict, agents and tools in this Safe can reach it." : "Agents and tools in this Safe cannot reach it in any policy."} Use *.example.com for every subdomain of example.com. Agents running in this Safe lose their open connections while the rules change.`, fields: [
      { id: "destination", label: "Hostname, *.domain or public IP address", validate: validateRuleDestination },
      { id: "port", label: "Port", value: "443", validate: validatePort },
    ], submit: ruleAction() === "allow" ? "Allow destination" : "Block destination", run: async () => {} }} cancel={() => setView("rules")}
      submit={(values) => { void command(["network", "rule", ruleAction(), "--safe", props.safe, ruleTarget({ destination: values.destination, port: Number(values.port) })], "rules") }} /></Show>
    <Show when={view() === "forget" && forgetting()}>{(rule) => <FormView form={{ title: "Remove this rule?", description: `${ruleLabel(rule())} · ${ruleTarget(rule())}\n${rule().action === "allow" ? "In Strict, this Safe can no longer reach it." : "Open Internet can reach it again."}\nAgents running in this Safe lose their open connections while the rules change.`, fields: [], submit: "Remove rule", run: async () => {} }}
      cancel={() => setView("rules")} submit={() => { void command(["network", "rule", "remove", "--safe", props.safe, ruleTarget(rule())], "rules") }} />}</Show>
    <Show when={view() === "policy"}><Menu title="Network access" description={`${props.name} · ${transportLabel()} · ${transportLabel() === "OFFLINE · NO NETWORK DEVICE"
      // The policy is saved, but this opening has no network device to use it.
      // Closing a RAM-only Safe discards it, so it is never told to (M-212).
      ? snapshot()?.sessions.includes(props.safe) === false
        ? "This RAM-only Safe was started without a network device, so it stays offline, and closing it discards it. For network access, start a new RAM Safe online."
        : "Opened without a network device, so it stays offline: a new policy applies after you close this Safe and open it online."
      : "Applies to every agent in this Safe."}`}
      toolbar={[{ title: "Change route", key: "T", run: () => { setView("transport"); void loadProfiles() } }, { title: "Edit rules", key: "E", run: openRules }, { title: "Refresh", key: "R", run: () => { void refresh() } }]}
      items={policies.map((policy, index) => ({ name: policy.name, description: policy.value === "strict" && allowed() ? `Only destinations with an allow rule. This Safe allows ${allowed()} destination${allowed() === 1 ? "" : "s"}; everything else is blocked. Press E to edit the rules.` : policy.description,
        disabled: unavailable(policy), badge: snapshot()?.safe_access.current === policy.value ? "Current" : undefined, action: "Apply policy", run: () => apply(index) }))}
      selected={selected()} change={setSelected} focused disabled={working()}
      choose={apply} back={props.back} /></Show>
    <Show when={error()}><text fg={theme.feedback.warning}>{error()}</text></Show>
    </Show>
  </box>
}

export function NativeNetworkIndicator(props: { observation?: NetworkObservation; safe?: string; host?: NativeStatus; hostReceived: number }) {
  const [now, setNow] = createSignal(performance.now())
  const timer = setInterval(() => setNow(performance.now()), 1000)
  onCleanup(() => clearInterval(timer))
  const current = () => scopedNetworkObservation(props.observation, props.safe, props.host, now())
  const policy = () => policies.find((entry) => entry.value === current()?.safe_access.current)?.name
  const protectedRoute = (label: string) => props.host?.open_sessions.some((entry) => entry.id === props.safe && entry.mode === "agent")
    && current()?.open_sessions.some((entry) => entry.id === props.safe && entry.mode === "agent" && !entry.recovery_required)
    && current()?.network_status?.label === label && current()?.network_status?.direct_blocked && current()?.network_status?.host_link === "CONNECTED"
  const host = () => now() - props.hostReceived + (props.host?.network_status?.age_ms ?? 10_001) <= 10_000 ? props.host?.network_status?.host_link : undefined
  return <box flexDirection="row" gap={2} flexShrink={0}>
    <For each={[
      { name: "Network", mark: host() === "CONNECTED" ? "+" : host() === "OFFLINE" ? " " : "?" },
      { name: "Tor", mark: protectedRoute("TOR READY") ? "+" : " " },
      { name: "SOCKS5", mark: protectedRoute("SOCKS5 READY") ? "+" : " " },
    ]}>{(indicator) => <box flexDirection="row" gap={1}><text fg={theme.text.muted}>{indicator.name}</text><text fg={indicator.mark === "+" ? theme.feedback.success : indicator.mark === "?" ? theme.feedback.warning : theme.text.muted}>[{indicator.mark}]</text><Show when={indicator.name === "Network" && policy()}>{(value) => <text fg={theme.text.base}>· {value()}</text>}</Show></box>}</For>
  </box>
}

function gatewayModeLabel(state?: NativeStatus) {
  if (!state?.gateway_mode) return "Unavailable"
  if (state.gateway_mode === "dedicated") return "Dedicated · one gateway VM per online Safe"
  return state.gateway_pool
    ? `Pooled · ${state.gateway_pool.active_vms}/${state.gateway_pool.max_vms} gateway VMs, ${state.gateway_pool.busy_cells} busy cells (${state.gateway_pool.cells} per VM)`
    : "Pooled · pool state unavailable"
}

export function NativeSystem(props: { state?: NativeStatus; live?: NativeRuntime }) {
  const compact = useCompact()
  // W-225: in a short terminal the page scrolls with the arrow and page keys
  // instead of running into the footer, and says so.
  const [viewport, setViewport] = createSignal(0)
  const [content, setContent] = createSignal(0)
  return <box flexGrow={1} minHeight={0} flexDirection="column" gap={compact() ? 0 : 1}>
    <PageHeader title="System" description={props.live ? "Resources reported by the Debian runtime and the Live host." : "Resources reported by the Debian runtime hosting your Safes."} />
    <scrollbox focused flexGrow={1} minHeight={1} scrollX={false} scrollbarOptions={{ visible: false }} contentOptions={{ minHeight: 0 }} ref={(value: ScrollBoxRenderable) => {
      const measure = () => { setViewport(value.viewport.height); setContent(value.content.height) }
      value.viewport.on("resize", measure)
      value.content.on("resize", measure)
      onCleanup(() => { value.viewport.off("resize", measure); value.content.off("resize", measure) })
      measure()
    }}>
      <box flexDirection="column" flexShrink={0} gap={1}>
        <box flexDirection="column" flexShrink={0} gap={props.live || compact() ? 0 : 1}>
          <For each={[
            ["Operating system", props.state?.system?.os ?? "Unavailable"],
            ["Architecture", props.state?.system?.architecture ?? "Unavailable"],
            ["CPU", props.state?.system?.cpu ?? "Unavailable"],
            ["CPU cores", String(props.state?.system?.cores ?? "Unavailable")],
            ["Memory", props.state?.system ? `${Math.floor(props.state.system.memory_available / 1024 ** 2)} MiB available / ${Math.floor(props.state.system.memory_total / 1024 ** 2)} MiB` : "Unavailable"],
            ["Encrypted storage", props.state?.available_bytes == null ? "Unavailable" : `${(props.state.available_bytes / 1024 ** 3).toFixed(1)} GiB available`],
            ["Gateway mode", gatewayModeLabel(props.state)],
          ]}>{(row) => <box flexDirection="row" gap={2} flexShrink={0}><text width={19} fg={theme.text.muted}>{row[0]}</text><text fg={theme.text.base}>{row[1]}</text></box>}</For>
        </box>
        <Show when={props.live}>{(runtime) => <LiveMedia runtime={runtime()} />}</Show>
      </box>
    </scrollbox>
    <Show when={content() > viewport()}><text flexShrink={0} fg={theme.text.muted}>↑ ↓ / PgUp PgDn scroll</text></Show>
  </box>
}

function LiveMedia(props: { runtime: NativeRuntime }) {
  const [devices, setDevices] = createSignal<LiveDevice[]>()
  const [reading, setReading] = createSignal(false)
  let stopped = false
  async function refresh() {
    if (reading()) return
    setDevices(undefined)
    setReading(true)
    try {
      const media = liveMedia.parse(await props.runtime.query(["runtime", "live-media", "--json"]))
      if (!stopped) setDevices(media.devices)
    } catch {
      if (!stopped) setDevices(undefined)
    } finally { if (!stopped) setReading(false) }
  }
  onMount(() => { void refresh() })
  onCleanup(() => { stopped = true })
  useKeyboard((key) => {
    if (key.defaultPrevented || key.name !== "r") return
    key.preventDefault()
    void refresh()
  })
  // The System page scrolls as a whole, this list with it (W-225).
  return <box flexShrink={0} flexDirection="column" gap={1}>
    <text fg={theme.text.base}><b>Removable USB media</b></text>
    <Show when={devices()?.length} fallback={<text fg={theme.text.muted}>{reading() ? "Inspecting USB media…" : devices() ? "No available USB media. Connect a separate drive and refresh." : "USB media inventory is unavailable."}</text>}>
      <box flexDirection="column">
        <For each={devices()}>{(device) => <box flexDirection="row" gap={2}>
          <text width={19} fg={theme.text.muted}>{device.name}</text>
          <text fg={theme.text.base}>{capacity(device.bytes)} · {device.read_only ? "Read-only" : "Writable"}</text>
        </box>}</For>
      </box>
    </Show>
    <ActionBar actions={[{ title: "Refresh media", key: "R", disabled: reading(), run: () => { void refresh() } }]} />
  </box>
}
