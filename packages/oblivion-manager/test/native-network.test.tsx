import { expect, test } from "bun:test"
import { testRender } from "@opentui/solid"
import { createSignal } from "solid-js"
import { nativePreview, nativeStatus } from "../src/native-control"
import { NativeNetwork, NativeNetworkIndicator, scopedNetworkObservation, type NetworkObservation } from "../src/native-network"
import { SafeManager } from "../src/safe-manager"

test.each(["TOR READY", "SOCKS5 READY"] as const)("%s belongs to the exact host and Safe opening", async (label) => {
  const runtime = nativePreview(() => {})
  await runtime.run(["unlock"])
  const safe = (await runtime.status()).sessions[0]
  await runtime.run(["safe", "open", safe])
  const initial = await runtime.status()
  const ready = { ...initial, open_sessions: initial.open_sessions.map((entry) => ({ ...entry, mode: "agent" })), network_status: { label, direct_blocked: true, host_link: "CONNECTED" as const, age_ms: 0 } }
  const [host, setHost] = createSignal(ready)
  const [observation, setObservation] = createSignal<NetworkObservation>({ safe, state: ready, received: performance.now() })
  const app = await testRender(() => <NativeNetworkIndicator safe={safe} host={host()} observation={observation()} hostReceived={performance.now()} />, { width: 80, height: 24 })
  async function marks(tor: boolean, socks: boolean, policy = false) {
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain(`Tor [${tor ? "+" : " "}]`)
    expect(app.captureCharFrame()).toContain(`SOCKS5 [${socks ? "+" : " "}]`)
    expect(app.captureCharFrame()).toContain("Network [+]")
    expect(app.captureCharFrame().includes("· Open Internet")).toBe(policy)
  }
  try {
    await marks(label === "TOR READY", label === "SOCKS5 READY", true)
    setHost({ ...ready, app_open: false, idle_lock: { ...ready.idle_lock, host: null, safes: [] }, open_sessions: [] })
    await marks(false, false)
    setHost({ ...ready, idle_lock: { ...ready.idle_lock, host: { ...ready.idle_lock.host!, nonce: "f".repeat(32) } } })
    await marks(false, false)
    setObservation({ safe, state: host(), received: performance.now() })
    await marks(label === "TOR READY", label === "SOCKS5 READY", true)
    setHost({ ...host(), idle_lock: { ...host().idle_lock, safes: host().idle_lock.safes.map((entry) => ({ ...entry, opening: { ...entry.opening, nonce: "e".repeat(32) } })) } })
    await marks(false, false)
    setObservation({ safe, state: host(), received: performance.now() })
    await marks(label === "TOR READY", label === "SOCKS5 READY", true)
    setHost({ ...host(), open_sessions: host().open_sessions.map((entry) => ({ ...entry, mode: "documents" })) })
    await marks(false, false, true)
    setHost({ ...host(), open_sessions: host().open_sessions.map((entry) => ({ ...entry, mode: "agent" })), idle_lock: { ...host().idle_lock, safes: host().idle_lock.safes.map((entry) => ({ ...entry, closing: true })) } })
    await marks(false, false)
  } finally { await app.dispose() }
})

test("Safe policy cannot come from a locked, stale or different opening observation", async () => {
  const runtime = nativePreview(() => {})
  await runtime.run(["unlock"])
  const safe = (await runtime.status()).sessions[0]
  await runtime.run(["safe", "open", safe])
  const state = { ...await runtime.status(), safe_access: { current: "strict" as const, saved: "strict" as const, temporary: false }, network_status: { label: "OFFLINE · NO NETWORK DEVICE" as const, direct_blocked: true, host_link: "CONNECTED" as const, age_ms: 0 } }
  const now = performance.now()
  const observation = { safe, state, received: now }
  expect(scopedNetworkObservation(observation, safe, state, now)?.safe_access.current).toBe("strict")
  expect(scopedNetworkObservation(observation, safe, state, now + 10_001)).toBeUndefined()
  expect(scopedNetworkObservation(observation, state.sessions[1], state, now)).toBeUndefined()
  expect(scopedNetworkObservation(observation, safe, { ...state, app_open: false }, now)).toBeUndefined()
  expect(scopedNetworkObservation({ ...observation, state: { ...state, app_open: false } }, safe, state, now)).toBeUndefined()
  expect(scopedNetworkObservation(observation, safe, { ...state, idle_lock: { ...state.idle_lock, safes: state.idle_lock.safes.map((entry) => ({ ...entry, opening: { ...entry.opening, nonce: "e".repeat(32) } })) } }, now)).toBeUndefined()
})

test.each([
  ["agent", true, 0, "Close the Safe", 80],
  ["agent", false, 0, "Start a new RAM Safe", 160],
  ["documents", true, 0, undefined, 80],
  ["share", true, 0, undefined, 80],
  ["agent", true, 10_001, undefined, 80],
] as const)("network policy availability for %s (persistent=%s, age=%i)", async (mode, persistent, age, reason, width) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const safe = (await fixture.status()).sessions[0]
  await fixture.run(["safe", "open", safe])
  const initial = await fixture.status()
  const state = { ...initial, sessions: persistent ? initial.sessions : initial.sessions.filter((id) => id !== safe),
    open_sessions: initial.open_sessions.map((entry) => ({ ...entry, mode })),
    network_status: { label: "OFFLINE · NO NETWORK DEVICE" as const, direct_blocked: true, host_link: "CONNECTED" as const, age_ms: age } }
  const commands: string[][] = []
  const runtime = { ...fixture, query: async () => state }
  const app = await testRender(() => <NativeNetwork safe={safe} name="Research" open host={state} runtime={runtime}
    run={async (args) => { commands.push(args); return true }} observed={() => {}} back={() => {}} />, { width, height: width === 80 ? 24 : 50, kittyKeyboard: true })
  try {
    await app.renderOnce()
    expect(app.captureCharFrame()).toContain(age ? "STATUS UNKNOWN" : "OFFLINE · NO NETWORK DEVICE")
    // Without a network device a saved policy cannot apply now: say so.
    expect(app.captureCharFrame().replace(/\s+/g, " ").includes("so it stays offline")).toBe(!age)
    // M-212: a RAM-only Safe is never told to close and reopen: that discards it.
    expect(app.captureCharFrame().replace(/\s+/g, " ").includes("close this Safe and open it online")).toBe(!age && persistent)
    expect(app.captureCharFrame().replace(/\s+/g, " ").includes("closing it discards it")).toBe(!age && !persistent)
    if (reason) {
      expect(app.captureCharFrame()).toContain(`Unavailable: ${reason}`)
      await app.mockInput.pressEnter()
      expect(commands).toEqual([])
    }
    await app.mockInput.pressArrow("down")
    await app.renderOnce()
    expect(app.captureCharFrame().includes("Apply policy")).toBe(!reason)
    await app.mockInput.pressEnter()
    if (reason) {
      expect(commands).toEqual([])
      await app.mockInput.pressArrow("down")
      await app.renderOnce()
      expect(app.captureCharFrame()).toContain("Apply policy")
      await app.mockInput.pressEnter()
    }
    expect(commands).toEqual([["network", "set", "--safe", safe, "--policy", reason ? "offline" : "strict"]])
  } finally { await app.dispose() }
})

test.each([[80, 24], [160, 50]])("footer uses only the selected Safe's scoped policy at %ix%i", async (width, height) => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const safe = (await fixture.status()).sessions[0]
  await fixture.run(["safe", "open", safe])
  const initial = await fixture.status()
  const state = { ...initial, open_sessions: initial.open_sessions.map((entry) => ({ ...entry, mode: "agent" })), network_status: { label: "TOR READY" as const, direct_blocked: true, host_link: "CONNECTED" as const, age_ms: 0 } }
  const [policy, setPolicy] = createSignal<"open" | "strict" | "offline">("strict")
  const runtime = { ...fixture, status: async () => state, query: async (args: string[]) => args[0] === "network" ? { ...state, safe_access: { ...state.safe_access, current: policy() }, network_status: { ...state.network_status, label: policy() === "offline" ? "OFFLINE" : "TOR READY" } } : fixture.query(args) }
  const app = await testRender(() => <SafeManager runtime={runtime} />, { width, height, kittyKeyboard: true })
  async function visible(value: string) {
    const deadline = performance.now() + 2000
    while (performance.now() < deadline) {
      await app.renderOnce()
      if (app.captureCharFrame().includes(value)) return
      await Bun.sleep(5)
    }
    throw new Error(`Missing ${value}\n${app.captureCharFrame()}`)
  }
  try {
    await visible("Network [+] · Strict")
    expect(app.captureCharFrame()).not.toContain("· Open Internet")
    expect(app.captureCharFrame()).toContain("Tor [+]")
    expect(app.captureCharFrame()).toContain("SOCKS5 [ ]")
    expect(app.captureCharFrame()).toContain("Lock Oblivion")
    setPolicy("open")
    await app.mockInput.pressKey("r")
    await visible("Network [+] · Open Internet")
    expect(app.captureCharFrame()).toContain("Lock Oblivion")
    setPolicy("offline")
    await app.mockInput.pressKey("r")
    await visible("Network [+] · Offline")
    expect(app.captureCharFrame()).toContain("Tor [ ]")
    expect(app.captureCharFrame()).toContain("Lock Oblivion")
  } finally { await app.dispose() }
})

async function openedFixture(policy: "open-internet" | "strict") {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const safe = (await fixture.status()).sessions[0]
  await fixture.run(["safe", "open", safe])
  await fixture.run(["network", "set", "--safe", safe, "--policy", policy])
  const commands: string[][] = []
  return { fixture, safe, commands, run: async (args: string[]) => { commands.push(args); return await fixture.run(args) === 0 } }
}

async function shows(app: Awaited<ReturnType<typeof testRender>>, value: string) {
  const deadline = performance.now() + 2000
  while (performance.now() < deadline) {
    await app.renderOnce()
    // Narrow terminals wrap descriptions; compare the visible words.
    if (app.captureCharFrame().replace(/\s+/g, " ").includes(value)) return
    await Bun.sleep(5)
  }
  throw new Error(`Missing ${value}\n${app.captureCharFrame()}`)
}

async function hides(app: Awaited<ReturnType<typeof testRender>>, value: string) {
  const deadline = performance.now() + 2000
  while (performance.now() < deadline) {
    await app.renderOnce()
    if (!app.captureCharFrame().replace(/\s+/g, " ").includes(value)) return
    await Bun.sleep(5)
  }
  throw new Error(`Still showing ${value}\n${app.captureCharFrame()}`)
}

test.each([[80, 24], [48, 24], [160, 50]])("Strict rules are added and removed through the launcher at %ix%i", async (width, height) => {
  const { fixture, safe, commands, run } = await openedFixture("strict")
  const app = await testRender(() => <NativeNetwork safe={safe} name="Research" open runtime={fixture} run={run} observed={() => {}} back={() => {}} />, { width, height, kittyKeyboard: true })
  try {
    await shows(app, "Network access")
    await app.mockInput.pressArrow("down")
    await shows(app, "with no allow rule every destination is blocked, provider requests included")
    await app.mockInput.pressKey("e")
    await shows(app, "api.example.net:443")
    await shows(app, "Blocked 3×")
    await app.mockInput.pressKey("a")
    await shows(app, "Allow a destination")
    await app.mockInput.typeText("printer.local")
    await app.mockInput.pressEnter()
    await shows(app, "Local and reserved names are always blocked")
    for (const _ of "printer.local") await app.mockInput.pressBackspace()
    await app.mockInput.typeText("API.Example.com")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await shows(app, "api.example.com:443")
    expect(commands).toEqual([["network", "rule", "allow", "--safe", safe, "API.Example.com:443"]])
    await app.mockInput.pressEscape()
    await shows(app, "This Safe allows 1 destination; everything else is blocked.")
    await app.mockInput.pressKey("e")
    await shows(app, "api.example.com:443")
    await app.mockInput.pressEnter()
    await shows(app, "Remove this rule?")
    await shows(app, "In Strict, this Safe can no longer reach it.")
    await app.mockInput.pressEnter()
    await hides(app, "api.example.com:443")
    expect(commands.at(-1)).toEqual(["network", "rule", "remove", "--safe", safe, "api.example.com:443"])
  } finally { await app.dispose() }
})

test.each([[80, 24], [48, 24], [160, 50]])("a recently blocked destination is allowed only after confirmation at %ix%i", async (width, height) => {
  const { fixture, safe, commands, run } = await openedFixture("strict")
  const app = await testRender(() => <NativeNetwork safe={safe} name="Research" open runtime={fixture} run={run} observed={() => {}} back={() => {}} />, { width, height, kittyKeyboard: true })
  try {
    await shows(app, "Network access")
    await app.mockInput.pressKey("e")
    await shows(app, "No rule allows api.example.net:443, so this Safe blocked it 3 times, last 2 minutes ago.")
    await shows(app, "only in memory until the Safe closes")
    await shows(app, "cdn.example.org:8443")
    await app.mockInput.pressKey("d")
    await app.mockInput.pressEnter()
    await shows(app, "Allow this destination?")
    await app.mockInput.pressEscape()
    await shows(app, "Network rules")
    expect(commands).toEqual([])
    await app.mockInput.pressEnter()
    await shows(app, "Allow this destination?")
    await app.mockInput.pressEnter()
    await shows(app, "In Strict, agents and tools in this Safe can reach api.example.net:443.")
    expect(commands).toEqual([["network", "rule", "allow", "--safe", safe, "api.example.net:443"]])
    await hides(app, "Blocked 3×")
    await shows(app, "cdn.example.org:8443")
  } finally { await app.dispose() }
})

test.each([[80, 24], [48, 24], [160, 50]])("an onion address blocked for want of Tor offers the route, not a rule, at %ix%i", async (width, height) => {
  const { fixture, safe, commands, run } = await openedFixture("open-internet")
  const onion = { destination: "abcdefghij234567.onion", port: 80, count: 2, age_seconds: 30, needs_tor: true }
  const runtime = { ...fixture, query: async (args: string[]) => args[0] === "network" && args[1] === "rule"
    ? { ...await fixture.query(args) as object, refused: [onion] } : fixture.query(args) }
  const app = await testRender(() => <NativeNetwork safe={safe} name="Research" open runtime={runtime} run={run} observed={() => {}} back={() => {}} />, { width, height, kittyKeyboard: true })
  try {
    await shows(app, "Network access")
    await app.mockInput.pressKey("e")
    await shows(app, "Needs Tor")
    await shows(app, "Only Tor reaches onion addresses. This Safe blocked abcdefghij234567.onion:80 2 times, last less than a minute ago, and never sent it to the SOCKS5 proxy.")
    await shows(app, "Onion addresses need Tor; Enter changes the route.")
    await app.mockInput.pressEnter()
    await shows(app, "Connection privacy")
    expect(commands).toEqual([])
  } finally { await app.dispose() }
})

// L-503: the launcher's advice names options of its own command line; the
// manager says it in its own words, and shows a sentence it does not know as
// the launcher wrote it.
test("a rule removed elsewhere and the rule limit are said in the manager's words at 60x20 (L-503)", async () => {
  const fixture = nativePreview(() => {})
  await fixture.run(["unlock"])
  const safe = (await fixture.status()).sessions[0]!
  await fixture.run(["safe", "open", safe])
  await fixture.run(["network", "set", "--safe", safe, "--policy", "strict"])
  await fixture.run(["network", "rule", "allow", "--safe", safe, "api.example.com:443"])
  const commands: string[][] = []
  let limit = 128
  const runtime = { ...fixture, run: async (args: string[], report?: Parameters<typeof fixture.run>[1], explain?: (reason: string) => void) => {
    commands.push(args)
    if (args[1] === "rule" && args[2] === "remove") {
      // Another terminal removed it first.
      await fixture.run(args)
      explain?.("This Safe has no rule for that destination and port. Run oblivion network rule list --safe SAFE to see its rules.")
      return 1
    }
    if (args[1] === "rule" && args[2] === "allow") {
      explain?.(`A Safe can have at most ${limit} network rules. Remove one with oblivion network rule remove, then retry.`)
      return 1
    }
    return fixture.run(args, report, explain)
  } }
  const app = await testRender(() => <SafeManager runtime={runtime} />, { width: 60, height: 20, kittyKeyboard: true, exitOnCtrlC: false })
  try {
    await shows(app, "Your Safes")
    await app.mockInput.pressKey("\x1b[20~")
    await shows(app, "Network access")
    await app.mockInput.pressKey("e")
    await shows(app, "api.example.com:443")
    await app.mockInput.pressEnter()
    await shows(app, "Remove this rule?")
    await app.mockInput.pressEnter()
    await shows(app, "This rule is no longer there. It may have been removed elsewhere. The list of rules has been refreshed.")
    // Back on the rules, as they are now.
    await shows(app, "Network rules")
    await hides(app, "api.example.com:443")
    expect(app.captureCharFrame()).not.toContain("--safe")
    expect(app.captureCharFrame()).toContain("Back Esc")
    await app.mockInput.pressKey("a")
    await shows(app, "Allow a destination")
    await app.mockInput.typeText("api.example.org")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await shows(app, "A Safe can have at most 128 network rules. Removing one on this page frees a place: press Esc for the list of rules.")
    expect(app.captureCharFrame()).not.toContain("oblivion network rule remove")
    expect(app.captureCharFrame()).toContain("Allow destination Enter")
    // A sentence the manager does not know is shown as the launcher wrote it.
    limit = 256
    await app.mockInput.pressEnter()
    await shows(app, "A Safe can have at most 256 network rules. Remove one with oblivion network rule remove, then retry.")
    expect(commands.filter((args) => args[1] === "rule")).toEqual([
      ["network", "rule", "remove", "--safe", safe, "api.example.com:443"],
      ["network", "rule", "allow", "--safe", safe, "api.example.org:443"],
      ["network", "rule", "allow", "--safe", safe, "api.example.org:443"],
    ])
  } finally { await app.dispose() }
})

test("internal proxy addresses never reach the launcher", async () => {
  const { fixture, safe, commands, run } = await openedFixture("open-internet")
  const app = await testRender(() => <NativeNetwork safe={safe} name="Research" open runtime={fixture} run={run} observed={() => {}} back={() => {}} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await shows(app, "Network access")
    await app.mockInput.pressKey("t")
    await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shows(app, "SOCKS5 proxy")
    for (const internal of ["10.0.2.2:1080", "127.0.0.1:1080", "10.89.0.1:1080"]) {
      await app.mockInput.typeText(internal)
      await app.mockInput.pressEnter()
      await shows(app, "This address leads inside Oblivion, not to this computer.")
      for (const _ of internal) await app.mockInput.pressBackspace()
    }
    expect(commands).toEqual([])
    await app.mockInput.typeText("192.168.1.20:1080")
    for (const _ of [1, 2, 3]) await app.mockInput.pressEnter()
    await shows(app, "Network access")
    expect(commands).toEqual([["network", "set", "--safe", safe, "-x", "socks5h://192.168.1.20:1080"]])
  } finally { await app.dispose() }
})

test("block rules take a port and bracket IPv6 addresses for the launcher", async () => {
  const { fixture, safe, commands, run } = await openedFixture("open-internet")
  const app = await testRender(() => <NativeNetwork safe={safe} name="Research" open runtime={fixture} run={run} observed={() => {}} back={() => {}} />, { width: 80, height: 24, kittyKeyboard: true })
  try {
    await shows(app, "Network access")
    await app.mockInput.pressKey("e")
    await shows(app, "No rules yet. Press A to allow a destination or B to block one.")
    await app.mockInput.pressKey("b")
    await shows(app, "Block a destination")
    await app.mockInput.typeText("2606:4700:4700::1111")
    await app.mockInput.pressEnter()
    for (const _ of "443") await app.mockInput.pressBackspace()
    await app.mockInput.typeText("0")
    await app.mockInput.pressEnter()
    await shows(app, "Enter a port from 1 to 65535.")
    await app.mockInput.pressBackspace()
    await app.mockInput.typeText("853")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await shows(app, "[2606:4700:4700::1111]:853")
    await shows(app, "stays blocked for this Safe in every policy")
    expect(commands).toEqual([["network", "rule", "block", "--safe", safe, "[2606:4700:4700::1111]:853"]])
    await app.mockInput.pressKey("b")
    await app.mockInput.typeText("*.93.184.216.34")
    await app.mockInput.pressEnter()
    await shows(app, "Enter a public hostname, *.domain or IP address")
    await app.mockInput.pressEscape()
    await shows(app, "Network rules")
    expect(commands).toHaveLength(1)
  } finally { await app.dispose() }
})

test.each([[80, 24], [48, 24]])("saved proxies can be chosen, added and removed at %ix%i", async (width, height) => {
  const { fixture, safe, commands, run } = await openedFixture("open-internet")
  const app = await testRender(() => <NativeNetwork safe={safe} name="Research" open runtime={fixture} run={run} observed={() => {}} back={() => {}} />, { width, height, kittyKeyboard: true })
  async function savedProxies() {
    await app.mockInput.pressKey("t")
    await shows(app, "Connection privacy")
    for (const _ of [1, 2, 3]) await app.mockInput.pressArrow("down")
    await app.mockInput.pressEnter()
    await shows(app, "Saved proxies")
  }
  try {
    await shows(app, "Network access")
    await savedProxies()
    await shows(app, "192.0.2.10:1080 · With user and password")
    await app.mockInput.pressEnter()
    await shows(app, "Network access")
    expect(commands).toEqual([["network", "set", "--safe", safe, "--proxy-profile", "Office"]])

    await savedProxies()
    await app.mockInput.pressKey("a")
    await shows(app, "Save a SOCKS5 proxy")
    await app.mockInput.typeText("Home lab")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await app.mockInput.typeText("alice")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await shows(app, "Enter the address too, or leave both empty")
    await app.mockInput.typeText("198.51.100.7:1080")
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await app.mockInput.pressEnter()
    await shows(app, "Home lab")
    expect(commands.at(-1)).toEqual(["proxy", "add", "Home lab", "-x", "socks5h://alice@198.51.100.7:1080"])

    await app.mockInput.pressArrow("down")
    await app.mockInput.pressKey("d")
    await shows(app, "Remove saved proxy?")
    await shows(app, "Home lab · 198.51.100.7:1080")
    await app.mockInput.pressEnter()
    await shows(app, "Office")
    expect(commands.at(-1)).toEqual(["proxy", "remove", "Home lab"])
    expect(app.captureCharFrame()).not.toContain("Home lab")

    await app.mockInput.pressKey("a")
    await app.mockInput.typeText("Pasted")
    for (const _ of [1, 2, 3, 4]) await app.mockInput.pressEnter()
    await shows(app, "Pasted")
    expect(commands.at(-1)).toEqual(["proxy", "add", "Pasted"])
  } finally { await app.dispose() }
})

test("a proxy that refused the login is a network status, not an unreadable one", async () => {
  const runtime = nativePreview(() => {})
  await runtime.run(["unlock"])
  const state = await runtime.status()
  const refused = { ...state, network_status: { label: "PROXY LOGIN REFUSED", direct_blocked: true, host_link: "CONNECTED", age_ms: 0 } }
  expect(nativeStatus.parse(refused).network_status?.label).toBe("PROXY LOGIN REFUSED")
})
