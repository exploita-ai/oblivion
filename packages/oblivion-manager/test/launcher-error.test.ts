import { expect, test } from "bun:test"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { launcherError } from "../src/launcher-error"
import { launchNativeAgent } from "../src/native-agent"

const stream = (...chunks: string[]) => new ReadableStream<Uint8Array>({
  start(controller) {
    for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk))
    controller.close()
  },
})

test("the last launcher line is the reason, without terminal controls", async () => {
  const seen: string[] = []
  expect(await launcherError(stream("Preparing the protected runtime…\nObli", "vion: Wrong \u001b[31mpassword.\n"),
    (chunk) => { seen.push(new TextDecoder().decode(chunk)) })).toBe("Wrong [31mpassword.")
  expect(seen).toHaveLength(2)
  expect(await launcherError(stream("Preparing the protected runtime…\n"))).toBeUndefined()
  expect(await launcherError(stream(`Oblivion: ${"x".repeat(1000)}\n`))).toHaveLength(300)
})

test.skipIf(process.platform === "win32")("an agent that cannot start returns the launcher's reason", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "oblivion-agent-reason-"))
  try {
    const launcher = path.join(root, "oblivion")
    await writeFile(launcher, "#!/bin/sh\necho 'Oblivion: Wrong password.' >&2\nexit 1\n", { mode: 0o755 })
    const reasons: string[] = []
    const terminal = { suspend: () => {}, resume: () => {} }
    expect(await launchNativeAgent(launcher, ["run", "--safe", "a".repeat(32), "opencode2"],
      terminal, () => {}, (text) => { reasons.push(text) })).toBe(1)
    expect(reasons).toEqual(["Wrong password."])
  } finally { await rm(root, { recursive: true }) }
})
