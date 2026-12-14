import { expect, test } from "bun:test"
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
  const reasons: string[] = []
  const terminal = { suspend: () => {}, resume: () => {} }
  expect(await launchNativeAgent("/bin/sh", ["-c", "echo 'Oblivion: Wrong password.' >&2; exit 1"],
    terminal, () => {}, (text) => { reasons.push(text) })).toBe(1)
  expect(reasons).toEqual(["Wrong password."])
})
