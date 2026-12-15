import { expect, test } from "bun:test"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { launchNativeAgent } from "../src/native-agent"

// A shell script stands in for the launcher. It fails unless its command line
// is empty, because the manager passes the arguments in OBLIVION_ARGUMENTS.
async function launch(args: string[], script: string, stages: string[]) {
  const root = await mkdtemp(path.join(os.tmpdir(), "oblivion-agent-launcher-"))
  try {
    const launcher = path.join(root, "oblivion")
    await writeFile(launcher, `#!/bin/sh
set -e
[ "$#" = 0 ]
exchange() {
  printf %s "$1" >&3
  [ "$(dd bs=1 count=1 <&3 2>/dev/null)" = K ]
}
${script}`, { mode: 0o755 })
    return await launchNativeAgent(launcher, args, {
      suspend: () => { stages.push("suspend") },
      resume: () => { stages.push("resume") },
    }, (stage) => { stages.push(stage) })
  } finally { await rm(root, { recursive: true }) }
}

// This handshake inherits a POSIX socket on descriptor 3. The Windows
// launcher uses its existing terminal adapter.
test.skipIf(process.platform === "win32")("native agent waits for each terminal handoff while startup stays in the manager", async () => {
  const stages: string[] = []
  const code = await launch(["run", "--name", "Private title", "opencode2"], `
    [ "$OBLIVION_MANAGER_HANDOFF" = 1 ]
    [ "$OBLIVION_ARGUMENTS" = '["run","--name","Private title","opencode2"]' ]
    exchange P
    exchange W
    exchange G
    exchange R
  `, stages)
  expect(code).toBe(0)
  expect(stages).toEqual(["suspend", "resume", "opening", "connecting", "suspend", "resume"])
})

test.skipIf(process.platform === "win32")("native agent keeps the manager active on gateway failure", async () => {
  const stages: string[] = []
  const code = await launch(["run", "--safe", "a".repeat(32), "opencode2"], `
    exchange G
    exchange F
    exit 1
  `, stages)
  expect(code).toBe(1)
  expect(stages).toEqual(["connecting", "gateway-failed"])
})

test.skipIf(process.platform === "win32").each([true, false])("native agent separates confirmed Safe closure from status 1 (%s)", async (closed) => {
  const stages: string[] = []
  const code = await launch([closed ? "yes" : "no"], `
    exchange R
    if [ "$OBLIVION_ARGUMENTS" = '["yes"]' ]; then exchange D; fi
    exit 1
  `, stages)
  expect(code).toBe(1)
  expect(stages).toEqual(closed ? ["suspend", "safe-closed-before-exit", "resume"] : ["suspend", "resume"])
})
