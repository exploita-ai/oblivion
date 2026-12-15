import { expect, test } from "bun:test"
import { mkdtemp, readdir, rm } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { openTuiDiagnostics } from "../src/opentui-environment"

// OpenTUI reads these once per process. Each case types into a real renderer
// in its own process, whose working directory receives OpenTUI's log files.
async function typeIntoRenderer(scrubbed: boolean) {
  const root = await mkdtemp(path.join(os.tmpdir(), "oblivion-opentui-environment-"))
  try {
    await Bun.write(path.join(root, "renderer.ts"), `
${scrubbed ? `import ${JSON.stringify(path.resolve(import.meta.dir, "../src/opentui-environment.ts"))}` : ""}
import { createTestRenderer } from ${JSON.stringify(Bun.resolveSync("@opentui/core/testing", import.meta.dir))}
const app = await createTestRenderer({ width: 40, height: 10 })
await app.mockInput.typeText("canary-password")
// Saves the console that SHOW_CONSOLE opens.
app.mockInput.pressKey("s", { ctrl: true })
await app.renderOnce()
await app.dispose()
`)
    const child = Bun.spawn([process.execPath, "renderer.ts"], {
      cwd: root, stdin: "ignore", stdout: "ignore", stderr: "pipe",
      env: {
        ...process.env,
        ...Object.fromEntries(openTuiDiagnostics.map((name) => [name, "1"])),
        OTUI_STDIN_LOG: path.join(root, "stdin.log"),
        OTUI_GHOSTTY_LOG_LEVEL: "debug",
      },
    })
    const error = await new Response(child.stderr).text()
    expect({ code: await child.exited, error }).toEqual({ code: 0, error: "" })
    const files = (await readdir(root)).filter((name) => name !== "renderer.ts")
    const stdin = files.includes("stdin.log") ? await Bun.file(path.join(root, "stdin.log")).text() : undefined
    return { files, stdin }
  } finally { await rm(root, { recursive: true, force: true }) }
}

test("OpenTUI writes typed input, native calls and its console to files when its diagnostics are set", async () => {
  const result = await typeIntoRenderer(false)
  expect(result.stdin).toContain("canary-password")
  for (const prefix of ["ffi_otui_debug_", "ffi_otui_trace_", "_console_"]) {
    expect(result.files.some((name) => name.startsWith(prefix))).toBe(true)
  }
})

test("the manager's environment module keeps OpenTUI from writing any of them", async () => {
  expect(await typeIntoRenderer(true)).toEqual({ files: [], stdin: undefined })
})

test("the manager entry loads OpenTUI only after that module has run", async () => {
  // The JSX transform and the bundler may evaluate static imports out of order.
  const source = await Bun.file(path.resolve(import.meta.dir, "../src/index.tsx")).text()
  expect(source.split("\n").filter((line) => line && !line.startsWith("//"))).toEqual(['import "./opentui-environment"', 'await import("./manager")'])
})
