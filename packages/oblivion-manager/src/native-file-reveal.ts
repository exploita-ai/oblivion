import path from "node:path"
import { stat } from "node:fs/promises"
import { unsafePathText } from "./local-path"

/** Open the computer's file manager at an exported path, without a shell.
 * Only an explicit absolute local path is accepted; nothing is mounted. */
export async function revealLocalPath(target: string) {
  if (!target || unsafePathText.test(target) || !path.isAbsolute(target)) throw new Error("Only an absolute local path can be shown in its folder.")
  const info = await stat(target)
  if (!info.isFile() && !info.isDirectory()) throw new Error("Only an exported file or folder can be shown.")
  const [command, ...args] = process.platform === "darwin"
    ? ["open", "-R", target]
    : process.platform === "win32"
      ? ["explorer.exe", `/select,${path.win32.normalize(target)}`]
      : ["xdg-open", info.isDirectory() ? target : path.dirname(target)]
  const child = Bun.spawn([command, ...args], { stdin: "ignore", stdout: "ignore", stderr: "ignore" })
  if (await child.exited !== 0) throw new Error("The file manager could not be opened for this folder.")
}
