// The launcher ends a failed command with one "Oblivion: …" line on stderr.
const prefix = "Oblivion: "

// Read a child's stderr to the end, optionally passing it on to the terminal,
// and return the reason in its last launcher line.
export async function launcherError(stderr: ReadableStream<Uint8Array>, forward?: (chunk: Uint8Array) => void) {
  const decoder = new TextDecoder()
  let tail = ""
  for await (const chunk of stderr) {
    forward?.(chunk)
    tail = (tail + decoder.decode(chunk, { stream: true })).slice(-4096)
  }
  const line = tail.split("\n").findLast((value) => value.startsWith(prefix))
  // The text is drawn on one notice line, so it must not carry terminal controls.
  return line?.slice(prefix.length).replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "").trim().slice(0, 300) || undefined
}
