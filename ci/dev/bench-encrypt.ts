import { spawn } from "child_process"
import { randomBytes } from "crypto"
import { promises as fs } from "fs"
import * as http from "http"
import { AddressInfo } from "net"
import * as os from "os"
import * as path from "path"
import Websocket from "ws"
import { Channel, register, SealedWebSocket } from "../../src/browser/sealedClient"
import { web } from "../../src/common/sealed"

/**
 * Compares code-server with and without --encrypt.  The client is the code that
 * runs in the browser.  Build first, then run it with either engine:
 *
 *   bun ci/dev/bench-encrypt.ts
 *   pnpm exec ts-node ci/dev/bench-encrypt.ts
 */
const MB = 1024 * 1024
const ROUNDS = 5

type Fetch = (path: string, init?: RequestInit) => Promise<Response>
type Connect = (path: string) => Pick<WebSocket, "send" | "close" | "onmessage" | "onopen" | "onerror" | "binaryType">

interface Target {
  fetch: Fetch
  connect: Connect
  stop: () => void
}

const startServer = async (dir: string, encrypt: boolean): Promise<Target> => {
  const data = path.join(dir, encrypt ? "sealed" : "plain")
  const args = [
    path.resolve(__dirname, "../../out/node/entry.js"),
    "--auth=none",
    "--bind-addr=127.0.0.1:0",
    `--user-data-dir=${data}`,
    `--session-socket=${data}.sock`,
    `--config=${data}.yaml`,
    ...(encrypt ? ["--encrypt"] : []),
  ]
  const server = spawn(process.execPath, args, { stdio: ["ignore", "pipe", "inherit"] })
  const base = await new Promise<string>((resolve, reject) => {
    let output = ""
    server.on("exit", () => reject(new Error(output)))
    server.stdout.on("data", (chunk) => {
      output += chunk
      const address = /listening on (http:\S+)[^]*Session server/.exec(output)
      if (address) {
        resolve(address[1])
      }
    })
  })
  const ws = base.replace("http", "ws").replace(/\/$/, "")
  const stop = () => void server.kill()
  if (!encrypt) {
    // Sealed answers are not compressed, so do not measure gzip here either.
    const headers = { "Accept-Encoding": "identity" }
    return {
      stop,
      fetch: (path, init) => fetch(new URL(path, base), { headers, ...init }),
      connect: (path) => new WebSocket(ws + path),
    }
  }
  const token = (await fs.readFile(path.join(data, "encrypt-token"), "utf8")).trim()
  const channel = new Channel(base, await register(base, await web.suite.kem.generateKeyPair(), token))
  return {
    stop,
    fetch: (path, init) => channel.fetch(path, new Request(new URL(path, base), init)),
    connect: (path) => new SealedWebSocket(WebSocket, Promise.resolve(channel), ws + path, path, []),
  }
}

/** The app behind /proxy: sends as many bytes as the path says, and echoes web sockets. */
const startApp = async (): Promise<http.Server> => {
  const bytes = randomBytes(20 * MB)
  const app = http.createServer((req, res) => {
    req.resume().on("end", () => {
      res.setHeader("Content-Type", "application/octet-stream")
      res.end(bytes.subarray(0, Number(req.url!.slice(1))))
    })
  })
  new Websocket.Server({ server: app }).on("connection", (ws) => {
    ws.on("message", (data, binary) => ws.send(data, { binary }))
  })
  await new Promise<void>((resolve) => app.listen(0, "127.0.0.1", resolve))
  return app
}

const median = (values: number[]): number => values.sort((a, b) => a - b)[Math.floor(values.length / 2)]

const timed = async (run: () => Promise<unknown>): Promise<number> => {
  const start = performance.now()
  await run()
  return performance.now() - start
}

const get = async (target: Target, path: string, size: number, init?: RequestInit): Promise<void> => {
  const response = await target.fetch(path, init)
  const body = await response.arrayBuffer()
  if (response.status !== 200 || body.byteLength !== size) {
    throw new Error(`${path} answered ${response.status} with ${body.byteLength} bytes`)
  }
}

/** Send messages with a limited number on the way, and wait for all echoes. */
const echo = (target: Target, path: string, size: number, count: number, ahead: number): Promise<number> =>
  new Promise((resolve, reject) => {
    const ws = target.connect(path)
    const message = randomBytes(size)
    let sent = 0
    let got = 0
    let start = 0
    const send = () => {
      if (sent < count) {
        sent++
        ws.send(message)
      }
    }
    ws.binaryType = "arraybuffer"
    ws.onerror = () => reject(new Error("web socket failed"))
    ws.onopen = () => {
      start = performance.now()
      for (let i = 0; i < ahead; i++) {
        send()
      }
    }
    ws.onmessage = () => {
      if (++got === count) {
        resolve(performance.now() - start)
        ws.close()
      }
      send()
    }
  })

const main = async (): Promise<void> => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "bench-"))
  const app = await startApp()
  const proxy = `/proxy/${(app.address() as AddressInfo).port}`
  const targets = await Promise.all([startServer(dir, false), startServer(dir, true)])

  const each = (count: number, run: (target: Target) => Promise<unknown>) => async (target: Target) =>
    (await timed(async () => {
      for (let i = 0; i < count; i++) {
        await run(target)
      }
    })) / count
  const upload = randomBytes(20 * MB)
  const tests: [string, string, (target: Target) => Promise<number>][] = [
    ["Small request (100 B)", "ms", each(200, (target) => get(target, `${proxy}/100`, 100))],
    ["File request (100 KB)", "ms", each(100, (target) => get(target, `${proxy}/100000`, 100000))],
    [
      "50 small requests at once",
      "ms",
      each(5, (target) => Promise.all(Array.from({ length: 50 }, () => get(target, `${proxy}/100`, 100)))),
    ],
    [
      "Download 20 MB",
      "MB/s",
      async (target) => 20000 / (await timed(() => get(target, `${proxy}/${20 * MB}`, 20 * MB))),
    ],
    [
      "Upload 20 MB",
      "MB/s",
      async (target) => 20000 / (await timed(() => get(target, `${proxy}/1`, 1, { method: "POST", body: upload }))),
    ],
    ["Web socket round trip (100 B)", "ms", async (target) => (await echo(target, `${proxy}/`, 100, 500, 1)) / 500],
    [
      "Web socket echo (64 KB messages)",
      "MB/s",
      async (target) => 25000 / (await echo(target, `${proxy}/`, 65536, 400, 16)),
    ],
  ]

  const engine = process.versions.bun ? `Bun ${process.versions.bun}` : `Node ${process.versions.node}`
  console.log(`${engine}, ${os.cpus()[0].model}, median of ${ROUNDS} rounds\n`)
  console.log("| | Plain | --encrypt | Difference |\n| --- | ---: | ---: | ---: |")
  try {
    for (const [name, unit, run] of tests) {
      const results: number[][] = [[], []]
      // Take turns so that both see the same noise, and drop the first round.
      for (let round = 0; round <= ROUNDS; round++) {
        for (const [i, target] of targets.entries()) {
          const result = await run(target)
          if (round > 0) {
            results[i].push(result)
          }
        }
      }
      const [plain, sealed] = results.map(median)
      const difference = unit === "ms" ? `+${(sealed - plain).toFixed(2)} ms` : `${(sealed / plain).toFixed(2)}x`
      const digits = unit === "ms" ? 2 : 0
      console.log(`| ${name} | ${plain.toFixed(digits)} ${unit} | ${sealed.toFixed(digits)} ${unit} | ${difference} |`)
    }
  } finally {
    targets.forEach((target) => target.stop())
    app.close()
    await fs.rm(dir, { recursive: true, force: true })
  }
}

main().then(
  () => process.exit(),
  (error) => {
    console.error(error)
    process.exit(1)
  },
)
