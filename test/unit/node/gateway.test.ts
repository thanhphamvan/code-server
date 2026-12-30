/**
 * @jest-environment ./test/utils/webEnvironment.js
 */
import * as http from "http"
import * as net from "net"
import Websocket from "ws"
import { Channel, register, SealedWebSocket, Session } from "../../../src/browser/sealedClient"
import { concat, isPublic, length, PIECE, POINT, start, utf8, web } from "../../../src/common/sealed"
import { getToken } from "../../../src/node/gateway"
import { clean, mockLogger, tmpdir } from "../../utils/helpers"
import { HttpServer } from "../../utils/httpserver"
import * as integration from "../../utils/integration"

const password = "correct-horse-battery"
/** The password is hashed for every request, which adds up on a busy machine. */
const SLOW = 30_000

describe("gateway", () => {
  const previousPassword = process.env.PASSWORD
  let codeServer: HttpServer
  let token: string
  let app: http.Server
  let relay: net.Server
  let base: string
  const sockets = new Set<net.Socket>()
  /** Everything that a proxy between the browser and code-server sees. */
  let wire = ""
  const big = Buffer.alloc(5 * PIECE + 7, "0123456789a")
  /** How many requests reached the app whole. */
  let finished = 0

  const listen = (server: net.Server): Promise<number> =>
    new Promise((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve((server.address() as net.AddressInfo).port))
    })

  const newChannel = async (change: Partial<Session> = {}): Promise<Channel> => {
    const session = await register(base, await web.suite.kem.generateKeyPair(), token)
    return new Channel(base, { ...session, ...change })
  }

  const ask = (channel: Channel, path: string, init?: RequestInit) =>
    channel.fetch(path, new Request(new URL(path, base), { redirect: "manual", ...init }))

  const login = async (channel: Channel, attempt = password) =>
    ask(channel, "/login", { method: "POST", body: new URLSearchParams({ password: attempt }) })

  const appPath = () => `/proxy/${(app.address() as net.AddressInfo).port}`

  const connect = (channel: Channel, path: string, protocols: string[] = []) =>
    new SealedWebSocket(WebSocket, Promise.resolve(channel), base.replace("http", "ws") + path, path, protocols)

  beforeAll(async () => {
    mockLogger()
    process.env.PASSWORD = password
    codeServer = await integration.setup(["--auth=password", "--encrypt", "--bind-addr=127.0.0.1:0"], "")
    token = codeServer.encryptToken!

    // Something behind the login that shows what reaches it.
    app = http.createServer((req, res) => {
      if (req.url === "/slow") {
        res.write("first")
        return void setTimeout(() => res.end("last"), 300)
      }
      if (req.url === "/big") {
        return void res.end(big)
      }
      if (req.url === "/early") {
        return void res.writeHead(413, { Connection: "close" }).end("too large")
      }
      if (req.url === "/empty") {
        return void res.writeHead(204).end()
      }
      const chunks: Buffer[] = []
      req.on("data", (chunk) => chunks.push(chunk))
      req.on("error", () => undefined)
      req.on("end", () => {
        finished++
        res.writeHead(201, { "X-Url": req.url, "Set-Cookie": "flavor=secret-chocolate" })
        res.end(Buffer.concat([Buffer.from(`${req.method} ${req.headers["x-custom"]} `), ...chunks]))
      })
    })
    const wss = new Websocket.Server({ server: app })
    wss.on("connection", (ws) => {
      ws.send("welcome")
      ws.on("message", (data, isBinary) => {
        if (!isBinary && data.toString() === "bye") {
          return ws.close(4001)
        }
        ws.send(data, { binary: isBinary })
      })
    })
    await listen(app)

    relay = net.createServer((client) => {
      const server = net.connect(codeServer.port(), "127.0.0.1")
      for (const [from, to] of [
        [client, server],
        [server, client],
      ]) {
        sockets.add(from)
        from.on("data", (data) => {
          wire += data.toString("latin1")
          to.write(data)
        })
        from.on("close", () => to.destroy())
        from.on("error", () => to.destroy())
      }
    })
    base = `http://127.0.0.1:${await listen(relay)}/`
  })

  afterAll(async () => {
    process.env.PASSWORD = previousPassword
    relay.close()
    app.close()
    ;(app as any).closeAllConnections?.()
    await codeServer.dispose()
  })

  beforeEach(() => {
    wire = ""
  })

  it("should show nothing but the unlock page before the key exchange", async () => {
    for (const path of ["/", "/login", `${appPath()}/`, "/?folder=/home"]) {
      const response = await fetch(new URL(path, base), { headers: { Accept: "text/html" } })
      const page = await response.text()
      expect(page).toContain('id="unlock"')
      expect(page).not.toContain('name="password"')
    }
  })

  it("should refuse to log in without encryption", async () => {
    const body = new URLSearchParams({ password })
    const response = await fetch(`${base}login`, { method: "POST", body, redirect: "manual" })
    expect(response.status).toBe(403)
    expect(response.headers.get("set-cookie")).toBe(null)
    for (const path of ["/mint-key", `${appPath()}/`, "/_sealed"]) {
      expect((await fetch(new URL(path, base), { method: "POST" })).status).toBe(403)
    }
    const ws = new Websocket(`${base.replace("http", "ws")}proxy/1/`)
    await expect(new Promise((_, reject) => ws.on("error", reject))).rejects.toThrow("403")
  })

  it("should still serve public files and the health check", async () => {
    expect((await fetch(`${base}healthz`)).status).toBe(200)
    expect((await fetch(`${base}_static/src/browser/pages/unlock.css`)).status).toBe(200)
  })

  it("should log in and pass requests on without showing them", async () => {
    const channel = await newChannel()
    expect((await ask(channel, `${appPath()}/app`)).status).toBe(401)
    expect(await (await ask(channel, "/login")).text()).toContain('name="password"')
    expect((await login(channel, "wrong-guess")).status).toBe(200)
    expect((await login(channel)).status).toBe(302)

    const response = await ask(channel, `${appPath()}/hidden-path?q=1`, {
      method: "POST",
      body: "hidden body",
      headers: { "X-Custom": "hidden-header" },
    })
    expect(response.status).toBe(201)
    expect(response.headers.get("x-url")).toBe("/hidden-path?q=1")
    expect(await response.text()).toBe("POST hidden-header hidden body")

    expect(wire).toContain("X-Id")
    const session = "code-server-session"
    for (const word of [password, "wrong-guess", token, session, "hidden", "proxy", "chocolate", "/login"]) {
      expect(wire).not.toContain(word)
    }
  })

  it("should keep the logins of different keys apart", async () => {
    const channel = await newChannel()
    await login(channel)
    expect((await ask(channel, `${appPath()}/app`)).status).toBe(201)
    expect((await ask(await newChannel(), `${appPath()}/app`)).status).toBe(401)
    await ask(channel, "/logout")
    expect((await ask(channel, `${appPath()}/app`)).status).toBe(401)
  })

  it("should stream an answer and notice when it is cut off", async () => {
    const channel = await newChannel()
    await login(channel)
    const body = (await ask(channel, `${appPath()}/slow`)).body!.getReader()
    const started = Date.now()
    expect(new TextDecoder().decode((await body.read()).value)).toBe("first")
    expect(Date.now() - started).toBeLessThan(250)
    expect(new TextDecoder().decode((await body.read()).value)).toBe("last")
    expect((await body.read()).done).toBe(true)

    const cut = await ask(channel, `${appPath()}/slow`)
    sockets.forEach((socket) => socket.destroy())
    await expect(cut.text()).rejects.toThrow()
  })

  it("should pass web socket messages in order without showing them", async () => {
    const channel = await newChannel()
    await login(channel)
    wire = ""
    const ws = connect(channel, `${appPath()}/hidden-socket`)
    ws.binaryType = "arraybuffer"
    const got: any[] = []
    const large = new Uint8Array(300_000).fill(7)
    const closed = new Promise<CloseEvent>((resolve) => (ws.onclose = resolve))
    ws.onopen = () => {
      for (let i = 0; i < 100; i++) {
        ws.send(`hidden ${i}`)
      }
      ws.send(large)
      // The caller may reuse its buffer right away.
      large.fill(0)
      ws.send("bye")
    }
    ws.onmessage = ({ data }) => got.push(data)
    expect((await closed).code).toBe(4001)
    expect(got.shift()).toBe("welcome")
    expect(got.slice(0, 100)).toEqual(Array.from({ length: 100 }, (_, i) => `hidden ${i}`))
    expect(Buffer.from(got[100]).equals(Buffer.alloc(300_000, 7))).toBe(true)
    expect(wire).not.toContain("hidden")
    expect(wire).not.toContain("welcome")
  })

  it("should not open a web socket without a login", async () => {
    const ws = connect(await newChannel(), `${appPath()}/`)
    const opened = jest.fn()
    ws.onopen = opened
    expect((await new Promise<CloseEvent>((resolve) => (ws.onclose = resolve))).code).toBe(1006)
    expect(opened).not.toHaveBeenCalled()
  })

  it("should refuse keys without the token", async () => {
    const keys = await web.suite.kem.generateKeyPair()
    await expect(register(base, keys, "guess")).rejects.toThrow("refused")
    expect((await fetch(`${base}_sealed/key`, { method: "POST" })).status).toBe(403)
  })

  it("should refuse changed, repeated and old messages", async () => {
    const keys = await web.suite.kem.generateKeyPair()
    const session = await register(base, keys, token)
    const post = async (body: Uint8Array<ArrayBuffer>) =>
      (await fetch(`${base}_sealed`, { method: "POST", headers: { "X-Id": session.id }, body })).status
    const message = async (time: number, sender = keys) => {
      const peer = { engine: web, mine: sender, theirs: session.server, token }
      const head = JSON.stringify({ method: "GET", url: "/login", headers: [], time, size: 0 })
      const { point, sealed } = await start(peer, "request", utf8(session.id), utf8(`${head}\n`))
      return concat(point, length([sealed]), sealed)
    }
    const good = await message(Date.now())
    const changed = good.slice()
    changed[changed.length - 1] ^= 1
    expect(await post(changed)).toBe(403)
    expect(await post(good)).toBe(200)
    expect(await post(good)).toBe(403)
    expect(await post(await message(Date.now() - 10 * 60 * 1000))).toBe(403)
    // Having the token and the id is not enough without the private key.
    expect(await post(await message(Date.now(), await web.suite.kem.generateKeyPair()))).toBe(403)
    expect(await post(new Uint8Array([1, 2, 3]))).toBe(403)
  })

  it(
    "should pass large bodies on and refuse changed ones",
    async () => {
      const channel = await newChannel()
      await login(channel)
      const body = new Uint8Array(3 * PIECE + 5).map((_, i) => i % 251)
      for (const size of [0, PIECE, PIECE + 1, body.length]) {
        const sent = body.subarray(0, size)
        const response = await ask(channel, `${appPath()}/large`, { method: "POST", body: sent })
        expect(response.status).toBe(201)
        const got = Buffer.from(await response.arrayBuffer()).subarray("POST undefined ".length)
        expect(got.equals(sent)).toBe(true)
      }

      // Change what the browser sends, after it was sealed.
      const { fetch } = globalThis
      const sendChanged = async (change: (message: Uint8Array) => Uint8Array) => {
        finished = 0
        let status = 0
        globalThis.fetch = async (url, init) => {
          const response = await fetch(url, {
            ...init,
            body: init?.body && (change(init.body as Uint8Array) as BodyInit),
          })
          // Only a new key is asked for besides.
          status = String(url).endsWith("/key") ? status : response.status
          return response
        }
        try {
          await expect(ask(channel, `${appPath()}/large`, { method: "POST", body })).rejects.toThrow("403")
        } finally {
          globalThis.fetch = fetch
        }
        expect(status).toBe(403)
        // The app must never take a part for the whole.
        expect(finished).toBe(0)
      }
      await sendChanged((message) => {
        const changed = message.slice()
        changed[changed.length - 1] ^= 1
        return changed
      })
      await sendChanged((message) => message.slice(0, -26))
      // Swap two whole messages.
      await sendChanged((message) => {
        const at = (from: number) => from + 4 + new DataView(message.buffer).getUint32(from)
        const [a, b, c] = [at(POINT), at(at(POINT)), at(at(at(POINT)))]
        return concat(message.subarray(0, a), message.subarray(b, c), message.subarray(a, b), message.subarray(c))
      })
      expect((await ask(channel, `${appPath()}/after`)).status).toBe(201)
    },
    SLOW,
  )

  it(
    "should answer large uploads that nobody reads",
    async () => {
      const body = new Uint8Array(8 * PIECE)
      const stranger = await newChannel()
      for (let i = 0; i < 2; i++) {
        expect((await ask(stranger, `${appPath()}/large`, { method: "POST", body })).status).toBe(401)
      }
      const channel = await newChannel()
      await login(channel)
      for (let i = 0; i < 2; i++) {
        // The proxy sometimes only sees that the app hung up, also without encryption.
        expect([413, 500]).toContain((await ask(channel, `${appPath()}/early`, { method: "POST", body })).status)
        // Nothing listens there.
        expect((await ask(channel, "/proxy/1/", { method: "POST", body })).status).toBe(500)
      }
      expect((await ask(channel, `${appPath()}/after`)).status).toBe(201)
    },
    SLOW,
  )

  it("should pass large answers on", async () => {
    const channel = await newChannel()
    await login(channel)
    const got = Buffer.from(await (await ask(channel, `${appPath()}/big`)).arrayBuffer())
    expect(got.length).toBe(big.length)
    expect(got.equals(big)).toBe(true)
  })

  it(
    "should answer many requests at once and keep answers without a body",
    async () => {
      const channel = await newChannel()
      await login(channel)
      const answers = await Promise.all(
        Array.from({ length: 12 }, async (_, i) => (await ask(channel, `${appPath()}/${i}`)).headers.get("x-url")),
      )
      expect(answers).toEqual(Array.from({ length: 12 }, (_, i) => `/${i}`))
      const response = await ask(channel, `${appPath()}/empty`)
      expect(response.status).toBe(204)
      expect(response.body).toBe(null)
      const head = await ask(channel, `${appPath()}/head`, { method: "HEAD" })
      expect(head.status).toBe(201)
      expect(await head.text()).toBe("")
    },
    SLOW,
  )

  it("should register again when the server forgot the key", async () => {
    const other = (await web.suite.kem.generateKeyPair()).publicKey
    for (const change of [{ id: "forgotten" }, { server: other }, { skew: 60 * 60 * 1000 }]) {
      expect((await ask(await newChannel(change), "/login")).status).toBe(200)
    }
    const channel = await newChannel()
    await login(channel)
    ;(channel as any).session.id = "forgotten"
    const ws = connect(channel, `${appPath()}/`)
    await new Promise<Event>((resolve, reject) => {
      ws.onopen = resolve
      ws.onclose = reject
    })
    ws.close()
  })
})

describe("getToken", () => {
  const name = "encrypt-token"

  beforeAll(() => clean(name))

  it("should keep the token between runs", async () => {
    const dir = await tmpdir(name)
    const token = await getToken(dir)
    expect(token).toMatch(/^[0-9a-f]{64}$/)
    expect(await getToken(dir)).toBe(token)
    expect(await getToken(await tmpdir(name))).not.toBe(token)
  })
})

describe("isPublic", () => {
  it("should only let program files skip encryption", () => {
    const commit = "a".repeat(40)
    for (const path of [
      "/_static/out/x.js",
      "/healthz",
      `/stable-${commit}/static/out/x.js`,
      "/vscode/oss-dev/static/x",
    ]) {
      expect(isPublic(path)).toBe(true)
    }
    for (const path of [
      "/",
      "/login",
      "/_staticx",
      "/proxy/80/_static/x",
      `/stable-${commit}/vscode-remote-resource?path=/static/`,
      `/?x=/stable-${commit}/static/`,
    ]) {
      expect(isPublic(path)).toBe(false)
    }
  })
})
