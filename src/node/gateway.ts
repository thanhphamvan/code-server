import { logger } from "@coder/logger"
import compression from "compression"
import { Cookies, parseCookie, parseSetCookie, stringifyCookie } from "cookie"
import * as crypto from "crypto"
import express from "express"
import { promises as fs } from "fs"
import * as http from "http"
import * as os from "os"
import * as path from "path"
import * as stream from "stream"
import { pipeline } from "stream/promises"
import * as tls from "tls"
import Websocket from "ws"
import { HttpCode } from "../common/http"
import * as sealed from "../common/sealed"
import { generateUuid, logError } from "../common/util"
import { DefaultedArgs } from "./cli"
import { rootPath, vsRootPath } from "./constants"
import { replaceTemplates } from "./http"

/** How long a sealed message stays valid. */
const MAX_AGE = 5 * 60 * 1000
/** shortcut: a sealed request is held in memory whole, stream it if someone needs larger uploads. */
const MAX_BODY = 100 * 1024 * 1024
/** Read no further from a web socket while this many messages wait. */
const MAX_WAITING = 32

/** These describe the sealed request itself, not the one inside. */
const OUTER_HEADERS =
  /^(accept|accept-encoding|connection|content-.*|cookie|expect|keep-alive|referer|sec-.*|te|transfer-encoding|upgrade|x-id)$/

interface Client {
  key: CryptoKey
  /**
   * shortcut: cookies are kept by name only, like one site would share them.
   * Match the path too if proxied apps ever clash.
   */
  cookies: Cookies
}

/**
 * Get the token that is part of the link, creating it on the first run.  It is
 * kept so that a bookmarked page still works after a restart.
 */
export const getToken = async (dir: string): Promise<string> => {
  const file = path.join(dir, "encrypt-token")
  const token = await fs.readFile(file, "utf8").catch((error) => {
    if (error.code !== "ENOENT") {
      throw error
    }
    return ""
  })
  if (token.trim()) {
    return token.trim()
  }
  const created = crypto.randomBytes(32).toString("hex")
  await fs.mkdir(dir, { recursive: true })
  await fs.writeFile(file, created, { mode: 0o600 })
  return created
}

/**
 * Stands in front of code-server when --encrypt is used.  It answers the key
 * exchange, opens sealed messages, and passes them to the usual server, which
 * listens on a private socket.  Everything else gets the page that asks for the
 * key, so not even the login page is reachable without encryption.
 */
export class Gateway {
  public readonly router = express()
  private readonly keychain = new Map<string, Client>()
  private readonly seen = new Map<string, number>()
  private readonly wss = new Websocket.Server({ noServer: true, perMessageDeflate: false })

  public static async create(args: DefaultedArgs): Promise<Gateway> {
    const socket =
      os.platform() === "win32"
        ? `\\\\.\\pipe\\code-server-${generateUuid()}`
        : path.join(await fs.mkdtemp(path.join(os.tmpdir(), "code-server-")), "gateway.sock")
    return new Gateway(args, socket, await getToken(args["user-data-dir"]), await sealed.suite.kem.generateKeyPair())
  }

  private constructor(
    private readonly args: DefaultedArgs,
    /** Where the usual server must listen. */
    public readonly socket: string,
    public readonly token: string,
    private readonly keys: CryptoKeyPair,
  ) {
    this.router.disable("x-powered-by")
    this.router.use((req, res, next) => {
      if (args.cert && !(req.socket as tls.TLSSocket).encrypted) {
        return res.redirect(`https://${req.headers.host}${req.originalUrl}`)
      }
      next()
    })
    this.router.post("/_sealed/key", this.register)
    this.router.post(
      "/_sealed",
      this.known,
      express.raw({ type: () => true, limit: MAX_BODY, inflate: false }),
      this.request,
    )
    // The browser asks for this file by the name that VS Code registers.
    this.router.get("/_static/out/browser/serviceWorker.js", (_, res) => {
      res.set("Service-Worker-Allowed", "/")
      res.sendFile(path.join(rootPath, "out/browser/bundle/sealedWorker.js"), { dotfiles: "allow" })
    })
    this.router.get(/^\/(_static|healthz|robots\.txt)(\/|$)/, this.forward)
    this.router.use(
      /^\/(vscode\/)?[a-z]+-(dev|[0-9a-f]{40})\/static/,
      compression(),
      express.static(vsRootPath, { maxAge: "1y", fallthrough: false }),
    )
    this.router.use(this.refuse)
    const failed: express.ErrorRequestHandler = (error, _req, res, _next) => {
      logger.debug(`gateway failed: ${error}`)
      res.status(error.status || 502).json({ error: "The request failed" })
    }
    this.router.use(failed)
  }

  /** Handle the sealed web sockets of a server. */
  public handleUpgrade(server: http.Server): void {
    server.on("upgrade", (req, socket, head) => {
      const url = new URL(req.url || "/", "http://localhost")
      if (url.pathname !== "/_sealed") {
        socket.end("HTTP/1.1 403 Forbidden\r\n\r\n")
        return
      }
      this.wss.handleUpgrade(req, socket, head, (ws) => {
        const id = url.searchParams.get("id") || ""
        this.connect(req, ws, id).catch((error) => {
          logError(logger, "sealed web socket", error)
          ws.close(1011)
        })
      })
    })
  }

  public async dispose(): Promise<void> {
    this.wss.clients.forEach((ws) => ws.terminate())
    if (os.platform() !== "win32") {
      await fs.rm(path.dirname(this.socket), { force: true, recursive: true })
    }
  }

  /** Pass a request on as it is. */
  private forward: express.RequestHandler = (req, res, next) => {
    const { method, headers } = req
    const inner = http.request({ socketPath: this.socket, method, path: req.originalUrl, headers }, (response) => {
      res.writeHead(response.statusCode || 500, response.headers)
      stream.pipeline(response, res, () => undefined)
    })
    inner.on("error", next)
    inner.end()
  }

  private refuse: express.RequestHandler = async (req, res) => {
    res.set("Cache-Control", "no-store")
    if (req.method === "GET" && req.headers.accept?.includes("text/html")) {
      const page = await fs.readFile(path.join(rootPath, "src/browser/pages/unlock.html"), "utf8")
      res.type("html").send(replaceTemplates(req, page).replace(/{{APP_NAME}}/g, this.args["app-name"]))
    } else {
      res.status(HttpCode.Forbidden).json({ error: "This server takes encrypted messages only" })
    }
  }

  /** Take the public key of a browser and answer with an id and our own key. */
  private register: express.RequestHandler = async (req, res) => {
    const point = Buffer.from(String(req.headers["x-key"]), "hex")
    const proof = Buffer.from(String(req.headers["x-proof"]), "hex")
    const wanted = Buffer.from(await sealed.prove(this.token, point), "hex")
    if (proof.length !== wanted.length || !crypto.timingSafeEqual(proof, wanted)) {
      return void res.status(HttpCode.Forbidden).json({ error: "The token of the link is wrong" })
    }
    const key = await sealed.suite.kem.deserializePublicKey(point).catch(() => undefined)
    if (!key) {
      return void res.status(HttpCode.BadRequest).json({ error: "This is not a P-256 public key" })
    }
    const id = crypto.createHash("sha256").update(point).digest("hex")
    this.keychain.set(id, { key, cookies: this.keychain.get(id)?.cookies || {} })
    res.set({ "X-Id": id, "X-Time": String(Date.now()), "Cache-Control": "no-store" })
    res
      .type("application/octet-stream")
      .send(Buffer.from(await sealed.suite.kem.serializePublicKey(this.keys.publicKey)))
  }

  /** Throw unless the message is recent and was not used before. */
  private useOnce(point: Uint8Array, time: number): void {
    const now = Date.now()
    if (!(Math.abs(now - time) < MAX_AGE)) {
      throw new Error("the message expired")
    }
    const key = sealed.hex(point)
    if (this.seen.has(key)) {
      throw new Error("the message was sent before")
    }
    this.seen.set(key, now)
    for (const [old, at] of this.seen) {
      if (now - at < 2 * MAX_AGE) {
        break
      }
      this.seen.delete(old)
    }
  }

  private headers(req: http.IncomingMessage, client: Client): Record<string, string> {
    const headers: Record<string, string> = { "accept-encoding": "identity" }
    for (const [name, value] of Object.entries(req.headers)) {
      if (value !== undefined && !OUTER_HEADERS.test(name)) {
        headers[name] = String(value)
      }
    }
    headers["x-forwarded-for"] = [req.headers["x-forwarded-for"], req.socket.remoteAddress].filter(Boolean).join(", ")
    const cookies = { ...parseCookie(req.headers.cookie || ""), ...client.cookies }
    if (Object.keys(cookies).length > 0) {
      headers.cookie = stringifyCookie(cookies)
    }
    return headers
  }

  /** Keep cookies here since the login cookie must not travel in a header. */
  private keepCookies(client: Client, found: string[] = []): void {
    for (const raw of found) {
      const { name, value, maxAge, expires } = parseSetCookie(raw)
      if ((maxAge !== undefined && maxAge <= 0) || (expires && expires.getTime() <= Date.now())) {
        delete client.cookies[name]
      } else {
        client.cookies[name] = value
      }
    }
  }

  /** Check the id first so that a stranger cannot make us read a large body. */
  private known: express.RequestHandler = (req, res, next) => {
    if (!this.keychain.has(String(req.headers["x-id"]))) {
      return void res.status(HttpCode.Forbidden).json({ error: "Unknown id" })
    }
    next()
  }

  private request: express.RequestHandler = async (req, res, next) => {
    const id = String(req.headers["x-id"])
    const client = this.keychain.get(id)!
    const peer = { mine: this.keys, theirs: client.key, token: this.token }
    const message = Buffer.from(req.body)
    const point = message.subarray(0, sealed.POINT)
    let head: sealed.RequestHead
    let body: Uint8Array
    try {
      const open = await sealed.opener(peer, "request", sealed.utf8(id), point)
      const plain = await open(message.subarray(sealed.POINT))
      const end = plain.indexOf(10)
      head = JSON.parse(sealed.text(plain.subarray(0, end)))
      body = plain.subarray(end + 1)
      this.useOnce(point, head.time)
    } catch (error) {
      logger.debug(`refused a sealed request: ${error}`)
      return void res.status(HttpCode.Forbidden).json({ error: "Could not open the message" })
    }

    const headers = { ...this.headers(req, client), ...Object.fromEntries(head.headers) }
    if (head.method === "GET" || head.method === "HEAD") {
      delete headers.origin
    } else {
      headers["content-length"] = String(body.length)
    }
    const inner = http.request({ socketPath: this.socket, method: head.method, path: head.url, headers })
    res.on("close", () => inner.destroy())
    inner.on("error", (error) => (res.headersSent ? res.destroy() : next(error)))
    inner.on("response", async (response) => {
      try {
        const { "set-cookie": cookies, ...rest } = response.headers
        this.keepCookies(client, cookies)
        const found: sealed.ResponseHead = {
          status: response.statusCode || 500,
          headers: Object.entries(rest).map(([name, value]) => [name, String(value)]),
        }
        const { point: answer, seal } = await sealed.sealer(peer, "response", point)
        const messages = async function* () {
          yield answer
          yield sealed.frame(await seal(sealed.utf8(JSON.stringify(found))))
          for await (const chunk of response) {
            yield sealed.frame(await seal(chunk))
          }
          // An empty message marks the end so that a cut off answer is noticed.
          yield sealed.frame(await seal(new Uint8Array()))
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream", "Cache-Control": "no-store" })
        await pipeline(messages, res)
      } catch (error) {
        logger.debug(`sealed response ended early: ${error}`)
        response.destroy()
        res.destroy()
      }
    })
    inner.end(body)
  }

  private async connect(req: http.IncomingMessage, outer: Websocket, id: string): Promise<void> {
    const client = this.keychain.get(id)
    if (!client) {
      return outer.close(sealed.RENEW)
    }
    const peer = { mine: this.keys, theirs: client.key, token: this.token }
    let open: sealed.Seal | undefined
    let inner: Websocket | undefined

    relay(outer, async (data) => {
      if (inner && open) {
        const plain = await open(data)
        return send(inner, plain.subarray(1), plain[0] === 1)
      }
      const point = data.subarray(0, sealed.POINT)
      let head: sealed.SocketHead
      try {
        open = await sealed.opener(peer, "socket up", sealed.utf8(id), point)
        head = JSON.parse(sealed.text(await open(data.subarray(sealed.POINT))))
        this.useOnce(point, head.time)
      } catch (error) {
        logger.debug(`refused a sealed web socket: ${error}`)
        return outer.close(sealed.RENEW)
      }
      const down = await sealed.sealer(peer, "socket down", point)
      const target = new Websocket(`ws+unix:${this.socket}:${head.url}`, head.protocols, {
        headers: this.headers(req, client),
        perMessageDeflate: false,
      })
      const greeted = new Promise<void>((resolve, reject) => {
        target.once("open", resolve)
        target.once("error", reject)
      }).then(async () => {
        const hello = await down.seal(sealed.utf8(JSON.stringify({ protocol: target.protocol })))
        await send(outer, sealed.concat(down.point, hello), true)
      })
      relay(
        target,
        async (data, binary) => {
          await greeted
          await send(outer, await down.seal(sealed.concat(new Uint8Array([binary ? 1 : 0]), data)), true)
        },
        (code) => close(outer, code),
      )
      await greeted
      inner = target
    })
    outer.on("close", (code) => inner && close(inner, code))
  }
}

const send = (ws: Websocket, data: Uint8Array, binary: boolean): Promise<void> =>
  new Promise((resolve, reject) => ws.send(data, { binary }, (error) => (error ? reject(error) : resolve())))

const close = (ws: Websocket, code: number): void => {
  const allowed = (code >= 1000 && code <= 1014 && ![1004, 1005, 1006].includes(code)) || (code >= 3000 && code <= 4999)
  ws.close(allowed ? code : undefined)
}

/**
 * Handle the messages of a web socket one by one and in order, and stop reading
 * while too many wait.  `closed` runs after the last message.
 */
const relay = (
  ws: Websocket,
  handle: (data: Buffer, binary: boolean) => Promise<void>,
  closed?: (code: number) => void,
): void => {
  let last = Promise.resolve()
  let waiting = 0
  ws.on("message", (data, binary) => {
    if (++waiting === MAX_WAITING) {
      ws.pause()
    }
    last = last
      .then(() => handle(data as Buffer, binary))
      .catch((error) => {
        logger.debug(`sealed web socket failed: ${error}`)
        ws.terminate()
      })
      .then(() => {
        if (--waiting === 0) {
          ws.resume()
        }
      })
  })
  ws.on("error", (error) => logger.debug(`web socket failed: ${error}`))
  ws.on("close", (code) => last.then(() => closed?.(code)))
}
