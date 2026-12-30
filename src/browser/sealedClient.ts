import * as sealed from "../common/sealed"

/** How many messages of an answer to open side by side. */
const AHEAD = 4

export interface Session {
  keys: CryptoKeyPair
  token: string
  id: string
  server: CryptoKey
  /** Server time minus browser time. */
  skew: number
}

export class RefusedError extends Error {}

/** Hand our public key to the server and get an id and its public key. */
export const register = async (base: string, keys: CryptoKeyPair, token: string): Promise<Session> => {
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey))
  const response = await fetch(`${base}_sealed/key`, {
    method: "POST",
    headers: { "X-Key": sealed.hex(point), "X-Proof": await sealed.prove(token, point) },
  })
  const id = response.headers.get("X-Id")
  if (!response.ok || !id) {
    throw new RefusedError(
      "code-server refused the key. Open the link that it printed at the start, with the part after #.",
    )
  }
  return {
    keys,
    token,
    id,
    server: await sealed.web.suite.kem.deserializePublicKey(await response.arrayBuffer()),
    skew: Number(response.headers.get("X-Time")) - Date.now(),
  }
}

/**
 * Sends sealed messages for the server at `base`, an absolute URL that ends in a
 * slash.  A server that restarted has forgotten us, so then register again.
 */
export class Channel {
  private renewing?: Promise<Session>
  /** The next request can start right away with this. */
  private ready?: { session: Session; start: Promise<sealed.Start> }

  public constructor(
    private readonly base: string,
    private session: Session,
    private readonly save: (session: Session) => Promise<void> = async () => undefined,
  ) {}

  private renew(): Promise<Session> {
    this.renewing ??= register(this.base, this.session.keys, this.session.token)
      .then(async (session) => {
        this.session = session
        await this.save(session)
        return session
      })
      .finally(() => (this.renewing = undefined))
    return this.renewing
  }

  private peer(session: Session): sealed.Peer {
    return { engine: sealed.web, mine: session.keys, theirs: session.server, token: session.token }
  }

  /** Get ready for a request, and use each preparation only once. */
  private prepare(session: Session): Promise<sealed.Start> {
    const ready = this.ready
    this.ready = undefined
    return ready?.session === session ? ready.start : sealed.prepare(this.peer(session), "request")
  }

  /** Prepare the next request while the server works on this one. */
  private prepareNext(session: Session): void {
    if (this.ready?.session !== session) {
      const start = sealed.prepare(this.peer(session), "request")
      // Whoever uses it sees the error.
      start.catch(() => undefined)
      this.ready = { session, start }
    }
  }

  /** Like `fetch` for a path on the server, which starts with a slash. */
  public async fetch(url: string, request: Request): Promise<Response> {
    const body = new Uint8Array(await request.arrayBuffer())
    const headers = Array.from(request.headers)
    if (request.referrer.startsWith("http")) {
      headers.push(["referer", request.referrer])
    }
    const post = async (session: Session) => {
      const begin = await this.prepare(session)
      const time = Date.now() + session.skew
      const head: sealed.RequestHead = { method: request.method, url, headers, time, size: body.length }
      const first = sealed.concat(sealed.utf8(JSON.stringify(head) + "\n"), body.subarray(0, sealed.PIECE))
      const asked = await begin(sealed.utf8(session.id), first)
      const rest = body.subarray(sealed.PIECE)
      const count = Math.ceil(rest.length / sealed.PIECE)
      const start = sealed.concat(asked.point, sealed.length([asked.sealed]), asked.sealed)
      const message = new Uint8Array(start.length + rest.length + count * (4 + sealed.TAG))
      message.set(start)
      if (count > 0) {
        const { sealFrame } = await asked.up()
        // Every piece has its place, so it can be put there as soon as it is done.
        const place = async (piece: Uint8Array, i: number) =>
          message.set(await sealFrame(piece), start.length + i * (4 + sealed.PIECE + sealed.TAG))
        await Promise.all(Array.from(sealed.split(rest), place))
      }
      const sent = fetch(`${this.base}_sealed`, {
        method: "POST",
        headers: { "X-Id": session.id, "Content-Type": "application/octet-stream" },
        body: message,
        signal: request.signal,
      })
      this.prepareNext(session)
      return { response: await sent, down: asked.down }
    }
    let answer = await post(this.session)
    if (answer.response.status === 403) {
      answer = await post(await this.renew())
    }
    if (!answer.response.ok || !answer.response.body) {
      throw new Error(`The gateway of code-server answered ${answer.response.status}`)
    }
    const source = answer.response.body.getReader()
    const { take, takeFrame } = sealed.reader(() => source.read())
    const { open } = await answer.down(await take(sealed.SALT))
    let lastTaken: Promise<unknown> = Promise.resolve()
    const next = (): Promise<Uint8Array<ArrayBuffer>> => {
      // Messages are taken one by one, but opening one does not hold up the next.
      const taken = lastTaken.then(takeFrame)
      lastTaken = taken
      const plain = taken.then((parts) => open(...parts))
      // Whoever waits for it sees the error, and nobody waits for more than the last one.
      plain.catch(() => undefined)
      return plain
    }
    // The first byte of a message says whether it is the last one.
    const first = await next()
    const end = first.indexOf(10)
    const head: sealed.ResponseHead = JSON.parse(sealed.text(first.subarray(1, end)))
    const ahead: Promise<Uint8Array<ArrayBuffer>>[] = []
    let isLast = first[0] === 1
    const content = new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(controller) {
        if (first.length > end + 1) {
          controller.enqueue(first.subarray(end + 1))
        }
        if (isLast) {
          controller.close()
        }
      },
      async pull(controller) {
        // An empty message must not end up as an empty chunk, so go on until there is something to show.
        for (let shown = false; !shown && !isLast;) {
          while (ahead.length < AHEAD) {
            ahead.push(next())
          }
          const plain = await ahead.shift()!
          isLast = plain[0] === 1
          if (plain.length > 1) {
            controller.enqueue(plain.subarray(1))
            shown = true
          }
        }
        if (isLast) {
          controller.close()
        }
      },
      cancel: () => source.cancel(),
    })
    return new Response([204, 205, 304].includes(head.status) ? null : content, head)
  }

  /** Open a web socket.  Returns the raw socket, which now only carries sealed messages. */
  public async connect(native: typeof WebSocket, url: string, protocols: string[]): Promise<SealedLink> {
    try {
      return await this.greet(native, this.session, url, protocols)
    } catch (error) {
      if (!(error instanceof RefusedError)) {
        throw error
      }
      return this.greet(native, await this.renew(), url, protocols)
    }
  }

  private async greet(
    native: typeof WebSocket,
    session: Session,
    url: string,
    protocols: string[],
  ): Promise<SealedLink> {
    const head: sealed.SocketHead = { url, protocols, time: Date.now() + session.skew }
    const greeting = sealed.utf8(JSON.stringify(head))
    const asked = await sealed.start(this.peer(session), "socket", sealed.utf8(session.id), greeting)
    const hello = sealed.concat(asked.point, asked.sealed)
    const { seal } = await asked.up()
    const socket = new native(`${this.base.replace(/^http/, "ws")}_sealed?id=${session.id}`)
    socket.binaryType = "arraybuffer"
    // Messages that arrive before the caller listens must not get lost.
    const early: MessageEvent[] = []
    const first = await new Promise<Uint8Array>((resolve, reject) => {
      socket.onopen = () => socket.send(hello)
      socket.onmessage = (event) => {
        socket.onmessage = (event) => early.push(event)
        resolve(new Uint8Array(event.data))
      }
      socket.onclose = ({ code }) =>
        reject(code === sealed.RENEW ? new RefusedError() : new Error(`closed with ${code}`))
    })
    const { open } = await asked.down(first.subarray(0, sealed.SALT))
    const { protocol } = JSON.parse(sealed.text(await open(first.subarray(sealed.SALT))))
    return { socket, protocol, seal, open, early }
  }
}

export interface SealedLink {
  socket: WebSocket
  protocol: string
  seal: sealed.Seal
  open: sealed.Open
  early: MessageEvent[]
}

/** Stands in for `WebSocket` and seals every message. */
export class SealedWebSocket extends EventTarget {
  public static readonly CONNECTING = 0
  public static readonly OPEN = 1
  public static readonly CLOSING = 2
  public static readonly CLOSED = 3
  public readonly CONNECTING = 0
  public readonly OPEN = 1
  public readonly CLOSING = 2
  public readonly CLOSED = 3

  public onopen: ((event: Event) => void) | null = null
  public onmessage: ((event: MessageEvent) => void) | null = null
  public onerror: ((event: Event) => void) | null = null
  public onclose: ((event: CloseEvent) => void) | null = null
  public binaryType: BinaryType = "blob"
  public readyState = 0
  public protocol = ""
  public readonly extensions = ""

  private link?: SealedLink
  private waiting = 0
  /** Both directions must keep their order while messages are sealed. */
  private lastSealed: Promise<unknown> = Promise.resolve()
  private lastUp = Promise.resolve()
  private lastDown = Promise.resolve()

  public constructor(
    native: typeof WebSocket,
    channel: Promise<Channel>,
    public readonly url: string,
    path: string,
    protocols: string[],
  ) {
    super()
    channel
      .then((channel) => channel.connect(native, path, protocols))
      .then((link) => this.start(link))
      .catch(() => this.fail())
  }

  public get bufferedAmount(): number {
    return this.waiting + (this.link?.socket.bufferedAmount || 0)
  }

  public send(data: string | ArrayBufferLike | Blob | ArrayBufferView): void {
    if (this.readyState === this.CONNECTING) {
      throw new DOMException("Still in CONNECTING state", "InvalidStateError")
    }
    if (this.readyState !== this.OPEN) {
      return
    }
    // Copy now since the caller may reuse the buffer.
    const plain =
      typeof data === "string"
        ? sealed.concat(new Uint8Array([0]), sealed.utf8(data))
        : data instanceof Blob
          ? data.arrayBuffer().then((buffer) => sealed.concat(new Uint8Array([1]), new Uint8Array(buffer)))
          : ArrayBuffer.isView(data)
            ? sealed.concat(new Uint8Array([1]), new Uint8Array(data.buffer, data.byteOffset, data.byteLength))
            : sealed.concat(new Uint8Array([1]), new Uint8Array(data))
    const size = typeof data === "string" ? data.length : data instanceof Blob ? data.size : data.byteLength
    this.waiting += size
    // Sealing must start in order, but one message need not wait until another is done.
    const started = this.lastSealed.then(() => plain).then((plain) => [this.link!.seal(plain)])
    this.lastSealed = started
    const before = this.lastUp
    this.lastUp = started
      .then(async ([message]) => {
        const [ready] = await Promise.all([message, before])
        this.link!.socket.send(ready)
      })
      .catch(() => this.fail())
      .finally(() => (this.waiting -= size))
  }

  public close(code?: number): void {
    if (this.readyState >= this.CLOSING) {
      return
    }
    this.readyState = this.CLOSING
    // The reason is left out because it would travel in the clear.
    this.lastUp.then(() => (this.link ? this.link.socket.close(code) : this.end(1006)))
  }

  private start(link: SealedLink): void {
    this.link = link
    if (this.readyState !== this.CONNECTING) {
      return link.socket.close()
    }
    this.readyState = this.OPEN
    this.protocol = link.protocol
    this.emit(new Event("open"))
    const receive = ({ data }: MessageEvent) => {
      const opened = link.open(new Uint8Array(data))
      opened.catch(() => undefined)
      this.lastDown = this.lastDown
        .then(async () => {
          const plain = await opened
          const shown =
            plain[0] === 0
              ? sealed.text(plain.subarray(1))
              : this.binaryType === "blob"
                ? new Blob([plain.subarray(1)])
                : plain.slice(1).buffer
          if (this.readyState === this.OPEN) {
            this.emit(new MessageEvent("message", { data: shown, origin: new URL(this.url).origin }))
          }
        })
        .catch(() => this.fail())
    }
    link.early.forEach(receive)
    link.socket.onmessage = receive
    link.socket.onclose = ({ code }) => this.lastDown.then(() => this.end(code))
    if (link.socket.readyState === this.CLOSED) {
      this.lastDown.then(() => this.end(1006))
    }
  }

  /** Something could not be opened, so nothing after it can be trusted. */
  private fail(): void {
    if (this.readyState !== this.CLOSED) {
      this.emit(new Event("error"))
      this.link?.socket.close()
      this.end(1006)
    }
  }

  private end(code: number): void {
    if (this.readyState !== this.CLOSED) {
      this.readyState = this.CLOSED
      this.emit(new CloseEvent("close", { code, wasClean: code !== 1006 }))
    }
  }

  private emit(event: Event): void {
    this.dispatchEvent(event)
    ;(this as any)[`on${event.type}`]?.(event)
  }
}
