import * as sealed from "../common/sealed"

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
    server: await sealed.suite.kem.deserializePublicKey(await response.arrayBuffer()),
    skew: Number(response.headers.get("X-Time")) - Date.now(),
  }
}

/**
 * Sends sealed messages for the server at `base`, an absolute URL that ends in a
 * slash.  A server that restarted has forgotten us, so then register again.
 */
export class Channel {
  private renewing?: Promise<Session>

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
    return { mine: session.keys, theirs: session.server, token: session.token }
  }

  /** Like `fetch` for a path on the server, which starts with a slash. */
  public async fetch(url: string, request: Request): Promise<Response> {
    const body = new Uint8Array(await request.arrayBuffer())
    const headers = Array.from(request.headers)
    if (request.referrer.startsWith("http")) {
      headers.push(["referer", request.referrer])
    }
    const post = async (session: Session) => {
      const head: sealed.RequestHead = { method: request.method, url, headers, time: Date.now() + session.skew }
      const asked = await sealed.sealer(this.peer(session), "request", sealed.utf8(session.id))
      const plain = sealed.concat(sealed.utf8(JSON.stringify(head) + "\n"), body)
      const response = await fetch(`${this.base}_sealed`, {
        method: "POST",
        headers: { "X-Id": session.id, "Content-Type": "application/octet-stream" },
        body: sealed.concat(asked.point, await asked.seal(plain)),
        signal: request.signal,
      })
      return { response, session, point: asked.point }
    }
    let answer = await post(this.session)
    if (answer.response.status === 403) {
      answer = await post(await this.renew())
    }
    if (!answer.response.ok || !answer.response.body) {
      throw new Error(`The gateway of code-server answered ${answer.response.status}`)
    }
    const take = reader(answer.response.body)
    const open = await sealed.opener(this.peer(answer.session), "response", answer.point, await take(sealed.POINT))
    const next = async () => {
      const size = await take(4)
      return open(await take(new DataView(size.buffer, size.byteOffset).getUint32(0)))
    }
    const head: sealed.ResponseHead = JSON.parse(sealed.text(await next()))
    const content = new ReadableStream<Uint8Array<ArrayBuffer>>({
      async pull(controller) {
        const data = await next()
        if (data.length === 0) {
          controller.close()
        } else {
          controller.enqueue(data)
        }
      },
      cancel: () => take.cancel(),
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
    const up = await sealed.sealer(this.peer(session), "socket up", sealed.utf8(session.id))
    const hello = sealed.concat(up.point, await up.seal(sealed.utf8(JSON.stringify(head))))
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
    const point = first.slice(0, sealed.POINT)
    const open = await sealed.opener(this.peer(session), "socket down", up.point, point)
    const { protocol } = JSON.parse(sealed.text(await open(first.slice(sealed.POINT))))
    return { socket, protocol, seal: up.seal, open, early }
  }
}

export interface SealedLink {
  socket: WebSocket
  protocol: string
  seal: sealed.Seal
  open: sealed.Seal
  early: MessageEvent[]
}

/** Read exact amounts from a stream. */
const reader = (stream: ReadableStream<Uint8Array>) => {
  const source = stream.getReader()
  let parts: Uint8Array[] = []
  let have = 0
  const take = async (size: number): Promise<Uint8Array> => {
    while (have < size) {
      const { done, value } = await source.read()
      if (done) {
        throw new Error("The answer was cut off")
      }
      parts.push(value)
      have += value.length
    }
    const all = parts.length === 1 ? parts[0] : sealed.concat(...parts)
    parts = [all.subarray(size)]
    have -= size
    return all.subarray(0, size)
  }
  return Object.assign(take, { cancel: () => source.cancel() })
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
    this.lastUp = this.lastUp
      .then(async () => this.link!.socket.send(await this.link!.seal(await plain)))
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
      this.lastDown = this.lastDown
        .then(async () => {
          const plain = await link.open(new Uint8Array(data))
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
