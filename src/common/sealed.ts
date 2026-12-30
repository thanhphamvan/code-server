import {
  Dhkem,
  DhkemPrimitives,
  EC_P_256,
  EcDhkemPrimitives,
  HkdfSha256Native,
  hmac,
  KemId,
  sha256,
  toUint8Array,
} from "@hpke/common"
import { Aes256Gcm, CipherSuite } from "@hpke/core"

/**
 * The message encryption behind --encrypt, used by both the browser and the
 * server.  It is HPKE (RFC 9180) in the mode where each side proves that it has
 * its own private key and the token from the link that code-server prints.
 *
 * Every request and web socket does one HPKE setup.  Its first message is sealed
 * by HPKE itself, and everything after that, in both directions, uses keys that
 * HPKE exports for this (RFC 9180, section 9.8).
 */

type Bytes = Uint8Array<ArrayBuffer>
type Input = ArrayBufferLike | ArrayBufferView
type Hmac = (key: Uint8Array, data: Uint8Array) => Uint8Array

/** Both take a message in parts, and give the result in parts, to save copies. */
export interface Cipher {
  seal(nonce: Bytes, parts: Uint8Array[]): Promise<Uint8Array[]>
  open(nonce: Bytes, parts: Uint8Array[]): Promise<Uint8Array[]>
}

/** What an engine brings along: the browser has Web Crypto, the server something faster. */
export interface Engine {
  suite: CipherSuite
  kdf: SyncHkdf
  cipher: (key: Bytes) => Promise<Cipher>
}

/**
 * HKDF without Web Crypto, which needs a trip to another thread for each of the
 * many tiny hashes of a setup.
 */
export class SyncHkdf extends HkdfSha256Native {
  /** HPKE derives three things from each secret, which all start with the same step. */
  private readonly extracted = new WeakMap<object, { ikm: unknown; prk: ArrayBuffer }>()

  public constructor(private readonly hmac: Hmac) {
    super()
  }

  public async extract(salt: Input, ikm: Input) {
    // An empty salt equals one of zeros since HMAC pads its key.  The result may
    // be a part of a larger buffer in Node, so copy it.
    return new Uint8Array(this.hmac(toUint8Array(salt), toUint8Array(ikm))).buffer
  }

  public async expand(prk: Input, info: Input, length: number) {
    if (length > this.hashSize) {
      throw new Error("Only one block is supported")
    }
    // The first block of HKDF-Expand, we never need more.
    const block = this.hmac(toUint8Array(prk), concat(toUint8Array(info), new Uint8Array([1])))
    return new Uint8Array(block.subarray(0, length)).buffer
  }

  public async extractAndExpand(salt: Input, ikm: Input, info: Input, length: number) {
    let found = this.extracted.get(salt)
    // An empty salt is a constant of the library, so it says nothing about the secret.
    if (found?.ikm !== ikm || salt.byteLength === 0) {
      found = { ikm, prk: await this.extract(salt, ikm) }
      if (salt.byteLength > 0) {
        this.extracted.set(salt, found)
      }
    }
    return this.expand(found.prk, info, length)
  }
}

class DhkemP256 extends Dhkem {
  public readonly id = KemId.DhkemP256HkdfSha256
  public readonly secretSize = 32
  public readonly encSize = POINT
  public readonly publicKeySize = POINT
  public readonly privateKeySize = 32
}

/** HPKE for P-256, HKDF-SHA256 and AES-256-GCM.  The KEM and the suite each need their own HKDF. */
export const createSuite = (hmac: Hmac, primitives: (kdf: SyncHkdf) => DhkemPrimitives): CipherSuite => {
  const kdf = new SyncHkdf(hmac)
  return new CipherSuite({
    kem: new DhkemP256(KemId.DhkemP256HkdfSha256, primitives(kdf), kdf),
    kdf: new SyncHkdf(hmac),
    aead: new Aes256Gcm(),
  })
}

/** The length of a public key, which starts every sealed stream. */
export const POINT = 65

/** Close code that tells the browser to register its key again. */
export const RENEW = 4403

/** The length of the random salt that starts every answer. */
export const SALT = 32

/** Longer messages are split so that they can be sealed, sent and opened side by side. */
export const PIECE = 256 * 1024

/** The most that the length in front of a message may say: a piece, the head of a request, and the tag. */
export const MAX_FRAME = PIECE + 1024 * 1024

export interface Peer {
  engine: Engine
  mine: CryptoKeyPair
  theirs: CryptoKey
  token: string
}

/** Seal the parts as one message. */
export type Seal = (...parts: Uint8Array[]) => Promise<Bytes>
export type Open = (...parts: Uint8Array[]) => Promise<Bytes>

export interface RequestHead {
  method: string
  url: string
  headers: [string, string][]
  /** Server time in milliseconds, so that a recorded message expires. */
  time: number
  /** Length of the whole body, so that a cut off one is noticed. */
  size: number
}

export interface ResponseHead {
  status: number
  headers: [string, string][]
}

export interface SocketHead {
  url: string
  protocols: string[]
  time: number
}

export const utf8 = (text: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(text)

export const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes)

export const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")

export const concat = (...parts: Uint8Array[]): Uint8Array<ArrayBuffer> => {
  const all = new Uint8Array(parts.reduce((size, part) => size + part.length, 0))
  let at = 0
  for (const part of parts) {
    all.set(part, at)
    at += part.length
  }
  return all
}

/** The overhead of a sealed message. */
export const TAG = 16

/** Like `concat`, but leaves a single part alone. */
export const join = (parts: Uint8Array[]): Bytes => (parts.length === 1 ? (parts[0] as Bytes) : concat(...parts))

const options = (peer: Peer, info: string) => ({
  info: utf8(`code-server ${info}`),
  psk: { id: utf8("code-server token"), key: utf8(peer.token) },
})

/** A stream of messages.  They must be opened in the order in which they were sealed. */
export interface Stream {
  seal: Seal
  open: Open
  /** Like `seal`, with the length in front. */
  sealFrame: Seal
  /** Like `open`, but leaves the result in parts. */
  openParts: (parts: Uint8Array[]) => Promise<Uint8Array[]>
}

/**
 * The messages after the first one.  They get their number when `seal` or `open`
 * is called, so there is no need to wait for one before starting the next.
 */
export interface Exchange {
  /** From whoever started. */
  up: () => Promise<Stream>
  /** Back to whoever started.  The salt is random and chosen by the side that seals. */
  down: (salt: Uint8Array) => Promise<Stream>
}

type Exporter = { export(context: ArrayBuffer, length: number): Promise<ArrayBuffer> }

const stream = async ({ engine }: Peer, hpke: Exporter, name: string, salt: Uint8Array): Promise<Stream> => {
  const secret = await hpke.export(utf8(`code-server ${name}`).buffer, 32)
  // The same steps as in Oblivious HTTP (RFC 9458, section 4.4).
  const prk = await engine.kdf.extract(salt, secret)
  const cipher = await engine.cipher(new Uint8Array(await engine.kdf.expand(prk, utf8("key"), 32)))
  const base = new Uint8Array(await engine.kdf.expand(prk, utf8("nonce"), 12))
  let count = 0
  // Never let two messages share a number: that would break AES-GCM.
  const next = (): Bytes => {
    const nonce = base.slice()
    const view = new DataView(nonce.buffer)
    view.setUint32(4, view.getUint32(4) ^ Math.floor(count / 2 ** 32))
    view.setUint32(8, view.getUint32(8) ^ (count >>> 0))
    count++
    return nonce
  }
  return {
    seal: async (...parts) => join(await cipher.seal(next(), parts)),
    open: async (...parts) => join(await cipher.open(next(), parts)),
    sealFrame: async (...parts) => {
      const sealed = await cipher.seal(next(), parts)
      return concat(length(sealed), ...sealed)
    },
    openParts: (parts) => cipher.open(next(), parts),
  }
}

const exchange = (peer: Peer, hpke: Exporter, point: Uint8Array): Exchange => {
  let up: Promise<Stream> | undefined
  return {
    // Always the same stream, because a second one would count from zero again.
    up: () => (up ??= stream(peer, hpke, "up", new Uint8Array())),
    down: (salt) => stream(peer, hpke, "down", concat(point, salt)),
  }
}

export type Start = (context: Uint8Array, first: Uint8Array) => Promise<Exchange & { point: Bytes; sealed: Bytes }>

/**
 * Get ready to start one exchange.  This is the slow part and needs nothing that
 * is particular to a message, so it can be done ahead of time.
 */
export const prepare = async (peer: Peer, info: string): Promise<Start> => {
  const sender = await peer.engine.suite.createSenderContext({
    ...options(peer, info),
    recipientPublicKey: peer.theirs,
    senderKey: peer.mine,
  })
  const point = new Uint8Array(sender.enc)
  return async (context, first) => ({
    ...exchange(peer, sender, point),
    point,
    sealed: new Uint8Array(await sender.seal(first, context)),
  })
}

/** Start an exchange.  `context` ties it to something that both sides know. */
export const start = async (peer: Peer, info: string, ...rest: Parameters<Start>): ReturnType<Start> =>
  (await prepare(peer, info))(...rest)

/** Open what `start` made.  This throws if anything was changed. */
export const accept = async (
  peer: Peer,
  info: string,
  context: Uint8Array,
  point: Uint8Array,
  sealed: Uint8Array,
): Promise<Exchange & { first: Bytes }> => {
  const recipient = await peer.engine.suite.createRecipientContext({
    ...options(peer, info),
    recipientKey: peer.mine,
    senderPublicKey: peer.theirs,
    enc: point,
  })
  return { ...exchange(peer, recipient, point), first: new Uint8Array(await recipient.open(sealed, context)) }
}

/** Cut bytes into pieces, without a copy. */
export function* split(bytes: Uint8Array): Generator<Uint8Array> {
  for (let at = 0; at < bytes.length; at += PIECE) {
    yield bytes.subarray(at, at + PIECE)
  }
}

/** Read exact amounts from something that yields bytes. */
export const reader = (next: () => Promise<{ done?: boolean; value?: Uint8Array }>) => {
  const parts: Uint8Array[] = []
  let have = 0
  const takeParts = async (size: number): Promise<Uint8Array[]> => {
    while (have < size) {
      const { done, value } = await next()
      if (done || !value) {
        throw new Error("The message was cut off")
      }
      parts.push(value)
      have += value.length
    }
    have -= size
    const taken: Uint8Array[] = []
    while (size > 0) {
      const part = parts[0].subarray(0, size)
      taken.push(part)
      size -= part.length
      if (part.length === parts[0].length) {
        parts.shift()
      } else {
        parts[0] = parts[0].subarray(part.length)
      }
    }
    return taken
  }
  const take = async (size: number): Promise<Uint8Array> => join(await takeParts(size))
  /** Read a message with its `length` in front. */
  const takeFrame = async (): Promise<Uint8Array[]> => {
    const size = await take(4)
    const length = new DataView(size.buffer, size.byteOffset).getUint32(0)
    if (length > MAX_FRAME) {
      throw new Error("The message is too long")
    }
    return takeParts(length)
  }
  return { take, takeFrame }
}

/** Proof that whoever registers a public key has the token. */
export const prove = async (token: string, point: Uint8Array): Promise<string> => {
  const key = await crypto.subtle.importKey("raw", utf8(token), { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
  return hex(new Uint8Array(await crypto.subtle.sign("HMAC", key, concat(point))))
}

/** Goes in front of a sealed message so that the messages of a stream can be told apart. */
export const length = (parts: Uint8Array[]): Bytes => {
  const size = new Uint8Array(4)
  new DataView(size.buffer).setUint32(
    0,
    parts.reduce((size, part) => size + part.length, 0),
  )
  return size
}

/**
 * Works in browsers, where private keys must stay inside of Web Crypto.
 *
 * This does not use the AES of @hpke/core for more than the first message: it
 * wipes the key while importing it, so messages sealed side by side could end up
 * with a key of zeros.
 */
export const web: Engine = {
  suite: createSuite(
    (key, data) => hmac(sha256, key, data),
    (kdf) => new EcDhkemPrimitives(EC_P_256, kdf),
  ),
  kdf: new SyncHkdf((key, data) => hmac(sha256, key, data)),
  cipher: async (raw) => {
    const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"])
    return {
      seal: async (iv, parts) => [
        new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, join(parts))),
      ],
      open: async (iv, parts) => [
        new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, join(parts))),
      ],
    }
  },
}

/**
 * Files of code-server and VS Code themselves.  They are the same for everyone
 * and need no login, so they skip encryption and stay in the browser's cache.
 */
export const isPublic = (path: string): boolean =>
  /^\/(_sealed|_static|healthz)(\/|$)|^\/(vscode\/)?[a-z]+-(dev|[0-9a-f]{40})\/static\//.test(path.split("?", 1)[0])
