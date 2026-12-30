import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core"

/**
 * The message encryption behind --encrypt, used by both the browser and the
 * server.  It is HPKE (RFC 9180) in the mode where each side proves that it has
 * its own private key and the token from the link that code-server prints.
 */
export const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
})

/** The length of a public key, which starts every sealed stream. */
export const POINT = 65

/** Close code that tells the browser to register its key again. */
export const RENEW = 4403

export interface Peer {
  mine: CryptoKeyPair
  theirs: CryptoKey
  token: string
}

export type Seal = (data: Uint8Array) => Promise<Uint8Array<ArrayBuffer>>

export interface RequestHead {
  method: string
  url: string
  headers: [string, string][]
  /** Server time in milliseconds, so that a recorded message expires. */
  time: number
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

const options = (peer: Peer, info: string) => ({
  info: utf8(`code-server ${info}`),
  psk: { id: utf8("code-server token"), key: utf8(peer.token) },
})

/**
 * Start a stream of sealed messages.  `context` ties the stream to something
 * both sides know, like the request that it answers.  Messages must be opened
 * in the order in which they were sealed.
 */
export const sealer = async (
  peer: Peer,
  info: string,
  context: Uint8Array,
): Promise<{ point: Uint8Array<ArrayBuffer>; seal: Seal }> => {
  const sender = await suite.createSenderContext({
    ...options(peer, info),
    recipientPublicKey: peer.theirs,
    senderKey: peer.mine,
  })
  return {
    point: new Uint8Array(sender.enc),
    seal: async (data) => new Uint8Array(await sender.seal(data, context)),
  }
}

/** Read a stream that `sealer` made.  Opening throws if anything was changed. */
export const opener = async (peer: Peer, info: string, context: Uint8Array, point: Uint8Array): Promise<Seal> => {
  const recipient = await suite.createRecipientContext({
    ...options(peer, info),
    recipientKey: peer.mine,
    senderPublicKey: peer.theirs,
    enc: point,
  })
  return async (data) => new Uint8Array(await recipient.open(data, context))
}

/** Proof that whoever registers a public key has the token. */
export const prove = async (token: string, point: Uint8Array): Promise<string> => {
  const key = await crypto.subtle.importKey("raw", utf8(token), { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
  return hex(new Uint8Array(await crypto.subtle.sign("HMAC", key, concat(point))))
}

/** Put the length in front so that the messages of a stream can be told apart. */
export const frame = (sealed: Uint8Array): Uint8Array<ArrayBuffer> => {
  const size = new Uint8Array(4)
  new DataView(size.buffer).setUint32(0, sealed.length)
  return concat(size, sealed)
}

/**
 * Files of code-server and VS Code themselves.  They are the same for everyone
 * and need no login, so they skip encryption and stay in the browser's cache.
 */
export const isPublic = (path: string): boolean =>
  /^\/(_sealed|_static|healthz)(\/|$)|^\/(vscode\/)?[a-z]+-(dev|[0-9a-f]{40})\/static\//.test(path.split("?", 1)[0])
