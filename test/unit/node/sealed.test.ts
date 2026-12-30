/**
 * @jest-environment ./test/utils/webEnvironment.js
 */
import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core"
import { accept, concat, Engine, Peer, reader, start, utf8, web } from "../../../src/common/sealed"
import { native, rememberKey } from "../../../src/node/sealedNative"

const token = "ab".repeat(32)
const context = utf8("context")
const raw = async (key: CryptoKey) => new Uint8Array(await crypto.subtle.exportKey("raw", key))

/** The library as it comes, to check that our faster parts still are HPKE. */
const plain = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() })

const peers = async (engine: Engine = web): Promise<{ browser: Peer; server: Peer }> => {
  const mine = await web.suite.kem.generateKeyPair()
  const theirs = await native.suite.kem.generateKeyPair()
  const point = await native.suite.kem.serializePublicKey(theirs.publicKey)
  return {
    browser: { engine, mine, theirs: await web.suite.kem.deserializePublicKey(point), token },
    server: { engine: native, mine: theirs, theirs: rememberKey(await raw(mine.publicKey)), token },
  }
}

describe("sealed", () => {
  it("should be the same HPKE as the library alone", async () => {
    const { browser, server } = await peers({ ...web, suite: plain })
    for (let i = 0; i < 3; i++) {
      const sent = await start(browser, "test", context, utf8("hello"))
      const got = await accept(server, "test", context, sent.point, sent.sealed)
      expect(Buffer.from(got.first).toString()).toBe("hello")
      // These use a key that the library exports.
      const message = await (await sent.up()).seal(utf8("up"))
      expect(Buffer.from(await (await got.up()).open(message)).toString()).toBe("up")
    }
  })

  it("should open messages that were sealed side by side", async () => {
    const { browser, server } = await peers()
    const sent = await start(browser, "test", context, utf8("hello"))
    const got = await accept(server, "test", context, sent.point, sent.sealed)
    const salt = new Uint8Array(32).fill(3)
    for (const [from, to] of [
      [await sent.up(), await got.up()],
      [await got.down(salt), await sent.down(salt)],
    ]) {
      const texts = Array.from({ length: 300 }, (_, i) => `message ${i}`)
      const messages = await Promise.all(texts.map((text) => from.seal(utf8(text.slice(0, 3)), utf8(text.slice(3)))))
      expect(new Set(messages.map((message) => Buffer.from(message).toString("hex"))).size).toBe(300)
      const opened = await Promise.all(messages.map((message) => to.open(message)))
      expect(opened.map((message) => Buffer.from(message).toString())).toEqual(texts)
    }
  })

  it("should refuse anything that was changed", async () => {
    const { browser, server } = await peers()
    const { point, sealed } = await start(browser, "test", context, utf8("hello"))
    const other = await peers()
    for (const attempt of [
      () => accept(server, "other", context, point, sealed),
      () => accept(server, "test", utf8("other"), point, sealed),
      () => accept({ ...server, token: "cd".repeat(32) }, "test", context, point, sealed),
      () => accept({ ...server, theirs: other.server.theirs }, "test", context, point, sealed),
      () => accept(server, "test", context, new Uint8Array(65).fill(4), sealed),
    ]) {
      await expect(attempt()).rejects.toThrow()
    }

    const sent = await start(browser, "test", context, utf8("hello"))
    const got = await accept(server, "test", context, sent.point, sent.sealed)
    const salt = new Uint8Array(32)
    const seal = async () => (await got.down(salt)).seal(utf8("answer"))
    const changed = await seal()
    changed[0] ^= 1
    await expect((await sent.down(salt)).open(changed)).rejects.toThrow()
    await expect((await sent.down(new Uint8Array(32).fill(1))).open(await seal())).rejects.toThrow()
    // Our own message must not come back as if it were an answer.
    await expect((await sent.down(salt)).open(await (await sent.up()).seal(utf8("up")))).rejects.toThrow()
    const up = await (await sent.up()).seal(utf8("up"))
    for (const message of [up.slice(0, -1), up.slice(0, 4), new Uint8Array(), concat(up, new Uint8Array(1))]) {
      await expect((await got.up()).open(message)).rejects.toThrow()
    }
  })

  it("should only remember points that are on the curve", async () => {
    const point = await raw((await web.suite.kem.generateKeyPair()).publicKey)
    expect(() => rememberKey(point)).not.toThrow()
    point[64] ^= 1
    expect(() => rememberKey(point)).toThrow()
    expect(() => rememberKey(point.subarray(0, 33))).toThrow()
    expect(() => rememberKey(new Uint8Array(65))).toThrow()
  })

  it("should read exact amounts", async () => {
    const chunks = [
      [0, 0],
      [0, 3, 1],
      [2, 3, 0, 0, 0, 0],
      [255, 255],
      [255, 255],
    ].map((chunk) => new Uint8Array(chunk))
    const { takeFrame } = reader(async () => ({ value: chunks.shift() }))
    expect(Array.from(concat(...(await takeFrame())))).toEqual([1, 2, 3])
    expect(concat(...(await takeFrame())).length).toBe(0)
    await expect(takeFrame()).rejects.toThrow("too long")
    await expect(takeFrame()).rejects.toThrow("cut off")
  })
})
