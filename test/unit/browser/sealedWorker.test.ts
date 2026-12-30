/**
 * @jest-environment ./test/utils/webEnvironment.js
 */
import { Channel } from "../../../src/browser/sealedClient"

const session = { keys: {}, token: "token", id: "id" }
jest.mock("../../../src/browser/keyStore", () => ({ load: async () => session, save: async () => undefined }))

describe("sealedWorker", () => {
  const origin = "https://code.example.com"
  const listeners: { [name: string]: (event: any) => void } = {}
  const passedOn = jest.fn(async (_url: string, _request: Request) => new Response("done"))
  const channelFetch = Channel.prototype.fetch
  const previousSelf = (globalThis as any).self

  beforeAll(async () => {
    Channel.prototype.fetch = passedOn
    ;(globalThis as any).self = {
      location: { href: `${origin}/_static/out/browser/serviceWorker.js`, origin },
      addEventListener: (name: string, listener: (event: any) => void) => (listeners[name] = listener),
    }
    await import("../../../src/browser/sealedWorker")
  })

  afterAll(() => {
    Channel.prototype.fetch = channelFetch
    ;(globalThis as any).self = previousSelf
  })

  beforeEach(() => passedOn.mockClear())

  /** Browsers do not let scripts create a navigation, so this only looks like one. */
  const send = async (method: string, referrer: string, mode = "navigate"): Promise<Response> => {
    let answer: Promise<Response> | undefined
    const request = { url: `${origin}/proxy/8080/transfer`, method, mode, referrer }
    listeners.fetch({ request, respondWith: (response: Promise<Response>) => (answer = response) })
    return answer!
  }

  it("should refuse a form from another site", async () => {
    for (const referrer of [
      "https://evil.example.com/",
      // These only look like our own address.
      `${origin}.evil.com/`,
      "http://code.example.com/",
      `https://evil.example.com/?${origin}/`,
      // Another site can hide where a form comes from.
      "",
      "about:client",
    ]) {
      expect((await send("POST", referrer)).status).toBe(403)
    }
    expect(passedOn).not.toHaveBeenCalled()
  })

  it("should pass our own forms on, and links from anywhere", async () => {
    expect((await send("POST", `${origin}/proxy/8080/`)).status).toBe(200)
    expect((await send("GET", "https://other.example.com/")).status).toBe(200)
    expect((await send("GET", "")).status).toBe(200)
    expect(passedOn.mock.calls.map(([url]) => url)).toEqual(Array(3).fill("/proxy/8080/transfer"))
  })
})
