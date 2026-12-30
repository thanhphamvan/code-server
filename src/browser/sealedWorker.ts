import { isPublic } from "../common/sealed"
import { load, save } from "./keyStore"
import { Channel, RefusedError, Session } from "./sealedClient"

/**
 * The service worker behind --encrypt.  The gateway serves it in place of the
 * usual one.  It seals every request of every page, except for public files.
 */
const worker = self as any

// This script is at <base>/_static/out/browser/serviceWorker.js.
const base = new URL("../../../", self.location.href).href
const unlockPage = `${base}_sealed/unlock`

worker.addEventListener("install", () => worker.skipWaiting())
worker.addEventListener("activate", (event: any) => event.waitUntil(worker.clients.claim()))

worker.addEventListener("fetch", (event: any) => {
  const request: Request = event.request
  if (!request.url.startsWith(base)) {
    return
  }
  const path = request.url.slice(base.length - 1).split("#", 1)[0]
  if (!isPublic(path)) {
    event.respondWith(answer(request, path))
  }
})

let channel: Channel | undefined

const getChannel = async (): Promise<Channel | undefined> => {
  if (!channel) {
    const session = await load(base)
    channel = session?.keys && new Channel(base, session as Session, (session) => save(base, session))
  }
  return channel
}

/** Drop the key but keep the token, so the link is not needed to unlock again. */
const lock = async (): Promise<void> => {
  channel = undefined
  await save(base, { token: (await load(base))?.token })
}

const answer = async (request: Request, path: string): Promise<Response> => {
  const isPage = request.mode === "navigate"
  // The gateway adds the login cookie by itself, so the browser cannot hold it
  // back when another site submits a form to us.
  // shortcut: this also stops forms of proxied apps that send no referrer at
  // all, let the page vouch for itself if someone needs those.
  if (isPage && request.method !== "GET" && !request.referrer.startsWith(`${self.location.origin}/`)) {
    return new Response("This form was sent by another site", { status: 403 })
  }
  try {
    const channel = await getChannel()
    if (!channel) {
      throw new RefusedError()
    }
    const response = await channel.fetch(path, request)
    if (/^\/logout\/?(\?|$)/.test(path)) {
      await lock()
    }
    return isPage ? await finishPage(request, response) : response
  } catch (error) {
    if (error instanceof RefusedError) {
      await lock()
      return isPage
        ? Response.redirect(`${unlockPage}#to=${encodeURIComponent(request.url)}`)
        : new Response(null, { status: 403 })
    }
    throw error
  }
}

const finishPage = async (request: Request, response: Response): Promise<Response> => {
  const location = response.headers.get("location")
  if (response.status >= 300 && response.status < 400 && location) {
    return Response.redirect(new URL(location, request.url).href, response.status)
  }
  if (!response.headers.get("content-type")?.includes("text/html")) {
    return response
  }
  const { status } = response
  const headers = new Headers(response.headers)
  headers.delete("content-length")
  headers.set("content-type", "text/html; charset=utf-8")
  // The address has the open folder in it, and public files are asked for in the clear.
  headers.set("referrer-policy", "strict-origin")
  const html = await response.text()
  // Web sockets do not pass through a service worker, so replace them in the page.
  const script = `<script src="${new URL(base).pathname}_static/out/browser/bundle/sealedSocket.js"></script>`
  const head = /<head[^>]*>/i.exec(html)
  const at = head ? head.index + head[0].length : 0
  return new Response(html.slice(0, at) + script + html.slice(at), { status, headers })
}
