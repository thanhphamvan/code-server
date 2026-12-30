import { load, save } from "./keyStore"
import { Channel, SealedWebSocket, Session } from "./sealedClient"

/** Runs first in every page and replaces `WebSocket` for this server. */
const base = new URL("../../../../", (document.currentScript as HTMLScriptElement).src).href
const native = window.WebSocket

const channel = load(base).then((session) => {
  if (!session?.keys) {
    throw new Error("The key of this page is gone, reload it")
  }
  return new Channel(base, session as Session, (session) => save(base, session))
})
// Each web socket reports the failure on its own.
channel.catch(() => undefined)

window.WebSocket = new Proxy(native, {
  construct(target, [address, protocols = []]: [string | URL, string | string[]]) {
    const url = new URL(address, location.href)
    url.protocol = url.protocol.replace(/^http/, "ws")
    const ours = base.replace(/^http/, "ws")
    if (!url.href.startsWith(ours)) {
      return new target(address, protocols)
    }
    return new SealedWebSocket(
      native,
      channel,
      url.href,
      url.href.slice(ours.length - 1),
      ([] as string[]).concat(protocols),
    )
  },
})

// This page came through the service worker, so a later detour may be tried again.
sessionStorage.removeItem("code-server-detour")
