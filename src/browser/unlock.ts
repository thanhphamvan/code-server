import { MAKE_KEY, unlock } from "./keyFile"
import { load, save } from "./keyStore"
import { register } from "./sealedClient"

/** The page that asks for the private key, before anything else is shown. */
const element = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T
const base = new URL("../../../../", (document.currentScript as HTMLScriptElement).src).href
const hash = new URLSearchParams(location.hash.slice(1))
/** The page that sent us here, and the token of the link if it had one. */
const [to, toHash] = (hash.get("to") || "").split("#", 2)
const linkToken = hash.get("k") || new URLSearchParams(toHash).get("k")

const show = (message: string) => (element("refused").textContent = message)

const proceed = (): void => {
  location.replace(to.startsWith(base) ? to : location.href.split("#", 1)[0].replace(/_sealed\/unlock$/, ""))
}

const startWorker = async (): Promise<void> => {
  const registration = await navigator.serviceWorker.register(`${base}_static/out/browser/serviceWorker.js`, {
    scope: base,
    updateViaCache: "none",
  })
  const worker = registration.installing || registration.waiting || registration.active
  await new Promise<void>((resolve) => {
    const check = () => worker?.state === "activated" && resolve()
    worker?.addEventListener("statechange", check)
    check()
  })
}

const main = async (): Promise<void> => {
  element("make-key").textContent = MAKE_KEY
  if (!window.isSecureContext || !navigator.serviceWorker) {
    return void show("Encrypted messages need an https:// address or localhost.")
  }
  const session = await load(base)
  // A forced reload skips the service worker and ends up here although all is well.
  if (session?.keys && !linkToken && !to && !sessionStorage.getItem("code-server-detour")) {
    sessionStorage.setItem("code-server-detour", "1")
    await startWorker()
    return proceed()
  }
  const token = linkToken || session?.token
  if (!token) {
    return void show("Open the link that code-server printed at the start. It ends in #k= and a long number.")
  }
  const form = element<HTMLFormElement>("unlock")
  form.onsubmit = async (event) => {
    event.preventDefault()
    show("")
    const button = element<HTMLInputElement>("submit")
    button.disabled = true
    try {
      const file = element<HTMLInputElement>("key").files![0]
      const keys = await unlock(await file.text(), element<HTMLInputElement>("passphrase").value)
      await save(base, await register(base, keys, token))
      await startWorker()
      proceed()
    } catch (error) {
      show((error as Error).message)
      button.disabled = false
    }
  }
  element("fields").hidden = false
}

main().catch((error) => show(error.message))
