import { Session } from "./sealedClient"

/**
 * The browser stops an idle service worker, which then loses its memory, so the
 * session lives in IndexedDB.  The private key in it cannot be exported.
 */
const open = (): Promise<IDBDatabase> =>
  new Promise((resolve, reject) => {
    const request = indexedDB.open("code-server-sealed", 1)
    request.onupgradeneeded = () => request.result.createObjectStore("session")
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })

const run = async <T>(mode: IDBTransactionMode, act: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
  const db = await open()
  try {
    return await new Promise<T>((resolve, reject) => {
      const transaction = db.transaction("session", mode)
      const request = act(transaction.objectStore("session"))
      transaction.oncomplete = () => resolve(request.result)
      transaction.onabort = () => reject(transaction.error)
    })
  } finally {
    db.close()
  }
}

/** Instances on different paths of one host must not share a session. */
export const load = (base: string): Promise<Partial<Session> | undefined> => run("readonly", (store) => store.get(base))

export const save = async (base: string, session: Partial<Session>): Promise<void> => {
  await run("readwrite", (store) => store.put(session, base))
}
