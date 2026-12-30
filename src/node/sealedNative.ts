import { DhkemPrimitives, NotSupportedError, XCryptoKey } from "@hpke/common"
import * as crypto from "crypto"
import { concat, createSuite, Engine, POINT, SyncHkdf, TAG } from "../common/sealed"

/**
 * The server's side of the encryption.  It does the same as Web Crypto, but on
 * the spot instead of on another thread, which takes longer than the work itself
 * for all but very large messages.
 */
const CURVE = "prime256v1"

const hmac = (key: Uint8Array, data: Uint8Array): Uint8Array =>
  // Node is several times slower with the plain bytes of a key.
  crypto.createHmac("sha256", crypto.createSecretKey(key)).update(data).digest()

const pairs = new WeakMap<CryptoKey, crypto.ECDH>()
/** Keys that `rememberKey` made, and the secrets that each private key shares with them. */
const remembered = new WeakMap<CryptoKey, WeakMap<CryptoKey, Uint8Array>>()

const publicKey = (point: Uint8Array): CryptoKey => {
  if (point.length !== POINT || point[0] !== 4) {
    throw new Error("This is not an uncompressed P-256 public key")
  }
  // Throws if the point is not on the curve.
  crypto.ECDH.convertKey(point, CURVE)
  return new XCryptoKey("ECDH", Uint8Array.from(point), "public")
}

/**
 * Read the lasting key of a browser.  Half of the work for a message is always
 * the same for such a key, so it is done only once.
 */
export const rememberKey = (point: Uint8Array): CryptoKey => {
  const key = publicKey(point)
  remembered.set(key, new WeakMap())
  return key
}

const share = (mine: CryptoKey, theirs: CryptoKey): Uint8Array => {
  const pair = pairs.get(mine)
  if (!pair) {
    throw new Error("This key was not made here")
  }
  return pair.computeSecret((theirs as XCryptoKey).key)
}

const unsupported = async (): Promise<never> => {
  throw new NotSupportedError("The server never needs this")
}

const primitives: DhkemPrimitives = {
  generateKeyPair: async () => {
    const pair = crypto.createECDH(CURVE)
    const point = pair.generateKeys()
    const privateKey = new XCryptoKey("ECDH", new Uint8Array(), "private")
    pairs.set(privateKey, pair)
    return { privateKey, publicKey: publicKey(point) }
  },
  serializePublicKey: async (key) => Uint8Array.from((key as XCryptoKey).key).buffer,
  deserializePublicKey: async (point) => publicKey(new Uint8Array(point as ArrayBuffer)),
  dh: async (mine, theirs) => {
    const secrets = remembered.get(theirs)
    const secret = secrets?.get(mine) || share(mine, theirs)
    secrets?.set(mine, secret)
    // A copy, because the caller wipes it.
    return Uint8Array.from(secret).buffer
  },
  serializePrivateKey: unsupported,
  deserializePrivateKey: unsupported,
  importKey: unsupported,
  deriveKeyPair: unsupported,
  derivePublicKey: unsupported,
}

export const native: Engine = {
  suite: createSuite(hmac, () => primitives),
  kdf: new SyncHkdf(hmac),
  cipher: async (raw) => {
    const key = crypto.createSecretKey(raw)
    return {
      seal: async (nonce, parts) => {
        const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce)
        const sealed = parts.map((part) => cipher.update(part))
        return [...sealed, cipher.final(), cipher.getAuthTag()]
      },
      open: async (nonce, parts) => {
        const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG })
        // The tag comes last and may be spread over parts.
        let left = parts.reduce((size, part) => size + part.length, -TAG)
        if (left < 0) {
          throw new Error("The message is too short")
        }
        const plain: Uint8Array[] = []
        const tag: Uint8Array[] = []
        for (const part of parts) {
          const data = part.subarray(0, left)
          left -= data.length
          if (data.length > 0) {
            plain.push(decipher.update(data))
          }
          tag.push(part.subarray(data.length))
        }
        decipher.setAuthTag(concat(...tag))
        // Throws if anything was changed, so nothing gets out before this.
        decipher.final()
        return plain
      },
    }
  },
}
