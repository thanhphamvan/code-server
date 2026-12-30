import { hex, POINT, utf8 } from "../common/sealed"

export const MAKE_KEY = "ssh-keygen -t ecdsa -b 256 -m PKCS8 -f code-server-key"

const EC = { name: "ECDH", namedCurve: "P-256" }
const PBKDF2 = "2a864886f70d01050c"
const HASHES: Record<string, string> = {
  "2a864886f70d0207": "SHA-1",
  "2a864886f70d0209": "SHA-256",
  "2a864886f70d020a": "SHA-384",
  "2a864886f70d020b": "SHA-512",
}
const AES_BITS: Record<string, number> = { "608648016503040102": 128, "60864801650304012a": 256 }
const SEQUENCE = 0x30
const PUBLIC_POINT = 0xa1

type Bytes = Uint8Array<ArrayBuffer>

const base64url = (bytes: Bytes): string =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")

/** Split DER into its items. */
const der = (bytes: Bytes): { tag: number; body: Bytes }[] => {
  const items = []
  for (let at = 0; at < bytes.length;) {
    const tag = bytes[at++]
    let size = bytes[at++]
    if (size > 127) {
      let count = size & 127
      for (size = 0; count > 0; count--) {
        size = size * 256 + bytes[at++]
      }
    }
    items.push({ tag, body: bytes.subarray(at, (at += size)) })
  }
  return items
}

const decrypt = async (file: Bytes, passphrase: string): Promise<Bytes> => {
  const [scheme, data] = der(der(file)[0].body)
  const [kdf, cipher] = der(der(scheme.body)[1].body)
  const [kdfName, kdfOptions] = der(kdf.body)
  const [salt, rounds, ...rest] = der(kdfOptions.body)
  const prf = rest.find((item) => item.tag === SEQUENCE)
  const hash = prf ? HASHES[hex(der(prf.body)[0].body)] : "SHA-1"
  const [cipherName, iv] = der(cipher.body)
  const length = AES_BITS[hex(cipherName.body)]
  if (hex(kdfName.body) !== PBKDF2 || !hash || !length) {
    throw new Error("unknown key encryption")
  }
  const secret = await crypto.subtle.importKey("raw", utf8(passphrase), "PBKDF2", false, ["deriveKey"])
  const options = { name: "PBKDF2", hash, salt: salt.body, iterations: parseInt(hex(rounds.body), 16) }
  const key = await crypto.subtle.deriveKey(options, secret, { name: "AES-CBC", length }, false, ["decrypt"])
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv: iv.body }, key, data.body))
}

/**
 * ssh-keygen on macOS spells the whole curve out and drops leading zeros of the
 * secret number.  Browsers refuse such a file, so read the numbers here.
 */
const importPair = async (file: Bytes): Promise<CryptoKeyPair> => {
  const [, secret, ...rest] = der(der(der(der(file)[0].body)[2].body)[0].body)
  const point = der(rest.find((item) => item.tag === PUBLIC_POINT)!.body)[0].body.slice(1, 1 + POINT)
  const d = new Uint8Array(32)
  d.set(secret.body, d.length - secret.body.length)
  const jwk = {
    kty: "EC",
    crv: EC.namedCurve,
    d: base64url(d),
    x: base64url(point.subarray(1, 33)),
    y: base64url(point.subarray(33)),
  }
  return {
    // Not even our own code can read the private key from here on.
    privateKey: await crypto.subtle.importKey("jwk", jwk, EC, false, ["deriveBits"]),
    publicKey: await crypto.subtle.importKey("raw", point, EC, true, []),
  }
}

/** Read a private key file that has a passphrase. */
export const unlock = async (pem: string, passphrase: string): Promise<CryptoKeyPair> => {
  const found = /-----BEGIN ENCRYPTED PRIVATE KEY-----([^-]+)-----END/.exec(pem)
  if (!found) {
    throw new Error(
      `This file is not a private key that code-server can read, or it has no passphrase. Make one with: ${MAKE_KEY}`,
    )
  }
  try {
    const file = Uint8Array.from(atob(found[1]), (char) => char.charCodeAt(0))
    return await importPair(await decrypt(file, passphrase))
  } catch (error) {
    throw new Error("The passphrase is wrong, or this is not an ECDSA key of 256 bits.")
  }
}
