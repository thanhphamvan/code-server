/**
 * @jest-environment ./test/utils/webEnvironment.js
 */
import { generateKeyPairSync } from "crypto"
import { unlock } from "../../../src/browser/keyFile"

const passphrase = "mật khẩu"

const wrap = (body: string) => `-----BEGIN ENCRYPTED PRIVATE KEY-----\n${body}\n-----END ENCRYPTED PRIVATE KEY-----\n`

const make = (options: { namedCurve?: string; paramEncoding?: "explicit" } = {}, cipher = "aes-256-cbc") => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256", ...options })
  return {
    pem: privateKey.export({ type: "pkcs8", format: "pem", cipher, passphrase }) as string,
    x: publicKey.export({ format: "jwk" }).x,
  }
}

const xOf = async (keys: CryptoKeyPair) => (await crypto.subtle.exportKey("jwk", keys.publicKey)).x

// A throwaway key from ssh-keygen on macOS whose secret number is a byte short.
const short = `MIHeMEkGCSqGSIb3DQEFDTA8MBsGCSqGSIb3DQEFDDAOBAgPZ/rjlhU03AICCAAw
HQYJYIZIAWUDBAECBBAF0ZzCSVQmYurx1hUniDggBIGQGPDTPjm0qCfpoHLtti6v
TvX3iyTPiyAjVis7FWeuF73SIr0XBfu2TzYYgn/6gv6wFUgn9MwurKcbxKrcd7/l
Nxi4HqJqGr3Z627ZlBXlPnCEhYQ4FjzCxgsW+HmNCIWm5tf0QC/gpUFAl21nr14I
yJQGLTio2wHj7Va90gUdd+8Mw90xlrr+KSLkLOgZLwyq`

describe("keyFile", () => {
  it("should read the keys that openssl and ssh-keygen write", async () => {
    const plain = make()
    expect(await xOf(await unlock(plain.pem, passphrase))).toBe(plain.x)
    const aes128 = make({}, "aes-128-cbc")
    expect(await xOf(await unlock(aes128.pem, passphrase))).toBe(aes128.x)
    expect(await xOf(await unlock(wrap(short), passphrase))).toBe("1Mt55gNifkMy0ljvIVyWUW15m4ulnkf6i4duIicndCM")
  })

  it("should not let anyone export the private key", async () => {
    const { privateKey } = await unlock(make().pem, passphrase)
    expect(privateKey.extractable).toBe(false)
    await expect(crypto.subtle.exportKey("jwk", privateKey)).rejects.toThrow()
  })

  it("should say what is wrong with a key", async () => {
    await expect(unlock(make().pem, "wrong")).rejects.toThrow("The passphrase is wrong")
    await expect(unlock(make({ namedCurve: "P-384" }).pem, passphrase)).rejects.toThrow("256 bits")
    await expect(unlock(wrap("AAAA"), passphrase)).rejects.toThrow("The passphrase is wrong")
    await expect(unlock("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END", passphrase)).rejects.toThrow(
      "ssh-keygen",
    )
  })
})
