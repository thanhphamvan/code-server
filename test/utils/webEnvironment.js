/* global globalThis */
const NodeEnvironment = require("jest-environment-node")

/** Jest 27 hides the web APIs of Node, which browser code needs. */
module.exports = class extends NodeEnvironment {
  constructor(config, context) {
    super(config, context)
    for (const name of [
      "Blob",
      "CloseEvent",
      "crypto",
      "DOMException",
      "fetch",
      "Headers",
      "MessageEvent",
      "ReadableStream",
      "Request",
      "Response",
      "WebSocket",
    ]) {
      Object.defineProperty(this.global, name, { value: globalThis[name], configurable: true, writable: true })
    }
    // Node checks these with instanceof, so they must be the same everywhere.
    this.global.ArrayBuffer = ArrayBuffer
    this.global.Uint8Array = Uint8Array
  }
}
