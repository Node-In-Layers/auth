import fs from 'node:fs'
import https from 'node:https'
import type { MtlsAgentFileOptions, MtlsAgentOptions } from '../types.js'

const _toPemMaterial = (value: string | Uint8Array): string | Buffer =>
  typeof value === 'string' ? value : Buffer.from(value)

const _toCaMaterial = (
  ca: string | Uint8Array | readonly (string | Uint8Array)[]
): string | Buffer | (string | Buffer)[] =>
  Array.isArray(ca)
    ? ca.map(_toPemMaterial)
    : _toPemMaterial(ca as string | Uint8Array)

/**
 * Creates a Node `https.Agent` configured with client certificate/key material for mTLS authentication.
 * Keep imports of this module on backend/Node code paths so frontend bundles remain free of Node built-ins.
 */
export const createMtlsHttpsAgent = (options: MtlsAgentOptions): https.Agent =>
  new https.Agent({
    cert: _toPemMaterial(options.cert),
    key: _toPemMaterial(options.key),
    ...(options.ca !== undefined ? { ca: _toCaMaterial(options.ca) } : {}),
    ...(options.passphrase !== undefined
      ? { passphrase: options.passphrase }
      : {}),
    ...(options.rejectUnauthorized !== undefined
      ? { rejectUnauthorized: options.rejectUnauthorized }
      : {}),
  })

/**
 * Reads PEM certificate/key files from disk and builds a Node `https.Agent` for mTLS authentication.
 */
export const createMtlsHttpsAgentFromFiles = (
  options: MtlsAgentFileOptions
): https.Agent => {
  const cert = fs.readFileSync(options.certPath)
  const key = fs.readFileSync(options.keyPath)
  const ca = options.caPath ? fs.readFileSync(options.caPath) : undefined
  return createMtlsHttpsAgent({
    cert,
    key,
    ...(ca !== undefined ? { ca } : {}),
    ...(options.passphrase !== undefined
      ? { passphrase: options.passphrase }
      : {}),
    ...(options.rejectUnauthorized !== undefined
      ? { rejectUnauthorized: options.rejectUnauthorized }
      : {}),
  })
}
