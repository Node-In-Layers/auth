import https from 'node:https'
import { assert } from 'chai'
import { describe, it } from 'mocha'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  createMtlsHttpsAgent,
  createMtlsHttpsAgentFromFiles,
} from '../../../../src/http-client/libs/mtls.js'

describe('/src/http-client/libs/mtls.ts', () => {
  describe('#createMtlsHttpsAgent()', () => {
    it('should create an https.Agent with provided cert, key, ca, and TLS options', () => {
      const input = {
        cert: '-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----',
        key: '-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----',
        ca: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
        passphrase: 'secret',
        rejectUnauthorized: true,
      }
      const actual = createMtlsHttpsAgent(input)

      assert.instanceOf(actual, https.Agent)
      assert.equal(actual.options.cert, input.cert)
      assert.equal(actual.options.key, input.key)
      assert.equal(actual.options.ca, input.ca)
      assert.equal(actual.options.passphrase, 'secret')
      assert.equal(actual.options.rejectUnauthorized, true)
    })

    it('should accept Uint8Array cert/key inputs and convert them to Buffers', () => {
      const certBytes = new TextEncoder().encode('CERT-BYTES')
      const keyBytes = new TextEncoder().encode('KEY-BYTES')
      const actual = createMtlsHttpsAgent({
        cert: certBytes,
        key: keyBytes,
      })

      assert.isTrue(Buffer.isBuffer(actual.options.cert))
      assert.isTrue(Buffer.isBuffer(actual.options.key))
      assert.equal(
        (actual.options.cert as Buffer).toString('utf8'),
        'CERT-BYTES'
      )
      assert.equal((actual.options.key as Buffer).toString('utf8'), 'KEY-BYTES')
    })

    it('should accept an array of ca values', () => {
      const actual = createMtlsHttpsAgent({
        cert: 'CERT',
        key: 'KEY',
        ca: ['CA-1', new TextEncoder().encode('CA-2')],
      })
      assert.equal((actual.options.ca as string[])[0], 'CA-1')
      assert.isTrue(Buffer.isBuffer((actual.options.ca as Buffer[])[1]))
    })
  })

  describe('#createMtlsHttpsAgentFromFiles()', () => {
    it('should read cert, key, and ca files and apply TLS options', () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mtls-'))
      const certPath = path.join(dir, 'cert.pem')
      const keyPath = path.join(dir, 'key.pem')
      const caPath = path.join(dir, 'ca.pem')
      fs.writeFileSync(certPath, 'CERT-FILE')
      fs.writeFileSync(keyPath, 'KEY-FILE')
      fs.writeFileSync(caPath, 'CA-FILE')
      const actual = createMtlsHttpsAgentFromFiles({
        certPath,
        keyPath,
        caPath,
        passphrase: 'secret',
        rejectUnauthorized: false,
      })
      assert.equal(
        (actual.options.cert as Buffer).toString('utf8'),
        'CERT-FILE'
      )
      assert.equal((actual.options.key as Buffer).toString('utf8'), 'KEY-FILE')
      assert.equal((actual.options.ca as Buffer).toString('utf8'), 'CA-FILE')
      assert.equal(actual.options.passphrase, 'secret')
      assert.equal(actual.options.rejectUnauthorized, false)
    })

    it('should omit ca when caPath is not provided', () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mtls-'))
      const certPath = path.join(dir, 'cert.pem')
      const keyPath = path.join(dir, 'key.pem')
      fs.writeFileSync(certPath, 'CERT-FILE')
      fs.writeFileSync(keyPath, 'KEY-FILE')
      const actual = createMtlsHttpsAgentFromFiles({
        certPath,
        keyPath,
      })
      assert.isUndefined(actual.options.ca)
    })
  })
})
