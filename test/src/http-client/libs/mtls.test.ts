import https from 'node:https'
import { assert } from 'chai'
import { describe, it } from 'mocha'
import { createMtlsHttpsAgent } from '../../../../src/http-client/libs/mtls.js'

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
  })
})
