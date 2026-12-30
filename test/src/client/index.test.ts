import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as client from '../../../src/client/index.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/client/index.ts', () => {
  it('should export the client domain name and layers', () => {
    assert.equal(client.name, AuthNamespace.Client)
    assert.isFunction(client.services.create)
    assert.isFunction(client.features.create)
    assert.isFunction(client.config.authClientConfigSchema.safeParse)
  })
})
