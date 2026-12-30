import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as authPackage from '../../src/index.js'
import { AuthNamespace } from '../../src/types.js'

describe('/src/index.ts', () => {
  it('should re-export core, client, and http-client domains', () => {
    assert.equal(authPackage.auth.name, AuthNamespace.Core)
    assert.equal(authPackage.client.name, AuthNamespace.Client)
    assert.equal(authPackage.httpClient.name, AuthNamespace.HttpClient)
    assert.isFunction(authPackage.authClientConfigSchema.safeParse)
    assert.isFunction(authPackage.httpClientConfigSchema.safeParse)
  })
})
