import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as restClient from '../../../src/rest-client/index.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/rest-client/index.ts', () => {
  it('should export the rest-client domain name and createClient', () => {
    assert.equal(restClient.name, AuthNamespace.RestClient)
    assert.isFunction(restClient.createClient)
    assert.isFunction(restClient.entries.createClient)
  })
})
