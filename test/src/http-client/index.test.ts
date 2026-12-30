import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as httpClient from '../../../src/http-client/index.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/http-client/index.ts', () => {
  it('should export the http-client domain name and layers', () => {
    assert.equal(httpClient.name, AuthNamespace.HttpClient)
    assert.isFunction(httpClient.services.create)
    assert.isFunction(httpClient.httpClientConfigSchema.safeParse)
  })
})
