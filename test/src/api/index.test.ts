import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as api from '../../../src/api/index.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/api/index.ts', () => {
  it('should export the api domain name, layers, and helpers', () => {
    assert.equal(api.name, AuthNamespace.Api)
    assert.isFunction(api.services.create)
    assert.isFunction(api.features.create)
    assert.isFunction(api.express.create)
    assert.isFunction(api.mcp.create)
    assert.isFunction(api.config.schema.safeParse)
    assert.isFunction(api.authModelCrudsOverrides)
    assert.isFunction(api.buildCustomUserModelReference)
  })
})
