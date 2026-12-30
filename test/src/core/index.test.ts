import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as core from '../../../src/core/index.js'
import { AuthNamespace } from '../../../src/types.js'

describe('/src/core/index.ts', () => {
  it('should export the core domain name and layers', () => {
    assert.equal(core.name, AuthNamespace.Core)
    assert.isFunction(core.services.create)
    assert.isFunction(core.features.create)
    assert.isFunction(core.config.schema.safeParse)
    assert.isFunction(core.models.Users.create)
  })
})
