import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as apiTypes from '../../../src/api/types.js'

describe('/src/api/types.ts', () => {
  it('should load the api types module', () => {
    assert.isDefined(apiTypes)
  })
})
