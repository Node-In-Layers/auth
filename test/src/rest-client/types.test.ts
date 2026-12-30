import { assert } from 'chai'
import { describe, it } from 'mocha'
import * as restTypes from '../../../src/rest-client/types.js'

describe('/src/rest-client/types.ts', () => {
  it('should load the rest-client types module', () => {
    assert.isDefined(restTypes)
  })
})
