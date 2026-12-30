import { assert } from 'chai'
import { describe, it } from 'mocha'
import { create } from '../../../src/core/features.js'

describe('/src/core/features.ts', () => {
  describe('#create()', () => {
    it('should return an object', () => {
      const actual = create({} as any)
      assert.isObject(actual)
    })
  })
})
