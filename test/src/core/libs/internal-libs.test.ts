import { assert } from 'chai'
import { describe, it } from 'mocha'
import { isRequestCrossLayerProps } from '../../../../src/core/libs/internal-libs.js'

describe('/src/core/libs/internal-libs.ts', () => {
  describe('#isRequestCrossLayerProps()', () => {
    it('should return false for non-objects and null', () => {
      assert.isFalse(isRequestCrossLayerProps(undefined))
      assert.isFalse(isRequestCrossLayerProps(null))
      assert.isFalse(isRequestCrossLayerProps('request'))
    })

    it('should return false when requestInfo is missing', () => {
      assert.isFalse(isRequestCrossLayerProps({}))
    })

    it('should return true when requestInfo is present', () => {
      assert.isTrue(isRequestCrossLayerProps({ requestInfo: {} }))
    })
  })
})
