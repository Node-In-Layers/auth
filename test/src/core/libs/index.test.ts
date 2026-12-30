import { assert } from 'chai'
import { describe, it } from 'mocha'
import {
  getAuthorization,
  getUserPropertyOverride,
  isAuthCrossLayerProps,
} from '../../../../src/core/libs/index.js'
import { AuthNamespace } from '../../../../src/types.js'

describe('/src/core/libs/index.ts', () => {
  describe('#getUserPropertyOverride()', () => {
    it('should return the configured override when present', () => {
      const actual = getUserPropertyOverride(
        {
          config: {
            [AuthNamespace.Core]: {
              userPropertyOverrides: {
                email: { required: false },
              },
            },
          },
        } as any,
        'email',
        { required: true }
      )
      assert.deepEqual(actual, { required: false })
    })

    it('should return the default value when no override exists', () => {
      const actual = getUserPropertyOverride(
        { config: { [AuthNamespace.Core]: {} } } as any,
        'email',
        { required: true }
      )
      assert.deepEqual(actual, { required: true })
    })

    it('should return an empty object when neither override nor default exists', () => {
      const actual = getUserPropertyOverride({ config: {} } as any, 'email')
      assert.deepEqual(actual, {})
    })
  })

  describe('#getAuthorization()', () => {
    it('should return undefined when props are not request cross-layer props', () => {
      assert.isUndefined(getAuthorization({} as any))
    })

    it('should read the default authorization header', () => {
      const actual = getAuthorization({
        requestInfo: {
          headers: {
            authorization: 'Bearer abc',
          },
        },
      } as any)
      assert.equal(actual, 'Bearer abc')
    })

    it('should read a custom header name', () => {
      const actual = getAuthorization(
        {
          requestInfo: {
            headers: {
              'x-api-key': 'k-1',
            },
          },
        } as any,
        'x-api-key'
      )
      assert.equal(actual, 'k-1')
    })
  })

  describe('#isAuthCrossLayerProps()', () => {
    it('should return false when logging props are missing', () => {
      assert.isFalse(isAuthCrossLayerProps(undefined))
      assert.isFalse(isAuthCrossLayerProps({} as any))
    })

    it('should return false when logging props exist without a user', () => {
      assert.isFalse(
        isAuthCrossLayerProps({
          logging: { ids: [{ requestId: 'r-1' }] },
        } as any)
      )
    })

    it('should return true when logging props include a user', () => {
      assert.isTrue(
        isAuthCrossLayerProps({
          logging: { ids: [{ requestId: 'r-1' }] },
          user: { id: 'u-1' },
        } as any)
      )
    })
  })
})
