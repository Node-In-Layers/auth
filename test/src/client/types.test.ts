import { assert } from 'chai'
import { describe, it } from 'mocha'
import {
  ClientLoginPropsSchema,
  ClientLoginResultSchema,
  ClientLogoutResultSchema,
  ClientRefreshPropsSchema,
  ClientRefreshResultSchema,
} from '../../../src/client/types.js'

const user = {
  id: 'u-1',
  email: 'user@example.com',
  firstName: 'Pat',
  lastName: 'User',
  enabled: true,
}

describe('/src/client/types.ts', () => {
  describe('#ClientLoginPropsSchema', () => {
    it('should accept a built-in login payload or an empty object', () => {
      assert.isTrue(
        ClientLoginPropsSchema.safeParse({
          apiKeyAuth: { key: 'k-1' },
        }).success
      )
      assert.isTrue(ClientLoginPropsSchema.safeParse({}).success)
    })
  })

  describe('#ClientLoginResultSchema', () => {
    it('should accept a login result', () => {
      const actual = ClientLoginResultSchema.safeParse({
        user,
        token: 'jwt',
        loginApproach: 'apiKey',
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#ClientRefreshPropsSchema', () => {
    it('should accept an optional refresh token', () => {
      assert.isTrue(ClientRefreshPropsSchema.safeParse({}).success)
      assert.isTrue(
        ClientRefreshPropsSchema.safeParse({ refreshToken: 'r-1' }).success
      )
    })
  })

  describe('#ClientRefreshResultSchema', () => {
    it('should accept a refresh result', () => {
      const actual = ClientRefreshResultSchema.safeParse({
        user,
        token: 'jwt',
        refreshToken: 'refresh',
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#ClientLogoutResultSchema', () => {
    it('should require loggedOut true', () => {
      assert.isTrue(
        ClientLogoutResultSchema.safeParse({ loggedOut: true }).success
      )
      assert.isFalse(
        ClientLogoutResultSchema.safeParse({ loggedOut: false }).success
      )
    })
  })
})
