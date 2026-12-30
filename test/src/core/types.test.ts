import { assert } from 'chai'
import { describe, it } from 'mocha'
import {
  ActionForPolicy,
  AuthenticatePropsSchema,
  BasicAuthRequestSchema,
  CleanupRefreshTokensResultSchema,
  DefaultLoginRequestSchema,
  LoginAttemptResult,
  LoginFeaturePropsSchema,
  LoginResultSchema,
  RefreshFeaturePropsSchema,
  RefreshResultSchema,
  RequestSchema,
  ResourceTypeForPolicy,
  UserSchema,
} from '../../../src/core/types.js'

const user = {
  id: 'u-1',
  email: 'user@example.com',
  firstName: 'Pat',
  lastName: 'User',
  enabled: true,
}

describe('/src/core/types.ts', () => {
  describe('#DefaultLoginRequestSchema', () => {
    it('should accept exactly one built-in login payload', () => {
      const actual = DefaultLoginRequestSchema.safeParse({
        basicAuth: { identifier: 'user@example.com', password: 'secret' },
      })
      assert.isTrue(actual.success)
    })

    it('should reject a request with no login payload', () => {
      const actual = DefaultLoginRequestSchema.safeParse({})
      assert.isFalse(actual.success)
    })

    it('should reject a request with more than one login payload', () => {
      const actual = DefaultLoginRequestSchema.safeParse({
        basicAuth: { identifier: 'user@example.com', password: 'secret' },
        apiKeyAuth: { key: 'k-1' },
      })
      assert.isFalse(actual.success)
    })
  })

  describe('#RequestSchema', () => {
    it('should accept nested json values including arrays and null', () => {
      const actual = RequestSchema.safeParse({
        refreshToken: 'r-1',
        nested: { ok: true, count: 2, empty: null },
        list: ['a', 1, false],
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#UserSchema', () => {
    it('should accept a user with a string or numeric id', () => {
      assert.isTrue(UserSchema.safeParse(user).success)
      assert.isTrue(UserSchema.safeParse({ ...user, id: 9 }).success)
    })
  })

  describe('#LoginFeaturePropsSchema', () => {
    it('should accept a login feature payload', () => {
      const actual = LoginFeaturePropsSchema.safeParse({
        request: { apiKeyAuth: { key: 'k-1' } },
        ip: '127.0.0.1',
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#LoginResultSchema', () => {
    it('should accept a login result', () => {
      const actual = LoginResultSchema.safeParse({
        user,
        token: 'jwt',
        refreshToken: 'refresh',
        loginApproach: 'apiKey',
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#AuthenticatePropsSchema', () => {
    it('should require a token', () => {
      assert.isTrue(AuthenticatePropsSchema.safeParse({ token: 'jwt' }).success)
      assert.isFalse(AuthenticatePropsSchema.safeParse({}).success)
    })
  })

  describe('#RefreshFeaturePropsSchema', () => {
    it('should accept a refresh request object', () => {
      const actual = RefreshFeaturePropsSchema.safeParse({
        request: { refreshToken: 'r-1' },
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#RefreshResultSchema', () => {
    it('should accept a refresh result', () => {
      const actual = RefreshResultSchema.safeParse({
        user,
        token: 'jwt',
        refreshToken: 'refresh',
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#CleanupRefreshTokensResultSchema', () => {
    it('should accept a deleted count', () => {
      const actual = CleanupRefreshTokensResultSchema.safeParse({
        deletedCount: 3,
      })
      assert.isTrue(actual.success)
    })
  })

  describe('#BasicAuthRequestSchema', () => {
    it('should require identifier and password', () => {
      assert.isTrue(
        BasicAuthRequestSchema.safeParse({
          basicAuth: { identifier: 'a', password: 'b' },
        }).success
      )
    })
  })

  it('should expose policy and login attempt enums', () => {
    assert.equal(ResourceTypeForPolicy.Models, 'models')
    assert.equal(ActionForPolicy.Retrieve, 'Retrieve')

    assert.equal(LoginAttemptResult.Success, 'success')
  })
})
